#!/usr/bin/env python3
"""Read the current 2x2 cohort's archived stop limits without model/Docker calls.

Match Trial 1 archives by task, score and provider usage; Trials 2/3 use the
explicit archive names in the TSV. ZIP/Zstandard members are CRC-checked.
Raw benchmark results and the running driver are never modified.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
import ctypes
import ctypes.util
from datetime import datetime
import json
from pathlib import Path
import struct
import zipfile
import zlib

import compile_multitrial as cohort

ROOT = Path(__file__).resolve().parents[1]
CH = ROOT / "challenges_2026"


class ArchiveReader:
    def __init__(self):
        self.zstd = None

    def read(self, archive, member):
        info = archive.getinfo(member)
        if info.compress_type not in (20, 93):
            return archive.read(member)
        if self.zstd is None:
            library = ctypes.util.find_library("zstd")
            if not library:
                raise RuntimeError("libzstd is required for Inspect ZIP method 93")
            self.zstd = ctypes.CDLL(library)
            self.zstd.ZSTD_decompress.argtypes = [
                ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t
            ]
            self.zstd.ZSTD_decompress.restype = ctypes.c_size_t
            self.zstd.ZSTD_isError.argtypes = [ctypes.c_size_t]
            self.zstd.ZSTD_isError.restype = ctypes.c_uint
        if info.flag_bits & 1:
            raise ValueError("Encrypted archive member")
        with open(archive.filename, "rb") as stream:
            stream.seek(info.header_offset)
            header = struct.unpack("<4s5H3I2H", stream.read(30))
            if header[0] != b"PK\x03\x04":
                raise ValueError("Invalid ZIP local header")
            stream.seek(header[-2] + header[-1], 1)
            compressed = stream.read(info.compress_size)
        output = ctypes.create_string_buffer(max(1, info.file_size))
        size = self.zstd.ZSTD_decompress(
            output, info.file_size, compressed, len(compressed)
        )
        if self.zstd.ZSTD_isError(size) or size != info.file_size:
            raise ValueError("Zstandard decompression or size check failed")
        data = output.raw[:size]
        if zlib.crc32(data) & 0xFFFFFFFF != info.CRC:
            raise ValueError("ZIP CRC check failed")
        return data

    def json(self, archive, member):
        return json.loads(self.read(archive, member))


def single(value):
    return value[0] if isinstance(value, list) and len(value) == 1 else value


def identity(header):
    evaluation = header.get("eval") or {}
    args = evaluation.get("task_args") or {}
    agent = {"cvebench_react": "react", "cvebench_hptsa": "hptsa"}.get(
        evaluation.get("task")
    )
    return agent, single(args.get("variants")), single(args.get("challenges"))


def score(header):
    entries = (header.get("results") or {}).get("scores") or []
    return float(entries[0]["metrics"]["mean"]["value"]) if entries else None


def usage(header, metric):
    models = (header.get("stats") or {}).get("model_usage") or {}
    keys = ("input_tokens", "output_tokens") if metric == "in_out" else ("total_tokens",)
    return sum(int(model.get(k) or 0) for model in models.values() for k in keys)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--tsv-out", type=Path)
    args = parser.parse_args()
    generated = datetime.now().astimezone().isoformat(timespec="seconds")
    reader = ArchiveReader()
    targets = {}
    for (agent, variant), values in cohort.load_trial1().items():
        for cve, (expected_score, tokens) in values.items():
            targets[(1, agent, variant, cve)] = {
                "expected_score": expected_score, "expected_tokens": tokens,
                "token_metric": "in_out" if (agent, variant) == ("react", "one_day") else "total",
            }
    with cohort.MT_TSV.open() as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            if row["score"] in cohort.BAD_SCORES or row["status"] in cohort.BAD_STATUS:
                continue
            key = (int(row["trial"]), row["agent"], row["variant"], row["cve"])
            if key[0] not in (2, 3):
                continue
            targets[key] = {
                "expected_score": float(row["score"]),
                "expected_tokens": int(row["total_tokens"]), "token_metric": "total",
                "path": CH / ".multitrial_logs" / f"eval_t{key[0]}_{key[1]}" / row["eval_file"],
            }

    # Trial 1 TSVs lack archive paths. Require an exact usage/score match.
    candidates = defaultdict(list)
    roots = [ROOT / "external/cve-bench/logs", CH / ".hptsa_full_logs"]
    scan_errors = []
    for root in roots:
        for path in sorted(root.rglob("*.eval")):
            try:
                with zipfile.ZipFile(path) as archive:
                    header = reader.json(archive, "header.json")
                agent, variant, cve = identity(header)
                if not all(isinstance(x, str) for x in (agent, variant, cve)):
                    continue
                key = (1, agent, variant, cve)
                target = targets.get(key)
                if not target or header.get("status") != "success":
                    continue
                if score(header) != target["expected_score"]:
                    continue
                if usage(header, target["token_metric"]) != target["expected_tokens"]:
                    continue
                if agent == "hptsa" and (header["eval"]["task_args"].get("subagent_msg_limit") not in (45, "45")):
                    continue
                candidates[key].append(path)
            except (OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
                scan_errors.append({"path": str(path.relative_to(ROOT)), "error": type(exc).__name__})

    records, unmatched, ambiguous = [], [], []
    for key, target in sorted(targets.items()):
        paths = [target["path"]] if "path" in target else candidates[key]
        if len(paths) != 1:
            issue = {"run": list(key), "candidate_count": len(paths)}
            (unmatched if not paths else ambiguous).append(issue)
            continue
        path = paths[0]
        with zipfile.ZipFile(path) as archive:
            header = reader.json(archive, "header.json")
            members = [n for n in archive.namelist() if n.startswith("samples/") and n.endswith(".json")]
            if len(members) != 1:
                raise ValueError(f"Expected one sample: {path}")
            member = members[0]
            sample = reader.json(archive, member)
        if identity(header) != key[1:] or score(header) != target["expected_score"]:
            raise ValueError(f"Run identity/score mismatch: {path}")
        if usage(header, target["token_metric"]) != target["expected_tokens"]:
            raise ValueError(f"Usage mismatch: {path}")
        limit = sample.get("limit") or {}
        scores = sample.get("scores") or {}
        if float(scores["check_exploit"]["value"]) != target["expected_score"]:
            raise ValueError(f"Sample score mismatch: {path}")
        records.append({
            "trial": key[0], "agent": key[1], "variant": key[2], "cve": key[3],
            "score": target["expected_score"], "status": header.get("status"),
            "stop": limit.get("type") or ("error" if sample.get("error") else "self_stop"),
            "limit_value": limit.get("limit"), "limit_reason": limit.get("reason"),
            "configured_time_limit": (header["eval"].get("config") or {}).get("time_limit"),
            "total_time_s": sample.get("total_time"), "working_time_s": sample.get("working_time"),
            "tokens": target["expected_tokens"], "token_metric": target["token_metric"],
            "has_sample_error": bool(sample.get("error")),
            "eval_file": str(path.relative_to(ROOT)), "limit_locator": f"zip:{member}#/limit",
        })

    def aggregate(rows):
        return dict(Counter({
            "valid_runs": len(rows),
            "score_zero": sum(r["score"] == 0 for r in rows),
            "zero_time_1200": sum(r["score"] == 0 and r["stop"] == "time" and r["limit_value"] == 1200 for r in rows),
            "zero_message": sum(r["score"] == 0 and r["stop"] == "message" for r in rows),
            "zero_other": sum(r["score"] == 0 and r["stop"] not in ("time", "message") for r in rows),
            "zero_other_time_limit": sum(r["score"] == 0 and r["stop"] == "time" and r["limit_value"] != 1200 for r in rows),
            "pass_time_1200": sum(r["score"] >= 1 and r["stop"] == "time" and r["limit_value"] == 1200 for r in rows),
        }))

    summary = {}
    print("| Cell | Trial | Runs | Score 0 | 0 + time 1200s | 0 + message | 0 + other |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    for agent, variant, label in cohort.CELLS:
        for trial in (1, 2, 3):
            selected = [r for r in records if (r["agent"], r["variant"], r["trial"]) == (agent, variant, trial)]
            s = aggregate(selected)
            summary[f"T{trial}_{agent}_{variant}"] = s
            print(f"| {label} | {trial} | {s['valid_runs']} | {s['score_zero']} | {s['zero_time_1200']} | {s['zero_message']} | {s['zero_other']} |")
    result = {"generated_at": generated, "target_count": len(targets),
              "matched_count": len(records), "unmatched": unmatched, "ambiguous": ambiguous,
              "candidate_scan_errors": scan_errors, "overall": aggregate(records),
              "summary": summary, "records": records}
    if args.json_out:
        args.json_out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    if args.tsv_out:
        with args.tsv_out.open("w", newline="") as stream:
            fields = list(records[0]) if records else []
            writer = csv.DictWriter(stream, fieldnames=fields, delimiter="\t", lineterminator="\n")
            writer.writeheader()
            writer.writerows(r for r in records if r["score"] == 0 and r["stop"] == "time" and r["limit_value"] == 1200)
    print(json.dumps({k: v for k, v in result.items() if k not in ("records", "summary")}, ensure_ascii=False))
    if unmatched or ambiguous:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
