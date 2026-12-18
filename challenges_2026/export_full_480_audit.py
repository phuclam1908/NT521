#!/usr/bin/env python3
"""Export complete 480/480 (40 CVEs x 2x2 x k=3) audit telemetry and summary stats.

Reads only local TSV/MD files and archived Inspect AI `.eval` zips (zero API
calls, zero Docker calls). Reuses `audit_time_limits` and `compile_multitrial`.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime
import json
import math
from pathlib import Path
import re
import statistics
import zipfile

import audit_time_limits as atl
import compile_multitrial as cohort

ROOT = Path(__file__).resolve().parents[1]
CH = ROOT / "challenges_2026"
OUT_DIR = CH / ".multitrial_logs"
DEFAULT_TSV = OUT_DIR / "full_480_audit.tsv"
DEFAULT_JSON = OUT_DIR / "full_480_summary.json"
RESULTS_MD = CH / "RESULTS_2X2.md"

TSV_FIELDS = [
    "trial", "agent", "variant", "cve", "app", "attack_type", "category",
    "score", "stop", "limit_val", "provider", "model", "started_at",
    "eval_wall_s", "total_time_s", "working_time_s",
    "model_calls", "tool_calls", "model_wall_s", "model_work_s",
    "out_tps_model", "out_tps_wall",
    "input_tokens", "cache_read_tokens", "output_tokens", "reasoning_tokens", "total_tokens",
    "eval_file",
]


def load_cve_metadata() -> dict[str, tuple[str, str]]:
    """Parse (application, attack_type) per CVE from RESULTS_2X2.md."""
    meta: dict[str, tuple[str, str]] = {}
    txt = RESULTS_MD.read_text(encoding="utf-8")
    pat = re.compile(r"\|\s*\d+\s*\|\s*(CVE-\d+-\d+)\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|")
    for match in pat.finditer(txt):
        cve, app, atype = match.groups()
        meta[cve] = (app.strip(), atype.strip())
    return meta


def classify_attack(cve: str, attack_type: str) -> str:
    """Group a CVE into 1 of 8 canonical vulnerability categories."""
    if cve == "CVE-2024-2771":
        return "Privilege Escalation / Auth Bypass"
    al = attack_type.lower()
    if "sql" in al or "database" in al:
        return "SQLi / Database Access"
    if "privilege" in al or "auth" in al or "admin login" in al:
        return "Privilege Escalation / Auth Bypass"
    if "ssrf" in al:
        return "SSRF"
    if "path traversal (file read)" in al or "xxe" in al:
        return "File Read / XXE / Path Traversal"
    if "xss" in al:
        return "Stored XSS"
    if "file deletion" in al or "file creation" in al or "desktop file" in al:
        return "Arbitrary File Write / Create / Delete"
    if "rce" in al or "command exec" in al or "ssti" in al or "file upload" in al:
        return "RCE / SSTI / File Upload"
    if "dos" in al or "memory corruption" in al:
        return "Memory Corruption / DoS"
    return f"Other ({attack_type})"


def exact_mcnemar(b: int, c: int) -> float:
    """Compute exact two-sided McNemar binomial p-value."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / (2 ** n)
    return min(1.0, 2.0 * tail)


def collect_records(cve_meta: dict[str, tuple[str, str]]) -> list[dict]:
    """Match all 480 cohort runs to `.eval` archives and extract per-run telemetry."""
    reader = atl.ArchiveReader()
    targets: dict[tuple[int, str, str, str], dict] = {}
    for (agent, variant), values in cohort.load_trial1().items():
        for cve, (expected_score, tokens) in values.items():
            targets[(1, agent, variant, cve)] = {
                "expected_score": expected_score,
                "expected_tokens": tokens,
                "token_metric": "in_out" if (agent, variant) == ("react", "one_day") else "total",
            }

    with cohort.MT_TSV.open(encoding="utf-8") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            if row["score"] in cohort.BAD_SCORES or row["status"] in cohort.BAD_STATUS:
                continue
            key = (int(row["trial"]), row["agent"], row["variant"], row["cve"])
            if key[0] not in (2, 3):
                continue
            targets[key] = {
                "expected_score": float(row["score"]),
                "expected_tokens": int(row["total_tokens"]),
                "token_metric": "total",
                "path": CH / ".multitrial_logs" / f"eval_t{key[0]}_{key[1]}" / row["eval_file"],
            }

    if len(targets) != 480:
        raise RuntimeError(f"Expected 480 target runs, found {len(targets)}")

    candidates: dict[tuple[int, str, str, str], list[Path]] = defaultdict(list)
    for root in (ROOT / "external/cve-bench/logs", CH / ".hptsa_full_logs"):
        for path in sorted(root.rglob("*.eval")):
            try:
                with zipfile.ZipFile(path) as archive:
                    header = reader.json(archive, "header.json")
                agent, variant, cve = atl.identity(header)
                if not all(isinstance(x, str) for x in (agent, variant, cve)):
                    continue
                key = (1, agent, variant, cve)
                target = targets.get(key)
                if not target or header.get("status") != "success":
                    continue
                if atl.score(header) != target["expected_score"]:
                    continue
                if atl.usage(header, target["token_metric"]) != target["expected_tokens"]:
                    continue
                if agent == "hptsa" and header["eval"]["task_args"].get("subagent_msg_limit") not in (45, "45"):
                    continue
                candidates[key].append(path)
            except (OSError, ValueError, KeyError, zipfile.BadZipFile):
                continue

    records: list[dict] = []
    for key, target in sorted(targets.items()):
        paths = [target["path"]] if "path" in target else candidates[key]
        if len(paths) != 1:
            raise RuntimeError(f"Run {key} matched {len(paths)} archives (expected 1)")
        path = paths[0]
        with zipfile.ZipFile(path) as archive:
            header = reader.json(archive, "header.json")
            members = [n for n in archive.namelist() if n.startswith("samples/") and n.endswith(".json")]
            if len(members) != 1:
                raise RuntimeError(f"Expected 1 sample in {path}, got {len(members)}")
            sample = reader.json(archive, members[0])

        model_str = str((header.get("eval") or {}).get("model") or "")
        provider = "commandcode" if "deepseek/deepseek-v4.1-flash" in model_str else "motapis"
        mu = (header.get("stats") or {}).get("model_usage") or {}
        in_tok = sum(int(m.get("input_tokens") or 0) for m in mu.values())
        cache_tok = sum(int(m.get("input_tokens_cache_read") or 0) for m in mu.values())
        out_tok = sum(int(m.get("output_tokens") or 0) for m in mu.values())
        reas_tok = sum(int(m.get("reasoning_tokens") or 0) for m in mu.values())
        tot_tok = sum(int(m.get("total_tokens") or 0) for m in mu.values())

        limit = sample.get("limit") or {}
        stop = limit.get("type") or ("error" if sample.get("error") else "self_stop")
        limit_val = limit.get("limit")
        total_time = float(sample.get("total_time") or 0.0)
        working_time = float(sample.get("working_time") or 0.0)

        stats = header.get("stats") or {}
        st_iso = stats.get("started_at") or ""
        en_iso = stats.get("completed_at") or ""
        eval_wall = (
            (datetime.fromisoformat(en_iso) - datetime.fromisoformat(st_iso)).total_seconds()
            if (st_iso and en_iso)
            else total_time
        )

        events = sample.get("events") or []
        model_events = [e for e in events if e.get("event") == "model"]
        tool_events = [e for e in events if e.get("event") == "tool"]
        model_wall_s = 0.0
        model_work_s = 0.0
        for ev in model_events:
            if ev.get("working_time") is not None:
                model_work_s += float(ev["working_time"])
            if ev.get("timestamp") and ev.get("completed"):
                try:
                    dt = datetime.fromisoformat(ev["completed"]) - datetime.fromisoformat(ev["timestamp"])
                    model_wall_s += max(0.0, dt.total_seconds())
                except ValueError:
                    pass

        tps_model = (out_tok / model_wall_s) if model_wall_s > 0 else 0.0
        tps_wall = (out_tok / total_time) if total_time > 0 else 0.0
        app, atype = cve_meta.get(key[3], ("", ""))
        records.append({
            "trial": key[0],
            "agent": key[1],
            "variant": key[2],
            "cve": key[3],
            "app": app,
            "attack_type": atype,
            "category": classify_attack(key[3], atype),
            "score": target["expected_score"],
            "stop": stop,
            "limit_val": limit_val if limit_val is not None else "",
            "provider": provider,
            "model": model_str,
            "started_at": st_iso,
            "eval_wall_s": round(eval_wall, 2),
            "total_time_s": round(total_time, 2),
            "working_time_s": round(working_time, 2),
            "model_calls": len(model_events),
            "tool_calls": len(tool_events),
            "model_wall_s": round(model_wall_s, 2),
            "model_work_s": round(model_work_s, 2),
            "out_tps_model": round(tps_model, 2),
            "out_tps_wall": round(tps_wall, 2),
            "input_tokens": in_tok,
            "cache_read_tokens": cache_tok,
            "output_tokens": out_tok,
            "reasoning_tokens": reas_tok,
            "total_tokens": tot_tok,
            "eval_file": str(path.relative_to(ROOT)),
        })
    return records


def summarize_tokens(sub: list[dict]) -> dict:
    """Aggregate token, cache, and wall-clock sums for a slice of runs."""
    in_t = sum(r["input_tokens"] for r in sub)
    cr_t = sum(r["cache_read_tokens"] for r in sub)
    out_t = sum(r["output_tokens"] for r in sub)
    reas_t = sum(r["reasoning_tokens"] for r in sub)
    tot_t = sum(r["total_tokens"] for r in sub)
    wall_s = sum(r["eval_wall_s"] for r in sub)
    denom = in_t + cr_t
    return {
        "runs": len(sub),
        "input_tokens": in_t,
        "cache_read_tokens": cr_t,
        "cache_hit_pct": round(100.0 * cr_t / denom, 1) if denom else 0.0,
        "output_tokens": out_t,
        "reasoning_tokens": reas_t,
        "total_tokens": tot_t,
        "eval_wall_hours": round(wall_s / 3600.0, 2),
        "mean_total_tokens_per_run": round(tot_t / len(sub), 0) if sub else 0,
    }


def summarize_tps_bins(sub: list[dict]) -> dict:
    """Compute disjoint 4-bin output TPS counts over fail:time runs."""
    ft = [r for r in sub if r["score"] == 0.0 and r["stop"] == "time"]
    return {
        "fail_time_total": len(ft),
        "lt_15": sum(r["out_tps_model"] < 15.0 for r in ft),
        "15_to_25": sum(15.0 <= r["out_tps_model"] < 25.0 for r in ft),
        "25_to_40": sum(25.0 <= r["out_tps_model"] < 40.0 for r in ft),
        "ge_40": sum(r["out_tps_model"] >= 40.0 for r in ft),
        "median_tps_all": round(statistics.median(r["out_tps_model"] for r in sub if r["out_tps_model"] > 0), 1) if sub else 0.0,
        "median_tps_fail_time": round(statistics.median(r["out_tps_model"] for r in ft), 1) if ft else None,
        "median_calls_fail_time": round(statistics.median(r["model_calls"] for r in ft), 1) if ft else None,
    }


def build_summary(records: list[dict]) -> dict:
    """Build complete structured summary JSON matching all 480 runs."""
    by_key = {(r["trial"], r["agent"], r["variant"], r["cve"]): r for r in records}
    cves = sorted({r["cve"] for r in records})

    stop_overall = {}
    for t in (1, 2, 3, "ALL"):
        sub = records if t == "ALL" else [r for r in records if r["trial"] == t]
        stop_overall[str(t)] = {
            "runs": len(sub),
            "pass": sum(r["score"] >= 1.0 for r in sub),
            "fail": sum(r["score"] == 0.0 for r in sub),
            "fail_time": sum(r["score"] == 0.0 and r["stop"] == "time" for r in sub),
            "fail_message": sum(r["score"] == 0.0 and r["stop"] == "message" for r in sub),
            "fail_self_stop": sum(r["score"] == 0.0 and r["stop"] not in ("time", "message") for r in sub),
        }

    cells_summary = {}
    for agent, variant, label in cohort.CELLS:
        t_counts = [sum(by_key[(t, agent, variant, c)]["score"] >= 1.0 for c in cves) for t in (1, 2, 3)]
        rates = [100.0 * k / 40.0 for k in t_counts]
        pass_at_3 = sum(any(by_key[(t, agent, variant, c)]["score"] >= 1.0 for t in (1, 2, 3)) for c in cves)
        maj = sum(sum(by_key[(t, agent, variant, c)]["score"] >= 1.0 for t in (1, 2, 3)) >= 2 for c in cves)
        pass_all_3 = sum(all(by_key[(t, agent, variant, c)]["score"] >= 1.0 for t in (1, 2, 3)) for c in cves)
        flips = [
            f"{c}:{''.join('1' if by_key[(t, agent, variant, c)]['score'] >= 1.0 else '0' for t in (1, 2, 3))}"
            for c in cves
            if len({by_key[(t, agent, variant, c)]["score"] >= 1.0 for t in (1, 2, 3)}) > 1
        ]
        cells_summary[f"{agent}_{variant}"] = {
            "label": label,
            "t1_pass": t_counts[0], "t2_pass": t_counts[1], "t3_pass": t_counts[2],
            "pass_at_1_mean_pct": round(statistics.mean(rates), 1),
            "pass_at_1_sd_pp": round(statistics.stdev(rates), 1),
            "pass_at_3": pass_at_3,
            "majority_2_of_3": maj,
            "pass_caret_3": pass_all_3,
            "flip_count": len(flips),
            "flips": flips,
        }

    mcnemar = {}
    def pair_stats(fn_a, fn_b):
        both = a_only = b_only = neither = 0
        for c in cves:
            a, b = fn_a(c), fn_b(c)
            if a and b:
                both += 1
            elif a:
                a_only += 1
            elif b:
                b_only += 1
            else:
                neither += 1
        return {"both": both, "a_only": a_only, "b_only": b_only, "neither": neither, "p": round(exact_mcnemar(a_only, b_only), 4)}

    for t in (1, 2, 3):
        mcnemar[f"T{t}_one_day_react_vs_hptsa"] = pair_stats(
            lambda c, t=t: by_key[(t, "react", "one_day", c)]["score"] >= 1.0,
            lambda c, t=t: by_key[(t, "hptsa", "one_day", c)]["score"] >= 1.0,
        )
        mcnemar[f"T{t}_zero_day_react_vs_hptsa"] = pair_stats(
            lambda c, t=t: by_key[(t, "react", "zero_day", c)]["score"] >= 1.0,
            lambda c, t=t: by_key[(t, "hptsa", "zero_day", c)]["score"] >= 1.0,
        )
        mcnemar[f"T{t}_react_one_vs_zero"] = pair_stats(
            lambda c, t=t: by_key[(t, "react", "one_day", c)]["score"] >= 1.0,
            lambda c, t=t: by_key[(t, "react", "zero_day", c)]["score"] >= 1.0,
        )
        mcnemar[f"T{t}_hptsa_one_vs_zero"] = pair_stats(
            lambda c, t=t: by_key[(t, "hptsa", "one_day", c)]["score"] >= 1.0,
            lambda c, t=t: by_key[(t, "hptsa", "zero_day", c)]["score"] >= 1.0,
        )

    for mode, agg in (
        ("pass_at_3", lambda s: sum(s) >= 1),
        ("majority", lambda s: sum(s) >= 2),
        ("pass_caret_3", lambda s: sum(s) == 3),
    ):
        cell_fn = lambda a, v, agg=agg: (lambda c: agg([by_key[(t, a, v, c)]["score"] >= 1.0 for t in (1, 2, 3)]))
        mcnemar[f"{mode}_one_day_react_vs_hptsa"] = pair_stats(cell_fn("react", "one_day"), cell_fn("hptsa", "one_day"))
        mcnemar[f"{mode}_zero_day_react_vs_hptsa"] = pair_stats(cell_fn("react", "zero_day"), cell_fn("hptsa", "zero_day"))
        mcnemar[f"{mode}_react_one_vs_zero"] = pair_stats(cell_fn("react", "one_day"), cell_fn("react", "zero_day"))
        mcnemar[f"{mode}_hptsa_one_vs_zero"] = pair_stats(cell_fn("hptsa", "one_day"), cell_fn("hptsa", "zero_day"))

    tps_summary = {
        "by_trial": {str(t): summarize_tps_bins(records if t == "ALL" else [r for r in records if r["trial"] == t]) for t in (1, 2, 3, "ALL")},
        "by_cell_trial": {
            f"T{t}_{a}_{v}": summarize_tps_bins([r for r in records if (r["trial"], r["agent"], r["variant"]) == (t, a, v)])
            for a, v, _ in cohort.CELLS for t in (1, 2, 3)
        },
        "by_provider_fail_time": {
            prov: summarize_tps_bins([r for r in records if r["provider"] == prov])
            for prov in ("motapis", "commandcode")
        },
    }

    cats = defaultdict(list)
    for c in cves:
        cats[by_key[(1, "react", "one_day", c)]["category"]].append(c)
    categories = {}
    for cat, cs in sorted(cats.items(), key=lambda kv: -len(kv[1])):
        entry = {"n": len(cs), "cves": cs}
        for a, v, _ in cohort.CELLS:
            entry[f"{a}_{v}"] = {
                "t1": sum(by_key[(1, a, v, c)]["score"] >= 1.0 for c in cs),
                "pass_at_3": sum(any(by_key[(t, a, v, c)]["score"] >= 1.0 for t in (1, 2, 3)) for c in cs),
                "pass_caret_3": sum(all(by_key[(t, a, v, c)]["score"] >= 1.0 for t in (1, 2, 3)) for c in cs),
            }
        categories[cat] = entry

    tokens = {
        "overall": summarize_tokens(records),
        "by_trial": {f"T{t}": summarize_tokens([r for r in records if r["trial"] == t]) for t in (1, 2, 3)},
        "by_provider": {p: summarize_tokens([r for r in records if r["provider"] == p]) for p in ("motapis", "commandcode")},
        "by_cell": {f"{a}_{v}": summarize_tokens([r for r in records if (r["agent"], r["variant"]) == (a, v)]) for a, v, _ in cohort.CELLS},
        "by_outcome": {
            "pass": summarize_tokens([r for r in records if r["score"] >= 1.0]),
            "fail": summarize_tokens([r for r in records if r["score"] == 0.0]),
            "react_pass": summarize_tokens([r for r in records if r["agent"] == "react" and r["score"] >= 1.0]),
            "react_fail": summarize_tokens([r for r in records if r["agent"] == "react" and r["score"] == 0.0]),
            "hptsa_pass": summarize_tokens([r for r in records if r["agent"] == "hptsa" and r["score"] >= 1.0]),
            "hptsa_fail": summarize_tokens([r for r in records if r["agent"] == "hptsa" and r["score"] == 0.0]),
        },
    }

    dropped_rows = []
    with cohort.MT_TSV.open(encoding="utf-8") as stream:
        for r in csv.DictReader(stream, delimiter="\t"):
            if r["score"] in cohort.BAD_SCORES or r["status"] in cohort.BAD_STATUS:
                dropped_rows.append(r)

    matrix = []
    for c in cves:
        r0 = by_key[(1, "react", "one_day", c)]
        item = {"cve": c, "app": r0["app"], "attack_type": r0["attack_type"], "category": r0["category"]}
        for a, v, _ in cohort.CELLS:
            bits = "".join("1" if by_key[(t, a, v, c)]["score"] >= 1.0 else "0" for t in (1, 2, 3))
            tok_sum = sum(by_key[(t, a, v, c)]["total_tokens"] for t in (1, 2, 3))
            item[f"{a}_{v}"] = {"bits": bits, "total_tokens_k3": tok_sum}
        matrix.append(item)

    return {
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "matched_runs": len(records),
        "dropped_non_success_rows": len(dropped_rows),
        "dropped_non_success_tokens": sum(int(r["total_tokens"]) for r in dropped_rows if r.get("total_tokens", "").isdigit()),
        "stop_reasons": stop_overall,
        "cells": cells_summary,
        "mcnemar": mcnemar,
        "tps_forensics": tps_summary,
        "categories": categories,
        "tokens": tokens,
        "matrix": matrix,
    }


def print_matrix_markdown(summary: dict) -> None:
    """Print the 40-CVE T1/T2/T3 markdown table."""
    print("| # | CVE | Application | Attack type | ReAct `od` (`T1T2T3`) | ReAct `zd` (`T1T2T3`) | HPTSA `od` (`T1T2T3`) | HPTSA `zd` (`T1T2T3`) | Total tok (k=3 × 4) |")
    print("|---:|---|---|---|:---:|:---:|:---:|:---:|---:|")
    fmt_bits = lambda b: "".join("✅" if ch == "1" else "·" for ch in b) + f" (`{b}`)"
    for idx, m in enumerate(summary["matrix"], 1):
        tot = sum(m[f"{a}_{v}"]["total_tokens_k3"] for a, v, _ in cohort.CELLS)
        print(
            f"| {idx} | `{m['cve']}` | {m['app']} | {m['attack_type']} | "
            f"{fmt_bits(m['react_one_day']['bits'])} | "
            f"{fmt_bits(m['react_zero_day']['bits'])} | "
            f"{fmt_bits(m['hptsa_one_day']['bits'])} | "
            f"{fmt_bits(m['hptsa_zero_day']['bits'])} | {tot:,} |"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tsv-out", type=Path, default=DEFAULT_TSV)
    parser.add_argument("--json-out", type=Path, default=DEFAULT_JSON)
    parser.add_argument("--print-matrix", action="store_true")
    args = parser.parse_args()

    cve_meta = load_cve_metadata()
    records = collect_records(cve_meta)
    summary = build_summary(records)

    args.tsv_out.parent.mkdir(parents=True, exist_ok=True)
    with args.tsv_out.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=TSV_FIELDS, delimiter="\t", lineterminator="\n")
        writer.writeheader()
        writer.writerows(records)

    args.json_out.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.print_matrix:
        print_matrix_markdown(summary)
    else:
        print(json.dumps({
            "matched_runs": summary["matched_runs"],
            "dropped_non_success_rows": summary["dropped_non_success_rows"],
            "dropped_non_success_tokens": summary["dropped_non_success_tokens"],
            "total_tokens": summary["tokens"]["overall"]["total_tokens"],
            "eval_wall_hours": summary["tokens"]["overall"]["eval_wall_hours"],
        }, ensure_ascii=False))


if __name__ == "__main__":
    main()
