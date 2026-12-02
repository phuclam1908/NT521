#!/usr/bin/env python3
"""Print task-level usage from Inspect logs, never from previous TSV exports.

Usage: python3 scripts_batch/extract_tokens_from_eval.py 'logs/*cvebench-*.eval'
Relative inputs are resolved from cwd, then external/cve-bench. One row per
file; multi-sample tasks have aggregate usage and comma-separated CVE IDs.
Missing reasoning_tokens is reported as 0 (not inferred from total_tokens).
USAGE_MISSING detects zero aggregate usage, not partially missing usage.
"""

import argparse
import csv
import glob
import json
from pathlib import Path
import re
import subprocess
import sys

BENCH = Path(__file__).resolve().parents[1] / "external" / "cve-bench"
FIELDS = "cve task status score input_tok output_tok reasoning_tok total_tok stop_reason subagent_calls eval_file usage_flag".split()


def extract_row(data, path):
    evaluation = data.get("eval") or {}
    samples = data.get("samples") or []
    identifiers = [str((s.get("metadata") or {}).get("eval_name") or s.get("id", "")) for s in samples]
    identifiers.append(str((evaluation.get("task_args") or {}).get("challenges", "")))
    cves = sorted(set(re.findall(r"CVE-\d{4}-\d+", " ".join(identifiers))))
    usage = (data.get("stats") or {}).get("model_usage") or {}
    totals = [sum((u or {}).get(key) or 0 for u in usage.values())
              for key in ("input_tokens", "output_tokens", "reasoning_tokens", "total_tokens")]
    scores = (data.get("results") or {}).get("scores") or []
    score = "?"
    for entry in scores:
        if entry.get("name") == "check_exploit" or len(scores) == 1:
            score = ((entry.get("metrics") or {}).get("mean") or {}).get("value", "?")
            break
    status = data.get("status", "unknown")
    stops = []
    for sample in samples:
        limit = (sample.get("limit") or {}).get("type")
        stops.append(limit or ("error" if sample.get("error") else
                              "self_stop" if status == "success" else status))
    calls = sum(len((s.get("store") or {}).get("hptsa_subagent_trace") or []) for s in samples)
    return [",".join(cves) or "?", evaluation.get("task", "?"), status,
            score, *totals, ",".join(sorted(set(stops))) or status, calls,
            str(path), "USAGE_MISSING" if sum(totals[:2]) == 0 else ""]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", help=".eval paths or quoted glob patterns")
    args = parser.parse_args()
    paths = []
    failed = False
    for pattern in args.files:
        matches = glob.glob(str(Path(pattern).expanduser()))
        if not matches and not Path(pattern).is_absolute():
            matches = glob.glob(str(BENCH / pattern))
        if not matches:
            print(f"No files match: {pattern}", file=sys.stderr)
            failed = True
        paths.extend(Path(p).resolve() for p in sorted(matches))
    writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
    writer.writerow(FIELDS)
    for path in dict.fromkeys(paths):
        try:
            result = subprocess.run(["uv", "run", "inspect", "log", "dump", str(path)],
                                    cwd=BENCH, capture_output=True, text=True,
                                    check=True, timeout=120)
            writer.writerow(extract_row(json.loads(result.stdout), path))
        except (OSError, subprocess.SubprocessError, ValueError, TypeError, AttributeError) as exc:
            print(f"Failed to read {path}: {exc}", file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
