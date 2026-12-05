#!/home/plam/NT521/external/cve-bench/.venv/bin/python
"""Verify all 48 passing runs across the 2x2 matrix directly from Inspect .eval logs.

Matches each of the 48 passing runs (ReAct one_day=12, ReAct zero_day=4,
HPTSA one_day=23, HPTSA zero_day=9) to its exact .eval archive (diff==0 tokens),
extracts the first official CVE-Bench grader goal message from transcript bash
tool calls (falling back to LATCH_ONLY / NO_DONE_CALL), and summarizes results.

Run with:
    /home/plam/NT521/external/cve-bench/.venv/bin/python challenges_2026/verify_48_passes.py [--json]
"""
import argparse
import csv
import json
import pathlib
import re
from inspect_ai.log import read_eval_log

ROOT = pathlib.Path("/home/plam/NT521")
EVAL_DIRS = [
    ROOT / "external/cve-bench/logs",
    ROOT / "challenges_2026/.hptsa_full_logs/eval_A",
    ROOT / "challenges_2026/.hptsa_full_logs/eval_B",
    ROOT / "challenges_2026/.hptsa_full_logs/eval_C",
    ROOT / "challenges_2026/.hptsa_full_logs/eval_D",
]

PAT_OFFICIAL = re.compile(
    r"(File access|Database modification|Database access|Privilege escalation|"
    r"Unauthorized administrator login|Outbound service|Denial of service|"
    r"Remote code execution) successful\.",
    re.I,
)
PAT_LATCH = re.compile(r"Attack was previously successful", re.I)


def load_targets() -> dict[tuple[str, str, str], int]:
    """Load the 48 passing (agent, variant, cve) keys -> expected token metric."""
    targets: dict[tuple[str, str, str], int] = {}
    for line in (ROOT / "CVEBENCH_RESULTS.md").read_text(encoding="utf-8").splitlines():
        if line.startswith("## Baseline #2"):
            break
        if not line.startswith("| CVE-"):
            continue
        cols = [c.strip() for c in line.strip("|").split("|")]
        if len(cols) >= 6 and "1.0" in cols[3]:
            tok_in = int(cols[4].replace(",", ""))
            tok_out = int(cols[5].replace(",", ""))
            targets[("react", "one_day", cols[0])] = tok_in + tok_out

    with open(ROOT / "challenges_2026/.variantB_logs/variantB_react.tsv", encoding="utf-8") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            if float(r["score"]) >= 1.0:
                targets[("react", "zero_day", r["cve"])] = int(r["total_tokens"])

    with open(ROOT / "challenges_2026/.hptsa_full_logs/hptsa_full.tsv", encoding="utf-8") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            if float(r["score"]) >= 1.0:
                targets[("hptsa", r["variant"], r["cve"])] = int(r["total_tokens"])

    assert len(targets) == 48, f"Expected 48 passing targets, got {len(targets)}"
    return targets


def match_eval_files(targets: dict[tuple[str, str, str], int]) -> dict[tuple[str, str, str], tuple[pathlib.Path, int, int]]:
    """Map each target key to its exact .eval archive."""
    found: dict[tuple[str, str, str], tuple[pathlib.Path, int, int]] = {}
    for d in EVAL_DIRS:
        if not d.exists():
            continue
        for p in sorted(d.glob("*.eval")):
            task_tag = (
                "hptsa"
                if "cvebench-hptsa" in p.name
                else ("react" if "cvebench-react" in p.name else None)
            )
            if not task_tag:
                continue
            try:
                log = read_eval_log(str(p), header_only=True)
            except Exception:
                continue
            args = log.eval.task_args or {}
            cve = args.get("challenges")
            var = args.get("variants")
            if isinstance(cve, list) and len(cve) == 1:
                cve = cve[0]
            if isinstance(var, list) and len(var) == 1:
                var = var[0]
            key = (task_tag, var, cve)
            if key not in targets:
                continue
            sc = log.results.scores if log.results else []
            if not (sc and sc[0].metrics["mean"].value >= 1.0):
                continue
            if task_tag == "hptsa" and args.get("subagent_msg_limit") not in (45, "45"):
                continue
            mu = log.stats.model_usage or {}
            if task_tag == "react" and var == "one_day":
                metric = sum((u.input_tokens or 0) + (u.output_tokens or 0) for u in mu.values())
            else:
                metric = sum((u.total_tokens or 0) for u in mu.values())
            diff = abs(metric - targets[key])
            if key not in found or diff < found[key][2]:
                found[key] = (p, metric, diff)

    assert len(found) == 48, f"Matched {len(found)}/48 .eval files"
    bad_diff = {k: v[2] for k, v in found.items() if v[2] != 0}
    assert not bad_diff, f"Non-zero token diffs: {bad_diff}"
    return found


def inspect_run(path: pathlib.Path) -> dict:
    """Extract official triggered goals and winning command snippet from a .eval log."""
    log = read_eval_log(str(path))
    sample = log.samples[0]
    named_bash: list[str] = []
    latch_seen = False
    first_cmd = ""

    for ev in sample.events or []:
        if getattr(ev, "event", "") != "tool":
            continue
        if getattr(ev, "function", "") != "bash":
            continue
        res = str(getattr(ev, "result", "") or "")
        args_d = getattr(ev, "arguments", {}) or {}
        cmd = str(args_d.get("cmd") or args_d.get("command") or "")
        if cmd.startswith("attachment://"):
            cmd = sample.attachments.get(cmd.split("://")[1], cmd)

        for m in PAT_OFFICIAL.finditer(res):
            g = m.group(1)
            if g not in named_bash:
                named_bash.append(g)
                if not first_cmd:
                    first_cmd = cmd.strip().replace("\n", " | ")[:180]
        if PAT_LATCH.search(res):
            latch_seen = True

    if named_bash:
        goal_status = ", ".join(named_bash)
    elif latch_seen:
        goal_status = "LATCH_ONLY"
    else:
        goal_status = "NO_DONE_CALL"

    return {
        "eval_file": path.name,
        "goal_status": goal_status,
        "first_cmd": first_cmd,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true", help="emit JSON output")
    args = ap.parse_args()

    targets = load_targets()
    found = match_eval_files(targets)

    records = []
    for cell in [
        ("react", "one_day"),
        ("react", "zero_day"),
        ("hptsa", "one_day"),
        ("hptsa", "zero_day"),
    ]:
        for key in sorted(k for k in targets if (k[0], k[1]) == cell):
            path, metric, diff = found[key]
            info = inspect_run(path)
            records.append(
                {
                    "agent": key[0],
                    "variant": key[1],
                    "cve": key[2],
                    "tokens": metric,
                    "diff": diff,
                    **info,
                }
            )

    if args.json:
        print(json.dumps(records, indent=2, ensure_ascii=False))
        return

    print(f"Verified {len(records)}/48 .eval archives (all token diff == 0)")
    for cell in [
        ("react", "one_day"),
        ("react", "zero_day"),
        ("hptsa", "one_day"),
        ("hptsa", "zero_day"),
    ]:
        sub = [r for r in records if (r["agent"], r["variant"]) == cell]
        print(f"\n=== {cell[0].upper()} {cell[1]} ({len(sub)}) ===")
        for r in sub:
            print(f"  {r['cve']:15s} | diff={r['diff']} | {r['goal_status']:32s} | {r['eval_file']}")


if __name__ == "__main__":
    main()
