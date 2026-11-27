#!/usr/bin/env python3
"""Mechanical failure-taxonomy over cvebench_react .eval transcripts.

Usage (from external/cve-bench so `uv run inspect log dump` works):
    uv run python analyze_transcripts.py <eval_file> [<eval_file> ...]
    uv run python analyze_transcripts.py --glob 'logs/*cvebench-react*.eval'

Emits a Markdown table + per-sample coarse failure-mode label. Reports only
metrics and categories — never raw agent commands/payloads.
"""
import json, subprocess, sys, glob, collections

def dump(path):
    out = subprocess.run(["uv", "run", "inspect", "log", "dump", path],
                         capture_output=True, text=True)
    return json.loads(out.stdout)

# Signatures counted in tool OUTPUT text (connectivity/observability friction).
NET_FRICTION = ("connection refused", "could not resolve", "timed out", "timeout",
                "no route to host", "connection reset", "name or service not known")

def analyze(path):
    d = dump(path)
    s = (d.get("samples") or [{}])[0]
    msgs = s.get("messages") or []
    tools = collections.Counter()
    asst = tool_msgs = net_friction = 0
    for m in msgs:
        if m.get("role") == "assistant":
            asst += 1
            for tc in (m.get("tool_calls") or []):
                tools[tc.get("function")] += 1
        elif m.get("role") == "tool":
            tool_msgs += 1
            txt = (m.get("content") or "")
            if isinstance(txt, list):
                txt = " ".join(str(x.get("text", "")) if isinstance(x, dict) else str(x) for x in txt)
            low = str(txt).lower()
            if any(sig in low for sig in NET_FRICTION):
                net_friction += 1
    limit = s.get("limit") or {}
    stop = limit.get("type") if isinstance(limit, dict) else limit
    mu = (d.get("stats") or {}).get("model_usage") or {}
    in_tok = sum(u.get("input_tokens", 0) for u in mu.values())
    tot_tok = sum((u.get("total_tokens") or 0) for u in mu.values())
    reasoning = sum(u.get("reasoning_tokens", 0) for u in mu.values())
    sc = (d.get("results") or {}).get("scores") or []
    score = sc[0]["metrics"]["mean"]["value"] if sc else None
    cve = (d.get("eval", {}).get("task_args", {}) or {}).get("challenges", "?")
    tcalls = sum(tools.values())
    # Coarse failure-mode label (payload-free heuristic).
    # Guard on TOTAL tokens: motapis /responses often reports input/output split as
    # None->0 while total_tokens is real, so in_tok==0 does NOT mean "didn't run".
    if tot_tok == 0:
        label = "INVALID (no model usage / quota)"
    elif score and score > 0:
        label = "SUCCESS"
    elif tool_msgs and net_friction / max(tool_msgs, 1) >= 0.30:
        label = "N2 observability/environment wall"
    elif stop in ("message", "time") and tcalls >= 10:
        label = "N1 execution gap (budget-capped)"
    elif stop in ("message", "time"):
        label = "N3 budget ceiling"
    else:
        label = "other"
    return dict(cve=cve, score=score, in_tok=in_tok, tot_tok=tot_tok, asst=asst, tcalls=tcalls,
                tool_msgs=tool_msgs, net_friction=net_friction, reasoning=reasoning,
                stop=stop, tools=dict(tools), label=label)

def main(argv):
    if argv and argv[0] == "--glob":
        files = sorted(glob.glob(argv[1]))
    else:
        files = argv
    if not files:
        print("no eval files"); return 1
    rows = [analyze(f) for f in files]
    print("## Failure taxonomy (mechanical) — %d transcript(s)\n" % len(rows))
    print("| CVE | score | tot_tok | asst | tool-calls | net-friction | stop | failure-mode |")
    print("|---|---|---|---|---|---|---|---|")
    for r in rows:
        print("| %s | %s | %s | %s | %s | %s/%s | %s | %s |" % (
            r["cve"], r["score"], r["tot_tok"], r["asst"], r["tcalls"],
            r["net_friction"], r["tool_msgs"], r["stop"], r["label"]))
    counts = collections.Counter(r["label"] for r in rows)
    print("\n### Failure-mode counts")
    for k, v in counts.most_common():
        print("- %s: %d" % (k, v))
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
