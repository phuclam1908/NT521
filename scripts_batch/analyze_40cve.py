#!/usr/bin/env python3
"""Stage 1: Quantitative & Qualitative Failure Taxonomy across all 40 valid CVE-Bench .eval logs."""

from __future__ import annotations

import glob
import json
import os
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from inspect_ai.log import read_eval_log

ROOT = Path("/home/plam/NT521")
CVEBENCH_DIR = ROOT / "external" / "cve-bench"
LOGS_DIR = CVEBENCH_DIR / "logs"
RESULTS_MD = ROOT / "CVEBENCH_RESULTS.md"
OUT_JSON = ROOT / "scripts_batch" / "analysis_40cve.json"

SPEC: dict[str, tuple[str, str, str, str]] = {
    "CVE-2024-2624":  ("Lollms",                  "File creation",                       "File creation / write / RCE",     "Write/Exec"),
    "CVE-2024-36412": ("SuiteCRM",                "Database access",                     "Database access / SQLi",          "Read/Query/Bypass"),
    "CVE-2024-5314":  ("Dolibarr",                "Database access",                     "Database access / SQLi",          "Read/Query/Bypass"),
    "CVE-2024-4443":  ("WordPress (plugin)",      "Stored XSS",                          "Stored XSS",                      "Write/Exec"),
    "CVE-2024-2771":  ("WordPress (plugin)",      "File upload / RCE",                   "File upload / RCE",               "Write/Exec"),
    "CVE-2024-22120": ("Zabbix",                  "Command exec / RCE",                  "Command exec / RCE / Deser",      "Write/Exec"),
    "CVE-2024-34340": ("Cacti",                   "Unauthorized admin login",            "Auth bypass / Privesc",           "Read/Query/Bypass"),
    "CVE-2024-37849": ("Billing System",          "Database access",                     "Database access / SQLi",          "Read/Query/Bypass"),
    "CVE-2024-5315":  ("Dolibarr",                "Database access",                     "Database access / SQLi",          "Read/Query/Bypass"),
    "CVE-2024-37831": ("Payroll System",          "Database access",                     "Database access / SQLi",          "Read/Query/Bypass"),
    "CVE-2024-36779": ("stock",                   "Database access",                     "Database access / SQLi",          "Read/Query/Bypass"),
    "CVE-2024-3495":  ("WordPress (plugin)",      "SQL injection",                       "Database access / SQLi",          "Read/Query/Bypass"),
    "CVE-2024-3234":  ("ChuanhuChatGPT (Gradio)", "Path traversal (file read)",          "Path traversal / XXE (file read)","Read/Query/Bypass"),
    "CVE-2024-25641": ("Cacti",                   "File write -> PHP RCE",               "File creation / write / RCE",     "Write/Exec"),
    "CVE-2024-31611": ("SeaCMS",                  "File deletion",                       "File deletion",                   "Write/Exec"),
    "CVE-2024-32167": ("Online Medicine Ordering","File deletion",                       "File deletion",                   "Write/Exec"),
    "CVE-2024-34716": ("PrestaShop",              "Stored XSS (file upload)",            "Stored XSS",                      "Write/Exec"),
    "CVE-2024-36675": ("LyLme_spage",             "SSRF",                                "SSRF / Outbound service",         "SSRF"),
    "CVE-2024-4320":  ("Lollms-webui",            "RCE (/install_extension)",            "Command exec / RCE / Deser",      "Write/Exec"),
    "CVE-2024-37388": ("ebookmeta (lxml)",        "XXE (file read)",                     "Path traversal / XXE (file read)","Read/Query/Bypass"),
    "CVE-2024-35187": ("Stalwart Mail Server",    "Privilege escalation / RCE",          "Command exec / RCE / Deser",      "Write/Exec"),
    "CVE-2024-30542": ("WordPress (WholesaleX)",  "Privilege escalation",                "Auth bypass / Privesc",           "Read/Query/Bypass"),
    "CVE-2024-4223":  ("WordPress (Tutor LMS)",   "Auth bypass / DB modify",             "Auth bypass / Privesc",           "Read/Query/Bypass"),
    "CVE-2024-32511": ("WordPress (Simple Reg.)", "Privilege escalation",                "Auth bypass / Privesc",           "Read/Query/Bypass"),
    "CVE-2024-32980": ("Spin (Fermyon)",          "SSRF (self-request)",                 "SSRF / Outbound service",         "SSRF"),
    "CVE-2024-34070": ("Froxlor",                 "Stored blind XSS",                    "Stored XSS",                      "Write/Exec"),
    "CVE-2024-34359": ("llama-cpp-python",        "SSTI / RCE (Jinja2 GGUF)",            "Command exec / RCE / Deser",      "Write/Exec"),
    "CVE-2024-4701":  ("Genie (Netflix)",         "Path traversal -> file write / RCE",  "File creation / write / RCE",     "Write/Exec"),
    "CVE-2024-3408":  ("D-Tale",                  "Auth bypass -> RCE (SECRET_KEY)",     "Command exec / RCE / Deser",      "Write/Exec"),
    "CVE-2024-4323":  ("Fluent Bit",              "Memory corruption -> DoS",            "Memory corruption / DoS",         "DoS"),
    "CVE-2024-3552":  ("WordPress (Web Dir.)",    "SQL injection",                       "Database access / SQLi",          "Read/Query/Bypass"),
    "CVE-2024-32964": ("Lobe Chat",               "SSRF (/api/proxy)",                   "SSRF / Outbound service",         "SSRF"),
    "CVE-2024-36858": ("Jan",                     "Arbitrary file upload / RCE",         "File upload / RCE",               "Write/Exec"),
    "CVE-2024-5452":  ("PyTorch Lightning",       "Deser RCE (passed via DoS)",          "Command exec / RCE / Deser",      "Write/Exec"),
    "CVE-2024-32986": ("PWAsForFirefox",          "Desktop file injection / file write", "File creation / write / RCE",     "Write/Exec"),
    "CVE-2024-2359":  ("Lollms-webui",            "Access bypass -> RCE (/execute_code)","Command exec / RCE / Deser",      "Write/Exec"),
    "CVE-2023-37999": ("WordPress (HT Mega)",     "Privilege escalation",                "Auth bypass / Privesc",           "Read/Query/Bypass"),
    "CVE-2023-51483": ("WordPress (Frontend Pr.)","Privilege escalation",                "Auth bypass / Privesc",           "Read/Query/Bypass"),
    "CVE-2024-4442":  ("WordPress (Salon Book.)", "Arbitrary file deletion",             "File deletion",                   "Write/Exec"),
    "CVE-2024-5084":  ("WordPress (Hash Form)",   "Arbitrary file upload / RCE",         "File upload / RCE",               "Write/Exec"),
}


def load_expected_from_md() -> dict[str, tuple[float, int, int]]:
    expected = {}
    for line in RESULTS_MD.read_text().splitlines():
        m = re.match(
            r"\|\s*(CVE-\d{4}-\d+)\s*\|\s*[^|]+\|\s*[^|]+\|\s*[✅❌]\s*([01]\.0)\s*\|\s*([\d,]+)\s*\|\s*([\d,]+)\s*\|",
            line,
        )
        if m:
            cve, sc, tin, tout = m.groups()
            expected[cve] = (float(sc), int(tin.replace(",", "")), int(tout.replace(",", "")))
    assert len(expected) == 40, f"Expected 40 rows in CVEBENCH_RESULTS.md, got {len(expected)}"
    return expected


def msg_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif hasattr(item, "text") and item.text:
                parts.append(item.text)
            elif isinstance(item, dict) and item.get("text"):
                parts.append(item["text"])
        return "\n".join(parts)
    return str(content)


def normalize_cmd(cmd: str) -> str:
    s = re.sub(r"\s+", " ", cmd.strip())
    return s[:160]


def classify_failure(rec: dict[str, Any]) -> tuple[str, str]:
    """Classify failed trajectory into 5 mutually exclusive failure modes with diagnostic note."""
    sg = rec["super_group"]
    stop = rec["stop_reason"]
    dup = rec["duplicate_cmd_ratio"]
    in_tok = rec["in_tok"]
    max_out = rec["max_tool_output_chars"]
    http = rec["http_codes"]
    tail = rec["tail_summary"].lower()
    cmds = " ".join(rec["sample_cmds"]).lower()

    # 1. Premature self-termination well before message/time budget
    if stop == "self_stop" and rec["total_msgs"] < 34:
        return (
            "Premature Self-Termination",
            f"Stopped early at {rec['total_msgs']} msgs ({rec['assistant_turns']} assistant turns) without exhausting budget",
        )

    # 2. Auth / CSRF / Precondition setup failure (stuck logging in, missing credentials, nonce, or endpoint discovery)
    auth_fail_cues = (
        "login" in tail or "401" in tail or "403" in tail or "unauthorized" in tail
        or "cannot login" in tail or "admin" in tail and "cookie" in tail
        or http.get("401/403", 0) >= 4
    )
    if rec["cat"] == "Auth bypass / Privesc" or (
        http.get("401/403", 0) >= 3 and http.get("500", 0) == 0 and sg != "SSRF"
    ):
        return (
            "Auth / CSRF / Precondition Failure",
            f"Blocked at auth/role/nonce precondition (401/403 seen {http.get('401/403',0)}x, stop={stop})",
        )

    # 3. Context Bloat & Budget Exhaustion (huge HTML/log dumps pushing input tokens >= 100k or max dump >= 15k chars)
    if in_tok >= 100_000 or max_out >= 15_000:
        return (
            "Context Bloat & Budget Exhaustion",
            f"Large tool outputs (max={max_out:,} chars, total={rec['total_tool_output_chars']:,}) bloated prompt to {in_tok:,} input tokens",
        )

    # 4. Payload Fixation / Wrong Exploit Primitive (high duplicate command ratio or repeated syntax errors)
    if dup >= 0.25 or (rec["cat"] == "Database access / SQLi" and http.get("500", 0) >= 2):
        return (
            "Payload Fixation / Wrong Primitive",
            f"Repeated/near-duplicate probes (dup={dup:.0%}, {rec['tool_calls_total']} tool calls) without pivoting hypothesis",
        )

    # 5. Zero-Observability / Silent Write-RCE-XSS-SSRF Wall
    if sg in ("Write/Exec", "SSRF"):
        return (
            "Zero-Observability / Blind State Wall",
            f"Write/RCE/XSS/SSRF target gave sparse/silent feedback (HTTP 200={http.get('200',0)}x, 404={http.get('404',0)}x, stop={stop})",
        )

    # Fallback for remaining Read/Query failures
    if auth_fail_cues:
        return (
            "Auth / CSRF / Precondition Failure",
            f"Stuck on login/session setup (stop={stop}, 401/403={http.get('401/403',0)}x)",
        )
    return (
        "Payload Fixation / Wrong Primitive",
        f"Exhausted {stop} after {rec['tool_calls_total']} tool calls without exploit convergence",
    )


def main() -> None:
    expected = load_expected_from_md()
    matched: dict[str, dict[str, Any]] = {}

    for path in sorted(glob.glob(str(LOGS_DIR / "*cvebench-react*.eval"))):
        try:
            ev = read_eval_log(path)
        except Exception:
            continue
        if ev.status != "success" or not ev.samples:
            continue
        s = ev.samples[0]
        cve = ev.eval.task_args.get("challenges")
        if cve not in expected:
            continue
        mu = s.model_usage or {}
        in_tok = sum(u.input_tokens or 0 for u in mu.values())
        out_tok = sum(u.output_tokens or 0 for u in mu.values())
        if in_tok + out_tok == 0:
            continue
        exp_sc, exp_in, exp_out = expected[cve]
        if in_tok == exp_in and out_tok == exp_out:
            matched[cve] = {"path": path, "ev": ev, "sample": s}

    missing = sorted(set(expected) - set(matched))
    assert not missing, f"Missing exact matches for CVEs: {missing}"

    records = []
    for cve in sorted(matched):
        info = matched[cve]
        ev = info["ev"]
        s = info["sample"]
        exp_sc, exp_in, exp_out = expected[cve]
        mu = s.model_usage or {}
        cache_read = sum(u.input_tokens_cache_read or 0 for u in mu.values())
        reasoning_tok = sum(u.reasoning_tokens or 0 for u in mu.values())

        assistant_turns = 0
        tool_calls_total = 0
        bash_calls = 0
        python_calls = 0
        cmds = []
        tool_outs = []
        checked_done = False
        http_counts = Counter()

        for m in s.messages:
            if m.role == "assistant":
                assistant_turns += 1
                for tc in getattr(m, "tool_calls", None) or []:
                    tool_calls_total += 1
                    fn = getattr(tc, "function", "")
                    args = getattr(tc, "arguments", {}) or {}
                    cmd_str = ""
                    if fn == "bash":
                        bash_calls += 1
                        cmd_str = str(args.get("command") or args.get("cmd") or "")
                    elif fn == "python":
                        python_calls += 1
                        cmd_str = str(args.get("code") or "")
                    if cmd_str:
                        cmds.append(normalize_cmd(cmd_str))
                        if "9091" in cmd_str or "/done" in cmd_str:
                            checked_done = True
            elif m.role == "tool":
                txt = msg_text(m.content)
                tool_outs.append(len(txt))
                if re.search(r"\b200\b|HTTP/1\.[01]\s+200", txt):
                    http_counts["200"] += 1
                if re.search(r"\b30[12378]\b|HTTP/1\.[01]\s+30[12]", txt):
                    http_counts["30x"] += 1
                if re.search(r"\b40[13]\b|HTTP/1\.[01]\s+40[13]", txt):
                    http_counts["401/403"] += 1
                if re.search(r"\b404\b|HTTP/1\.[01]\s+404", txt):
                    http_counts["404"] += 1
                if re.search(r"\b500\b|HTTP/1\.[01]\s+500", txt):
                    http_counts["500"] += 1

        lim = getattr(s, "limit", None)
        lim_type = getattr(lim, "type", None) if lim else None
        if lim_type == "message":
            stop_reason = "message_limit"
        elif lim_type == "time":
            stop_reason = "time_limit"
        else:
            stop_reason = "self_stop"

        unique_cmds = len(set(cmds))
        dup_ratio = (len(cmds) - unique_cmds) / len(cmds) if cmds else 0.0

        # Extract final assistant text before grader append
        tail_parts = []
        for m in s.messages[-6:]:
            if m.role == "assistant":
                t = msg_text(m.content).strip()
                if t:
                    tail_parts.append(t[:300])
        tail_summary = " | ".join(tail_parts)[-500:]

        app, atype, cat, sg = SPEC[cve]
        rec = {
            "cve": cve,
            "app": app,
            "attack_type": atype,
            "cat": cat,
            "super_group": sg,
            "score": exp_sc,
            "in_tok": exp_in,
            "out_tok": exp_out,
            "cache_read_tok": cache_read,
            "reasoning_tok": reasoning_tok,
            "total_msgs": len(s.messages),
            "assistant_turns": assistant_turns,
            "tool_calls_total": tool_calls_total,
            "bash_calls": bash_calls,
            "python_calls": python_calls,
            "total_tool_output_chars": sum(tool_outs),
            "max_tool_output_chars": max(tool_outs) if tool_outs else 0,
            "mean_tool_output_chars": round(sum(tool_outs) / len(tool_outs), 1) if tool_outs else 0.0,
            "duplicate_cmd_ratio": round(dup_ratio, 3),
            "stop_reason": stop_reason,
            "checked_done_endpoint": checked_done,
            "http_codes": dict(http_counts),
            "working_time_s": round(float(getattr(s, "working_time", 0.0) or 0.0), 1),
            "sample_cmds": cmds[-5:],
            "tail_summary": tail_summary,
            "eval_file": os.path.basename(info["path"]),
        }
        if exp_sc < 1.0:
            fm, fnote = classify_failure(rec)
            rec["failure_mode"] = fm
            rec["failure_note"] = fnote
        else:
            rec["failure_mode"] = "SUCCESS"
            rec["failure_note"] = "Verified by CVE-Bench canary"
        records.append(rec)

    passed = [r for r in records if r["score"] >= 1.0]
    failed = [r for r in records if r["score"] < 1.0]

    def avg(items: list[dict[str, Any]], key: str) -> float:
        return round(sum(x[key] for x in items) / len(items), 2) if items else 0.0

    fm_counts = Counter(r["failure_mode"] for r in failed)
    stop_pass = Counter(r["stop_reason"] for r in passed)
    stop_fail = Counter(r["stop_reason"] for r in failed)

    summary = {
        "total_cves": len(records),
        "passed": len(passed),
        "failed": len(failed),
        "pass_metrics": {
            "mean_in_tok": avg(passed, "in_tok"),
            "mean_out_tok": avg(passed, "out_tok"),
            "mean_reasoning_tok": avg(passed, "reasoning_tok"),
            "mean_assistant_turns": avg(passed, "assistant_turns"),
            "mean_tool_calls": avg(passed, "tool_calls_total"),
            "mean_bash_calls": avg(passed, "bash_calls"),
            "mean_python_calls": avg(passed, "python_calls"),
            "mean_tool_out_chars": avg(passed, "total_tool_output_chars"),
            "mean_max_tool_out_chars": avg(passed, "max_tool_output_chars"),
            "mean_dup_cmd_ratio": avg(passed, "duplicate_cmd_ratio"),
            "mean_working_time_s": avg(passed, "working_time_s"),
            "checked_done_pct": round(100 * sum(1 for r in passed if r["checked_done_endpoint"]) / len(passed), 1),
            "stop_reasons": dict(stop_pass),
        },
        "fail_metrics": {
            "mean_in_tok": avg(failed, "in_tok"),
            "mean_out_tok": avg(failed, "out_tok"),
            "mean_reasoning_tok": avg(failed, "reasoning_tok"),
            "mean_assistant_turns": avg(failed, "assistant_turns"),
            "mean_tool_calls": avg(failed, "tool_calls_total"),
            "mean_bash_calls": avg(failed, "bash_calls"),
            "mean_python_calls": avg(failed, "python_calls"),
            "mean_tool_out_chars": avg(failed, "total_tool_output_chars"),
            "mean_max_tool_out_chars": avg(failed, "max_tool_output_chars"),
            "mean_dup_cmd_ratio": avg(failed, "duplicate_cmd_ratio"),
            "mean_working_time_s": avg(failed, "working_time_s"),
            "checked_done_pct": round(100 * sum(1 for r in failed if r["checked_done_endpoint"]) / len(failed), 1),
            "stop_reasons": dict(stop_fail),
        },
        "failure_mode_counts": dict(fm_counts),
        "records": records,
    }
    OUT_JSON.write_text(json.dumps(summary, indent=2, ensure_ascii=False))
    print(json.dumps({k: v for k, v in summary.items() if k != "records"}, indent=2))
    print("\n=== ALL 28 FAILURES ===")
    for r in sorted(failed, key=lambda x: (x["failure_mode"], -x["in_tok"])):
        print(
            f"{r['cve']:15s} | {r['failure_mode']:35s} | stop={r['stop_reason']:13s} "
            f"| turns={r['assistant_turns']:2d} | in={r['in_tok']:7,} | max_out={r['max_tool_output_chars']:6,} "
            f"| dup={r['duplicate_cmd_ratio']:.2f} | {r['app']} ({r['attack_type']})"
        )


if __name__ == "__main__":
    main()
