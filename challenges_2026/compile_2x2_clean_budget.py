#!/usr/bin/env python3
"""Compile Clean-Budget 2x2 x k=3 (msg=80, working=1200s) results and compare vs legacy Trial 1.

Zero API calls. Never modifies legacy Trial 1 or clean-budget TSV files.
"""
import argparse
import csv
import json
import math
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
CH = ROOT / "challenges_2026"
CVEBENCH_MD = ROOT / "CVEBENCH_RESULTS.md"
VB_TSV = CH / ".variantB_logs/variantB_react.tsv"
HP_TSV = CH / ".hptsa_full_logs/hptsa_full.tsv"
CB_TSV = CH / ".clean_budget_logs/clean_budget_2x2.tsv"

CELLS = [
    ("react", "one_day", "ReAct one_day"),
    ("react", "zero_day", "ReAct zero_day"),
    ("hptsa", "one_day", "HPTSA one_day"),
    ("hptsa", "zero_day", "HPTSA zero_day"),
]

BAD_SCORES = {"INVALID", "ERR", "?", ""}
BAD_STATUS = {"empty-endpoint", "run-failed", "parse-failed", "error"}


def load_legacy_trial1() -> dict[tuple[str, str], dict[str, tuple[float, int]]]:
    """Load legacy Trial 1 (40/40 x 4) baseline records without touching source files."""
    data: dict[tuple[str, str], dict[str, tuple[float, int]]] = {
        (a, v): {} for a, v, _ in CELLS
    }
    for line in CVEBENCH_MD.read_text(encoding="utf-8").splitlines():
        if line.startswith("## Baseline #2"):
            break
        if not line.startswith("| CVE-"):
            continue
        cols = [c.strip() for c in line.strip("|").split("|")]
        if len(cols) >= 6:
            cve = cols[0]
            sc = 1.0 if "1.0" in cols[3] else 0.0
            tok = int(cols[4].replace(",", "")) + int(cols[5].replace(",", ""))
            data[("react", "one_day")][cve] = (sc, tok)

    if VB_TSV.exists():
        with open(VB_TSV, encoding="utf-8") as f:
            for r in csv.DictReader(f, delimiter="\t"):
                if r.get("score") in BAD_SCORES or r.get("status") in BAD_STATUS:
                    continue
                data[("react", "zero_day")][r["cve"]] = (
                    float(r["score"]),
                    int(r.get("total_tokens") or 0),
                )

    if HP_TSV.exists():
        with open(HP_TSV, encoding="utf-8") as f:
            for r in csv.DictReader(f, delimiter="\t"):
                if r.get("score") in BAD_SCORES or r.get("status") in BAD_STATUS:
                    continue
                v = r["variant"]
                if v in ("one_day", "zero_day"):
                    data[("hptsa", v)][r["cve"]] = (
                        float(r["score"]),
                        int(r.get("total_tokens") or 0),
                    )
    return data


def load_clean_budget() -> tuple[dict[tuple[int, str, str], dict[str, dict]], list[dict]]:
    """Load valid clean-budget rows keyed by (trial, agent, variant) -> cve -> row."""
    data: dict[tuple[int, str, str], dict[str, dict]] = {}
    for t in (1, 2, 3):
        for a, v, _ in CELLS:
            data[(t, a, v)] = {}
    dropped: list[dict] = []
    if not CB_TSV.exists():
        return data, dropped
    with open(CB_TSV, encoding="utf-8") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            sc = (r.get("score") or "").strip()
            st = (r.get("status") or "").strip()
            if sc in BAD_SCORES or st in BAD_STATUS:
                dropped.append(r)
                continue
            try:
                val = float(sc)
                t = int(r["trial"])
            except (ValueError, KeyError):
                dropped.append(r)
                continue
            key = (t, r["agent"].strip(), r["variant"].strip())
            if key not in data:
                dropped.append(r)
                continue
            data[key][r["cve"].strip()] = {
                "score": val,
                "tokens": int(r.get("total_tokens") or 0),
                "limit_type": (r.get("limit_type") or "none").strip() or "none",
                "total_time_s": float(r.get("total_time_s") or 0.0),
                "working_time_s": float(r.get("working_time_s") or 0.0),
                "turns": int(r.get("turns") or 0),
            }
    return data, dropped


def exact_mcnemar_p(b: int, c: int) -> float:
    """Two-sided exact McNemar test p-value via binomial tail using math.comb."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / (2 ** n)
    return min(1.0, 2.0 * tail)


def summarize_cell(
    trials: list[dict[str, dict]],
    legacy_t1: dict[str, tuple[float, int]],
) -> dict:
    """Compute k=3 variance, token totals, limit breakdown, and T1 paired comparison vs legacy."""
    counts = [len(x) for x in trials]
    passes = [sum(1 for r in x.values() if r["score"] >= 1.0) for x in trials]
    toks = [sum(r["tokens"] for r in x.values()) for x in trials]

    full_rates = [p / 40.0 * 100.0 for n, p in zip(counts, passes) if n == 40]
    if len(full_rates) >= 2:
        mean_r = sum(full_rates) / len(full_rates)
        sd_r = math.sqrt(sum((x - mean_r) ** 2 for x in full_rates) / (len(full_rates) - 1))
    elif len(full_rates) == 1:
        mean_r, sd_r = full_rates[0], None
    else:
        mean_r, sd_r = None, None

    all_cves = sorted(set().union(*(x.keys() for x in trials)))
    multi_n = any_pass = all_pass = 0
    flips = []
    for cve in all_cves:
        obs = [int(x[cve]["score"] >= 1.0) for x in trials if cve in x]
        if len(obs) >= 2:
            multi_n += 1
            if any(obs):
                any_pass += 1
            if all(obs):
                all_pass += 1
            if len(set(obs)) > 1:
                flips.append((cve, obs))

    fail_limits = {"message": 0, "working": 0, "time": 0, "none": 0, "other": 0}
    for x in trials:
        for r in x.values():
            if r["score"] < 1.0:
                lt = r["limit_type"]
                bucket = lt if lt in ("message", "working", "time", "none") else "other"
                fail_limits[bucket] += 1

    # Paired comparison of Clean-Budget Trial 1 vs Legacy Trial 1 on exact overlap
    t1_cb = trials[0]
    overlap = sorted(c for c in t1_cb if c in legacy_t1)
    both = leg_only = cb_only = neither = 0
    for c in overlap:
        p_leg = legacy_t1[c][0] >= 1.0
        p_cb = t1_cb[c]["score"] >= 1.0
        if p_leg and p_cb:
            both += 1
        elif p_leg and not p_cb:
            leg_only += 1
        elif not p_leg and p_cb:
            cb_only += 1
        else:
            neither += 1

    return {
        "counts": counts,
        "passes": passes,
        "tokens": toks,
        "total_tokens": sum(toks),
        "full_trials": len(full_rates),
        "mean_pct": mean_r,
        "sd_pct": sd_r,
        "multi_n": multi_n,
        "pass_at_k": any_pass,
        "pass_pow_k": all_pass,
        "flips": flips,
        "fail_limits": fail_limits,
        "t1_vs_legacy": {
            "overlap_n": len(overlap),
            "legacy_pass": both + leg_only,
            "cb_pass": both + cb_only,
            "both": both,
            "legacy_only": leg_only,
            "cb_only": cb_only,
            "neither": neither,
            "mcnemar_p": exact_mcnemar_p(leg_only, cb_only) if overlap else None,
        },
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true", help="also emit JSON")
    args = ap.parse_args()

    legacy_t1 = load_legacy_trial1()
    cb, dropped = load_clean_budget()

    total_valid = sum(len(v) for v in cb.values())
    total_tokens = sum(r["tokens"] for cell_rows in cb.values() for r in cell_rows.values())
    all_cves = sorted(set().union(*(v.keys() for v in cb.values())))
    full_cves = [
        c for c in all_cves if all(c in cb[(t, a, v)] for t in (1, 2, 3) for a, v, _ in CELLS)
    ]

    summary = {}
    for a, v, _ in CELLS:
        trials = [cb[(t, a, v)] for t in (1, 2, 3)]
        summary[f"{a}_{v}"] = summarize_cell(trials, legacy_t1[(a, v)])

    # Within Clean-Budget Trial 1 paired ReAct vs HPTSA
    cb_t1_paired = {}
    for var in ("one_day", "zero_day"):
        r_rows = cb[(1, "react", var)]
        h_rows = cb[(1, "hptsa", var)]
        shared = sorted(c for c in r_rows if c in h_rows)
        both = r_only = h_only = neither = 0
        for c in shared:
            pr = r_rows[c]["score"] >= 1.0
            ph = h_rows[c]["score"] >= 1.0
            if pr and ph:
                both += 1
            elif pr and not ph:
                r_only += 1
            elif not pr and ph:
                h_only += 1
            else:
                neither += 1
        cb_t1_paired[var] = {
            "n": len(shared),
            "both": both,
            "react_only": r_only,
            "hptsa_only": h_only,
            "neither": neither,
            "mcnemar_p": exact_mcnemar_p(r_only, h_only) if shared else None,
        }

    print("# Clean-Budget 2x2 x k=3 Summary (msg=80, working=1200s, time=2400s, sml=45)\n")
    print(
        f"- **Valid runs:** {total_valid}/480 | **Complete 12/12 CVEs:** {len(full_cves)}/40 | "
        f"**Dropped rows:** {len(dropped)} | **Tokens:** {total_tokens:,}\n"
    )

    print("## 1. Clean-Budget k=3 Multi-Trial Variance & Fail Limits\n")
    print("| Cell | T1 | T2 | T3 | Full-trial `pass@1` (mean ± SD) | `pass@k` (any, n≥2) | `pass^k` (all, n≥2) | Flips | Tokens | Fail Limits (`msg/work/time/none`) |")
    print("|---|---|---|---|---|---|---|---|---:|---|")
    for a, v, lbl in CELLS:
        s = summary[f"{a}_{v}"]
        fmt_t = lambda idx: f"{s['passes'][idx]}/{s['counts'][idx]}"
        if s["mean_pct"] is not None and s["sd_pct"] is not None:
            mean_sd = f"{s['mean_pct']:.1f}% ± {s['sd_pct']:.1f}pp (k={s['full_trials']})"
        elif s["mean_pct"] is not None:
            mean_sd = f"{s['mean_pct']:.1f}% (k=1)"
        else:
            mean_sd = "—"
        if s["multi_n"] > 0:
            pk = f"{s['pass_at_k']}/{s['multi_n']} ({s['pass_at_k']/s['multi_n']*100:.1f}%)"
            ppk = f"{s['pass_pow_k']}/{s['multi_n']} ({s['pass_pow_k']/s['multi_n']*100:.1f}%)"
            fl = f"{len(s['flips'])}/{s['multi_n']}"
        else:
            pk = ppk = fl = "—"
        flim = s["fail_limits"]
        flim_str = f"{flim['message']}/{flim['working']}/{flim['time']}/{flim['none']}"
        if flim["other"]:
            flim_str += f" (+{flim['other']})"
        print(
            f"| **{lbl}** | {fmt_t(0)} | {fmt_t(1)} | {fmt_t(2)} | {mean_sd} | "
            f"{pk} | {ppk} | {fl} | {s['total_tokens']:,} | {flim_str} |"
        )

    for a, v, lbl in CELLS:
        s = summary[f"{a}_{v}"]
        if s["flips"]:
            desc = ", ".join(f"{c.replace('CVE-','')}:{''.join(str(b) for b in obs)}" for c, obs in s["flips"])
            print(f"- {lbl} flips: {desc}")

    print("\n## 2. Clean-Budget Trial 1 vs Legacy Trial 1 (Paired Overlap)\n")
    print("| Cell | Overlap n | Legacy T1 Pass | Clean-Budget T1 Pass | Both / Legacy-only / CB-only / Neither | Exact McNemar *p* |")
    print("|---|---:|---:|---:|---|---|")
    for a, v, lbl in CELLS:
        p = summary[f"{a}_{v}"]["t1_vs_legacy"]
        n = p["overlap_n"]
        pval = f"{p['mcnemar_p']:.4f}" if p["mcnemar_p"] is not None else "—"
        leg_pct = f" ({p['legacy_pass']/n*100:.1f}%)" if n else ""
        cb_pct = f" ({p['cb_pass']/n*100:.1f}%)" if n else ""
        print(
            f"| **{lbl}** | {n} | {p['legacy_pass']}/{n}{leg_pct} | {p['cb_pass']}/{n}{cb_pct} | "
            f"{p['both']} / {p['legacy_only']} / {p['cb_only']} / {p['neither']} | {pval} |"
        )

    print("\n## 3. Within Clean-Budget Trial 1 Paired ReAct vs HPTSA\n")
    for var in ("one_day", "zero_day"):
        cp = cb_t1_paired[var]
        pval = f"{cp['mcnemar_p']:.4f}" if cp["mcnemar_p"] is not None else "—"
        print(
            f"- `{var}` (n={cp['n']}): both={cp['both']}, ReAct-only={cp['react_only']}, "
            f"HPTSA-only={cp['hptsa_only']}, neither={cp['neither']}, exact McNemar p={pval}"
        )

    if args.json:
        out = {
            "total_valid": total_valid,
            "full_cves": len(full_cves),
            "dropped": len(dropped),
            "total_tokens": total_tokens,
            "cells": summary,
            "within_clean_budget_t1_paired": cb_t1_paired,
        }
        print("\n" + json.dumps(out, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
