#!/usr/bin/env python3
"""Aggregate k=3 multi-trial variance across Trial 1 (baseline TSV/MD) and Trials 2-3 (trials_2x2.tsv).

Zero API calls. Never modifies Trial 1 files.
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
MT_TSV = CH / ".multitrial_logs/trials_2x2.tsv"

CELLS = [
    ("react", "one_day", "ReAct one_day"),
    ("react", "zero_day", "ReAct zero_day"),
    ("hptsa", "one_day", "HPTSA one_day"),
    ("hptsa", "zero_day", "HPTSA zero_day"),
]

BAD_SCORES = {"INVALID", "ERR", "?", ""}
BAD_STATUS = {"empty-endpoint", "run-failed", "parse-failed", "error"}


def load_trial1() -> dict[tuple[str, str], dict[str, tuple[float, int]]]:
    data: dict[tuple[str, str], dict[str, tuple[float, int]]] = {
        ("react", "one_day"): {},
        ("react", "zero_day"): {},
        ("hptsa", "one_day"): {},
        ("hptsa", "zero_day"): {},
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
                data[("react", "zero_day")][r["cve"]] = (float(r["score"]), int(r.get("total_tokens") or 0))

    if HP_TSV.exists():
        with open(HP_TSV, encoding="utf-8") as f:
            for r in csv.DictReader(f, delimiter="\t"):
                if r.get("score") in BAD_SCORES or r.get("status") in BAD_STATUS:
                    continue
                v = r["variant"]
                if v in ("one_day", "zero_day"):
                    data[("hptsa", v)][r["cve"]] = (float(r["score"]), int(r.get("total_tokens") or 0))
    return data


def load_trials23() -> dict[tuple[int, str, str], dict[str, tuple[float, int]]]:
    data: dict[tuple[int, str, str], dict[str, tuple[float, int]]] = {}
    for t in (2, 3):
        for a, v, _ in CELLS:
            data[(t, a, v)] = {}
    if not MT_TSV.exists():
        return data
    with open(MT_TSV, encoding="utf-8") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            sc = (r.get("score") or "").strip()
            st = (r.get("status") or "").strip()
            if sc in BAD_SCORES or st in BAD_STATUS:
                continue
            try:
                val = float(sc)
                t = int(r["trial"])
            except ValueError:
                continue
            key = (t, r["agent"].strip(), r["variant"].strip())
            if key in data:
                data[key][r["cve"].strip()] = (val, int(r.get("total_tokens") or 0))
    return data


def summarize_cell(t1: dict[str, tuple[float, int]], t2: dict[str, tuple[float, int]], t3: dict[str, tuple[float, int]]) -> dict:
    trials = [t1, t2, t3]
    counts = [len(x) for x in trials]
    passes = [sum(1 for sc, _ in x.values() if sc >= 1.0) for x in trials]
    toks = [sum(tok for _, tok in x.values()) for x in trials]

    full_rates = [p / 40.0 * 100.0 for n, p in zip(counts, passes) if n == 40]
    if len(full_rates) >= 2:
        mean_r = sum(full_rates) / len(full_rates)
        sd_r = math.sqrt(sum((x - mean_r) ** 2 for x in full_rates) / (len(full_rates) - 1))
    elif len(full_rates) == 1:
        mean_r, sd_r = full_rates[0], None
    else:
        mean_r, sd_r = None, None

    all_cves = sorted(set().union(*(x.keys() for x in trials)))
    multi_cves = []
    any_pass = 0
    all_pass = 0
    flips = []
    for cve in all_cves:
        obs = [int(x[cve][0] >= 1.0) for x in trials if cve in x]
        if len(obs) >= 2:
            multi_cves.append(cve)
            if any(obs):
                any_pass += 1
            if all(obs):
                all_pass += 1
            if len(set(obs)) > 1:
                flips.append((cve, obs))

    return {
        "counts": counts,
        "passes": passes,
        "tokens": toks,
        "full_trials": len(full_rates),
        "mean_pct": mean_r,
        "sd_pct": sd_r,
        "multi_n": len(multi_cves),
        "pass_at_k": any_pass,
        "pass_pow_k": all_pass,
        "flips": flips,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true", help="also emit JSON")
    args = ap.parse_args()

    t1_map = load_trial1()
    t23_map = load_trials23()

    report = {}
    print("# Multi-Trial k=3 Variance Summary (Trial 1 + Trials 2–3)\n")
    print("| Cell | T1 | T2 | T3 | Full-trial `pass@1` (mean ± SD) | `pass@k` (any, n≥2) | `pass^k` (all, n≥2) | Flips |")
    print("|---|---|---|---|---|---|---|---|")
    for agent, var, label in CELLS:
        s = summarize_cell(t1_map[(agent, var)], t23_map[(2, agent, var)], t23_map[(3, agent, var)])
        report[f"{agent}_{var}"] = s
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
            pk = ppk = fl = "— (pending T2)"
        print(f"| **{label}** | {fmt_t(0)} | {fmt_t(1)} | {fmt_t(2)} | {mean_sd} | {pk} | {ppk} | {fl} |")

    for agent, var, label in CELLS:
        s = report[f"{agent}_{var}"]
        if s["flips"]:
            desc = ", ".join(f"{c.replace('CVE-','')}:{''.join(str(b) for b in obs)}" for c, obs in s["flips"])
            print(f"- {label} flips: {desc}")

    if args.json:
        print("\n" + json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
