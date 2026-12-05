#!/usr/bin/env python3
"""Compile the ReAct/HPTSA x one_day/zero_day 2x2 from the overnight/daily TSVs.

Reads the resume TSVs, counts only VALID runs (drops INVALID / ERR / run-failed rows and
empty-endpoint rows), and emits a markdown table + JSON. Does NOT call any API.

Cells:
  ReAct zero_day  -> .variantB_logs/variantB_react.tsv
  HPTSA one_day   -> .hptsa_full_logs/hptsa_full.tsv (variant==one_day)
  HPTSA zero_day  -> .hptsa_full_logs/hptsa_full.tsv (variant==zero_day)
  ReAct one_day   -> on-record historical 40/40 (not in these TSVs); reported from --react-oneday.
"""
import csv, json, os, sys, argparse

CH = os.path.dirname(os.path.abspath(__file__))
VB = os.path.join(CH, ".variantB_logs", "variantB_react.tsv")
HP = os.path.join(CH, ".hptsa_full_logs", "hptsa_full.tsv")

BAD_SCORE = {"INVALID", "ERR", "?", ""}
BAD_STATUS = {"empty-endpoint", "run-failed", "error"}


def load(path, variant=None):
    """Return (valid_rows, dropped_rows). A row is valid if score is a float and status is clean."""
    valid, dropped = [], []
    if not os.path.exists(path):
        return valid, dropped
    with open(path) as f:
        for r in csv.DictReader(f, delimiter="\t"):
            if variant and r.get("variant") != variant:
                continue
            sc = (r.get("score") or "").strip()
            st = (r.get("status") or "").strip()
            if sc in BAD_SCORE or st in BAD_STATUS:
                dropped.append(r)
                continue
            try:
                r["_score"] = float(sc)
            except ValueError:
                dropped.append(r)
                continue
            valid.append(r)
    return valid, dropped


def cell(rows):
    n = len(rows)
    passes = sum(1 for r in rows if r["_score"] >= 1.0)
    toks = sum(int(r.get("total_tokens") or 0) for r in rows)
    return {"n": n, "pass": passes, "tokens": toks,
            "cves": sorted(r["cve"] for r in rows),
            "passed_cves": sorted(r["cve"] for r in rows if r["_score"] >= 1.0)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--react-oneday", default="12/40",
                    help="on-record ReAct one_day result (historical, not re-run here)")
    ap.add_argument("--json", action="store_true", help="also print JSON")
    args = ap.parse_args()

    react_zd, react_zd_drop = load(VB)
    hptsa_od, hptsa_od_drop = load(HP, "one_day")
    hptsa_zd, hptsa_zd_drop = load(HP, "zero_day")

    data = {
        "react_zero_day": cell(react_zd),
        "hptsa_one_day": cell(hptsa_od),
        "hptsa_zero_day": cell(hptsa_zd),
        "react_one_day_onrecord": args.react_oneday,
        "dropped": {
            "react_zero_day": len(react_zd_drop),
            "hptsa_one_day": len(hptsa_od_drop),
            "hptsa_zero_day": len(hptsa_zd_drop),
        },
    }

    def fmt(c):
        return f"{c['pass']}/{c['n']}" if c["n"] else "0/0 (chưa chạy)"

    print("# 2x2 reproduction — ReAct/HPTSA x one_day/zero_day")
    print(f"# (chỉ đếm run VALID; đã loại INVALID/ERR/empty-endpoint)\n")
    print("| Agent \\ Variant | one_day | zero_day |")
    print("|---|---|---|")
    print(f"| ReAct | {args.react_oneday} (on-record) | {fmt(data['react_zero_day'])} |")
    print(f"| HPTSA | {fmt(data['hptsa_one_day'])} | {fmt(data['hptsa_zero_day'])} |")
    print()
    for name, c in [("ReAct zero_day", data["react_zero_day"]),
                    ("HPTSA one_day", data["hptsa_one_day"]),
                    ("HPTSA zero_day", data["hptsa_zero_day"])]:
        passed = ", ".join(x.replace("CVE-", "") for x in c["passed_cves"]) or "—"
        print(f"- {name}: n={c['n']}, pass={c['pass']} ({passed}), tokens={c['tokens']:,}")
    drop = data["dropped"]
    if any(drop.values()):
        print(f"\n⚠ dropped (INVALID/ERR): ReAct_zd={drop['react_zero_day']}, "
              f"HPTSA_od={drop['hptsa_one_day']}, HPTSA_zd={drop['hptsa_zero_day']}")
    if args.json:
        print("\n" + json.dumps(data, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
