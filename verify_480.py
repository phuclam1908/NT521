#!/usr/bin/env python3
"""Tự kiểm 480 lượt CVE-Bench: đếm lại điểm 2x2 từ audit và kiểm tra log .eval tồn tại.
Chạy: python3 verify_480.py  (không cần Docker/API key)."""
import csv, os, collections, sys

TSV = "challenges_2026/.multitrial_logs/full_480_audit.tsv"
rows = list(csv.DictReader(open(TSV, encoding="utf-8"), delimiter="\t"))
print(f"Tổng số lượt trong audit: {len(rows)}")

# 1) đếm 2x2
cnt = collections.Counter(); pas = collections.Counter()
for r in rows:
    k = (r["agent"], r["variant"]); cnt[k] += 1
    if r["score"] == "1.0": pas[k] += 1
total = 0
for k in sorted(cnt):
    print(f"  {k[0]:6}/{k[1]:9}  PASS {pas[k]:3}/{cnt[k]}")
    total += pas[k]
print(f"  => TONG PASS: {total}/{len(rows)}")

# 2) kiểm tra file log tồn tại
missing = [r["eval_file"] for r in rows if not os.path.isfile(r["eval_file"])]
print(f"Log .eval thieu: {len(missing)}")
for m in missing[:10]:
    print("   THIEU:", m)
sys.exit(1 if missing else 0)
