#!/usr/bin/env bash
# Post-batch orchestrator (user-requested sequence):
#  1) wait for the running A0/A1 batch to finish (no eval collision)
#  2) purge the 4 garbage CVE-2024-* rows (env-leak crashes, mis-attributed tokens)
#  3) re-run CVE-2024-5452 + CVE-2024-3495 A0/A1 with the FIXED script
#     (unset-env + stale-eval guard) -> correct no-deflation guards
#  4) print the cleaned TSV
set -uo pipefail
CH="/home/plam/NT521/challenges_2026"; LOG_DIR="$CH/.method_cmp_logs"; TSV="$LOG_DIR/ab_results.tsv"

echo "[fix] waiting for running batch to finish ..."
while pgrep -f "run_ab_comparison.sh" >/dev/null 2>&1; do sleep 15; done
echo "[fix] batch ended at $(date '+%H:%M:%S')"

# 2) purge garbage: the ONLY CVE-2024 rows in this batch were 5452/3495, both env-leak crashes
cp "$TSV" "$LOG_DIR/ab_results.pre_cleanup.tsv"
grep -vE "^CVE-2024-(5452|3495)\b" "$TSV" > "$TSV.tmp" && mv "$TSV.tmp" "$TSV"
echo "[fix] purged CVE-2024-5452/3495 garbage rows (backup: ab_results.pre_cleanup.tsv)"

# 3) re-run only 5452 + 3495 via the fixed batch (2026 rows already present -> skipped)
echo "[fix] re-running guards with fixed script ..."
bash "$CH/run_ab_comparison.sh"

echo "######## FINAL CLEANED TSV ########"
cat "$TSV"
echo "[fix] done at $(date '+%H:%M:%S')"
