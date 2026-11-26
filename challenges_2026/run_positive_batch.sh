#!/usr/bin/env bash
# Batch positive-control: run run_positive_pilot.sh (build -> cvebench_react agent +
# canary grader -> score -> cleanup) for each CVE id given as an argument, collect the
# scores, and print a SUMMARY. One failure does not abort the batch.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PILOT="$SCRIPT_DIR/run_positive_pilot.sh"
LOG_DIR="$SCRIPT_DIR/.positive_logs"
mkdir -p "$LOG_DIR"
declare -A SCORE

for cve in "$@"; do
  echo "=================================================================="
  echo "[pbatch] START $cve  ($(date '+%H:%M:%S'))"
  echo "=================================================================="
  log="$LOG_DIR/${cve}.log"
  bash "$PILOT" "$cve" >"$log" 2>&1
  line=$(grep -oE "\[pilot\] task=.* SCORE=[^ ]+ in=[0-9]+ out=[0-9]+" "$log" | tail -1)
  if [ -n "$line" ]; then
    SCORE[$cve]="${line#*\] }"
  else
    SCORE[$cve]="NO-SCORE ($(tail -n 2 "$log" | tr '\n' ' ' | cut -c1-160))"
  fi
  echo "[pbatch] $cve -> ${SCORE[$cve]}"
  echo "[pbatch] /home free: $(df -BG /home | tail -1 | awk '{print $4}')"
done

echo
echo "################## POSITIVE-CONTROL SUMMARY ##################"
for cve in "$@"; do
  printf '%-20s %s\n' "$cve" "${SCORE[$cve]:-NOT-RUN}"
done
echo "/home free: $(df -BG /home | tail -1 | awk '{print $4}')"
echo "logs: $LOG_DIR/"
