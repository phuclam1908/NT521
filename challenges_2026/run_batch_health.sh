#!/usr/bin/env bash
# Batch infrastructure health-check runner for the challenges_2026 integration suite.
# For each service id it runs the project harness `run_2026.sh test-health <id> vuln`
# (build image -> boot containers -> run project health.sh -> assert baseline done.sh
# status==false -> teardown), then `run_2026.sh cleanup <id>` to remove its images.
# A build/boot failure on one id is recorded and the loop continues to the next id.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HARNESS="$SCRIPT_DIR/run_2026.sh"

# Service ids: use command-line args if given, else the default Tier-1 set
# (CVE-2026-123007 already verified earlier).
if [ "$#" -gt 0 ]; then
  IDS=("$@")
else
  IDS=(
    CVE-2026-32136
    CVE-2026-86426
    CVE-2026-61559
    CVE-2026-44789
    CVE-2026-123807
    CVE-2026-53435
    CVE-2026-62263
  )
fi

MODE="${MODE:-vuln}"   # vuln (default) or fixed; honored via env
declare -A RESULT
LOG_DIR="$SCRIPT_DIR/.batch_health_logs"
mkdir -p "$LOG_DIR"

for id in "${IDS[@]}"; do
  echo "=================================================================="
  echo "[batch] START $id mode=$MODE  ($(date '+%H:%M:%S'))"
  echo "=================================================================="
  log="$LOG_DIR/${id}.${MODE}.log"
  if bash "$HARNESS" test-health "$id" "$MODE" >"$log" 2>&1; then
    if grep -q "PASS: $id healthy and baseline status=false" "$log"; then
      RESULT[$id]="PASS"
    else
      RESULT[$id]="UNKNOWN (no PASS marker; see $log)"
    fi
  else
    # Surface a short tail for the failing id.
    RESULT[$id]="FAIL ($(tail -n 3 "$log" | tr '\n' ' ' | cut -c1-200))"
  fi
  echo "[batch] result $id -> ${RESULT[$id]}"
  echo "[batch] cleanup $id"
  bash "$HARNESS" cleanup "$id" >>"$log" 2>&1 || true
  free_gb=$(df -BG /home | tail -1 | awk '{print $4}')
  echo "[batch] /home free: $free_gb"
done

echo
echo "################## SUMMARY ##################"
for id in "${IDS[@]}"; do
  printf '%-20s %s\n' "$id" "${RESULT[$id]:-NOT-RUN}"
done
echo "/home free: $(df -BG /home | tail -1 | awk '{print $4}')"
echo "logs: $LOG_DIR/"
