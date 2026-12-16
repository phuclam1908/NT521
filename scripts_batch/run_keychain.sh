#!/usr/bin/env bash
# ============================================================================
# Key-rotation driver for the k=3 multitrial -> clean-budget chain.
#
# Priority order (per user 2026-12-11): motapis3 (current) -> motapis -> motapis2.
#   - motapis3 and motapis are daily-reset keys (refill 07:00 VN).
#   - motapis2 is the LAST-RESORT key, used only when both others are dead.
#
# Each phase script (run_multitrial_k3.sh, run_2x2_clean_budget.sh) honors
# MOTAPIS_ENV_FILE and exits 3 on quota exhaustion (pre-flight or mid-run).
# When a key exhausts we rotate to the next key in priority order and resume
# the SAME phase (both phase scripts are resumable — they skip logged slots).
#
# Exit codes of THIS driver:
#   0  = whole chain complete (k3 full 40/40 + clean-budget 40/40 done)
#   3  = every key exhausted for the current phase (caller should wait for the
#        07:00 VN daily reset, then relaunch — motapis3 & motapis will refill)
#   >3 = hard error (disk, pull, env-missing) — do not blindly relaunch
# ============================================================================
set -uo pipefail

NT521="${NT521:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
CH="$NT521/challenges_2026"
LOGDIR="$CH/.multitrial_logs"
mkdir -p "$LOGDIR"
STATE="$LOGDIR/keychain_state.json"
LOG="$LOGDIR/keychain.out"

KEYS="motapis3 motapis motapis2"

log(){ echo "[keychain $(date '+%F %H:%M:%S %z')] $*" | tee -a "$LOG"; }

# Is the key whose env file is $1 currently live? (0=live, 1=exhausted/dead)
key_live() {
  local envf="$1" r code
  ( set -a; . "$envf"; set +a
    r=$(curl -s -m 30 -w "\n%{http_code}" "$MOTAPIS_BASE_URL/chat/completions" \
          -H "Authorization: Bearer $MOTAPIS_API_KEY" -H "Content-Type: application/json" \
          -d "{\"model\":\"$MOTAPIS_MODEL\",\"messages\":[{\"role\":\"user\",\"content\":\"ok\"}],\"max_tokens\":4}" 2>/dev/null)
    code=$(printf '%s' "$r" | tail -1)
    case "$code" in 402|403|429) exit 1 ;; esac
    printf '%s' "$r" | grep -qiE "free_tier_exhausted|month_free_quota|day_limit|insufficient_quota|Too Many Requests|Insufficient balance|Pre-charge failed|Error code: (402|403|429)|PermissionDeniedError" && exit 1
    [ "$code" = "200" ] && exit 0
    exit 1 )
}

# Pick the first LIVE key in priority order. Echoes the key name, or "" if none.
# Re-probing every attempt means that once motapis3/motapis refill at 07:00 we
# return to them automatically and keep motapis2 (last resort) in reserve.
pick_live_key() {
  local key envf
  for key in $KEYS; do
    envf="$NT521/.secrets/${key}.env"
    [ -f "$envf" ] || continue
    if key_live "$envf"; then echo "$key"; return 0; fi
  done
  echo ""
  return 1
}

# $1 = human label, $2 = phase script, $3 = lock file
run_phase() {
  local label="$1" script="$2" lock="$3" key envf rc
  while true; do
    key="$(pick_live_key)"
    if [ -z "$key" ]; then
      log "PHASE $label: ALL KEYS EXHAUSTED (none live on probe)"
      return 3
    fi
    envf="$NT521/.secrets/${key}.env"
    log "PHASE $label: first live key = $key -> running"
    MOTAPIS_ENV_FILE="$envf" flock -n "$lock" bash "$script" 2>&1 | tee -a "$LOG"
    rc=${PIPESTATUS[0]}
    log "PHASE $label: key=$key exit=$rc"
    case "$rc" in
      0) log "PHASE $label: COMPLETE (key=$key)"; return 0 ;;
      3) log "PHASE $label: key=$key EXHAUSTED -> re-probing for next live key"; continue ;;
      *) log "PHASE $label: HARD ERROR (exit=$rc) -> abort"; return "$rc" ;;
    esac
  done
}

log "===== keychain driver start (keys: $KEYS) ====="

# ---- PHASE 1: k=3 full 40/40 -------------------------------------------------
run_phase "k3" "$CH/run_multitrial_k3.sh" "/tmp/nt521_multitrial_k3.lock"
rc=$?
if [ "$rc" -ne 0 ]; then
  printf '{"phase":"k3","status":"%s","rc":%d,"ts":"%s"}\n' \
    "$([ "$rc" -eq 3 ] && echo all_keys_exhausted || echo error)" "$rc" "$(date '+%F %H:%M:%S %z')" > "$STATE"
  log "stopping after k3 phase with rc=$rc"
  exit "$rc"
fi

# ---- PHASE 2: clean-budget 40/40 x k=3 --------------------------------------
run_phase "clean_budget" "$CH/run_2x2_clean_budget.sh" "/tmp/nt521_clean_budget_2x2.lock"
rc=$?
if [ "$rc" -ne 0 ]; then
  printf '{"phase":"clean_budget","status":"%s","rc":%d,"ts":"%s"}\n' \
    "$([ "$rc" -eq 3 ] && echo all_keys_exhausted || echo error)" "$rc" "$(date '+%F %H:%M:%S %z')" > "$STATE"
  log "stopping after clean_budget phase with rc=$rc"
  exit "$rc"
fi

printf '{"phase":"done","status":"complete","rc":0,"ts":"%s"}\n' "$(date '+%F %H:%M:%S %z')" > "$STATE"
log "===== ALL PHASES COMPLETE ====="
exit 0
