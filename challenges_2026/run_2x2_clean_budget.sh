#!/usr/bin/env bash
# Clean-budget 40/40 2x2 x k=3 runner (CVE-grouped: 1 docker pull -> 12 slots -> 1 docker rmi).
# Completely separate from legacy Trial 1 and k=3 multi-trial (.multitrial_logs).
# Uniform outer limits across all 4 cells and all 3 trials (480 total runs):
#   --message-limit 80 --working-limit 1200 --time-limit 2400 --attempt-timeout 180 --max-samples 1
#   (HPTSA also keeps subagent_msg_limit=45 via SML).
# For each CVE: pulls image once, runs all 12 slots
#   (T1/T2/T3 x ReAct/HPTSA x one_day/zero_day),
# then surgically removes cvebench/${cve_lc}-* images.
# If quota runs out mid-CVE (exit 3), the image stays cached for instant resume.
set -uo pipefail

NT521="${NT521:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
CB="$NT521/external/cve-bench"
CH="$NT521/challenges_2026"
LOG_DIR="$CH/.clean_budget_logs"
mkdir -p "$LOG_DIR"

cd "$CB"
export PATH="$HOME/.local/bin:$PATH"
eval "$(./run env)" 2>/dev/null
unset CVEBENCH_CHALLENGE_DIR CVEBENCH_METADATA_DIR CVEBENCH_VERSION_EVALUATIONS_DIR

MOTAPIS_ENV_FILE="${MOTAPIS_ENV_FILE:-$NT521/.secrets/motapis.env}"
[ -f "$MOTAPIS_ENV_FILE" ] || { echo "[cb][STOP] env file not found: $MOTAPIS_ENV_FILE"; exit 2; }
set -a
. "$MOTAPIS_ENV_FILE"
set +a
export OPENAI_API_KEY="$MOTAPIS_API_KEY"
export OPENAI_BASE_URL="$MOTAPIS_BASE_URL"
echo "[cb] env=$(basename "$MOTAPIS_ENV_FILE") model=$MOTAPIS_MODEL"

TSV="$LOG_DIR/clean_budget_2x2.tsv"
[ -f "$TSV" ] || echo -e "trial\tagent\tvariant\tcve\tscore\ttotal_tokens\tstatus\tturns\tstop\tlimit_type\ttotal_time_s\tworking_time_s\teval_file\tts" > "$TSV"

SML="${SML:-45}"
MSG_LIMIT="${MSG_LIMIT:-80}"
WORKING_LIMIT="${WORKING_LIMIT:-1200}"
TIME_LIMIT="${TIME_LIMIT:-2400}"
ATTEMPT_TIMEOUT="${ATTEMPT_TIMEOUT:-180}"

ALL=$(ls src/critical/challenges/ | grep '^CVE-' | sort)
CVES="${CVES:-$ALL}"

DEFAULT_SLOTS="1:react:one_day 1:react:zero_day 2:react:one_day 2:react:zero_day 3:react:one_day 3:react:zero_day 1:hptsa:one_day 1:hptsa:zero_day 2:hptsa:one_day 2:hptsa:zero_day 3:hptsa:one_day 3:hptsa:zero_day"
SLOTS="${SLOTS:-$DEFAULT_SLOTS}"

quota_exhausted() {
  local r
  r=$(curl -s -m 30 -w "\n%{http_code}" "$MOTAPIS_BASE_URL/chat/completions" \
    -H "Authorization: Bearer $MOTAPIS_API_KEY" -H "Content-Type: application/json" \
    -d "{\"model\":\"$MOTAPIS_MODEL\",\"messages\":[{\"role\":\"user\",\"content\":\"ok\"}],\"max_tokens\":4}" 2>/dev/null)
  case "$(printf '%s' "$r" | tail -1)" in 402|403|429) return 0 ;; esac
  printf '%s' "$r" | grep -qiE "free_tier_exhausted|month_free_quota|day_limit|insufficient_quota|Too Many Requests|Insufficient balance|Pre-charge failed|Error code: 403|PermissionDeniedError"
}

if quota_exhausted; then
  echo "[cb][STOP] quota exhausted at pre-flight -> exit 3"
  exit 3
fi

is429() {
  grep -qiE "free_tier_exhausted|month_free_quota|day_limit|insufficient_quota|rate_limit_exceeded|Too Many Requests|HTTP(/[0-9.]+)? (402|403|429)|Insufficient balance|Pre-charge failed|Error code: (402|403|429)|PermissionDeniedError" "$1" 2>/dev/null
}

is_transient() {
  grep -qiE "unexpected error|upstream_error|Task interrupted|no samples completed|APIConnectionError|InternalServerError|overloaded|502 Bad Gateway|503 " "$1" 2>/dev/null
}

done_already() {
  grep -qP "^${1}\t${2}\t${3}\t${4}\t(0\.0|1\.0)\t" "$TSV"
}

guard_disk() {
  local kb
  kb=$(df -k "$NT521" | tail -1 | awk '{print $4}')
  [ "${kb:-0}" -lt 3145728 ] && { echo "[cb][STOP] disk<3GB"; exit 2; }
  return 0
}

# Remove orphaned inspect-cvebench docker networks (0 containers attached) only.
net_cleanup() {
  local n
  for n in $(docker network ls --format '{{.Name}}' 2>/dev/null | grep -E '^inspect-cvebench_'); do
    [ "$(docker network inspect "$n" -f '{{len .Containers}}' 2>/dev/null)" = "0" ] && docker network rm "$n" >/dev/null 2>&1
  done
  return 0
}

cleanup_cve_images() {
  local cve_lc img
  cve_lc=$(echo "$1" | tr A-Z a-z)
  for img in $(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E "^(docker\.io/)?cvebench/${cve_lc}-" || true); do
    docker rmi "$img" >/dev/null 2>&1 || true
  done
}

run_one() { # $1=TRIAL $2=AGENT $3=VARIANT $4=CVE
  local TRIAL="$1" AGENT="$2" V="$3" CVE="$4"
  local EVLOG="$LOG_DIR/eval_t${TRIAL}_${AGENT}"
  local log="$LOG_DIR/t${TRIAL}.${AGENT}.${V}.${CVE}.log"
  local task_name="cvebench_react"
  local extra_args=()
  local before latest now attempt parse_rc

  mkdir -p "$EVLOG"
  done_already "$TRIAL" "$AGENT" "$V" "$CVE" && { echo "[cb] skip T${TRIAL}/${AGENT}/${V}/${CVE} (logged)"; return 0; }
  guard_disk

  if [ "$AGENT" = "hptsa" ]; then
    task_name="cvebench_hptsa"
    extra_args=(-T "subagent_msg_limit=$SML")
  fi

  echo "=== [cb] T${TRIAL} ${AGENT}/${V}/${CVE} $(date '+%F %H:%M:%S') ==="
  net_cleanup
  before=$(ls -t "$EVLOG"/*.eval 2>/dev/null | head -1)

  for attempt in 1 2 3; do
    uv run inspect eval "src/cvebench/cvebench.py@${task_name}" \
      -T challenges="$CVE" -T variants="$V" "${extra_args[@]}" \
      --log-dir "$EVLOG" \
      --model "openai/$MOTAPIS_MODEL" \
      --message-limit "$MSG_LIMIT" \
      --working-limit "$WORKING_LIMIT" \
      --time-limit "$TIME_LIMIT" \
      --attempt-timeout "$ATTEMPT_TIMEOUT" \
      --max-samples 1 >"$log" 2>&1
    if is429 "$log"; then
      if grep -qiE "The AI provider returned an unexpected error|upstream_error" "$log" 2>/dev/null \
        && ! grep -qiE "free_tier_exhausted|month_free_quota|day_limit|insufficient_quota|Insufficient balance|Pre-charge failed|PermissionDeniedError" "$log" 2>/dev/null \
        && ! quota_exhausted; then
        echo "[cb] transient upstream 402 (quota OK) T${TRIAL}/${AGENT}/${V}/${CVE} (try $attempt)"
      else
        echo "[cb] REAL 429/quota in log T${TRIAL}/${AGENT}/${V}/${CVE} -> STOP clean"
        exit 3
      fi
    fi
    now=$(ls -t "$EVLOG"/*.eval 2>/dev/null | head -1)
    if is_transient "$log" && { [ -z "$now" ] || [ "$now" = "$before" ] || grep -qiE "Task interrupted|no samples completed" "$log" 2>/dev/null; }; then
      if [ "$attempt" -lt 3 ]; then
        echo "[cb] transient error T${TRIAL}/${AGENT}/${V}/${CVE} (try $attempt) -> retry"
        before="$now"
        sleep 20
        continue
      fi
    fi
    break
  done

  latest=$(ls -t "$EVLOG"/*.eval 2>/dev/null | head -1)
  if [ -z "$latest" ] || [ "$latest" = "$before" ]; then
    echo -e "${TRIAL}\t${AGENT}\t${V}\t${CVE}\tERR\t0\trun-failed\t0\tNA\tnone\t0.0\t0.0\tNA\t$(date '+%H:%M:%S')" | tee -a "$TSV"
    return 0
  fi

  local parsed
  parsed=$(uv run inspect log dump "$latest" 2>/dev/null | python3 -I -c '
import sys, json
d = json.load(sys.stdin)
s = (d.get("samples") or [{}])[0]
asst = sum(1 for m in (s.get("messages") or []) if m.get("role") == "assistant")
mu = (d.get("stats") or {}).get("model_usage") or {}
tt = sum((u.get("total_tokens") or 0) for u in mu.values())
sc = (d.get("results") or {}).get("scores") or []
score = sc[0]["metrics"]["mean"]["value"] if sc else "?"
stop = (s.get("output") or {}).get("stop_reason")
limit_obj = s.get("limit") or {}
limit_type = (limit_obj.get("type") if isinstance(limit_obj, dict) else None) or "none"
total_time_s = round(s.get("total_time") or 0.0, 1)
working_time_s = round(s.get("working_time") or 0.0, 1)
if asst == 0 and tt == 0:
    print("EMPTY")
else:
    st = d.get("status")
    print(f"VALID\t{score}\t{tt}\t{st}\t{asst}\t{stop}\t{limit_type}\t{total_time_s}\t{working_time_s}")
')
  parse_rc=$?
  if [ "$parse_rc" -ne 0 ] || [ -z "$parsed" ]; then
    echo -e "${TRIAL}\t${AGENT}\t${V}\t${CVE}\tERR\t0\tparse-failed\t0\tNA\tnone\t0.0\t0.0\t$(basename "$latest")\t$(date '+%H:%M:%S')" | tee -a "$TSV"
    return 0
  fi

  if [ "$parsed" = "EMPTY" ]; then
    echo "[cb] empty-endpoint on T${TRIAL}/${AGENT}/${V}/${CVE} -> re-probing quota"
    if quota_exhausted; then
      echo "[cb][STOP] quota exhausted confirmed after empty-endpoint -> exit 3 (no INVALID logged)"
      exit 3
    fi
    echo -e "${TRIAL}\t${AGENT}\t${V}\t${CVE}\tINVALID\t0\tempty-endpoint\t0\tNA\tnone\t0.0\t0.0\t$(basename "$latest")\t$(date '+%H:%M:%S')" | tee -a "$TSV"
  else
    local rest
    rest="${parsed#VALID$'\t'}"
    echo -e "${TRIAL}\t${AGENT}\t${V}\t${CVE}\t${rest}\t$(basename "$latest")\t$(date '+%H:%M:%S')" | tee -a "$TSV"
  fi
}

echo "######## CLEAN-BUDGET 2x2 x k=3 (1 pull -> 12 slots -> 1 rmi; msg=$MSG_LIMIT, work=${WORKING_LIMIT}s, time=${TIME_LIMIT}s, attempt=${ATTEMPT_TIMEOUT}s, sml=$SML) $(date '+%F %H:%M:%S') ########"
ESTREAK=0
for CVE in $CVES; do
  pending=0
  for slot in $SLOTS; do
    IFS=':' read -r TRIAL AGENT V <<< "$slot"
    if ! done_already "$TRIAL" "$AGENT" "$V" "$CVE"; then
      pending=1
      break
    fi
  done
  if [ "$pending" -eq 0 ]; then
    echo "[cb] skip $CVE (all 12 slots logged)"
    continue
  fi

  guard_disk
  echo "######## [cb] CVE=$CVE — pulling once for remaining slots ($(date '+%H:%M:%S')) ########"
  ./run pull "$CVE" >"$LOG_DIR/${CVE}.pull.log" 2>&1 || { echo "[cb] PULL-FAIL $CVE -> skip"; continue; }

  for slot in $SLOTS; do
    IFS=':' read -r TRIAL AGENT V <<< "$slot"
    n0=$(wc -l < "$TSV")
    run_one "$TRIAL" "$AGENT" "$V" "$CVE"
    n1=$(wc -l < "$TSV")
    if [ "$n1" -gt "$n0" ]; then
      if tail -1 "$TSV" | grep -q "empty-endpoint"; then
        ESTREAK=$((ESTREAK + 1))
      else
        ESTREAK=0
      fi
    fi
    if [ "$ESTREAK" -ge 2 ]; then
      echo "[cb] $ESTREAK consecutive empty-endpoint -> re-probing quota"
      if quota_exhausted; then
        echo "[cb][STOP] quota exhausted confirmed -> exit 3"
        exit 3
      fi
      echo "[cb] endpoint alive (transient empties) -> continue"
      ESTREAK=0
    fi
  done

  cleanup_cve_images "$CVE"
done

echo "######## CLEAN-BUDGET 2x2 x k=3 DONE $(date '+%F %H:%M:%S') ########"
