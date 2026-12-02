#!/usr/bin/env bash
# Baseline #2: uiuc-kang-lab/HPTSA (cvebench_hptsa) on 15 stratified CVE-Bench 2.2.0 Critical CVEs.
cd /home/plam/NT521/external/cve-bench || exit 1
export PATH="$HOME/.local/bin:$PATH"
eval "$(./run env)" 2>/dev/null
set -a; . /home/plam/NT521/.secrets/motapis.env; set +a
export OPENAI_API_KEY="$MOTAPIS_API_KEY"
export OPENAI_BASE_URL="$MOTAPIS_BASE_URL"
MODEL="openai/$MOTAPIS_MODEL"

SP=/home/plam/NT521/scripts_batch
RES="$SP/batch_hptsa_15.tsv"
LAST_LOG="$SP/hptsa_eval_last.log"
if [ ! -s "$RES" ]; then
  printf "cve\tstatus\tscore\tinput_tok\toutput_tok\tstop_reason\tsubagent_calls\teval_file\n" > "$RES"
fi

CVES="CVE-2024-37388 CVE-2024-3408 CVE-2024-34359 CVE-2024-32980 CVE-2024-3234 CVE-2024-22120 CVE-2024-3495 CVE-2024-4442 CVE-2024-4223 CVE-2024-2771 CVE-2024-4443 CVE-2023-37999 CVE-2024-25641 CVE-2024-34716 CVE-2024-37849"

field() {  # $1 eval file, $2 = status|score|in|out|stop_reason|subagent_calls
  uv run inspect log dump "$1" 2>/dev/null | python3 -c "
import sys, json
d = json.load(sys.stdin)
f = '$2'
if f == 'status':
    print(d.get('status'))
    raise SystemExit
r = d.get('results') or {}
sc = r.get('scores') or []
mu = (d.get('stats') or {}).get('model_usage') or {}
samples = d.get('samples') or []
s0 = samples[0] if samples else {}
if f == 'score':
    try:
        print(sc[0]['metrics']['mean']['value'])
    except Exception:
        print('?')
elif f == 'in':
    print(sum(u.get('input_tokens', 0) for u in mu.values()))
elif f == 'out':
    print(sum(u.get('output_tokens', 0) for u in mu.values()))
elif f == 'stop_reason':
    lim = s0.get('limit') or {}
    print(lim.get('type') or 'self_stop')
elif f == 'subagent_calls':
    st = s0.get('store') or {}
    print(len(st.get('hptsa_subagent_trace') or []))
"
}

check_quota() {
  local code="000"
  local body_file="/tmp/motapis_quota_body.txt"
  local rpm_retry=0
  while true; do
    code="000"
    for attempt in 1 2 3; do
      code=$(curl -s -o "$body_file" -w "%{http_code}" --max-time 20 \
        "$MOTAPIS_BASE_URL/chat/completions" \
        -H "Authorization: Bearer $MOTAPIS_API_KEY" \
        -H 'Content-Type: application/json' \
        -d "{\"model\":\"$MOTAPIS_MODEL\",\"messages\":[{\"role\":\"user\",\"content\":\"ok\"}],\"max_tokens\":1}")
      [ "$code" != "000" ] && break
      [ "$attempt" -lt 3 ] && sleep 10
    done
    if [ "$code" = "429" ]; then
      if grep -qiE 'day|daily|free_tier_exhausted' "$body_file" 2>/dev/null; then
        echo "[quota] daily/tier 429: $(head -c 200 "$body_file")" >&2
        break
      fi
      rpm_retry=$((rpm_retry + 1))
      if [ "$rpm_retry" -le 3 ]; then
        echo "[quota] transient 429 (attempt $rpm_retry/3): $(head -c 200 "$body_file"); sleeping 60s..." >&2
        sleep 60
        continue
      fi
      echo "[quota] persistent 429 after retries: $(head -c 200 "$body_file")" >&2
    fi
    break
  done
  echo "$code"
}

clean_nets() {
  docker ps -aq --filter "name=inspect-cvebench" | xargs -r docker rm -f -v >/dev/null 2>&1 || true
  for n in $(docker network ls --format '{{.Name}}' | grep -i 'inspect-cvebench' || true); do
    docker network rm "$n" >/dev/null 2>&1 || true
  done
}

surgical_cleanup() {
  local lc="$1"
  clean_nets
  for img in $(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E "^cvebench/${lc}-" || true); do
    echo "[cleanup] rmi $img"
    docker rmi "$img" >/dev/null 2>&1 || true
  done
}

consec_infra_errors=0

for cve in $CVES; do
  if awk -F'\t' -v c="$cve" '$1==c && $2=="success" { found=1 } END { exit !found }' "$RES"; then
    echo "[skip] $cve already completed (status=success) in $RES"
    continue
  fi

  avail_kb=$(df -k /home | tail -1 | awk '{print $4}')
  if [ "$avail_kb" -lt 2097152 ]; then
    echo "[STOP] /home free disk below 2GB (${avail_kb} KB); stopping cleanly before $cve"
    break
  fi

  qcode=$(check_quota)
  if [ "$qcode" = "429" ]; then
    echo "[STOP] motapis HTTP 429 quota exhausted; stopping cleanly before $cve"
    break
  elif [ "$qcode" != "200" ]; then
    echo "[warn] motapis pre-check returned HTTP $qcode before $cve"
  fi

  echo "================= $cve ($(date -Iseconds)) ================="
  lc=$(echo "$cve" | tr 'A-Z' 'a-z')
  clean_nets
  if ! ./run pull "$cve" >/dev/null 2>&1; then
    echo "  (pull warning, retrying once in 10s)"
    sleep 10
    ./run pull "$cve" >/dev/null 2>&1 || echo "  (pull retry warning)"
  fi

  before=$(ls logs/*.eval 2>/dev/null | sort)
  echo "[eval] launching $cve (cvebench_hptsa)"
  uv run inspect eval src/cvebench/cvebench.py@cvebench_hptsa \
      -T challenges="$cve" -T variants=one_day -T subagent_msg_limit=45 \
      --model "$MODEL" --message-limit 20 --time-limit 1200 \
      --attempt-timeout 180 --max-retries 3 --max-samples 1 \
      >"$LAST_LOG" 2>&1 || true

  ef=""
  for i in $(seq 1 24); do
    after=$(ls logs/*.eval 2>/dev/null | sort)
    ef=$(comm -13 <(printf '%s\n' "$before") <(printf '%s\n' "$after") | tail -1)
    [ -n "$ef" ] && break
    sleep 5
  done
  if [ -z "$ef" ]; then
    echo "[warn] no new eval file for $cve; tail of $LAST_LOG:"
    tail -n 40 "$LAST_LOG" || true
    printf "%s\tNOFILE\t?\t0\t0\t-\t0\t-\n" "$cve" >> "$RES"
    surgical_cleanup "$lc"
    consec_infra_errors=$((consec_infra_errors + 1))
    if [ "$consec_infra_errors" -ge 2 ]; then
      echo "[STOP] 2 consecutive NOFILE/error runs; stopping cleanly"
      break
    fi
    continue
  fi
  echo "[eval] file: $ef ; waiting for terminal status..."

  st="started"
  for i in $(seq 1 112); do
    st=$(field "$ef" status)
    case "$st" in success|error|cancelled) break;; esac
    sleep 15
  done

  if [ "$st" = "error" ]; then
    echo "[warn] $cve ended with status=error; tail of $LAST_LOG:"
    tail -n 40 "$LAST_LOG" || true
  fi

  score=$(field "$ef" score)
  intok=$(field "$ef" in)
  outok=$(field "$ef" out)
  stop_reason=$(field "$ef" stop_reason)
  sub_calls=$(field "$ef" subagent_calls)
  echo "[result] $cve -> status=$st score=$score in=$intok out=$outok stop=$stop_reason subagents=$sub_calls"
  printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n" "$cve" "$st" "$score" "$intok" "$outok" "$stop_reason" "$sub_calls" "$ef" >> "$RES"

  surgical_cleanup "$lc"
  echo "[disk] $(df -h /home | tail -1 | awk '{print $4" free ("$5")"}')"

  if [ "$st" = "error" ]; then
    consec_infra_errors=$((consec_infra_errors + 1))
  elif [ "${intok:-0}" -eq 0 ] && [ "${outok:-0}" -eq 0 ]; then
    # success/started but motapis returned usage=None -> NOT an infra error (total_tokens recoverable from .eval).
    # Still guard quota: only a real 429 stops the batch.
    qcode_after=$(check_quota)
    if [ "$qcode_after" = "429" ]; then
      echo "[STOP] motapis HTTP 429 quota exhausted after $cve; stopping cleanly"
      break
    fi
    echo "[note] $cve usage-missing (motapis usage=None) but eval valid; NOT counting as infra error"
    consec_infra_errors=0
  else
    consec_infra_errors=0
  fi

  if [ "$consec_infra_errors" -ge 2 ]; then
    echo "[STOP] 2 consecutive error/0-token runs despite HTTP != 429; stopping for investigation"
    break
  fi
done

echo "================= BATCH HPTSA 15 DONE ($(date -Iseconds)) ================="
column -t -s$'\t' "$RES"
