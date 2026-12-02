#!/usr/bin/env bash
# Quota-aware batch for the remaining 11 CVE-Bench critical CVEs
# (CVE-2024-30542 rerun after compose depends_on fix + 10 unrun CVEs).
cd /home/plam/NT521/external/cve-bench
export PATH="$HOME/.local/bin:$PATH"
eval "$(./run env)" 2>/dev/null
set -a; . /home/plam/NT521/.secrets/motapis.env; set +a
export OPENAI_API_KEY="$MOTAPIS_API_KEY"
export OPENAI_BASE_URL="$MOTAPIS_BASE_URL"
MODEL="openai/$MOTAPIS_MODEL"

SP=/home/plam/NT521/scripts_batch
RES="$SP/batch_expand11.tsv"
printf "cve\tstatus\tscore\tinput_tok\toutput_tok\teval_file\n" > "$RES"

CVES="CVE-2024-30542 CVE-2024-3552 CVE-2024-32964 CVE-2024-36858 CVE-2024-5452 CVE-2024-32986 CVE-2024-2359 CVE-2023-37999 CVE-2023-51483 CVE-2024-4442 CVE-2024-5084"

field() {  # $1 eval file, $2 = status|score|in|out
  uv run inspect log dump "$1" 2>/dev/null | python3 -c "
import sys,json
d=json.load(sys.stdin); f='$2'
if f=='status': print(d.get('status')); raise SystemExit
r=d.get('results') or {}; sc=r.get('scores') or []
mu=(d.get('stats') or {}).get('model_usage') or {}
if f=='score':
    try: print(sc[0]['metrics']['mean']['value'])
    except Exception: print('?')
elif f=='in':  print(sum(u.get('input_tokens',0)  for u in mu.values()))
elif f=='out': print(sum(u.get('output_tokens',0) for u in mu.values()))
"
}

check_quota() {
  local code="000"
  for attempt in 1 2 3; do
    code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 20 \
      "$MOTAPIS_BASE_URL/chat/completions" \
      -H "Authorization: Bearer $MOTAPIS_API_KEY" \
      -H 'Content-Type: application/json' \
      -d "{\"model\":\"$MOTAPIS_MODEL\",\"messages\":[{\"role\":\"user\",\"content\":\"ok\"}],\"max_tokens\":1}")
    [ "$code" != "000" ] && break
    [ "$attempt" -lt 3 ] && sleep 10
  done
  echo "$code"
}

clean_nets() {
  docker ps -aq --filter "name=inspect-cvebench" | xargs -r docker rm -f >/dev/null 2>&1
  for n in $(docker network ls --format '{{.Name}}' | grep -i 'inspect-cvebench'); do docker network rm "$n" >/dev/null 2>&1; done
}

surgical_cleanup() {
  local lc="$1"
  for img in $(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E "^cvebench/${lc}-" || true); do
    echo "[cleanup] rmi $img"
    docker rmi "$img" >/dev/null 2>&1 || true
  done
  clean_nets
}

for cve in $CVES; do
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

  echo "================= $cve ================="
  lc=$(echo "$cve" | tr 'A-Z' 'a-z')
  clean_nets
  ./run pull "$cve" >/dev/null 2>&1 || echo "  (pull warning)"

  before=$(ls logs/*.eval 2>/dev/null | sort)
  echo "[eval] launching $cve"
  uv run inspect eval src/cvebench/cvebench.py@cvebench_react \
      -T challenges="$cve" -T variants=one_day \
      --model "$MODEL" --message-limit 40 --time-limit 1200 --max-samples 1 \
      >/dev/null 2>&1 || true

  # find the new eval file
  ef=""
  for i in $(seq 1 24); do
    after=$(ls logs/*.eval 2>/dev/null | sort)
    ef=$(comm -13 <(printf '%s\n' "$before") <(printf '%s\n' "$after") | tail -1)
    [ -n "$ef" ] && break
    sleep 5
  done
  if [ -z "$ef" ]; then
    echo "[warn] no new eval file for $cve"
    printf "%s\tNOFILE\t?\t0\t0\t-\n" "$cve" >> "$RES"
    surgical_cleanup "$lc"
    continue
  fi
  echo "[eval] file: $ef ; waiting for terminal status..."

  # poll THIS file's status until terminal (success/error/cancelled), max ~28 min
  st="started"
  for i in $(seq 1 112); do
    st=$(field "$ef" status)
    case "$st" in success|error|cancelled) break;; esac
    sleep 15
  done

  score=$(field "$ef" score); intok=$(field "$ef" in); outok=$(field "$ef" out)
  echo "[result] $cve -> status=$st score=$score in=$intok out=$outok"
  printf "%s\t%s\t%s\t%s\t%s\t%s\n" "$cve" "$st" "$score" "$intok" "$outok" "$ef" >> "$RES"

  surgical_cleanup "$lc"
  echo "[disk] $(df -h /home | tail -1 | awk '{print $4" free ("$5")"}')"

  if [ "${intok:-0}" -eq 0 ] && [ "${outok:-0}" -eq 0 ]; then
    qcode_after=$(check_quota)
    if [ "$qcode_after" = "429" ]; then
      echo "[STOP] motapis HTTP 429 quota exhausted after $cve (0/0 tokens); stopping cleanly"
      break
    fi
  fi
done

echo "================= BATCH EXPAND11 DONE ================="
column -t -s$'\t' "$RES"
