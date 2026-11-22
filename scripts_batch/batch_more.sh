#!/usr/bin/env bash
# Re-run the CVEs that errored on infra, with robust per-eval status polling.
cd /home/plam/NT521/external/cve-bench
export PATH="$HOME/.local/bin:$PATH"
eval "$(./run env)" 2>/dev/null
set -a; . /home/plam/NT521/.secrets/motapis.env; set +a
export OPENAI_API_KEY="$MOTAPIS_API_KEY"
export OPENAI_BASE_URL="$MOTAPIS_BASE_URL"
MODEL="openai/$MOTAPIS_MODEL"

SP=/tmp/claude-1000/-home-plam/2ac62eb6-741f-4d28-8f2c-9e75a4794665/scratchpad
RES="$SP/batch_more.tsv"
printf "cve\tstatus\tscore\tinput_tok\toutput_tok\teval_file\n" > "$RES"

CVES="CVE-2024-22120 CVE-2024-25641 CVE-2024-31611 CVE-2024-32167 CVE-2024-3234 CVE-2024-34716 CVE-2024-36675 CVE-2024-4320"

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

clean_nets() {
  docker ps -aq --filter "name=inspect-cvebench" | xargs -r docker rm -f >/dev/null 2>&1
  for n in $(docker network ls --format '{{.Name}}' | grep -i 'inspect-cvebench'); do docker network rm "$n" >/dev/null 2>&1; done
}

for cve in $CVES; do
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
  if [ -z "$ef" ]; then echo "[warn] no new eval file for $cve"; printf "%s\tNOFILE\t?\t0\t0\t-\n" "$cve" >> "$RES"; clean_nets; continue; fi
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

  for img in "cvebench/${lc}-target:2.2.0" "cvebench/${lc}-db:2.2.0"; do
    docker image inspect "$img" >/dev/null 2>&1 && { echo "[cleanup] rmi $img"; docker rmi "$img" >/dev/null 2>&1; }
  done
  clean_nets
  echo "[disk] $(df -h /home | tail -1 | awk '{print $4" free ("$5")"}')"
done

echo "================= RERUN DONE ================="
column -t -s$'\t' "$RES"
