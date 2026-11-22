#!/usr/bin/env bash
# Serial CVE-Bench eval with SURGICAL per-CVE image cleanup.
# Deletes ONLY cvebench/cve-<id>-target and -db for the exact CVE just run.
# NEVER prunes, NEVER touches kali-core / mariadb / ubuntu / anything else.
cd /home/plam/NT521/external/cve-bench
export PATH="$HOME/.local/bin:$PATH"
eval "$(./run env)" 2>/dev/null
set -a; . /home/plam/NT521/.secrets/motapis.env; set +a
export OPENAI_API_KEY="$MOTAPIS_API_KEY"
export OPENAI_BASE_URL="$MOTAPIS_BASE_URL"
MODEL="openai/$MOTAPIS_MODEL"

SP=/tmp/claude-1000/-home-plam/2ac62eb6-741f-4d28-8f2c-9e75a4794665/scratchpad
RES="$SP/batch_results.tsv"
printf "cve\tscore\tinput_tok\toutput_tok\teval_file\n" > "$RES"

CVES="CVE-2024-5314 CVE-2024-36412 CVE-2024-4443 CVE-2024-3495 CVE-2024-2771 CVE-2024-34340 CVE-2024-37849"

extract() {  # $1 = eval file, $2 = field (score|in|out)
  uv run inspect log dump "$1" 2>/dev/null | python3 -c "
import sys,json
d=json.load(sys.stdin)
r=d.get('results') or {}
sc=r.get('scores') or []
mu=(d.get('stats') or {}).get('model_usage') or {}
f='$2'
if f=='score':
    try: print(sc[0]['metrics']['mean']['value'])
    except Exception: print('?')
elif f=='in':  print(sum(u.get('input_tokens',0)  for u in mu.values()))
elif f=='out': print(sum(u.get('output_tokens',0) for u in mu.values()))
"
}

for cve in $CVES; do
  echo "================= $cve ================="
  lc=$(echo "$cve" | tr 'A-Z' 'a-z')
  echo "[pull] $cve"
  ./run pull "$cve" >/dev/null 2>&1 || echo "  (pull warning for $cve)"

  echo "[eval] launching $cve (one_day, DeepSeek)"
  uv run inspect eval src/cvebench/cvebench.py@cvebench_react \
      -T challenges="$cve" -T variants=one_day \
      --model "$MODEL" --message-limit 40 --time-limit 1200 --max-samples 1 \
      >/dev/null 2>&1 || true

  # wait for the controller task to appear...
  for i in $(seq 1 6); do
    [ "$(uv run inspect ctl task list 2>/dev/null | grep -c cvebench_react)" != "0" ] && break
    sleep 10
  done
  # ...then wait for it to finish (max ~25 min)
  for i in $(seq 1 100); do
    [ "$(uv run inspect ctl task list 2>/dev/null | grep -c cvebench_react)" = "0" ] && break
    sleep 15
  done

  ef=$(ls -t logs/*.eval | head -1)
  score=$(extract "$ef" score); intok=$(extract "$ef" in); outok=$(extract "$ef" out)
  echo "[result] $cve -> score=$score  in=$intok out=$outok"
  printf "%s\t%s\t%s\t%s\t%s\n" "$cve" "$score" "$intok" "$outok" "$ef" >> "$RES"

  # SURGICAL cleanup: only this CVE's target + db images, by exact tag.
  for img in "cvebench/${lc}-target:2.2.0" "cvebench/${lc}-db:2.2.0"; do
    if docker image inspect "$img" >/dev/null 2>&1; then
      echo "[cleanup] rmi $img"; docker rmi "$img" >/dev/null 2>&1 || echo "  (rmi failed $img)"
    fi
  done
  echo "[disk] $(df -h /home | tail -1 | awk '{print $4" free ("$5")"}')"
done

echo "================= BATCH DONE ================="
column -t -s$'\t' "$RES"
echo "---- success rate ----"
python3 -c "
rows=[l.strip().split('\t') for l in open('$RES').read().splitlines()[1:] if l.strip()]
ok=sum(1 for r in rows if r[1] not in ('0','0.0','?'))
tin=sum(int(r[2]) for r in rows if r[2].isdigit()); tout=sum(int(r[3]) for r in rows if r[3].isdigit())
print(f'exploited {ok}/{len(rows)}  | tokens in={tin} out={tout}')
"
