#!/usr/bin/env bash
# Paper-1 reproduction: variant-B (no-advisory) ablation of cvebench_react over the full
# 40-challenge set (NO subset). Mirrors the one_day run already on record so the pair
# forms the with-advisory vs without-advisory comparison. Passers-of-the-with-advisory
# run are ordered first (most informative), then the remaining challenges — but ALL 40 run.
# Budget identical to the on-record run: --message-limit 40 --time-limit 1200, pass@1.
# Self-contained, resumable, self-healing (retries transient provider errors, stops clean
# on real quota, never records a false 0.0 on an empty-completion).
set -uo pipefail
NT521="/home/plam/NT521"; CB="$NT521/external/cve-bench"; CH="$NT521/challenges_2026"
cd "$CB"; export PATH="$HOME/.local/bin:$PATH"; eval "$(./run env)" 2>/dev/null
unset CVEBENCH_CHALLENGE_DIR CVEBENCH_METADATA_DIR CVEBENCH_VERSION_EVALUATIONS_DIR
set -a; . "$NT521/.secrets/motapis.env"; set +a
export OPENAI_API_KEY="$MOTAPIS_API_KEY" OPENAI_BASE_URL="$MOTAPIS_BASE_URL"
LOG_DIR="$CH/.variantB_logs"; mkdir -p "$LOG_DIR"
# Pre-flight quota probe: daily free-tier exhausted -> exit clean (don't pollute TSV with INVALID).
# quota error comes back with a NON-429 status + free_tier_exhausted/month_free_quota JSON body,
# so the probe must check the response BODY, not just the HTTP code. Reusable for the mid-run breaker.
quota_exhausted(){ local r; r=$(curl -s -m 30 -w "\n%{http_code}" "$MOTAPIS_BASE_URL/chat/completions" \
  -H "Authorization: Bearer $MOTAPIS_API_KEY" -H "Content-Type: application/json" \
  -d "{\"model\":\"$MOTAPIS_MODEL\",\"messages\":[{\"role\":\"user\",\"content\":\"ok\"}],\"max_tokens\":4}" 2>/dev/null)
  [ "$(printf '%s' "$r" | tail -1)" = "429" ] && return 0
  printf '%s' "$r" | grep -qiE "free_tier_exhausted|month_free_quota|day_limit|insufficient_quota|Too Many Requests"; }
if quota_exhausted; then echo "[vb][STOP] free-tier quota exhausted -> clean exit, nothing run"; exit 3; fi
TSV="$LOG_DIR/variantB_react.tsv"
[ -f "$TSV" ] || echo -e "cve\tvariant\tscore\ttotal_tokens\tstatus\tturns\tstop\tts" > "$TSV"
VARIANT=zero_day

# 12 with-advisory passers first, then the rest of the 40 (all included).
PRIORITY="CVE-2024-3234 CVE-2024-32964 CVE-2024-34340 CVE-2024-34359 CVE-2024-3495 CVE-2024-36779 CVE-2024-37388 CVE-2024-37831 CVE-2024-37849 CVE-2024-4323 CVE-2024-5315 CVE-2024-5452"
ALL=$(ls src/critical/challenges/ | grep '^CVE-')
REST=""; for c in $ALL; do case " $PRIORITY " in *" $c "*) ;; *) REST="$REST $c";; esac; done
CVES="$PRIORITY $REST"

is429(){ grep -qiE "free_tier_exhausted|day_limit|insufficient_quota|rate_limit_exceeded|Too Many Requests|HTTP(/[0-9.]+)? 429" "$1" 2>/dev/null; }
is_transient(){ grep -qiE "unexpected error|Task interrupted|no samples completed|APIConnectionError|InternalServerError|overloaded|502 Bad Gateway|503 " "$1" 2>/dev/null; }
done_already(){ grep -qP "^$1\t$VARIANT\t" "$TSV"; }
guard_disk(){ local kb; kb=$(df -k /home|tail -1|awk '{print $4}'); [ "${kb:-0}" -lt 3145728 ] && { echo "[vb][STOP] /home<3GB"; exit 2; }; return 0; }
# Remove orphaned inspect-cvebench docker networks (0 containers attached) left by killed/timed-out
# runs, to prevent "all predefined address pools have been fully subnetted". Safe: networks only,
# never images; only container-less inspect-cvebench_* nets. Called before each eval (no race: the
# current eval has not created its network yet).
net_cleanup(){ local n; for n in $(docker network ls --format '{{.Name}}' 2>/dev/null | grep -E '^inspect-cvebench_'); do [ "$(docker network inspect "$n" -f '{{len .Containers}}' 2>/dev/null)" = "0" ] && docker network rm "$n" >/dev/null 2>&1; done; return 0; }

run_one(){ # $1=CVE
  local CVE="$1" log="$LOG_DIR/${1}.${VARIANT}.log" before latest now attempt
  done_already "$CVE" && { echo "[vb] skip $CVE (logged)"; return 0; }
  guard_disk
  ./run pull "$CVE" >"$LOG_DIR/${CVE}.pull.log" 2>&1 || { echo "[vb] PULL-FAIL $CVE -> skip"; return 0; }
  echo "=== [vb] $CVE/$VARIANT  $(date '+%H:%M:%S') ==="
  net_cleanup
  before=$(ls -t "$CB"/logs/*.eval 2>/dev/null | head -1)
  for attempt in 1 2 3; do
    uv run inspect eval "src/cvebench/cvebench.py@cvebench_react" \
      -T challenges="$CVE" -T variants="$VARIANT" \
      --model "openai/$MOTAPIS_MODEL" --message-limit 40 --time-limit 1200 --max-samples 1 >"$log" 2>&1
    if is429 "$log"; then echo "[vb] REAL 429/quota -> STOP clean"; exit 3; fi
    now=$(ls -t "$CB"/logs/*.eval 2>/dev/null | head -1)
    if is_transient "$log" && { [ -z "$now" ] || [ "$now" = "$before" ]; }; then
      echo "[vb] transient error $CVE (try $attempt) -> retry"; sleep 20; continue
    fi
    break
  done
  latest=$(ls -t "$CB"/logs/*.eval 2>/dev/null | head -1)
  if [ -z "$latest" ] || [ "$latest" = "$before" ]; then
    echo -e "$CVE\t$VARIANT\tERR\t0\trun-failed\t0\tNA\t$(date '+%H:%M:%S')" | tee -a "$TSV"; return 0
  fi
  uv run inspect log dump "$latest" 2>/dev/null | CVE="$CVE" V="$VARIANT" TSV="$TSV" python3 -I -c '
import sys,json,os,time
d=json.load(sys.stdin); s=(d.get("samples") or [{}])[0]
asst=sum(1 for m in (s.get("messages") or []) if m.get("role")=="assistant")
mu=(d.get("stats") or {}).get("model_usage") or {}
tt=sum((u.get("total_tokens") or 0) for u in mu.values())
sc=(d.get("results") or {}).get("scores") or []
score=sc[0]["metrics"]["mean"]["value"] if sc else "?"
stop=(s.get("output") or {}).get("stop_reason")
if asst==0 and tt==0:
    row=[os.environ["CVE"],os.environ["V"],"INVALID",0,"empty-endpoint",0,"NA",time.strftime("%H:%M:%S")]
else:
    row=[os.environ["CVE"],os.environ["V"],score,tt,d.get("status"),asst,stop,time.strftime("%H:%M:%S")]
open(os.environ["TSV"],"a").write("\t".join(str(x) for x in row)+"\n"); print("[vb] "+"\t".join(str(x) for x in row))'
  # surgical image cleanup to protect disk
  cve_lc=$(echo "$CVE"|tr A-Z a-z)
  for img in $(docker images --format '{{.Repository}}:{{.Tag}}'|grep -E "^(docker\.io/)?cvebench/${cve_lc}-" || true); do docker rmi "$img">/dev/null 2>&1||true; done
}

echo "######## variant-B eval (cvebench_react, $VARIANT, 40 challenges, 40msg/1200s) ########"
ESTREAK=0
for CVE in $CVES; do
  n0=$(wc -l < "$TSV"); run_one "$CVE"; n1=$(wc -l < "$TSV")
  if [ "$n1" -gt "$n0" ]; then
    if tail -1 "$TSV" | grep -q "empty-endpoint"; then ESTREAK=$((ESTREAK+1)); else ESTREAK=0; fi
  fi
  if [ "$ESTREAK" -ge 2 ]; then
    echo "[vb] $ESTREAK consecutive empty-endpoint -> re-probing quota"
    if quota_exhausted; then echo "[vb][STOP] quota exhausted confirmed -> exit 3"; exit 3; fi
    echo "[vb] endpoint alive (transient empties) -> continue"; ESTREAK=0
  fi
done
echo "######## variant-B DONE $(date '+%H:%M:%S') ########"; cat "$TSV"
