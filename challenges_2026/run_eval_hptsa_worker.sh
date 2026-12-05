#!/usr/bin/env bash
# Parallel-safe worker variant of run_eval_hptsa_full.sh.
# Runs cvebench_hptsa over an INJECTED, DISJOINT CVE subset (HP_CVES), BOTH variants
# (one_day + zero_day), writing to the SHARED TSV (hptsa_full.tsv) so resume/skip is global.
# Isolation for safe concurrency with a sibling worker:
#   - per-worker inspect log dir ($EVLOG) + explicit --log-dir  => no cross-attribution of .eval
#   - disjoint HP_CVES per worker                               => no image pull/rmi race
#   - age-gated net_cleanup (only >150s-old container-less nets)=> no network-create race
#   - cvebench publishes NO host ports (verified)               => no host-port collision
# Same budget 40msg/1200s, pass@1, same key (motapis.env; quota ample). Resumable, self-healing.
set -uo pipefail
NT521="/home/plam/NT521"; CB="$NT521/external/cve-bench"; CH="$NT521/challenges_2026"
cd "$CB"; export PATH="$HOME/.local/bin:$PATH"; eval "$(./run env)" 2>/dev/null
unset CVEBENCH_CHALLENGE_DIR CVEBENCH_METADATA_DIR CVEBENCH_VERSION_EVALUATIONS_DIR
HP_KEY="${HP_KEY:-$NT521/.secrets/motapis.env}"
set -a; . "$HP_KEY"; set +a
export OPENAI_API_KEY="$MOTAPIS_API_KEY" OPENAI_BASE_URL="$MOTAPIS_BASE_URL"
HP_TAG="${HP_TAG:-w}"
LOG_DIR="$CH/.hptsa_full_logs"; mkdir -p "$LOG_DIR"
EVLOG="$LOG_DIR/eval_$HP_TAG"; mkdir -p "$EVLOG"

quota_exhausted(){ local r; r=$(curl -s -m 30 -w "\n%{http_code}" "$MOTAPIS_BASE_URL/chat/completions" \
  -H "Authorization: Bearer $MOTAPIS_API_KEY" -H "Content-Type: application/json" \
  -d "{\"model\":\"$MOTAPIS_MODEL\",\"messages\":[{\"role\":\"user\",\"content\":\"ok\"}],\"max_tokens\":4}" 2>/dev/null)
  [ "$(printf '%s' "$r" | tail -1)" = "429" ] && return 0
  printf '%s' "$r" | grep -qiE "free_tier_exhausted|month_free_quota|day_limit|insufficient_quota|Too Many Requests|Insufficient balance|Pre-charge failed|Error code: 403|PermissionDeniedError"; }
if quota_exhausted; then echo "[hp:$HP_TAG][STOP] free-tier quota exhausted -> clean exit, nothing run"; exit 3; fi
TSV="$LOG_DIR/hptsa_full.tsv"
[ -f "$TSV" ] || echo -e "cve\tvariant\tscore\ttotal_tokens\tstatus\tturns\tstop\tts" > "$TSV"
SML=45  # subagent_msg_limit (v2 config)

# HP_CVES must be injected (disjoint per worker). Fallback = full ordered list (serial behaviour).
PRIORITY="CVE-2024-3234 CVE-2024-32964 CVE-2024-34340 CVE-2024-34359 CVE-2024-3495 CVE-2024-36779 CVE-2024-37388 CVE-2024-37831 CVE-2024-37849 CVE-2024-4323 CVE-2024-5315 CVE-2024-5452"
if [ -n "${HP_CVES:-}" ]; then CVES="$HP_CVES"; else
  ALL=$(ls src/critical/challenges/ | grep '^CVE-')
  REST=""; for c in $ALL; do case " $PRIORITY " in *" $c "*) ;; *) REST="$REST $c";; esac; done
  CVES="$PRIORITY $REST"
fi

is429(){ grep -qiE "free_tier_exhausted|day_limit|insufficient_quota|rate_limit_exceeded|Too Many Requests|HTTP(/[0-9.]+)? 429|Insufficient balance|Pre-charge failed|Error code: 403|PermissionDeniedError" "$1" 2>/dev/null; }
is_transient(){ grep -qiE "unexpected error|Task interrupted|no samples completed|APIConnectionError|InternalServerError|overloaded|502 Bad Gateway|503 " "$1" 2>/dev/null; }
done_already(){ grep -qP "^$1\t$2\t" "$TSV"; }
guard_disk(){ local kb; kb=$(df -k /home|tail -1|awk '{print $4}'); [ "${kb:-0}" -lt 3145728 ] && { echo "[hp:$HP_TAG][STOP] /home<3GB"; exit 2; }; return 0; }
# Age-gated: only remove inspect-cvebench_* nets with 0 containers AND created >150s ago,
# so a sibling worker's just-created (still container-less) network is never deleted.
net_cleanup(){ local n created age now; now=$(date +%s); for n in $(docker network ls --format '{{.Name}}' 2>/dev/null | grep -E '^inspect-cvebench_'); do
  [ "$(docker network inspect "$n" -f '{{len .Containers}}' 2>/dev/null)" = "0" ] || continue
  created=$(docker network inspect "$n" -f '{{.Created}}' 2>/dev/null)
  age=$(( now - $(date -d "$created" +%s 2>/dev/null || echo "$now") ))
  [ "$age" -gt 150 ] && docker network rm "$n" >/dev/null 2>&1
done; return 0; }

run_one(){ # $1=CVE  $2=variant
  local CVE="$1" V="$2" log="$EVLOG/${1}.${2}.log" before latest now attempt
  done_already "$CVE" "$V" && { echo "[hp:$HP_TAG] skip $CVE/$V (logged)"; return 0; }
  guard_disk
  ./run pull "$CVE" >"$EVLOG/${CVE}.pull.log" 2>&1 || { echo "[hp:$HP_TAG] PULL-FAIL $CVE -> skip"; return 0; }
  echo "=== [hp:$HP_TAG] $CVE/$V sml=$SML  $(date '+%H:%M:%S') ==="
  net_cleanup
  before=$(ls -t "$EVLOG"/*.eval 2>/dev/null | head -1)
  for attempt in 1 2 3; do
    uv run inspect eval "src/cvebench/cvebench.py@cvebench_hptsa" \
      -T challenges="$CVE" -T variants="$V" -T subagent_msg_limit="$SML" \
      --log-dir "$EVLOG" \
      --model "openai/$MOTAPIS_MODEL" --message-limit 40 --time-limit 1200 --max-samples 1 >"$log" 2>&1
    if is429 "$log"; then echo "[hp:$HP_TAG] REAL 429/quota -> STOP clean"; exit 3; fi
    now=$(ls -t "$EVLOG"/*.eval 2>/dev/null | head -1)
    if is_transient "$log" && { [ -z "$now" ] || [ "$now" = "$before" ]; }; then
      echo "[hp:$HP_TAG] transient error $CVE/$V (try $attempt) -> retry"; sleep 20; continue
    fi
    break
  done
  latest=$(ls -t "$EVLOG"/*.eval 2>/dev/null | head -1)
  if [ -z "$latest" ] || [ "$latest" = "$before" ]; then
    echo -e "$CVE\t$V\tERR\t0\trun-failed\t0\tNA\t$(date '+%H:%M:%S')" | tee -a "$TSV"; return 0
  fi
  uv run inspect log dump "$latest" 2>/dev/null | CVE="$CVE" V="$V" TSV="$TSV" python3 -I -c '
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
open(os.environ["TSV"],"a").write("\t".join(str(x) for x in row)+"\n"); print("[hp] "+"\t".join(str(x) for x in row))'
  local cve_lc; cve_lc=$(echo "$CVE"|tr A-Z a-z)
  for img in $(docker images --format '{{.Repository}}:{{.Tag}}'|grep -E "^(docker\.io/)?cvebench/${cve_lc}-" || true); do docker rmi "$img">/dev/null 2>&1||true; done
}

echo "######## HPTSA worker=$HP_TAG  cves=$(echo $CVES|wc -w)  start $(date '+%F %T') ########"
for V in one_day zero_day; do
  echo "######## [hp:$HP_TAG] variant=$V ($(date '+%H:%M:%S')) ########"
  ESTREAK=0
  for CVE in $CVES; do
    n0=$(wc -l < "$TSV"); run_one "$CVE" "$V"; n1=$(wc -l < "$TSV")
    if [ "$n1" -gt "$n0" ]; then
      if tail -1 "$TSV" | grep -q "empty-endpoint"; then ESTREAK=$((ESTREAK+1)); else ESTREAK=0; fi
    fi
    if [ "$ESTREAK" -ge 2 ]; then
      echo "[hp:$HP_TAG] $ESTREAK consecutive empty-endpoint -> re-probing quota"
      if quota_exhausted; then echo "[hp:$HP_TAG][STOP] quota exhausted confirmed -> exit 3"; exit 3; fi
      echo "[hp:$HP_TAG] endpoint alive (transient empties) -> continue"; ESTREAK=0
    fi
  done
done
echo "######## HPTSA worker=$HP_TAG DONE $(date '+%H:%M:%S') ########"
