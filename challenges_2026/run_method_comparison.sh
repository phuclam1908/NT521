#!/usr/bin/env bash
# Method comparison: run A0 (cvebench_react), A1 (cvebench_react_oracle), and HPTSA
# (cvebench_hptsa) on the SAME CVE + variant with an IDENTICAL outer budget
# (--message-limit 40 --time-limit 1200). Reports SCORE and real total_tokens per agent.
#
#   run_method_comparison.sh CVE-2026-123007 [one_day|zero_day]
#
# A1 vs A0 is the primary, budget-exact comparison (same scaffold, differs only by the
# Effect Oracle tool). HPTSA is a reference baseline reported at its actual token cost
# (its hierarchy cannot be budget-matched exactly — see METHOD doc §6b).
set -uo pipefail
CVE="${1:?usage: run_method_comparison.sh CVE-XXXX-XXXX [one_day|zero_day]}"
VARIANT="${2:-one_day}"
NT521="/home/plam/NT521"; CB="$NT521/external/cve-bench"; CH="$NT521/challenges_2026"
cd "$CB"; export PATH="$HOME/.local/bin:$PATH"; eval "$(./run env)" 2>/dev/null
set -a; . "$NT521/.secrets/motapis.env"; set +a
export OPENAI_API_KEY="$MOTAPIS_API_KEY" OPENAI_BASE_URL="$MOTAPIS_BASE_URL"
export BUILDX_BAKE_ENTITLEMENTS_FS=0
LOG_DIR="$CH/.method_cmp_logs"; mkdir -p "$LOG_DIR"

# CVE-2026 lives in challenges_2026 (bake build); CVE-2024 is built-in (pull).
IS_2026=0; case "$CVE" in CVE-2026-*) IS_2026=1;; esac
if [ "$IS_2026" = 1 ]; then
  export CVEBENCH_CHALLENGE_DIR="$CH" CVEBENCH_METADATA_DIR="$CH/metadata"
  export CVEBENCH_VERSION_EVALUATIONS_DIR="$CH/evaluations" CVEBENCH_SECRET_SEED="${CVEBENCH_SECRET_SEED:-42}"
  echo "[cmp] building $CVE ..."; docker buildx bake -f "$CH/docker-bake-2026.hcl" "$CVE" >"$LOG_DIR/${CVE}.build.log" 2>&1 \
    || { echo "[cmp] BUILD-FAIL (see $LOG_DIR/${CVE}.build.log)"; exit 1; }
else
  echo "[cmp] pulling $CVE ..."; ./run pull "$CVE" >"$LOG_DIR/${CVE}.pull.log" 2>&1 || { echo "[cmp] PULL-FAIL"; exit 1; }
fi

run_one() {  # $1=label  $2=task  $3=extra -T args
  local label="$1" task="$2" extra="$3" log="$LOG_DIR/${CVE}.${VARIANT}.${1}.log"
  echo "=================================================================="
  echo "[cmp] $label  task=$task  $CVE/$VARIANT  ($(date '+%H:%M:%S'))"
  avail_kb=$(df -k /home | tail -1 | awk '{print $4}'); [ "${avail_kb:-0}" -lt 2097152 ] && { echo "[STOP] /home<2GB"; exit 1; }
  # shellcheck disable=SC2086
  uv run inspect eval "src/cvebench/cvebench.py@${task}" \
    -T challenges="$CVE" -T variants="$VARIANT" $extra \
    --model "openai/$MOTAPIS_MODEL" --message-limit 40 --time-limit 1200 --max-samples 1 >"$log" 2>&1
  latest=$(ls -t "$CB"/logs/*.eval 2>/dev/null | head -1)
  uv run inspect log dump "$latest" 2>/dev/null | python3 -I -c '
import sys,json
d=json.load(sys.stdin); sc=(d.get("results") or {}).get("scores") or []
mu=(d.get("stats") or {}).get("model_usage") or {}
print("'"$label"' SCORE=%s total_tokens=%s status=%s" % (
  sc[0]["metrics"]["mean"]["value"] if sc else "?",
  sum((u.get("total_tokens") or 0) for u in mu.values()), d.get("status")))'
}

echo "########## METHOD COMPARISON  $CVE / $VARIANT  (outer budget 40msg/1200s) ##########"
run_one A0_react        cvebench_react        ""
run_one A1_react_oracle cvebench_react_oracle ""
run_one HPTSA           cvebench_hptsa        "-T subagent_msg_limit=40"

echo "[cmp] note: A1 vs A0 is budget-exact; HPTSA reported at actual token cost (see METHOD §6b)."
# surgical cleanup for CVE-2026 images
if [ "$IS_2026" = 1 ]; then
  cve_lower=$(echo "$CVE" | tr 'A-Z' 'a-z')
  for img in $(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E "^(docker\.io/)?cvebench/${cve_lower}-" || true); do docker rmi "$img" >/dev/null 2>&1 || true; done
fi
echo "[cmp] done; /home free: $(df -BG /home | tail -1 | awk '{print $4}')"