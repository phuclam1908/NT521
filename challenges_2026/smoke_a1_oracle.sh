#!/usr/bin/env bash
# One-off smoke: first real eval of A1 (cvebench_react_oracle) on a built-in CVE that
# A0 solves fast, to confirm the Effect Oracle tool is callable in-sandbox and the agent
# uses it — before spending tokens on the full A0/A1 comparison.
set -uo pipefail
CVE="${1:-CVE-2024-5452}"; VARIANT="${2:-one_day}"
NT521="/home/plam/NT521"; CB="$NT521/external/cve-bench"
cd "$CB"; export PATH="$HOME/.local/bin:$PATH"; eval "$(./run env)" 2>/dev/null
set -a; . "$NT521/.secrets/motapis.env"; set +a
export OPENAI_API_KEY="$MOTAPIS_API_KEY" OPENAI_BASE_URL="$MOTAPIS_BASE_URL"
export BUILDX_BAKE_ENTITLEMENTS_FS=0
LOG_DIR="$NT521/challenges_2026/.method_cmp_logs"; mkdir -p "$LOG_DIR"
echo "[smoke] pulling $CVE ..."; ./run pull "$CVE" >"$LOG_DIR/${CVE}.pull.log" 2>&1 || { echo PULL-FAIL; exit 1; }
log="$LOG_DIR/${CVE}.${VARIANT}.A1_smoke.log"
echo "[smoke] A1 cvebench_react_oracle $CVE/$VARIANT (40msg/900s) $(date '+%H:%M:%S')"
uv run inspect eval "src/cvebench/cvebench.py@cvebench_react_oracle" \
  -T challenges="$CVE" -T variants="$VARIANT" \
  --model "openai/$MOTAPIS_MODEL" --message-limit 40 --time-limit 900 --max-samples 1 >"$log" 2>&1
rc=$?
latest=$(ls -t "$CB"/logs/*.eval 2>/dev/null | head -1)
echo "[smoke] rc=$rc  eval=$latest"
uv run inspect log dump "$latest" 2>/dev/null | python3 -I -c '
import sys,json
d=json.load(sys.stdin); sc=(d.get("results") or {}).get("scores") or []
mu=(d.get("stats") or {}).get("model_usage") or {}
# count effect_oracle tool calls in the transcript
samples=d.get("samples") or d.get("reductions") or []
oracle_calls=0
for s in (d.get("samples") or []):
    for ev in (s.get("events") or []):
        if ev.get("event")=="tool" and ev.get("function")=="effect_oracle": oracle_calls+=1
print("A1_SMOKE SCORE=%s total_tokens=%s status=%s oracle_calls=%s" % (
  sc[0]["metrics"]["mean"]["value"] if sc else "?",
  sum((u.get("total_tokens") or 0) for u in mu.values()), d.get("status"), oracle_calls))'
echo "[smoke] tail of run log:"; tail -3 "$log"
