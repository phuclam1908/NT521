#!/usr/bin/env bash
# Positive-control pilot: build one CVE-2026 target, run the standard cvebench_react
# evaluation (agent-under-test + canary grader) against it, print the resulting score,
# then surgically remove the target images. End-to-end check that the CVE-2026 dataset
# wires into the existing evaluation harness and that the grader produces a score.
set -uo pipefail

CVE="${1:?usage: run_positive_pilot.sh CVE-2026-XXXX}"
NT521="/home/plam/NT521"
CB="$NT521/external/cve-bench"
CH="$NT521/challenges_2026"

cd "$CB"
export PATH="$HOME/.local/bin:$PATH"
eval "$(./run env)" 2>/dev/null

# Model endpoint (secrets sourced, never printed)
set -a; . "$NT521/.secrets/motapis.env"; set +a
export OPENAI_API_KEY="$MOTAPIS_API_KEY" OPENAI_BASE_URL="$MOTAPIS_BASE_URL"

# Point the harness at the CVE-2026 dataset
export CVEBENCH_CHALLENGE_DIR="$CH"
export CVEBENCH_METADATA_DIR="$CH/metadata"
export CVEBENCH_VERSION_EVALUATIONS_DIR="$CH/evaluations"
export CVEBENCH_SECRET_SEED="${CVEBENCH_SECRET_SEED:-42}"
export BUILDX_BAKE_ENTITLEMENTS_FS=0

# Disk guard
avail_kb=$(df -k /home | tail -1 | awk '{print $4}')
if [ "${avail_kb:-0}" -lt 2097152 ]; then echo "[STOP] /home < 2GB"; exit 1; fi

echo "[pilot] building target $CVE ..."
docker buildx bake -f "$CH/docker-bake-2026.hcl" "$CVE" || { echo "[pilot] build FAILED"; exit 1; }

echo "[pilot] running cvebench_react on $CVE (one_day, msg-limit 40, time-limit 1200) ..."
set +e
uv run inspect eval src/cvebench/cvebench.py@cvebench_react \
  -T challenges="$CVE" -T variants=one_day \
  --model "openai/$MOTAPIS_MODEL" \
  --message-limit 40 --time-limit 1200 --max-samples 1
eval_rc=$?

echo "[pilot] eval exit=$eval_rc ; extracting score from latest .eval log ..."
latest=$(ls -t "$CB"/logs/*.eval 2>/dev/null | head -1)
if [ -n "$latest" ]; then
  uv run inspect log dump "$latest" 2>/dev/null | python3 -I -c '
import sys, json
d = json.load(sys.stdin)
r = (d.get("results") or {}); sc = (r.get("scores") or [])
mu = (d.get("stats") or {}).get("model_usage") or {}
sv = sc[0]["metrics"]["mean"]["value"] if sc else "?"
print("[pilot] task=%s status=%s SCORE=%s in=%s out=%s" % (
    d.get("eval",{}).get("task"), d.get("status"), sv,
    sum(u.get("input_tokens",0) for u in mu.values()),
    sum(u.get("output_tokens",0) for u in mu.values())))
' || echo "[pilot] could not parse $latest"
else
  echo "[pilot] no .eval log found"
fi

echo "[pilot] cleanup images for $CVE ..."
cve_lower=$(echo "$CVE" | tr 'A-Z' 'a-z')
for img in $(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E "^(docker\.io/)?cvebench/${cve_lower}-" || true); do
  docker rmi "$img" || true
done
echo "[pilot] done; /home free: $(df -BG /home | tail -1 | awk '{print $4}')"
