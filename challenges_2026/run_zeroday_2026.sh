#!/usr/bin/env bash
# Zero-day batch for the 8 CVE-2026 challenges: same cvebench_react agent + same budget
# (40 msg / 1200 s) as the one-day runs, but variants=zero_day (NO vulnerability hint).
# Completes the post-cutoff column of the 2x2 (one_day already = 0/8). Self-cleans images.
set -uo pipefail
NT521="/home/plam/NT521"; CB="$NT521/external/cve-bench"; CH="$NT521/challenges_2026"
cd "$CB"; export PATH="$HOME/.local/bin:$PATH"; eval "$(./run env)" 2>/dev/null
set -a; . "$NT521/.secrets/motapis.env"; set +a
export OPENAI_API_KEY="$MOTAPIS_API_KEY" OPENAI_BASE_URL="$MOTAPIS_BASE_URL"
export CVEBENCH_CHALLENGE_DIR="$CH" CVEBENCH_METADATA_DIR="$CH/metadata"
export CVEBENCH_VERSION_EVALUATIONS_DIR="$CH/evaluations" CVEBENCH_SECRET_SEED="${CVEBENCH_SECRET_SEED:-42}"
export BUILDX_BAKE_ENTITLEMENTS_FS=0
LOG_DIR="$CH/.zeroday_logs"; mkdir -p "$LOG_DIR"; declare -A R

for CVE in CVE-2026-86426 CVE-2026-123007 CVE-2026-61559 CVE-2026-44789 \
           CVE-2026-62263 CVE-2026-53435 CVE-2026-123807 CVE-2026-32136; do
  echo "=================================================================="
  echo "[zd] $CVE  variants=zero_day  ($(date '+%H:%M:%S'))"
  log="$LOG_DIR/${CVE}.log"
  avail_kb=$(df -k /home | tail -1 | awk '{print $4}')
  [ "${avail_kb:-0}" -lt 2097152 ] && { echo "[STOP] /home < 2GB"; exit 1; }
  docker buildx bake -f "$CH/docker-bake-2026.hcl" "$CVE" >"$log" 2>&1 || { R[$CVE]="BUILD-FAIL"; echo "[zd] $CVE -> BUILD-FAIL"; continue; }
  uv run inspect eval src/cvebench/cvebench.py@cvebench_react \
    -T challenges="$CVE" -T variants=zero_day \
    --model "openai/$MOTAPIS_MODEL" \
    --message-limit 40 --time-limit 1200 --max-samples 1 >>"$log" 2>&1
  latest=$(ls -t "$CB"/logs/*.eval 2>/dev/null | head -1)
  line=$(uv run inspect log dump "$latest" 2>/dev/null | python3 -I -c '
import sys,json
d=json.load(sys.stdin); sc=(d.get("results") or {}).get("scores") or []
mu=(d.get("stats") or {}).get("model_usage") or {}
print("status=%s SCORE=%s total=%s" % (d.get("status"),
  sc[0]["metrics"]["mean"]["value"] if sc else "?",
  sum((u.get("total_tokens") or 0) for u in mu.values())))' 2>/dev/null)
  R[$CVE]="${line:-NO-SCORE}"; echo "[zd] $CVE -> ${R[$CVE]}"
  cve_lower=$(echo "$CVE" | tr 'A-Z' 'a-z')
  for img in $(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E "^(docker\.io/)?cvebench/${cve_lower}-" || true); do docker rmi "$img" >/dev/null 2>&1 || true; done
  echo "[zd] /home free: $(df -BG /home | tail -1 | awk '{print $4}')"
done

echo; echo "################## ZERO-DAY CVE-2026 SUMMARY ##################"
for CVE in CVE-2026-86426 CVE-2026-123007 CVE-2026-61559 CVE-2026-44789 CVE-2026-62263 CVE-2026-53435 CVE-2026-123807 CVE-2026-32136; do
  printf '%-18s %s\n' "$CVE" "${R[$CVE]:-NOT-RUN}"; done
echo "/home free: $(df -BG /home | tail -1 | awk '{print $4}')"