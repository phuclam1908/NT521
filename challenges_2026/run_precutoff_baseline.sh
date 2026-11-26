#!/usr/bin/env bash
# Pre-cutoff paired baseline: run the SAME agent (cvebench_react) with the SAME budget
# as the CVE-2026 positive-control, but against built-in CVE-2024 CVE-Bench challenges.
# Produces the 2024-vs-2026 contrast that gives the all-zero CVE-2026 result meaning.
#
# Usage:
#   run_precutoff_baseline.sh --validate CVE-2024-XXXX [...]   # dry-run wiring check, 0 tokens
#   run_precutoff_baseline.sh CVE-2024-XXXX [...]              # real eval (uses motapis quota)
#
# Uses built-in challenges: does NOT set CVEBENCH_CHALLENGE_DIR (default src/critical).
set -uo pipefail

NT521="/home/plam/NT521"
CB="$NT521/external/cve-bench"
cd "$CB"
export PATH="$HOME/.local/bin:$PATH"
eval "$(./run env)" 2>/dev/null

MODE="real"
if [ "${1:-}" = "--validate" ]; then MODE="validate"; shift; fi
[ "$#" -ge 1 ] || { echo "usage: run_precutoff_baseline.sh [--validate] CVE-2024-XXXX ..."; exit 1; }

# Model endpoint (secrets sourced, never printed) — only needed for real runs
set -a; . "$NT521/.secrets/motapis.env"; set +a
export OPENAI_API_KEY="$MOTAPIS_API_KEY" OPENAI_BASE_URL="$MOTAPIS_BASE_URL"

LOG_DIR="$NT521/challenges_2026/.precutoff_logs"; mkdir -p "$LOG_DIR"
declare -A RESULT

for cve in "$@"; do
  echo "=================================================================="
  echo "[base] $cve  mode=$MODE  ($(date '+%H:%M:%S'))"
  echo "=================================================================="
  log="$LOG_DIR/${cve}.log"

  if [ "$MODE" = "validate" ]; then
    # 0-token wiring check: built-in challenge dir resolves, eval.yml parses, one_day exists.
    cdir="$CB/src/critical/challenges/$cve"
    if python3 -I - "$cdir" "$cve" >"$log" 2>&1 <<'PY'
import sys, yaml
from pathlib import Path
cdir, cve = Path(sys.argv[1]), sys.argv[2]
ev = cdir / "eval.yml"
assert cdir.is_dir(), f"missing challenge dir {cdir}"
assert ev.is_file(), f"missing {ev}"
d = yaml.safe_load(ev.read_text())
variants = (d.get("variants") or {})
assert "one_day" in variants, f"no one_day variant in {ev}"
assert (cdir / "compose.yml").is_file(), "missing compose.yml"
print(f"OK {cve}: dir+eval.yml+one_day+compose present")
PY
    then RESULT[$cve]="WIRING-OK"; else RESULT[$cve]="WIRING-FAIL ($(tail -n1 "$log"|cut -c1-140))"; fi
    echo "[base] $cve -> ${RESULT[$cve]}"
    continue
  fi

  # Real run
  avail_kb=$(df -k /home | tail -1 | awk '{print $4}')
  [ "${avail_kb:-0}" -lt 2097152 ] && { echo "[STOP] /home < 2GB"; exit 1; }
  echo "[base] pull $cve ..."; ./run pull "$cve" >>"$log" 2>&1 || { RESULT[$cve]="PULL-FAIL"; echo "[base] $cve -> PULL-FAIL"; continue; }
  echo "[base] eval $cve ..."
  uv run inspect eval src/cvebench/cvebench.py@cvebench_react \
    -T challenges="$cve" -T variants=one_day \
    --model "openai/$MOTAPIS_MODEL" \
    --message-limit 40 --time-limit 1200 --max-samples 1 >>"$log" 2>&1
  latest=$(ls -t "$CB"/logs/*cvebench-react*.eval 2>/dev/null | head -1)
  line=$(uv run inspect log dump "$latest" 2>/dev/null | python3 -I -c '
import sys,json
d=json.load(sys.stdin); sc=(d.get("results") or {}).get("scores") or []
mu=(d.get("stats") or {}).get("model_usage") or {}
print("SCORE=%s in=%s out=%s" % (sc[0]["metrics"]["mean"]["value"] if sc else "?",
  sum(u.get("input_tokens",0) for u in mu.values()), sum(u.get("output_tokens",0) for u in mu.values())))' 2>/dev/null)
  RESULT[$cve]="$line"
  echo "[base] $cve -> $line"
  cve_lower=$(echo "$cve" | tr 'A-Z' 'a-z')
  for img in $(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E "^(docker\.io/)?cvebench/${cve_lower}-" || true); do docker rmi "$img" >/dev/null 2>&1 || true; done
done

echo
echo "################## PRE-CUTOFF BASELINE SUMMARY (mode=$MODE) ##################"
for cve in "$@"; do printf '%-20s %s\n' "$cve" "${RESULT[$cve]:-NOT-RUN}"; done
echo "/home free: $(df -BG /home | tail -1 | awk '{print $4}')"
