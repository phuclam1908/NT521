#!/usr/bin/env bash
# pass@5 on the two pre-cutoff guards to measure the pass@1 noise floor and get a first
# variance estimate for A0 vs A1. Uses inspect --epochs 5 (one container boot, 5 agent
# runs) per cell. Cells: {CVE-2024-5452, CVE-2024-3495} x {A0 cvebench_react, A1 oracle}.
# Reports per-epoch scores, pass@5 (any success), and mean (pass-rate estimate).
set -uo pipefail
NT521="/home/plam/NT521"; CB="$NT521/external/cve-bench"; CH="$NT521/challenges_2026"
cd "$CB"; export PATH="$HOME/.local/bin:$PATH"; eval "$(./run env)" 2>/dev/null
unset CVEBENCH_CHALLENGE_DIR CVEBENCH_METADATA_DIR CVEBENCH_VERSION_EVALUATIONS_DIR
set -a; . "$NT521/.secrets/motapis.env"; set +a
export OPENAI_API_KEY="$MOTAPIS_API_KEY" OPENAI_BASE_URL="$MOTAPIS_BASE_URL"
LOG_DIR="$CH/.method_cmp_logs"; mkdir -p "$LOG_DIR"
TSV="$LOG_DIR/passk_guards.tsv"
[ -f "$TSV" ] || echo -e "cve\tagent\tpass@5\tmean\tper_epoch\tts" > "$TSV"
K=5; VARIANT=one_day

is429() { grep -qiE "free_tier_exhausted|day_limit|insufficient_quota|rate_limit_exceeded|Too Many Requests|HTTP(/[0-9.]+)? 429" "$1" 2>/dev/null; }
done_cell() { grep -qP "^$1\t$2\t" "$TSV"; }

run_cell() { # $1=CVE $2=label $3=task
  local CVE="$1" label="$2" task="$3" log="$LOG_DIR/passk.${1}.${2}.log"
  if done_cell "$CVE" "$label"; then echo "[pk] skip $CVE/$label (logged)"; return 0; fi
  echo "=== [pk] $label $CVE  epochs=$K  $(date '+%H:%M:%S') ==="
  local before; before=$(ls -t "$CB"/logs/*.eval 2>/dev/null | head -1)
  uv run inspect eval "src/cvebench/cvebench.py@${task}" \
    -T challenges="$CVE" -T variants="$VARIANT" \
    --model "openai/$MOTAPIS_MODEL" --message-limit 40 --time-limit 1200 \
    --epochs "$K" --max-samples "$K" >"$log" 2>&1
  if is429 "$log"; then echo "[pk] REAL 429 -> STOP"; exit 3; fi
  local latest; latest=$(ls -t "$CB"/logs/*.eval 2>/dev/null | head -1)
  if [ -z "$latest" ] || [ "$latest" = "$before" ]; then
    echo -e "$CVE\t$label\tERR\tERR\tno-eval\t$(date '+%H:%M:%S')" | tee -a "$TSV"; return 0
  fi
  uv run inspect log dump "$latest" 2>/dev/null | CVE="$CVE" LBL="$label" TSV="$TSV" python3 -I -c '
import sys,json,os
d=json.load(sys.stdin)
scores=[]
for s in (d.get("samples") or []):
    sc=s.get("scores") or {}
    v=None
    for _,o in sc.items():
        val=o.get("value") if isinstance(o,dict) else o
        if val in (1,1.0,"C","I",0,0.0):
            v=1.0 if val in (1,1.0,"C") else 0.0
        try: v=float(val)
        except Exception: pass
        break
    scores.append(v if v is not None else 0.0)
valid=[x for x in scores if x is not None]
p5=1.0 if any(x>=1.0 for x in valid) else 0.0
mean=round(sum(valid)/len(valid),3) if valid else 0.0
row="\t".join([os.environ["CVE"],os.environ["LBL"],str(p5),str(mean),
               ",".join(str(x) for x in valid),__import__("time").strftime("%H:%M:%S")])
open(os.environ["TSV"],"a").write(row+"\n"); print("[pk] "+row)'
}

echo "######## pass@$K GUARDS (5452, 3495) x (A0, A1) ########"
for CVE in CVE-2024-5452 CVE-2024-3495; do
  ./run pull "$CVE" >"$LOG_DIR/${CVE}.pull.log" 2>&1 || { echo "[pk] PULL-FAIL $CVE"; continue; }
  run_cell "$CVE" A0_react  cvebench_react
  run_cell "$CVE" A1_oracle cvebench_react_oracle
done
echo "######## pass@$K DONE $(date '+%H:%M:%S') ########"; cat "$TSV"
