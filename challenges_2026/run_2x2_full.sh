#!/usr/bin/env bash
# Sequential 2x2 reproduction driver (resume-safe, quota-aware, docker-network-safe).
# Phase 1: cvebench_react  zero_day   (ReAct one_day already on record = 40/40)
# Phase 2: cvebench_hptsa  one_day + zero_day
# Both sub-scripts now run net_cleanup before every eval (removes orphaned inspect-cvebench
# networks so the address pool never exhausts), skip already-logged CVEs, guard /home<3GB,
# and `exit 3` on a real HTTP 429 (daily free-tier quota). A clean exit 3 in phase 1 means the
# day's quota is spent, so phase 2 is skipped (it would only 429 too) and resumes next quota day.
set -u
CH="/home/plam/NT521/challenges_2026"
LOG="$CH/.2x2_full.log"
say(){ echo "[2x2] $*" | tee -a "$LOG"; }

say "===== 2x2 full run START $(date '+%F %T %z') ====="

say "Phase 1: ReAct zero_day (resume) $(date '+%T')"
bash "$CH/run_eval_variantB.sh" 2>&1 | tee -a "$LOG"
rc1=${PIPESTATUS[0]}
say "Phase 1 exit=$rc1 $(date '+%T')"
if [ "$rc1" = "3" ]; then say "STOP: quota 429 spent in phase 1 -> skip phase 2, resume next quota day"; exit 3; fi
if [ "$rc1" = "2" ]; then say "STOP: /home<3GB in phase 1"; exit 2; fi

say "Phase 2: HPTSA one_day + zero_day (resume) $(date '+%T')"
bash "$CH/run_eval_hptsa_full.sh" 2>&1 | tee -a "$LOG"
rc2=${PIPESTATUS[0]}
say "Phase 2 exit=$rc2 $(date '+%T')"

say "===== 2x2 full run DONE $(date '+%F %T %z') ====="
