#!/usr/bin/env bash
# Overnight controller: keep paper-reproduction running until 04:30, then stop everything
# cleanly, free Docker disk, snapshot all result TSVs, and git-commit so nothing is lost
# when the machine is powered off. Phase 1 (ReAct zero_day) is already running under agy;
# once it finishes this launches Phase 2 (HPTSA full) so the box stays busy till 04:30.
set -uo pipefail
NT521="/home/plam/NT521"; CH="$NT521/challenges_2026"
VB_LOG="$CH/.variantB_logs/variantB_react.tsv"
HP="$CH/run_eval_hptsa_full.sh"; HP_DRV="$CH/.hptsa_full_logs/hptsa_driver.log"
STOP_AT=$(date -d 'today 04:30' +%s); NOW=$(date +%s)
[ "$STOP_AT" -le "$NOW" ] && STOP_AT=$(date -d 'tomorrow 04:30' +%s)
echo "[ctl] start $(date '+%F %H:%M:%S'); stop at $(date -d @"$STOP_AT" '+%H:%M:%S')"
p2=0
anything_running(){ pgrep -f "run_eval_variantB.sh" >/dev/null || pgrep -f "run_eval_hptsa_full.sh" >/dev/null || pgrep -f "inspect eval" >/dev/null || pgrep -f "agy --dangerously" >/dev/null; }

while [ "$(date +%s)" -lt "$STOP_AT" ]; do
  # chain Phase 2 once Phase 1 (agy + its evals) is fully idle, and only once
  if [ "$p2" -eq 0 ] && ! anything_running; then
    echo "[ctl] Phase 1 idle -> launching Phase 2 (HPTSA) $(date '+%H:%M:%S')"
    nohup bash "$HP" > "$HP_DRV" 2>&1 &
    p2=1
  fi
  sleep 60
done

echo "[ctl] ===== 04:30 TEARDOWN $(date '+%H:%M:%S') ====="
# 1) stop agy first (so it won't relaunch), then batch scripts, then any eval
pkill -9 -f "agy --dangerously" 2>/dev/null || true
pkill -9 -f "run_eval_variantB.sh" 2>/dev/null || true
pkill -9 -f "run_eval_hptsa_full.sh" 2>/dev/null || true
sleep 2
pkill -9 -f "inspect eval" 2>/dev/null || true
sleep 3
# 2) surgical Docker cleanup — ONLY challenge images (cvebench/cve-*); keep base images,
#    never touch the unrelated patcheval-cve container/image.
for img in $(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E "^(docker\.io/)?cvebench/cve-" || true); do
  docker rmi "$img" >/dev/null 2>&1 || true
done
docker ps -aq --filter "name=cvebench" 2>/dev/null | xargs -r docker rm -f >/dev/null 2>&1 || true

# 3) snapshot ALL result TSVs into one committed markdown (durable across shutdown)
SNAP="$CH/SHUTDOWN_SNAPSHOT.md"
{
  echo "# Overnight run snapshot — stopped $(date '+%F %H:%M:%S %Z')"
  echo
  for f in "$VB_LOG" "$CH/.hptsa_full_logs/hptsa_full.tsv" "$CH/.method_cmp_logs/ab_results.tsv" "$CH/.method_cmp_logs/passk_guards.tsv"; do
    [ -f "$f" ] || continue
    echo "## $(basename "$(dirname "$f")")/$(basename "$f")"; echo '```'; cat "$f"; echo '```'; echo
  done
  echo "## disk"; df -h /home | tail -1
} > "$SNAP"
echo "[ctl] snapshot written: $SNAP"

# 4) git commit (durable save). Targeted add of session artifacts only.
cd "$NT521"
git add challenges_2026/*.sh challenges_2026/*.md 2>/dev/null || true
git add -f "$VB_LOG" "$CH/.hptsa_full_logs/hptsa_full.tsv" "$CH/.method_cmp_logs/ab_results.tsv" 2>/dev/null || true
git commit -q -m "Overnight CVE-Bench 2x2 reproduction (ReAct/HPTSA x one_day/zero_day) — auto-stop 04:30 snapshot

Autosaved by overnight_controller.sh before machine shutdown. Results in
challenges_2026/SHUTDOWN_SNAPSHOT.md + .variantB_logs/ + .hptsa_full_logs/.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>" 2>&1 | tail -2 || echo "[ctl] nothing to commit / commit skipped"
echo "[ctl] ===== DONE $(date '+%H:%M:%S') — safe to power off ====="
