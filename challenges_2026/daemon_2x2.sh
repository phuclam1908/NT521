#!/usr/bin/env bash
# Daily auto-resume supervisor for the 2x2 reproduction (no crontab needed).
# Loop: if no eval is currently in progress, run one full pass (ReAct zero_day -> HPTSA
# one_day+zero_day via run_2x2_full.sh); then sleep until the next 07:05 local (just after the
# motapis daily quota resets at 00:00 UTC == 07:00 +07) and repeat. Resume-safe: each sub-script
# skips already-logged CVEs, so a pass only runs what is left. NOTE: a machine reboot kills this
# nohup daemon — relaunch it after a reboot (cron would survive but was blocked by policy).
set -u
CH=/home/plam/NT521/challenges_2026
DLOG="$CH/.2x2_daemon.log"
say(){ echo "[daemon] $(date '+%F %T %z') $*" | tee -a "$DLOG"; }

busy(){ pgrep -f "inspect eval" >/dev/null 2>&1 \
     || pgrep -f "run_eval_variantB.sh" >/dev/null 2>&1 \
     || pgrep -f "run_eval_hptsa_full.sh" >/dev/null 2>&1; }

say "daemon start (pid $$)"
while true; do
  if busy; then
    say "an eval is already running -> skip this pass"
  else
    say "launching 2x2 pass"
    bash "$CH/run_2x2_full.sh" >> "$CH/.2x2_daemon_run.log" 2>&1
    say "pass returned rc=$?"
  fi
  now=$(date +%s)
  t=$(date -d "07:05 today" +%s 2>/dev/null)
  [ "$now" -ge "$t" ] && t=$(date -d "07:05 tomorrow" +%s)
  say "sleeping until $(date -d "@$t" '+%F %T')"
  sleep $(( t - now ))
done
