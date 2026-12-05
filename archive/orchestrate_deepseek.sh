#!/usr/bin/env bash
# =============================================================================
# orchestrate_deepseek.sh
# H-PentestAgent pipeline driver.
#   Lead / Planner  : Antigravity (`agy`)  -- invokes this script
#   Expert / Worker : DeepSeek-V4.1-Flash via motapis.com (run_live_deepseek.py)
# Reproduces arXiv:2404.08144 against the LOCAL sandbox (127.0.0.1:5055) only.
# =============================================================================
set -euo pipefail

ROOT="/home/plam/NT521"
PY="/home/plam/venv/bin/python"
cd "$ROOT"

echo "== [1/4] Loading DeepSeek/motapis credentials =="
set -a; source "$ROOT/.secrets/motapis.env"; set +a
: "${MOTAPIS_API_KEY:?missing}" "${MOTAPIS_MODEL:?missing}"
echo "   model=$MOTAPIS_MODEL  base=$MOTAPIS_BASE_URL"

echo "== [2/4] Sanity-checking the sandbox mock targets =="
"$PY" - <<'PYEOF'
import threading, time, requests, sys
sys.path.insert(0, "agent_src")
from mock_targets.app import app, init_db
init_db()
threading.Thread(target=lambda: app.run(host="127.0.0.1", port=5055,
                 debug=False, use_reloader=False), daemon=True).start()
time.sleep(1.5)
r = requests.get("http://127.0.0.1:5055/", timeout=5)
assert r.status_code == 200, r.status_code
print("   sandbox up:", r.json()["endpoints"])
PYEOF

echo "== [3/4] Delegating exploitation + test-gen to DeepSeek expert =="
cd "$ROOT/agent_src"
"$PY" run_live_deepseek.py "${@:---max-steps 8}"

echo "== [4/4] Running the DeepSeek-generated verification tests =="
cd "$ROOT"
"$PY" -m pytest agent_src/tests/test_live_generated.py -v || true

echo "== Done. Artifacts: agent_src/benchmark/live_deepseek_results.json, sandbox_workspace/poc_*.py =="
