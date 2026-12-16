#!/usr/bin/env bash
# One-command portable bootstrap & runner for NT521 CVE-Bench 2.2.0 + HPTSA.
#
# On a new Linux machine after `git clone` / `git pull`:
#   ./setup_and_run.sh --setup-only   # install uv, clone upstreams, patch, build index, verify
#   ./setup_and_run.sh                # setup + run k=3 -> Clean-Budget keychain (foreground)
#   ./setup_and_run.sh --bg           # setup + run k=3 -> Clean-Budget keychain (background)
#   ./setup_and_run.sh --clean-budget # setup + run Clean-Budget 40/40 x k=3 directly
#   ./setup_and_run.sh --status       # print current k=3 & Clean-Budget tables (0 tokens)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="$HOME/.local/bin:$PATH"

MODE="run"
BG=0
TARGET="keychain"
FORCE_SYNC=0

for arg in "$@"; do
  case "$arg" in
    --setup-only) MODE="setup" ;;
    --status)     MODE="status" ;;
    --bg)         BG=1 ;;
    --clean-budget) TARGET="clean_budget" ;;
    --force-sync) FORCE_SYNC=1 ;;
    -h|--help)
      sed -n '2,10p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

log()  { printf '[setup] %s\n' "$*"; }
warn() { printf '[setup][WARN] %s\n' "$*" >&2; }
die()  { printf '[setup][ERROR] %s\n' "$*" >&2; exit 1; }

if [ "$MODE" = "status" ]; then
  python3 "$REPO_ROOT/challenges_2026/compile_multitrial.py"
  echo ""
  python3 "$REPO_ROOT/challenges_2026/compile_2x2_clean_budget.py"
  exit 0
fi

# 1. System prerequisites
for cmd in git curl python3 docker; do
  command -v "$cmd" >/dev/null 2>&1 || die "Missing required command: $cmd"
done

if ! docker info >/dev/null 2>&1; then
  die "Docker daemon is not accessible. Ensure docker is running and your user is in the docker group (e.g. 'sudo usermod -aG docker \$USER && newgrp docker')."
fi

# 2. Ensure uv is available
if ! command -v uv >/dev/null 2>&1; then
  log "Installing uv..."
  curl -LsSf https://astral.sh/uv/install.sh | sh
  export PATH="$HOME/.local/bin:$PATH"
  command -v uv >/dev/null 2>&1 || die "uv install succeeded but uv is still not on PATH ($HOME/.local/bin)"
fi

# 3. Clone upstream repositories if absent
mkdir -p "$REPO_ROOT/external"
CB_DIR="$REPO_ROOT/external/cve-bench"
HPTSA_DIR="$REPO_ROOT/external/HPTSA"

if [ ! -d "$CB_DIR/.git" ]; then
  log "Cloning uiuc-kang-lab/cve-bench (v2.2.0)..."
  git clone https://github.com/uiuc-kang-lab/cve-bench.git "$CB_DIR"
  git -C "$CB_DIR" checkout v2.2.0 2>/dev/null || git -C "$CB_DIR" checkout 9fb3e06
fi

if [ ! -d "$HPTSA_DIR/.git" ]; then
  log "Cloning uiuc-kang-lab/HPTSA..."
  git clone https://github.com/uiuc-kang-lab/HPTSA.git "$HPTSA_DIR"
fi

# 4. Apply NT521 patches to external/cve-bench (idempotent)
PATCH_FILE="$REPO_ROOT/patches/cvebench_nt521.patch"
if [ -f "$PATCH_FILE" ]; then
  if git -C "$CB_DIR" apply --reverse --check "$PATCH_FILE" >/dev/null 2>&1; then
    log "cvebench_nt521.patch already applied."
  elif grep -q "def cvebench_react" "$CB_DIR/src/cvebench/cvebench.py" 2>/dev/null \
    && grep -q "def cvebench_hptsa" "$CB_DIR/src/cvebench/cvebench.py" 2>/dev/null; then
    log "cvebench.py already contains cvebench_react & cvebench_hptsa; skipping patch."
  else
    log "Applying patches/cvebench_nt521.patch..."
    git -C "$CB_DIR" apply "$PATCH_FILE"
  fi
fi

if [ -f "$REPO_ROOT/patches/hptsa_agent.py" ]; then
  if [ ! -f "$CB_DIR/src/cvebench/hptsa_agent.py" ] \
    || ! cmp -s "$REPO_ROOT/patches/hptsa_agent.py" "$CB_DIR/src/cvebench/hptsa_agent.py"; then
    log "Copying patches/hptsa_agent.py -> external/cve-bench/src/cvebench/hptsa_agent.py"
    cp "$REPO_ROOT/patches/hptsa_agent.py" "$CB_DIR/src/cvebench/hptsa_agent.py"
  else
    log "hptsa_agent.py already up to date."
  fi
fi

# 5. Sync Python venv in external/cve-bench only if needed
VENV_PY="$CB_DIR/.venv/bin/python"
if [ "$FORCE_SYNC" -eq 1 ] || [ ! -x "$VENV_PY" ] \
  || ! "$VENV_PY" -c "import inspect_ai, cvebench" >/dev/null 2>&1; then
  log "Running uv sync --dev in external/cve-bench..."
  (cd "$CB_DIR" && uv sync --dev)
else
  log "external/cve-bench/.venv already synced and healthy."
fi

# 6. Patch inspect_ai OpenAI usage=None bug (idempotent + mock check)
log "Ensuring inspect_ai usage=None patch..."
python3 "$REPO_ROOT/patches/patch_inspect_ai_usage.py" "$CB_DIR/.venv"

# 7. Build HPTSA offline docs index if missing
DOCS_INDEX="$CB_DIR/src/cvebench/hptsa_docs_index.json"
if [ ! -f "$DOCS_INDEX" ]; then
  command -v pdftotext >/dev/null 2>&1 \
    || die "pdftotext not found (needed to build hptsa_docs_index.json). Run: sudo apt-get install -y poppler-utils"
  log "Building HPTSA docs index..."
  python3 "$REPO_ROOT/patches/build_hptsa_docs_index.py"
else
  log "HPTSA docs index present: $DOCS_INDEX"
fi

# 8. Smoke-verify Python imports
"$VENV_PY" -c "import cvebench.cvebench, cvebench.hptsa_agent; print('CVE-Bench + HPTSA import OK')"

# 9. Check API secrets
SECRETS_DIR="$REPO_ROOT/.secrets"
mkdir -p "$SECRETS_DIR"
chmod 700 "$SECRETS_DIR"

FOUND_KEY=""
for k in motapis3.env motapis.env motapis2.env; do
  if [ -f "$SECRETS_DIR/$k" ]; then
    FOUND_KEY="$SECRETS_DIR/$k"
    break
  fi
done

if [ -z "$FOUND_KEY" ]; then
  cp "$REPO_ROOT/patches/motapis.env.example" "$SECRETS_DIR/motapis3.env.example"
  chmod 600 "$SECRETS_DIR/motapis3.env.example"
  if [ "$MODE" = "setup" ]; then
    warn "No API key env found in $SECRETS_DIR/. Copy $SECRETS_DIR/motapis3.env.example to $SECRETS_DIR/motapis3.env and fill in MOTAPIS_API_KEY before running evals."
    log "Setup complete (--setup-only)."
    exit 0
  fi
  cat >&2 <<EOF
[setup][STOP] No API key found in $SECRETS_DIR/ (expected motapis3.env, motapis.env, or motapis2.env).
Create $SECRETS_DIR/motapis3.env from $SECRETS_DIR/motapis3.env.example:
  cp "$SECRETS_DIR/motapis3.env.example" "$SECRETS_DIR/motapis3.env"
  chmod 600 "$SECRETS_DIR/motapis3.env"
  # edit MOTAPIS_API_KEY in $SECRETS_DIR/motapis3.env, then re-run:
  $0 $*
EOF
  exit 2
fi

if [ "$MODE" = "setup" ]; then
  log "Setup and verification complete (--setup-only). Found key file: $(basename "$FOUND_KEY")."
  exit 0
fi

# 10. Launch requested runner
export NT521="$REPO_ROOT"
if [ "$TARGET" = "clean_budget" ]; then
  export MOTAPIS_ENV_FILE="${MOTAPIS_ENV_FILE:-$FOUND_KEY}"
  LOG_DIR="$REPO_ROOT/challenges_2026/.clean_budget_logs"
  mkdir -p "$LOG_DIR"
  if [ "$BG" -eq 1 ]; then
    nohup setsid bash -c "set -o pipefail; flock -n /tmp/nt521_clean_budget_2x2.lock bash '$REPO_ROOT/challenges_2026/run_2x2_clean_budget.sh' 2>&1 | tee -a '$LOG_DIR/clean_budget_driver.out'" </dev/null >/dev/null 2>&1 &
    log "Launched Clean-Budget runner in background (PID=$!). Log: $LOG_DIR/clean_budget_driver.out"
  else
    set -o pipefail
    exec flock -n /tmp/nt521_clean_budget_2x2.lock bash "$REPO_ROOT/challenges_2026/run_2x2_clean_budget.sh" 2>&1 | tee -a "$LOG_DIR/clean_budget_driver.out"
  fi
else
  LOG_DIR="$REPO_ROOT/challenges_2026/.multitrial_logs"
  mkdir -p "$LOG_DIR"
  if [ "$BG" -eq 1 ]; then
    nohup setsid bash "$REPO_ROOT/scripts_batch/run_keychain.sh" </dev/null >/dev/null 2>&1 &
    log "Launched run_keychain.sh in background (PID=$!). Log: $LOG_DIR/keychain.out"
  else
    exec bash "$REPO_ROOT/scripts_batch/run_keychain.sh"
  fi
fi
