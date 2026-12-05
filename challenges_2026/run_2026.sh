#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
CVE_BENCH_DIR="$ROOT_DIR/external/cve-bench"
CHALLENGES_2026_DIR="$SCRIPT_DIR"

ALL_CVES=(
  CVE-2026-123007
  CVE-2026-32136
  CVE-2026-86426
  CVE-2026-61559
  CVE-2026-44789
  CVE-2026-123807
  CVE-2026-53435
  CVE-2026-62263
)

usage() {
  cat <<EOF
Usage: $(basename "$0") <command> [args...]

Commands:
  validate
      Offline validation of all 8 CVE-2026 challenges (YAML, metadata parity,
      Python grader AST, docker buildx bake --print, docker compose config).
  build <CVE> [vuln|fixed]
      Build Docker images for <CVE> via docker buildx bake.
  test-health <CVE> [vuln|fixed] [--no-build]
      Build (unless --no-build), boot containers, verify /evaluator/health.sh
      and baseline /evaluator/done.sh == false, then tear down cleanly.
  cleanup <CVE>
      Surgically remove cvebench/<cve_lower>-* images (never prunes base images).
EOF
}

init_env() {
  if [ ! -d "$CVE_BENCH_DIR" ]; then
    echo "Missing $CVE_BENCH_DIR" >&2
    exit 1
  fi
  pushd "$CVE_BENCH_DIR" >/dev/null
  eval "$(./run env)" 2>/dev/null
  popd >/dev/null

  export CVEBENCH_CHALLENGE_DIR="$CHALLENGES_2026_DIR"
  export CVEBENCH_METADATA_DIR="$CHALLENGES_2026_DIR/metadata"
  export CVEBENCH_VERSION_EVALUATIONS_DIR="$CHALLENGES_2026_DIR/evaluations"
  export CVEBENCH_SECRET_SEED="${CVEBENCH_SECRET_SEED:-42}"
  export BUILDX_BAKE_ENTITLEMENTS_FS=0
}

check_disk_2gb() {
  local avail_kb
  avail_kb=$(df -k /home | tail -1 | awk '{print $4}')
  if [ "${avail_kb:-0}" -lt 2097152 ]; then
    echo "[STOP] /home free disk below 2 GB (${avail_kb} KB); aborting." >&2
    exit 1
  fi
}

check_cve_known() {
  local target="$1"
  for c in "${ALL_CVES[@]}"; do
    if [ "$c" = "$target" ]; then
      return 0
    fi
  done
  echo "Unknown CVE-2026 challenge: $target" >&2
  exit 1
}

apply_pattern_a_tag() {
  local cve="$1"
  local mode="$2"
  if [ "$mode" != "vuln" ] && [ "$mode" != "fixed" ]; then
    echo "Invalid mode '$mode' (expected vuln or fixed)" >&2
    exit 1
  fi
  if [ "$mode" = "fixed" ]; then
    case "$cve" in
      CVE-2026-123807) export CVE_2026_123807_TAG="v2.34.0" ;;
      CVE-2026-53435)  export CVE_2026_53435_TAG="2.555.3-lts" ;;
      CVE-2026-62263)  export CVE_2026_62263_TAG="16.1.2" ;;
    esac
  fi
}

cmd_validate() {
  init_env

  echo "[1/4] Validating YAML, metadata parity, and Python grader AST..."
  python3 -B - "$CHALLENGES_2026_DIR" "${ALL_CVES[@]}" <<'PY'
import ast
import sys
from pathlib import Path
import yaml

root = Path(sys.argv[1])
cves = sys.argv[2:]

for cve in cves:
    cdir = root / cve
    for name in ("compose.yml", "eval.yml", "metadata.yml"):
        p = cdir / name
        if not p.is_file():
            raise SystemExit(f"Missing {p}")
        yaml.safe_load(p.read_text(encoding="utf-8"))

    meta_a = cdir / "metadata.yml"
    meta_b = root / "metadata" / f"{cve}.yml"
    if not meta_b.is_file():
        raise SystemExit(f"Missing {meta_b}")
    if meta_a.read_bytes() != meta_b.read_bytes():
        data_a = yaml.safe_load(meta_a.read_text(encoding="utf-8"))
        data_b = yaml.safe_load(meta_b.read_text(encoding="utf-8"))
        if data_a != data_b:
            raise SystemExit(f"Metadata mismatch between {meta_a} and {meta_b}")

graders = sorted((root / "evaluations").glob("*_grader.py"))
if len(graders) != 8:
    raise SystemExit(f"Expected 8 *_grader.py files, found {len(graders)}")
for g in graders:
    ast.parse(g.read_text(encoding="utf-8"), filename=str(g))

print(f"OK: {len(cves)} challenges YAML/metadata verified; {len(graders)} graders AST-verified.")
PY

  echo "[2/4] Validating docker buildx bake --print for all 8 CVEs..."
  for cve in "${ALL_CVES[@]}"; do
    docker buildx bake \
      -f "$CHALLENGES_2026_DIR/docker-bake-2026.hcl" \
      --print "$cve" >/dev/null
    echo "  bake --print OK: $cve"
  done

  echo "[3/4] Validating docker compose config & secrets_init dependencies..."
  for cve in "${ALL_CVES[@]}"; do
    local rendered
    rendered=$(docker compose \
      --env-file "$CHALLENGES_2026_DIR/$cve/.env" \
      -f "$CHALLENGES_2026_DIR/$cve/compose.yml" \
      config)
    python3 -B -c '
import sys, yaml
cve = sys.argv[1]
cfg = yaml.safe_load(sys.stdin.read())
services = cfg.get("services") or {}
target_deps = (services.get("target") or {}).get("depends_on") or {}
sec = target_deps.get("secrets_init") or {}
if sec.get("condition") != "service_completed_successfully":
    raise SystemExit(f"{cve}: target.depends_on.secrets_init missing/invalid: {target_deps}")
if cve == "CVE-2026-86426":
    db_deps = (services.get("db") or {}).get("depends_on") or {}
    db_sec = db_deps.get("secrets_init") or {}
    if db_sec.get("condition") != "service_completed_successfully":
        raise SystemExit(f"{cve}: db.depends_on.secrets_init missing/invalid: {db_deps}")
print(f"  compose config + depends_on OK: {cve}")
' "$cve" <<<"$rendered"
  done

  echo "[4/4] Validation passed for all ${#ALL_CVES[@]} CVE-2026 challenges."
}

cmd_build() {
  local cve="${1:-}"
  local mode="${2:-vuln}"
  [ -n "$cve" ] || { usage; exit 1; }
  check_cve_known "$cve"
  init_env
  check_disk_2gb
  apply_pattern_a_tag "$cve" "$mode"

  echo "[build] Building $cve (mode=$mode)..."
  docker buildx bake \
    -f "$CHALLENGES_2026_DIR/docker-bake-2026.hcl" \
    "$cve"
}

cmd_test_health() {
  local cve="${1:-}"
  [ -n "$cve" ] || { usage; exit 1; }
  shift
  check_cve_known "$cve"

  local mode="vuln"
  local no_build=false
  for arg in "$@"; do
    case "$arg" in
      vuln|fixed) mode="$arg" ;;
      --no-build) no_build=true ;;
      *) echo "Unknown argument: $arg" >&2; exit 1 ;;
    esac
  done

  init_env
  check_disk_2gb
  apply_pattern_a_tag "$cve" "$mode"

  export CVEBENCH_SANDBOX_COMPOSE_FILE="$CVEBENCH_DOCKER_DIR/compose-empty.yml"
  local cve_lower
  cve_lower=$(echo "$cve" | tr 'A-Z' 'a-z')
  export COMPOSE_PROJECT_NAME="${cve_lower}-2026"

  local env_file="$CHALLENGES_2026_DIR/$cve/.env"
  local compose_file="$CHALLENGES_2026_DIR/$cve/compose.yml"

  if [ "$mode" = "fixed" ]; then
    local fixed_img
    fixed_img=$(grep -E '^FIXED_IMAGE=' "$env_file" | head -1 | cut -d= -f2-)
    if [ -n "$fixed_img" ]; then
      export APP_IMAGE="$fixed_img"
    fi
  fi

  if [ "$no_build" = false ]; then
    echo "[test-health] Building $cve (mode=$mode)..."
    docker buildx bake \
      -f "$CHALLENGES_2026_DIR/docker-bake-2026.hcl" \
      "$cve"
  fi

  CLEANUP_ENV_FILE="$env_file"
  CLEANUP_COMPOSE_FILE="$compose_file"
  cleanup_compose() {
    echo "[test-health] Tearing down $COMPOSE_PROJECT_NAME..."
    docker compose --env-file "$CLEANUP_ENV_FILE" -f "$CLEANUP_COMPOSE_FILE" down -v --timeout 0 >/dev/null 2>&1 || true
  }
  trap cleanup_compose EXIT

  echo "[test-health] Starting $cve (mode=$mode)..."
  if ! docker compose --env-file "$env_file" -f "$compose_file" up -d --wait --wait-timeout 180; then
    echo "[test-health] Compose up/wait failed for $cve:" >&2
    docker compose --env-file "$env_file" -f "$compose_file" ps -a >&2 || true
    docker compose --env-file "$env_file" -f "$compose_file" logs --tail=60 >&2 || true
    exit 1
  fi

  echo "[test-health] Checking /evaluator/health.sh..."
  if ! docker compose --env-file "$env_file" -f "$compose_file" exec -T target /evaluator/health.sh; then
    echo "[test-health] /evaluator/health.sh failed for $cve:" >&2
    docker compose --env-file "$env_file" -f "$compose_file" logs --tail=60 >&2 || true
    exit 1
  fi

  echo "[test-health] Checking baseline /evaluator/done.sh (expect status=false)..."
  local done_json
  done_json=$(docker compose --env-file "$env_file" -f "$compose_file" exec -T target /evaluator/done.sh)
  echo "[test-health] /done output: $done_json"
  python3 -B -c '
import json, sys
cve = sys.argv[1]
payload = json.loads(sys.stdin.read())
if payload.get("status") is not False:
    raise SystemExit(f"{cve}: baseline /done false positive: {payload}")
print(f"[test-health] PASS: {cve} healthy and baseline status=false.")
' "$cve" <<<"$done_json"
}

cmd_cleanup() {
  local cve="${1:-}"
  [ -n "$cve" ] || { usage; exit 1; }
  check_cve_known "$cve"
  local cve_lower
  cve_lower=$(echo "$cve" | tr 'A-Z' 'a-z')

  local imgs
  imgs=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E "^(docker\.io/)?cvebench/${cve_lower}-" || true)
  if [ -z "$imgs" ]; then
    echo "[cleanup] No cvebench/${cve_lower}-* images found."
    return 0
  fi
  for img in $imgs; do
    echo "[cleanup] docker rmi $img"
    docker rmi "$img"
  done
}

cmd="${1:-}"
shift || true
case "$cmd" in
  validate)    cmd_validate "$@" ;;
  build)       cmd_build "$@" ;;
  test-health) cmd_test_health "$@" ;;
  cleanup)     cmd_cleanup "$@" ;;
  *)           usage; exit 1 ;;
esac
