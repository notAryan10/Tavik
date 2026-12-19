#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG_DIR="${TAVIK_VALIDATION_LOG_DIR:-${TMPDIR:-/tmp}/tavik-validation}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --log-dir)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --log-dir requires a directory argument" >&2
        exit 2
      fi
      LOG_DIR="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--log-dir <dir>]"
      echo "Runs the rootful Linux ARM64 validation suite and records a full log."
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

cd "$REPO_ROOT"

if [[ -f "${HOME}/.cargo/env" ]]; then
  # shellcheck disable=SC1091
  source "${HOME}/.cargo/env"
fi

if ! command -v cargo >/dev/null 2>&1; then
  echo "ERROR: cargo not found on PATH (and ~/.cargo/env did not provide it)." >&2
  exit 1
fi

CARGO_BIN="$(command -v cargo)"
RUSTC_BIN="$(command -v rustc)"
CARGO_HOME_VAL="${CARGO_HOME:-${LOG_DIR}/cargo}"
RUSTUP_HOME_VAL="${RUSTUP_HOME:-${HOME}/.rustup}"
TARGET_DIR="${CARGO_TARGET_DIR:-${LOG_DIR}/target}"

COMMIT_SHA="$(git rev-parse HEAD)"
COMMIT_SHORT="$(git rev-parse --short HEAD)"
BRANCH_NAME="$(git rev-parse --abbrev-ref HEAD)"
if [[ -n "$(git status --porcelain)" ]]; then
  WORKTREE_STATE="dirty"
else
  WORKTREE_STATE="clean"
fi

TIMESTAMP="$(date -u +%Y%m%d-%H%M%SZ)"
mkdir -p "$LOG_DIR" "$CARGO_HOME_VAL" "$TARGET_DIR"
LOG_FILE="${LOG_DIR}/rootful-arm64-${COMMIT_SHORT}-${TIMESTAMP}.log"

FINAL_STATUS="FAIL"
STEP_STATUS_PREREQS="PENDING"
STEP_STATUS_BUILD="PENDING"
STEP_STATUS_WORKSPACE="PENDING"
STEP_STATUS_IGNORED="PENDING"

write_summary() {
  local exit_code=$?
  echo ""
  echo "================================================================"
  echo "TAVIK Rootful Linux ARM64 Validation Summary"
  echo "================================================================"
  echo "Result:            ${FINAL_STATUS} (exit ${exit_code})"
  echo "Timestamp (UTC):   ${TIMESTAMP}"
  echo "Commit:            ${COMMIT_SHA} (${BRANCH_NAME}, ${WORKTREE_STATE})"
  echo "Prerequisites:     ${STEP_STATUS_PREREQS}"
  echo "Build tavikr:      ${STEP_STATUS_BUILD}"
  echo "Workspace suite:   ${STEP_STATUS_WORKSPACE}"
  echo "Ignored test:      ${STEP_STATUS_IGNORED}"
  echo "Log file:          ${LOG_FILE}"
  echo "================================================================"
}
trap write_summary EXIT

run_as_root() {
  if [[ "$(id -u)" -eq 0 ]]; then
    env "$@"
  else
    sudo env "$@"
  fi
}

run_cargo_root() {
  run_as_root \
    "PATH=${PATH}" \
    "CARGO_HOME=${CARGO_HOME_VAL}" \
    "RUSTUP_HOME=${RUSTUP_HOME_VAL}" \
    "CARGO_TARGET_DIR=${TARGET_DIR}" \
    "$CARGO_BIN" "$@"
}

exec > >(tee -a "$LOG_FILE") 2>&1

echo "=== TAVIK Rootful Linux ARM64 Validation ==="
echo "Timestamp (UTC): ${TIMESTAMP}"
echo "Repository:      ${REPO_ROOT}"
echo "Commit:          ${COMMIT_SHA} (${BRANCH_NAME}, ${WORKTREE_STATE})"
echo "Target dir:      ${TARGET_DIR}"
echo "Cargo home:      ${CARGO_HOME_VAL}"
echo "Log file:        ${LOG_FILE}"
echo "OS:              $(grep '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"' || uname -s)"
echo "Kernel:          $(uname -s -r -m)"
echo "rustc:           $("$RUSTC_BIN" --version)"
echo "cargo:           $("$CARGO_BIN" --version)"
echo ""

echo "=== 1. Checking rootful Linux ARM64 prerequisites ==="
os_name="$(uname -s)"
arch_name="$(uname -m)"
if [[ "$os_name" != "Linux" || "$arch_name" != "aarch64" ]]; then
  echo "ERROR: Expected Linux aarch64, found: ${os_name} ${arch_name}"
  STEP_STATUS_PREREQS="FAIL"
  exit 1
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Checking sudo access..."
  if ! sudo -v; then
    echo "ERROR: sudo authentication failed."
    STEP_STATUS_PREREQS="FAIL"
    exit 1
  fi
fi

cgroup_type="$(stat -fc %T /sys/fs/cgroup 2>/dev/null || true)"
if [[ "$cgroup_type" != "cgroup2fs" ]]; then
  echo "ERROR: /sys/fs/cgroup is not cgroup v2 (found: ${cgroup_type:-unknown})"
  STEP_STATUS_PREREQS="FAIL"
  exit 1
fi
echo "Unified cgroup v2 verified at /sys/fs/cgroup."

if [[ ! -r /sys/fs/cgroup/cgroup.controllers ]]; then
  echo "ERROR: Cannot read /sys/fs/cgroup/cgroup.controllers"
  STEP_STATUS_PREREQS="FAIL"
  exit 1
fi
controllers="$(cat /sys/fs/cgroup/cgroup.controllers)"
echo "Available controllers: ${controllers}"
for ctrl in cpu memory pids; do
  if ! grep -qw "$ctrl" <<< "$controllers"; then
    echo "ERROR: Missing required cgroup v2 controller: ${ctrl}"
    STEP_STATUS_PREREQS="FAIL"
    exit 1
  fi
done

if ! run_as_root unshare --pid --fork true; then
  echo "ERROR: PID namespace check failed (unshare --pid --fork true)."
  STEP_STATUS_PREREQS="FAIL"
  exit 1
fi
echo "PID namespace creation verified."

if ! command -v busybox >/dev/null 2>&1; then
  echo "ERROR: busybox not found. Install with: sudo apt-get install --yes busybox-static"
  STEP_STATUS_PREREQS="FAIL"
  exit 1
fi
echo "BusyBox: $(command -v busybox)"
STEP_STATUS_PREREQS="PASS"
echo ""

echo "=== 2. Building standalone tavikr helper ==="
if run_cargo_root build -p tavik-runtime --bin tavikr; then
  STEP_STATUS_BUILD="PASS"
else
  STEP_STATUS_BUILD="FAIL"
  exit 1
fi
TAVIKR_BIN="${TARGET_DIR}/debug/tavikr"
if [[ ! -x "$TAVIKR_BIN" ]]; then
  echo "ERROR: Expected tavikr binary at ${TAVIKR_BIN}"
  STEP_STATUS_BUILD="FAIL"
  exit 1
fi
echo "Using TAVIKR_PATH=${TAVIKR_BIN}"
echo ""

echo "=== 3. Running full rootful workspace test suite ==="
if run_as_root \
  "PATH=${PATH}" \
  "CARGO_HOME=${CARGO_HOME_VAL}" \
  "RUSTUP_HOME=${RUSTUP_HOME_VAL}" \
  "CARGO_TARGET_DIR=${TARGET_DIR}" \
  "TAVIKR_PATH=${TAVIKR_BIN}" \
  "$CARGO_BIN" test --workspace --no-fail-fast; then
  STEP_STATUS_WORKSPACE="PASS"
else
  STEP_STATUS_WORKSPACE="FAIL"
  exit 1
fi
echo ""

echo "=== 4. Running ignored privileged runtime test ==="
if run_as_root \
  "PATH=${PATH}" \
  "CARGO_HOME=${CARGO_HOME_VAL}" \
  "RUSTUP_HOME=${RUSTUP_HOME_VAL}" \
  "CARGO_TARGET_DIR=${TARGET_DIR}" \
  "TAVIKR_PATH=${TAVIKR_BIN}" \
  "$CARGO_BIN" test -p tavik-runtime --no-default-features \
  executor::tests::test_executor_create_state_and_delete -- --ignored --exact; then
  STEP_STATUS_IGNORED="PASS"
else
  STEP_STATUS_IGNORED="FAIL"
  exit 1
fi

FINAL_STATUS="PASS"
