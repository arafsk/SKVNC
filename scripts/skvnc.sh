#!/usr/bin/env bash
# SKVNC helper: status | build | debug | help
#
# Does not touch remote-control code. Safe to run repeatedly.
# Environment:
#   SKVNC_CARGO_DIR  directory containing Cargo.toml (default: repo root,
#                    falls back to rust/ if that is where the workspace lives)

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
LOG_DIR="${REPO_ROOT}/logs"
TS="$(date +%Y%m%d-%H%M%S)"

info() { printf '==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

resolve_cargo_dir() {
  if [[ -n "${SKVNC_CARGO_DIR:-}" ]]; then
    CARGO_DIR="$SKVNC_CARGO_DIR"
  elif [[ -f "${REPO_ROOT}/Cargo.toml" ]]; then
    CARGO_DIR="$REPO_ROOT"
  elif [[ -f "${REPO_ROOT}/rust/Cargo.toml" ]]; then
    CARGO_DIR="${REPO_ROOT}/rust"
  else
    CARGO_DIR=""
  fi
}

usage() {
  cat <<USAGE
Usage: scripts/skvnc.sh <command>

Commands:
  status   Show git state, toolchain, required docs, and the last build result.
  build    Run fmt, clippy, test, and release build. Stops at the first failure.
  debug    Interactive menu: environment, single test, logs, secret scan.
  help     Show this message.

Exit codes for build: 0 pass, 1 a step failed, 2 no Cargo workspace yet.
USAGE
}

cmd_status() {
  info "Repository: ${REPO_ROOT}"
  if git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "branch:       $(git -C "$REPO_ROOT" branch --show-current 2>/dev/null)"
    echo "last commit:  $(git -C "$REPO_ROOT" log -1 --oneline 2>/dev/null || echo none)"
    echo "uncommitted:  $(git -C "$REPO_ROOT" status --porcelain | wc -l | tr -d ' ') path(s)"
  else
    warn "not a git repository"
  fi

  info "Toolchain"
  for tool in git cargo rustc rustfmt; do
    if have "$tool"; then
      printf '  %-10s %s\n' "$tool" "$("$tool" --version 2>/dev/null | head -n1)"
    else
      printf '  %-10s MISSING\n' "$tool"
    fi
  done
  if have cargo && cargo clippy --version >/dev/null 2>&1; then
    printf '  %-10s %s\n' "clippy" "$(cargo clippy --version)"
  else
    printf '  %-10s MISSING\n' "clippy"
  fi

  info "Required docs"
  local doc
  for doc in AGENTS.md README.md SPEC.md docs/REQUIREMENTS.md docs/ROADMAP.md \
             security/THREAT_MODEL.md; do
    if [[ -f "${REPO_ROOT}/${doc}" ]]; then
      printf '  [x] %s\n' "$doc"
    else
      printf '  [ ] %s\n' "$doc"
    fi
  done
  local adr_count
  adr_count=$(find "${REPO_ROOT}/docs/adr" -maxdepth 1 -name '*.md' 2>/dev/null | wc -l | tr -d ' ')
  echo "  ADRs: ${adr_count}"

  info "Cargo workspace"
  resolve_cargo_dir
  if [[ -n "$CARGO_DIR" ]]; then
    echo "  ${CARGO_DIR}/Cargo.toml"
  else
    echo "  none yet (design phase)"
  fi

  info "Last build"
  local last
  last=$(ls -1t "${LOG_DIR}"/build-*.log 2>/dev/null | head -n1)
  if [[ -n "$last" ]]; then
    echo "  log: ${last}"
    grep -E '^(PASS|FAILED)' "$last" | tail -n1 | sed 's/^/  /' || echo "  (no result line)"
  else
    echo "  no build logs yet"
  fi
  return 0
}

run_step() {
  local label="$1"; shift
  info "$label"
  if ! (cd "$CARGO_DIR" && "$@") >>"$BUILD_LOG" 2>&1; then
    printf 'FAILED: %s (log: %s)\n' "$label" "$BUILD_LOG" | tee -a "$BUILD_LOG"
    tail -n 30 "$BUILD_LOG"
    return 1
  fi
  return 0
}

cmd_build() {
  resolve_cargo_dir
  if [[ -z "$CARGO_DIR" ]]; then
    echo "No Cargo.toml found. Nothing to build yet (design phase)."
    return 2
  fi
  have cargo || die "cargo is not installed. Install Rust with rustup first."
  mkdir -p "$LOG_DIR"
  BUILD_LOG="${LOG_DIR}/build-${TS}.log"
  : >"$BUILD_LOG"

  run_step "cargo fmt --check"                         cargo fmt --all -- --check || return 1
  run_step "cargo clippy (warnings are errors)"        cargo clippy --all-targets --all-features -- -D warnings || return 1
  run_step "cargo test"                                cargo test --all-features || return 1
  run_step "cargo build --release"                     cargo build --release --all-features || return 1

  printf 'PASS: all steps (log: %s)\n' "$BUILD_LOG" | tee -a "$BUILD_LOG"
  return 0
}

cmd_debug() {
  if [[ ! -t 0 ]]; then
    warn "debug is interactive; stdin is not a terminal"
  fi
  while true; do
    cat <<MENU

SKVNC debug
  1) Environment info
  2) Run a single test by name
  3) Show the tail of the newest build log
  4) Scan tracked files for secret-like patterns
  5) Quit
MENU
    local choice
    read -r -p "> " choice || break
    case "$choice" in
      1)
        resolve_cargo_dir
        echo "repo:      ${REPO_ROOT}"
        echo "cargo dir: ${CARGO_DIR:-none}"
        echo "os:        $(uname -sr)"
        echo "shell:     ${BASH_VERSION}"
        ;;
      2)
        resolve_cargo_dir
        [[ -n "$CARGO_DIR" ]] || { echo "No Cargo workspace yet."; continue; }
        local name
        read -r -p "test name filter: " name
        [[ -n "$name" ]] || continue
        (cd "$CARGO_DIR" && cargo test "$name" -- --nocapture) || true
        ;;
      3)
        local last
        last=$(ls -1t "${LOG_DIR}"/build-*.log 2>/dev/null | head -n1)
        if [[ -n "$last" ]]; then tail -n 60 "$last"; else echo "No build logs."; fi
        ;;
      4)
        if git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
          git -C "$REPO_ROOT" grep -nIE \
            -e 'BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY' \
            -e 'AKIA[0-9A-Z]{16}' \
            -e '(password|secret|token)[[:space:]]*[:=][[:space:]]*"[^"]{6,}"' \
            -- . ':!*.md' || echo "No matches."
        else
          echo "Not a git repository; scan skipped."
        fi
        ;;
      5|q|Q) break ;;
      *) echo "Unknown choice: ${choice}" ;;
    esac
  done
  return 0
}

main() {
  local cmd="${1:-help}"
  case "$cmd" in
    status) cmd_status ;;
    build)  cmd_build ;;
    debug)  cmd_debug ;;
    help|-h|--help) usage ;;
    *) usage >&2; exit 1 ;;
  esac
}

main "$@"
