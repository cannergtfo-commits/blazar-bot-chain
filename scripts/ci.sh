#!/usr/bin/env bash
# Local CI gate. Every track must pass this before asking for security review.
# Usage: scripts/ci.sh [--quick]   (--quick skips deny/audit)
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n==> %s\n' "$*"; }
# shellcheck source=scripts/tool-versions.sh
source scripts/tool-versions.sh

# Refuse to run with unpinned tool versions (R27-L6).
need_version() { # tool, expected, actual-version-line
  local tool="$1" want="$2" got="$3"
  if [[ "$got" != *" $want"* ]]; then
    echo "$tool version mismatch: want $want, got '$got'"
    echo "install: cargo install --locked $tool --version $want"
    exit 1
  fi
}

step "fmt";     cargo fmt --all -- --check
step "clippy";  cargo clippy --workspace --all-targets --all-features -- -D warnings
step "build";   cargo build --workspace --all-features
step "test";    cargo test --workspace --all-features
step "no unsafe outside allow-list"; scripts/check-unsafe.sh

if [[ "${1:-}" != "--quick" ]]; then
  if command -v cargo-deny >/dev/null; then
    need_version cargo-deny "$CARGO_DENY_VERSION" "$(cargo deny --version)"
    step "cargo deny"; cargo deny check
  else echo "cargo-deny missing: cargo install --locked cargo-deny --version $CARGO_DENY_VERSION"; exit 1; fi
  if command -v cargo-audit >/dev/null; then
    need_version cargo-audit "$CARGO_AUDIT_VERSION" "$(cargo audit --version)"
    step "cargo audit"; cargo audit --deny warnings
  else echo "cargo-audit missing: cargo install --locked cargo-audit --version $CARGO_AUDIT_VERSION"; exit 1; fi
  step "adversarial suite (tests/adversarial, own workspace)"
  (cd tests/adversarial && cargo test --release --locked)
fi
step "secret scan"; scripts/secret-scan.sh
printf '\nCI OK\n'
