#!/usr/bin/env bash
# Local CI gate. Every track must pass this before asking for security review.
# Usage: scripts/ci.sh [--quick]   (--quick skips deny/audit)
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n==> %s\n' "$*"; }

step "fmt";     cargo fmt --all -- --check
step "clippy";  cargo clippy --workspace --all-targets --all-features -- -D warnings
step "build";   cargo build --workspace --all-features
step "test";    cargo test --workspace --all-features
step "no unsafe outside allow-list"; scripts/check-unsafe.sh
step "contracts workspace (guest wasm)"
( cd contracts && cargo fmt --all -- --check \
    && cargo clippy --workspace --all-targets --locked -- -D warnings \
    && cargo test --workspace --locked )
step "contract fixtures reproducible"; scripts/build-contracts.sh --check

if [[ "${1:-}" != "--quick" ]]; then
  if command -v cargo-deny >/dev/null; then step "cargo deny"; cargo deny check; else echo "cargo-deny missing: cargo install --locked cargo-deny"; exit 1; fi
  if command -v cargo-audit >/dev/null; then step "cargo audit"; cargo audit --deny warnings; else echo "cargo-audit missing: cargo install --locked cargo-audit"; exit 1; fi
fi
step "secret scan"; scripts/secret-scan.sh
printf '\nCI OK\n'
