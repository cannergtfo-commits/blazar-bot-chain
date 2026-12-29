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

# `cargo metadata --offline --locked` (used by check-build-inputs.py) resolves every
# platform in Cargo.lock, not just the host. Host-only clippy/build/test therefore
# leave target-specific crates unfetched (e.g. bindgen via crabgrind / libcrux-secrets
# on non-host targets) and the later --offline metadata step fails. Fetch the full
# lockfile first; the check itself stays --offline --locked.
step "fetch lockfile crates (all targets)"; cargo fetch --locked
step "fmt";     cargo fmt --all -- --check
step "clippy";  cargo clippy --workspace --all-targets --all-features -- -D warnings
# The Windows-only FFI paths (DLL search hardening, share-locked NVRTC open, LoadLibraryExW) do not
# compile on Linux; lint them for the MSVC target when it is installed (no linker needed). The
# miner app (bbc-miner-ui) has Windows-only code too (no console window for the miner child,
# rundll32 browser launch); it is linted here with the GPU backends compiled in.
if rustup target list --installed 2>/dev/null | grep -qx x86_64-pc-windows-msvc; then
  step "clippy (Windows target: GPU FFI)"
  cargo clippy --locked --target x86_64-pc-windows-msvc -p bbc-gpu-ffi -p bbc-miner-gpu -p bbc-miner-ui --all-features -- -D warnings
else echo "note: rustup target x86_64-pc-windows-msvc not installed; Windows FFI clippy skipped"; fi
step "build";   cargo build --workspace --all-features
step "test";    cargo test --workspace --all-features
step "no unsafe outside allow-list"; scripts/check-unsafe.sh
# Follow cargo and rustc, not text (R4-M1/M2, R4-L1): members and path deps from
# `cargo metadata`, then every file rustc read for a workspace target (dep-info) must be
# inside that target's crate. Needs the build/test steps above.
step "build inputs: cargo metadata";       python3 scripts/check-build-inputs.py metadata
step "build inputs: policy self-test";    python3 scripts/check-build-inputs.py selftest
step "build inputs: dep-info inside crate, git-tracked"; python3 scripts/check-build-inputs.py depinfo
# Required: 10^4 ML-DSA differential cases vs libcrux (security gate B). Release mode,
# because debug builds of the crypto crates are ~7x slower; ~40 s.
step "ML-DSA differential 10^4 (release)"
BBC_DIFF_CASES=10000 cargo test --release --locked -p bbc-crypto --all-features --test mldsa_conformance
step "contracts workspace (guest wasm)"
( cd contracts && cargo fmt --all -- --check \
    && cargo clippy --workspace --all-targets --locked -- -D warnings \
    && cargo test --workspace --locked )
step "contract fixtures reproducible"; scripts/build-contracts.sh --check
step "agent contract fixtures reproducible"; scripts/build-agent-contracts.sh --check
step "staking rewards contract reproducible"; scripts/build-staking-rewards.sh --check
step "staking dApp JS tests"; node apps/staking/test.mjs && node apps/staking/server.test.mjs
step "e2e harness (tests/e2e, own workspace): fmt + clippy"
( cd tests/e2e && cargo fmt -- --check \
    && CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/../../target}/harness" \
       cargo clippy --locked --all-targets -- -D warnings )

# PB-11: the fuzz crates are separate cargo projects that CI never compiled, so a harness could
# stop building (fuzz/wave1 rpc_request did) without anyone noticing. Type-check every target of
# both: `cargo fuzz build` when the pinned nightly and cargo-fuzz are present, otherwise (or on
# stable-only boxes) `cargo check --bins`. Own target dir, `--locked` so a stale lockfile fails.
step "fuzz crates compile (fuzz/, fuzz/wave1)"
fuzz_target_dir="${CARGO_TARGET_DIR:-$PWD/target}-fuzz"
fuzz_tc=()
if rustup toolchain list 2>/dev/null | grep -q "^$FUZZ_NIGHTLY"; then fuzz_tc=("+$FUZZ_NIGHTLY"); fi
for fdir in fuzz fuzz/wave1; do
  CARGO_TARGET_DIR="$fuzz_target_dir" cargo "${fuzz_tc[@]}" check --locked --offline --bins \
    --manifest-path "$fdir/Cargo.toml"
done
fuzz_bins=$(grep -c '^\[\[bin\]\]' fuzz/Cargo.toml fuzz/wave1/Cargo.toml | awk -F: '{s+=$2} END {print s}')
fuzz_files=$(ls fuzz/fuzz_targets/*.rs fuzz/wave1/fuzz_targets/*.rs | wc -l)
if [[ "$fuzz_bins" != "$fuzz_files" ]]; then
  echo "fuzz targets without a [[bin]] entry (or the reverse): $fuzz_bins [[bin]] vs $fuzz_files files"; exit 1
fi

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
  # Real multi-node regtest network on loopback (~1 min after the release build); exits
  # non-zero only on unexpected failures (known open bugs are listed, see tests/e2e).
  step "e2e multi-node regtest suite (scripts/e2e.sh)"
  CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}" scripts/e2e.sh
fi
step "secret scan"; scripts/secret-scan.sh
printf '\nCI OK\n'
