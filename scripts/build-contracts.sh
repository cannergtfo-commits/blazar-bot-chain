#!/usr/bin/env bash
# Build the example contracts to wasm32v1-none and refresh the committed fixtures that
# bbc-vm's integration tests execute.
#   scripts/build-contracts.sh          rebuild and overwrite fixtures
#   scripts/build-contracts.sh --check  rebuild and fail if fixtures are stale
# Output is independent of checkout path, user, and CARGO_HOME: a rustc wrapper
# pins -C metadata to the crate name and remaps source paths (see
# scripts/wasm-rustc-wrapper.sh).
set -euo pipefail
cd "$(dirname "$0")/.."
root="$(pwd)"
out=crates/bbc-vm/tests/fixtures
mkdir -p "$out"
# --max-memory: the VM requires every module to declare a memory maximum (<= 256 pages).
# Example contracts get 4 MiB (64 pages); initial memory is the linker's (stack + data).
# This flag is path-independent; path remaps are applied by the wrapper, not RUSTFLAGS.
export RUSTFLAGS="-C link-arg=--max-memory=4194304"
export RUSTC_WRAPPER="${root}/scripts/wasm-rustc-wrapper.sh"
export BBC_BUILD_ROOT="${root}"
# Honour a caller's CARGO_TARGET_DIR (CI boxes keep targets off the source disk). The wasm
# build gets its own sub-directory so its RUSTC_WRAPPER/RUSTFLAGS never invalidate the
# host workspace's cache. The output bytes do not depend on this path (see above).
# BBC_CONTRACTS_TARGET_DIR (the T6 branch's override) wins if set.
if [[ -n "${BBC_CONTRACTS_TARGET_DIR:-}" ]]; then
  target="${BBC_CONTRACTS_TARGET_DIR}"
elif [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
  target="${CARGO_TARGET_DIR}/bbc-contracts-wasm"
else
  target="${root}/contracts/target"
fi
export CARGO_TARGET_DIR="${target}"
# Build only the original example packages, so features enabled by other workspace
# members (the agent test host enables the SDK mock) cannot change these fixtures.
# Agent contracts are built separately by scripts/build-agent-contracts.sh.
(cd contracts && cargo build --quiet --release --locked --target wasm32v1-none \
  -p bbc-contract-env -p bbc-example-token -p bbc-example-nft -p bbc-example-game \
  -p bbc-example-htlc -p bbc-example-dex-math -p bbc-example-dex-factory \
  -p bbc-example-dex-router)
stale=0
for n in token nft game htlc dex_factory dex_router; do
  src="${target}/wasm32v1-none/release/bbc_example_${n}.wasm"
  dst="${out}/${n}.wasm"
  if [[ "${1:-}" == "--check" ]]; then
    if ! cmp -s "$src" "$dst"; then echo "STALE: $dst (run scripts/build-contracts.sh)"; stale=1; fi
  else
    cp "$src" "$dst"
    echo "$dst $(wc -c <"$dst") bytes sha256=$(sha256sum "$dst" | cut -d' ' -f1)"
  fi
done
exit $stale
