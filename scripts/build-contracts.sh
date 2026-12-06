#!/usr/bin/env bash
# Build the example contracts to wasm32v1-none and refresh the committed fixtures that
# bbc-vm's integration tests execute.
#   scripts/build-contracts.sh          rebuild and overwrite fixtures
#   scripts/build-contracts.sh --check  rebuild and fail if fixtures are stale
# Paths are remapped so the bytes do not depend on where the repo is checked out.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$(pwd)"
out=crates/bbc-vm/tests/fixtures
mkdir -p "$out"
# --max-memory: the VM requires every module to declare a memory maximum (<= 256 pages).
# Example contracts get 4 MiB (64 pages); initial memory is the linker's (stack + data).
export RUSTFLAGS="--remap-path-prefix=${root}=/bbc --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo -C link-arg=--max-memory=4194304"
export CARGO_TARGET_DIR="${root}/contracts/target"
(cd contracts && cargo build --quiet --release --locked --target wasm32v1-none)
stale=0
for n in token nft game; do
  src="contracts/target/wasm32v1-none/release/bbc_example_${n}.wasm"
  dst="${out}/${n}.wasm"
  if [[ "${1:-}" == "--check" ]]; then
    if ! cmp -s "$src" "$dst"; then echo "STALE: $dst (run scripts/build-contracts.sh)"; stale=1; fi
  else
    cp "$src" "$dst"
    echo "$dst $(wc -c <"$dst") bytes sha256=$(sha256sum "$dst" | cut -d' ' -f1)"
  fi
done
exit $stale
