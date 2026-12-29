#!/usr/bin/env bash
# Reproducible build of contracts/staking-rewards (bbc_staking_rewards.wasm).
#   scripts/build-staking-rewards.sh          build once and print size, sha256 and BBC code hash
#   scripts/build-staking-rewards.sh --check  two clean builds in fresh target dirs must be byte-identical
#                                             and match contracts/staking-rewards/expected.txt
# Uses scripts/wasm-rustc-wrapper.sh (stable -C metadata + path remapping), so the bytes do not
# depend on the checkout path, user or CARGO_HOME.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$(pwd)"
expected=contracts/staking-rewards/expected.txt
export RUSTFLAGS="-C link-arg=--max-memory=4194304"
export RUSTC_WRAPPER="${root}/scripts/wasm-rustc-wrapper.sh"
export BBC_BUILD_ROOT="${root}"

build() {
  local target="$1"
  (cd contracts && CARGO_TARGET_DIR="${target}" cargo build --quiet --release --locked --target wasm32v1-none -p bbc-staking-rewards)
}

code_hash() {
  python3 - "$1" <<'PY'
import hashlib, sys
wasm = open(sys.argv[1], "rb").read()
tag = b"BBC/v1/contract-code"
print(hashlib.sha3_256(bytes([len(tag)]) + tag + wasm).hexdigest())
PY
}

if [[ "${1:-}" == "--check" ]]; then
  tmp1="$(mktemp -d "${TMPDIR:-/tmp}/bbc-staking-a.XXXXXX")"
  tmp2="$(mktemp -d "${TMPDIR:-/tmp}/bbc-staking-b.XXXXXX")"
  trap 'rm -rf "$tmp1" "$tmp2"' EXIT
  build "$tmp1"
  build "$tmp2"
  a="$tmp1/wasm32v1-none/release/bbc_staking_rewards.wasm"
  b="$tmp2/wasm32v1-none/release/bbc_staking_rewards.wasm"
  cmp -s "$a" "$b" || { echo "NOT REPRODUCIBLE: two clean builds differ"; exit 1; }
  size="$(wc -c <"$a")"
  sha="$(sha256sum "$a" | cut -d' ' -f1)"
  ch="$(code_hash "$a")"
  echo "two clean builds: byte-identical"
  echo "size=${size} sha256=${sha} code_hash=${ch}"
  if [[ -f "$expected" ]]; then
    grep -q "^sha256=${sha}$" "$expected" && grep -q "^code_hash=${ch}$" "$expected" && grep -q "^size=${size}$" "$expected" \
      || { echo "MISMATCH with $expected"; cat "$expected"; exit 1; }
    echo "matches $expected"
  fi
  if strings "$a" | grep -q "$root"; then echo "checkout path embedded"; exit 1; fi
else
  target="${CARGO_TARGET_DIR:-$root/contracts/target}/bbc-contracts-wasm"
  build "$target"
  a="$target/wasm32v1-none/release/bbc_staking_rewards.wasm"
  echo "size=$(wc -c <"$a") sha256=$(sha256sum "$a" | cut -d' ' -f1) code_hash=$(code_hash "$a")"
fi
