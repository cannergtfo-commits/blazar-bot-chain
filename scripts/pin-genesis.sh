#!/usr/bin/env bash
# Launch-day step: pin the mainnet genesis headline, print the mainnet genesis id, and
# rebuild the Linux release artifacts + SHA256SUMS.
#
#   scripts/pin-genesis.sh "<headline>" [--out DIR] [--no-test] [--no-build] [--no-commit]
#
# 1. Checks the headline: 1..=128 printable ASCII bytes, no leading/trailing space.
# 2. Rewrites `MAINNET_GENESIS_MESSAGE` in crates/bbc-types/src/params.rs (the statement
#    after the `PIN-GENESIS-MESSAGE` marker) and runs rustfmt on it.
# 3. Runs the genesis / mainnet-gate tests (unless --no-test).
# 4. Commits that one file locally (unless --no-commit). Never pushes.
# 5. Prints the mainnet genesis (`bbc-node --print-genesis --network mainnet`).
# 6. Runs scripts/release.sh (unless --no-build): Linux builds + SHA256SUMS in --out.
#    Windows: run scripts/release.ps1 on a Windows PC at the same commit, copy its
#    windows-x86_64/ folder into the same release dir, then `scripts/release.sh --sums-only
#    --out DIR` to refresh SHA256SUMS.
#
# The genesis timestamp is pinned separately (MAINNET_GENESIS_TIMESTAMP). Mainnet starts
# only when both are pinned. Starting nodes is a separate, manual step.
set -euo pipefail
cd "$(dirname "$0")/.."

msg="${1:-}"; shift || true
out=""; do_test=1; do_build=1; do_commit=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) out="${2:?--out needs a dir}"; shift 2 ;;
    --no-test) do_test=0; shift ;;
    --no-build) do_build=0; shift ;;
    --no-commit) do_commit=0; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
if [[ -z "$msg" ]]; then
  echo "usage: scripts/pin-genesis.sh \"<headline>\" [--out DIR] [--no-test] [--no-build] [--no-commit]" >&2
  exit 2
fi

params=crates/bbc-types/src/params.rs
BBC_GENESIS_MSG="$msg" python3 - "$params" <<'PY'
import os, re, sys
msg = os.environ["BBC_GENESIS_MSG"]
b = msg.encode("utf-8")
if not (1 <= len(b) <= 128) or any(c < 0x20 or c > 0x7e for c in b) or msg != msg.strip(" "):
    sys.exit("headline must be 1..128 printable ASCII characters, no leading/trailing space "
             f"(got {len(b)} bytes)")
lit = msg.replace("\\", "\\\\").replace('"', '\\"')
path = sys.argv[1]
src = open(path, encoding="utf-8").read()
pat = re.compile(
    r'(// PIN-GENESIS-MESSAGE[^\n]*\n)pub const MAINNET_GENESIS_MESSAGE: Option<&str> =\s*'
    r'(None|Some\(\s*"(?:[^"\\]|\\.)*"\s*\));\n')
m = pat.search(src)
if not m:
    sys.exit("PIN-GENESIS-MESSAGE marker / statement not found in " + path)
new = m.group(1) + f'pub const MAINNET_GENESIS_MESSAGE: Option<&str> = Some("{lit}");\n'
open(path, "w", encoding="utf-8").write(src[:m.start()] + new + src[m.end():])
print("pinned headline (" + str(len(b)) + " bytes): " + msg)
PY
rustfmt --edition 2024 "$params"

if [[ $do_test == 1 ]]; then
  cargo test --locked -p bbc-types --lib params
  cargo test --locked -p bbc-node --lib config
  cargo test --locked -p bbc-node --test cli
  cargo test --locked -p bbc-miner --lib
  cargo test --locked -p bbc-miner-ui --lib settings
fi

if [[ $do_commit == 1 ]]; then
  git add "$params"
  git commit -q -m "launch: pin the mainnet genesis headline" -m "MAINNET_GENESIS_MESSAGE = \"$msg\"" -- "$params"
  echo "committed $(git rev-parse --short HEAD) (local only; not pushed)"
fi

echo "mainnet genesis:"
cargo run --locked -q -p bbc-node --bin bbc-node -- --print-genesis --network mainnet

if [[ $do_build == 1 ]]; then
  if [[ $do_commit == 1 ]]; then
    scripts/release.sh ${out:+--out "$out"}
  else
    scripts/release.sh --allow-dirty ${out:+--out "$out"}
  fi
fi
