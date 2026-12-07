#!/usr/bin/env bash
# Pre-launch end-to-end suite: builds the node, miner and MCP binaries, starts a real
# multi-node regtest network on loopback, runs every scenario, tears it down and prints a
# PASS/FAIL/NOT-IMPLEMENTED table.
#
#   scripts/e2e.sh                      # full local run (~10-15 min)
#   scripts/e2e.sh --only mining,fees   # just some areas (network setup always runs)
#   scripts/e2e.sh --long               # + vault rewards after the 2,880-block warm-up
#   scripts/e2e.sh --report FILE        # also write the table as Markdown
#   scripts/e2e.sh --keep               # keep node data dirs (keys are test-only)
#   scripts/e2e.sh remote --rpc http://127.0.0.1:18645/rpc [--rpc URL ...]
#                                       # read-only checks against running nodes
#
# Build outputs go to $CARGO_TARGET_DIR (default /var/tmp/bbc-targets/e2e), never into the
# repo. Test keys live in a private temp dir that is removed at the end.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/var/tmp/bbc-targets/e2e}"
HARNESS_TARGET="$CARGO_TARGET_DIR/harness"
MODE=local
if [[ "${1:-}" == "remote" || "${1:-}" == "local" ]]; then MODE="$1"; shift; fi

echo "[e2e] building harness ($HARNESS_TARGET)" >&2
(cd "$ROOT/tests/e2e" && CARGO_TARGET_DIR="$HARNESS_TARGET" cargo build --quiet --locked)
HARNESS="$HARNESS_TARGET/debug/bbc-e2e"

if [[ "$MODE" == remote ]]; then
  exec "$HARNESS" remote "$@"
fi

echo "[e2e] building bbc-node, bbc-miner, bbc-mcp-dev (release, $CARGO_TARGET_DIR)" >&2
(cd "$ROOT" && cargo build --quiet --locked --release -p bbc-node -p bbc-miner -p bbc-mcp)

WORK="$(mktemp -d "${TMPDIR:-/tmp}/bbc-e2e.XXXXXX")"
chmod 700 "$WORK"
BIN="$WORK/bin"
mkdir -p "$BIN/fixtures"
for b in bbc-node bbc-miner bbc-mcp-dev; do cp "$CARGO_TARGET_DIR/release/$b" "$BIN/"; done
cp "$ROOT"/crates/bbc-vm/tests/fixtures/*.wasm "$BIN/fixtures/"
KEEP=0
for a in "$@"; do [[ "$a" == --keep ]] && KEEP=1; done
cleanup() {
  if [[ $KEEP == 1 ]]; then
    echo "[e2e] kept $WORK (contains test-only keys; delete it when done)" >&2
  else
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT
set +e
"$HARNESS" local --bindir "$BIN" --workdir "$WORK/run" "$@"
rc=$?
set -e
exit $rc
