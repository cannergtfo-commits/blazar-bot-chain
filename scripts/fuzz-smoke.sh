#!/usr/bin/env bash
# Fuzz smoke: run every target for N seconds (default 60). Usage: scripts/fuzz-smoke.sh [secs]
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/tool-versions.sh
secs="${1:-60}"
got="$(cargo fuzz --version 2>/dev/null || true)"
if [[ "$got" != *" $CARGO_FUZZ_VERSION"* ]]; then
  echo "cargo-fuzz $CARGO_FUZZ_VERSION required (got '$got'): cargo install --locked cargo-fuzz --version $CARGO_FUZZ_VERSION"
  exit 1
fi
cd fuzz
for t in $(cargo +"$FUZZ_NIGHTLY" fuzz list); do
  printf '\n==> fuzz %s (%ss)\n' "$t" "$secs"
  cargo +"$FUZZ_NIGHTLY" fuzz run "$t" -- -max_total_time="$secs" -rss_limit_mb=4096
done
printf '\nFUZZ SMOKE OK\n'
