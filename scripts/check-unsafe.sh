#!/usr/bin/env bash
# Workspace lints already set `unsafe_code = "forbid"`. This script catches crates that
# override the workspace lints. Crates allowed to use unsafe (GPU FFI only) must be listed
# here AND justified in SECURITY.md.
set -euo pipefail
cd "$(dirname "$0")/.."
ALLOW=("crates/bbc-miner")   # future GPU FFI; currently none used
fail=0
for toml in crates/*/Cargo.toml; do
  dir=$(dirname "$toml")
  if ! grep -q '^\[lints\]' "$toml" || ! grep -A1 '^\[lints\]' "$toml" | grep -q 'workspace = true'; then
    echo "FAIL: $dir does not inherit workspace lints"; fail=1
  fi
  if grep -rqE '#!?\[(allow|expect)\((unsafe_code)' "$dir/src" 2>/dev/null; then
    skip=0; for a in "${ALLOW[@]}"; do [[ "$dir" == "$a" ]] && skip=1; done
    [[ $skip -eq 1 ]] || { echo "FAIL: $dir overrides unsafe_code"; fail=1; }
  fi
done
# Guest contracts (separate wasm32 workspace): the only unsafe allowed is the host-import
# FFI inside contracts/bbc-contract-env (`mod ffi` + the `export!` macro's no_mangle).
if [[ -d contracts ]]; then
  while IFS= read -r f; do
    [[ "$f" == contracts/bbc-contract-env/* ]] && continue
    if grep -qE '\bunsafe\b|allow\(unsafe_code' "$f"; then echo "FAIL: unsafe in $f"; fail=1; fi
  done < <(find contracts -path contracts/target -prune -o -name '*.rs' -print)
fi
exit $fail
