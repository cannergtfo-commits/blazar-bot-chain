#!/usr/bin/env bash
# Workspace lints set `unsafe_code = "forbid"`. Every crate must inherit them, with ONE
# exception: crates/bbc-miner-gpu carries its own [lints] table that must be identical to
# the workspace table except `unsafe_code = "deny"`, so that ONLY its feature-gated GPU
# driver FFI files (UNSAFE_FILES) can opt in with `#![allow(unsafe_code)]`.
# Rationale: SECURITY.md ("GPU driver FFI").
set -euo pipefail
cd "$(dirname "$0")/.."
GPU_CRATE="crates/bbc-miner-gpu"
UNSAFE_FILES=("crates/bbc-miner-gpu/src/cuda.rs" "crates/bbc-miner-gpu/src/opencl.rs")
fail=0

# Lint lines of a TOML section, normalised (no comments/blank lines, sorted).
section() { # file header
  awk -v h="$2" '$0==h{on=1;next} /^\[/{on=0} on' "$1" | sed 's/#.*//' | tr -d ' ' | grep -v '^$' | sort
}

for toml in crates/*/Cargo.toml; do
  dir=$(dirname "$toml")
  if [[ "$dir" == "$GPU_CRATE" ]]; then
    ws_rust=$(section Cargo.toml '[workspace.lints.rust]' | sed 's/^unsafe_code="forbid"$/unsafe_code="deny"/')
    if [[ "$(section "$toml" '[lints.rust]')" != "$ws_rust" ]]; then
      echo "FAIL: $dir [lints.rust] must equal the workspace table with unsafe_code=\"deny\""; fail=1
    fi
    if [[ "$(section "$toml" '[lints.clippy]')" != "$(section Cargo.toml '[workspace.lints.clippy]')" ]]; then
      echo "FAIL: $dir [lints.clippy] differs from [workspace.lints.clippy]"; fail=1
    fi
  elif ! grep -q '^\[lints\]' "$toml" || ! grep -A1 '^\[lints\]' "$toml" | grep -q 'workspace = true'; then
    echo "FAIL: $dir does not inherit workspace lints"; fail=1
  fi
  while IFS= read -r f; do
    ok=0; for a in "${UNSAFE_FILES[@]}"; do [[ "$f" == "$a" ]] && ok=1; done
    [[ $ok -eq 1 ]] || { echo "FAIL: $f overrides unsafe_code"; fail=1; }
  done < <(grep -rlE '#!?\[(allow|expect|warn)\((unsafe_code)' "$dir/src" "$dir/tests" "$dir/benches" "$dir/examples" 2>/dev/null || true)
done
# The allowlisted files must stay behind their cargo features.
grep -qE '^#\[cfg\(feature = "cuda"\)\]$' "$GPU_CRATE/src/lib.rs" || { echo "FAIL: cuda module not feature-gated"; fail=1; }
grep -qE '^#\[cfg\(feature = "opencl"\)\]$' "$GPU_CRATE/src/lib.rs" || { echo "FAIL: opencl module not feature-gated"; fail=1; }
# Every unsafe block/impl in them carries a SAFETY comment within the 8 lines above.
for f in "${UNSAFE_FILES[@]}"; do
  [[ -f "$f" ]] || continue
  awk -v f="$f" '
    { line[NR]=$0 }
    /unsafe[ ]*(\{|impl)/ && $0 !~ /^[ ]*\/\// {
      ok=0; for (i=NR-8; i<=NR; i++) if (i>0 && line[i] ~ /SAFETY:/) ok=1
      if (!ok) { print "FAIL: " f ":" NR " unsafe without SAFETY comment"; bad=1 }
    }
    END { exit bad }' "$f" || fail=1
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
