#!/usr/bin/env bash
# rustc wrapper used only by scripts/build-contracts.sh.
#
# Why: Cargo puts the package's absolute path (and any path-specific RUSTFLAGS,
# including --remap-path-prefix FROM= values) into -C metadata=. rustc uses that
# as the crate disambiguator in v0 symbol names. wasm-ld assigns function
# indices in symbol-name order, so a path-dependent disambiguator for
# bbc_contract_env can swap bbc_contract_env::run with the stably named
# ___rustc::rust_begin_unwind and change the stripped wasm bytes. Replacing
# -C metadata with a constant derived only from --crate-name makes the bytes
# independent of checkout path, user, and CARGO_HOME.
#
# Path remaps live here rather than in RUSTFLAGS so they are not fed back into
# Cargo's unit hash. The memory-max link-arg stays in RUSTFLAGS (it is
# path-independent).
set -euo pipefail
rustc="$1"
shift

# Pass through rustc discovery invocations unchanged.
for a in "$@"; do
  case "$a" in
    --print|--print=*|-vV|--version) exec "$rustc" "$@" ;;
  esac
done

crate=""
for ((i = 1; i <= $#; i++)); do
  arg="${!i}"
  if [[ "$arg" == --crate-name ]]; then
    next=$((i + 1))
    crate="${!next:-}"
    break
  elif [[ "$arg" == --crate-name=* ]]; then
    crate="${arg#--crate-name=}"
    break
  fi
done

args=()
while [[ $# -gt 0 ]]; do
  if [[ "$1" == -C && "${2:-}" == metadata=* ]]; then
    args+=("-C" "metadata=bbc-stable-${crate}")
    shift 2
  elif [[ "$1" == -Cmetadata=* ]]; then
    args+=("-C" "metadata=bbc-stable-${crate}")
    shift
  else
    args+=("$1")
    shift
  fi
done

root="${BBC_BUILD_ROOT:-}"
cargo_home="${CARGO_HOME:-${HOME}/.cargo}"
sysroot="$("$rustc" --print sysroot)"
remap=()
# Last matching prefix wins. Apply broader prefixes first, the checkout last.
remap+=(--remap-path-prefix="${cargo_home}=/cargo")
remap+=(--remap-path-prefix="${sysroot}=/rustc")
if [[ -n "${RUSTUP_HOME:-}" ]]; then
  remap+=(--remap-path-prefix="${RUSTUP_HOME}=/rustup")
else
  remap+=(--remap-path-prefix="${HOME}/.rustup=/rustup")
fi
if [[ -n "$root" ]]; then
  remap+=(--remap-path-prefix="${root}=/bbc")
fi
exec "$rustc" "${args[@]}" "${remap[@]}" --remap-path-scope=all
