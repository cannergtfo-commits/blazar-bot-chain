#!/usr/bin/env bash
# Reproducible Linux release builds of bbc-node, bbc-miner and bbc-miner-ui.
#
#   scripts/release.sh [--out DIR] [--allow-dirty] [--sums-only] [--work DIR] [--keep-work]
#
# Output (DIR defaults to dist/release/<version>):
#   linux-x86_64-musl/  bbc-node, bbc-miner, bbc-miner-ui   static (musl), CPU mining only
#   linux-x86_64-gnu/   bbc-miner, bbc-miner-ui             glibc >= 2.28, CUDA + OpenCL + CPU
#   BUILDINFO-linux.txt commit, toolchain, flags
#   SHA256SUMS          every file under DIR (also windows-x86_64/ if copied in)
#
# Reproducible: the committed tree is exported with `git archive` to a fixed path, source,
# registry, toolchain and target paths are remapped, SOURCE_DATE_EPOCH = commit time,
# symbols stripped, `--locked`. Same commit + same toolchain (rust-toolchain.toml, 1.100.1)
# + same zig => same bytes. A musl static build needs zig as the C compiler and linker
# (aws-lc-sys / ring): set BBC_ZIG (default `zig`; e.g. "python3 -m ziglang" after
# `pip install ziglang`; the version used is recorded in BUILDINFO-linux.txt). Static
# musl binaries cannot load GPU drivers, which is why the GPU miner is the glibc build.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo"

out=""; allow_dirty=0; sums_only=0; work="${BBC_RELEASE_WORK:-}"; keep_work=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) out="${2:?}"; shift 2 ;;
    --work) work="${2:?}"; shift 2 ;;
    --keep-work) keep_work=1; shift ;;
    --allow-dirty) allow_dirty=1; shift ;;
    --sums-only) sums_only=1; shift ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

version="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)"
out="${out:-$repo/dist/release/$version}"
sums() {
  ( cd "$out" && find . -type f ! -name SHA256SUMS ! -name 'SHA256SUMS-*' ! -name '*.log' -printf '%P\n' | LC_ALL=C sort \
      | xargs -d '\n' sha256sum > SHA256SUMS )
  echo "== $out/SHA256SUMS"; cat "$out/SHA256SUMS"
}
if [[ $sums_only == 1 ]]; then sums; exit 0; fi

commit="$(git rev-parse HEAD)"
if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
  if [[ $allow_dirty == 0 ]]; then
    echo "working tree has uncommitted changes; commit first (or --allow-dirty: not reproducible)" >&2
    exit 1
  fi
  echo "WARNING: --allow-dirty: building the working tree, not $commit" >&2
fi
toolchain="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
epoch="$(git log -1 --format=%ct HEAD)"

# 0. Work dir: a fresh private directory (mktemp -d, mode 0700, removed at the end unless
# --keep-work), or --work DIR, which must be owned by us, not a symlink, and not group/
# world writable. The path is remapped to /work in the binaries, so it does not matter.
if [[ -z "$work" ]]; then
  work="$(mktemp -d "${TMPDIR:-/var/tmp}/bbc-release.XXXXXX")"
  [[ $keep_work == 1 ]] || trap 'rm -rf "$work"' EXIT
else
  [[ ! -L "$work" ]] || { echo "--work $work is a symlink" >&2; exit 1; }
  mkdir -p "$work"; chmod 700 "$work"
  [[ -O "$work" && -d "$work" ]] || { echo "--work $work is not a directory owned by you" >&2; exit 1; }
fi

# 1. Source at a fixed path.
src="$work/src"
rm -rf "$src"; mkdir -p "$src"
if [[ $allow_dirty == 1 ]]; then
  git ls-files -z | xargs -0 tar -cf - | tar -xf - -C "$src"
else
  git archive --format=tar HEAD | tar -xf - -C "$src"
fi

# 2. zig wrappers (C compiler, archiver, linker for musl). No eval: the wrapper keeps every
# argument as one word ("$@"), so quotes, $ and backticks in a compiler argument stay data.
# BBC_ZIG may be several words ("python3 -m ziglang"); each word is shell-quoted into the
# wrapper.
zig="${BBC_ZIG:-zig}"
read -ra zig_words <<<"$zig"
zig_q="$(printf '%q ' "${zig_words[@]}")"
bin="$work/zig-bin"; mkdir -p "$bin"
{
  echo '#!/bin/sh'
  cat <<'ZCC'
# Drop flags zig does not take and rust's self-contained crt objects (zig brings its own).
n=$#
while [ "$n" -gt 0 ]; do
  a="$1"; shift; n=$((n - 1))
  case "$a" in
    --target=*|-lgcc_s|-nostartfiles|-nostdlib) ;;
    */self-contained/*.o) ;;
    *) set -- "$@" "$a" ;;
  esac
done
ZCC
  echo "exec $zig_q cc -target x86_64-linux-musl \"\$@\""
} > "$bin/zcc"
# glibc build: link against glibc 2.28 symbols (Debian 10 / Ubuntu 20.04 / RHEL 8 and
# newer) instead of whatever the build host has. The host is also x86_64-linux-gnu, so
# this linker also links build scripts (panic=unwind): keep -lgcc_s there.
sed -e 's/-target x86_64-linux-musl/-target x86_64-linux-gnu.2.28/' \
    -e 's/--target=\*|-lgcc_s|/--target=*|/' "$bin/zcc" > "$bin/zcc-gnu"
printf '#!/bin/sh\nexec %s ar "$@"\n' "$zig_q" > "$bin/zar"
chmod +x "$bin/zcc" "$bin/zcc-gnu" "$bin/zar"
zig_version="$("${zig_words[@]}" version)"

cargo_home="${CARGO_HOME:-$HOME/.cargo}"
rustup_home="${RUSTUP_HOME:-$HOME/.rustup}"
tgt="$work/target"
# rustc applies the LAST matching prefix: general first, specific after.
remap="--remap-path-prefix=$work=/work --remap-path-prefix=$src=/bbc --remap-path-prefix=$tgt=/target --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$rustup_home=/rustup"
common=(--locked --release --config profile.release.strip=true)
# Cargo configuration that could change the output (LP-18, LP-25): ANY cargo config file can
# (rustc wrapper, rustflags, [profile.release], [env] CC=..., [target.*] linker, [source],
# [patch]), so none may exist where cargo would read it: $CARGO_HOME, ~/.cargo, and a
# `.cargo/config(.toml)` in the source dir, the work dir or any of their ancestors.
# (RUSTFLAGS from the environment overrides config rustflags; the env -i list below clears the rest.)
cargo_cfg_dirs=("$cargo_home" "$HOME/.cargo")
for d in "$src" "$work"; do
  while :; do
    cargo_cfg_dirs+=("$d/.cargo")
    [[ "$d" == / || -z "$d" ]] && break
    d="$(dirname "$d")"
  done
done
for dir in "${cargo_cfg_dirs[@]}"; do
  for c in "$dir/config" "$dir/config.toml"; do
    if [[ -e "$c" ]]; then
      echo "refusing: cargo config file $c exists (it could change the build: profile, env, linker, wrapper, flags, sources); move it away or use a clean CARGO_HOME and a work dir with no .cargo in its path" >&2
      exit 1
    fi
  done
done
# The build runs in an empty environment plus this allow-list: no ambient RUSTFLAGS,
# CARGO_ENCODED_RUSTFLAGS, RUSTC_WRAPPER, CARGO_BUILD_*, CC/CFLAGS ... can leak in.
build_commit="${commit:0:12}"
[[ $allow_dirty == 1 ]] && build_commit="$build_commit-dirty"
cleanenv=(env -i "PATH=$PATH" "HOME=$HOME" "CARGO_HOME=$cargo_home" "RUSTUP_HOME=$rustup_home"
  "SOURCE_DATE_EPOCH=$epoch" CARGO_INCREMENTAL=0 TZ=UTC LC_ALL=C ZERO_AR_DATE=1
  "BBC_COMMIT=$build_commit"
  # Empty = no wrapper, even if a cargo config in a parent directory of the work dir sets one.
  "RUSTC_WRAPPER=" "RUSTC_WORKSPACE_WRAPPER=")

cd "$src"
echo "== musl static: bbc-node bbc-miner bbc-miner-ui ($commit)"
"${cleanenv[@]}" CARGO_TARGET_DIR="$tgt" \
  RUSTFLAGS="$remap -C target-feature=+crt-static" \
  CC_x86_64_unknown_linux_musl="$bin/zcc" AR_x86_64_unknown_linux_musl="$bin/zar" \
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$bin/zcc" \
  CFLAGS_x86_64_unknown_linux_musl="-ffile-prefix-map=$src=/bbc -ffile-prefix-map=$cargo_home=/cargo" \
  cargo "+$toolchain" build "${common[@]}" --target x86_64-unknown-linux-musl \
    -p bbc-node --bin bbc-node -p bbc-miner --bin bbc-miner -p bbc-miner-ui --bin bbc-miner-ui

echo "== glibc GPU: bbc-miner bbc-miner-ui (cuda, opencl)"
"${cleanenv[@]}" CARGO_TARGET_DIR="$tgt" \
  RUSTFLAGS="$remap" \
  CC_x86_64_unknown_linux_gnu="$bin/zcc-gnu" AR_x86_64_unknown_linux_gnu="$bin/zar" \
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="$bin/zcc-gnu" \
  cargo "+$toolchain" build "${common[@]}" --target x86_64-unknown-linux-gnu \
    -p bbc-miner --bin bbc-miner -p bbc-miner-ui --bin bbc-miner-ui \
    --features bbc-miner/cuda,bbc-miner/opencl,bbc-miner-ui/cuda,bbc-miner-ui/opencl

mkdir -p "$out/linux-x86_64-musl" "$out/linux-x86_64-gnu"
for b in bbc-node bbc-miner bbc-miner-ui; do
  install -m 0755 "$tgt/x86_64-unknown-linux-musl/release/$b" "$out/linux-x86_64-musl/$b"
done
for b in bbc-miner bbc-miner-ui; do
  install -m 0755 "$tgt/x86_64-unknown-linux-gnu/release/$b" "$out/linux-x86_64-gnu/$b"
done
touch -d "@$epoch" "$out"/linux-x86_64-*/*
cat > "$out/BUILDINFO-linux.txt" <<INFO
version  $version
commit   $commit$( [[ $allow_dirty == 1 ]] && echo " (DIRTY working tree)")
date     $(date -u -d "@$epoch" +%Y-%m-%dT%H:%M:%SZ) (SOURCE_DATE_EPOCH)
rustc    $(rustc "+$toolchain" --version)
buildenv env -i + allow-list (PATH HOME CARGO_HOME RUSTUP_HOME SOURCE_DATE_EPOCH TZ LC_ALL BBC_COMMIT)
zig      $zig_version
musl     x86_64-unknown-linux-musl, +crt-static, zig cc as CC/linker; CPU mining only
gnu      x86_64-unknown-linux-gnu (glibc >= 2.28, zig cc linker), features cuda+opencl (drivers loaded at run time)
flags    --locked --release, strip=symbols, remapped paths (/bbc, /cargo, /rustup, /target)
INFO
cd "$repo"
sums
