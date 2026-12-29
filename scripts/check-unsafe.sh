#!/usr/bin/env bash
# Unsafe-code policy (R-T6-M1). Workspace lints set `unsafe_code = "forbid"`; `forbid`
# cannot be lowered by any `allow`/`expect`/`cfg_attr` attribute, so the only ways around
# it are outside the source attributes. This script closes those, and pins the ONE
# exception:
#
# * crates/bbc-gpu-ffi (GPU driver FFI, Windows DLL loading) is the only crate with its own
#   [lints] tables, which must equal the workspace tables except:
#   unsafe_code = "allow", unsafe_op_in_unsafe_fn = "deny" (rust) and
#   undocumented_unsafe_blocks = "deny" (clippy: every unsafe block needs `// SAFETY:`).
# * every other crate must have exactly `[lints] workspace = true` and no lint sub-tables;
# * no `.rs` file of another crate may even mention `unsafe_code` (catches every attribute
#   spelling: lists, spacing, multi-line, cfg_attr);
# * no crate may have a build script (build.rs or `build =`): build scripts can compile or
#   link arbitrary code outside the lint policy. The only exception is the exact,
#   SHA-256-pinned crates/bbc-types/build.rs, which embeds the source commit for --version;
# * no `#[path = ...]` (in any attribute, including cfg_attr) and no `include!(...)`, nor
#   the bare token `include` anywhere in code (outside comments and string literals), which
#   also catches an alias such as `use core::include as inc;` (R2-L1b): they pull in
#   source from outside the checked tree (`include_str!`/`include_bytes!` are data, not
#   code, and stay allowed);
# * every `path = "..."` in the root and crate manifests stays in the checked tree
#   (R2-L1a): a dependency path must be a workspace member under crates/ (a path crate
#   outside it would get no workspace lints and no scan), a target path ([lib], [[bin]],
#   ...) must stay inside its crate, and no manifest may have `[patch]` or `[replace]`;
# * every directory of a crate is scanned, including module directories that happen to be
#   named `target` (only the build output dirs are skipped: R2-L1c);
# * no `.cargo/config` / `.cargo/config.toml` anywhere in the tree unless it parses with
#   tomllib and has only the allowlisted top-level tables [term] and [net] (R4-M2: source
#   replacement, [patch], rustc/linker/runner overrides, [env], [unstable], ... all fail);
# * workspace members exactly ["crates/*", "tests/agent-vm", "tests/agent-regtest"],
#   default-members inside crates/ (R4-L1); both test crates get the same full scan;
# * #[path] / include / attribute checks run on code with comments, strings and char
#   literals blanked (R4-M1: a "//" or "/*" inside a literal no longer hides them), and an
#   attribute built from macro fragments (`#[$...]`) fails (R4-M1: macro-forwarded path);
# * this is the fast text layer; scripts/check-build-inputs.py (cargo metadata and rustc
#   dep-info, run by ci.sh after the build) follows the compiler and is the backstop;
# * no `.cargo/config(.toml)` with rustflags / rustc wrappers, no `rustflags` in any
#   Cargo.toml, and no lint-lowering flags (`--cap-lints`, `-A`, `-W`, `--allow`,
#   `--warn`) in CI scripts or workflows, and no RUSTFLAGS other than the contracts
#   link-arg in scripts/build-contracts.sh and scripts/build-agent-contracts.sh;
# * in the FFI crate, no attribute may lower undocumented_unsafe_blocks /
#   unsafe_op_in_unsafe_fn (directly or via clippy::all / clippy::restriction / warnings),
#   and every `unsafe {` / `unsafe impl` carries a SAFETY comment just above it.
# Tests that every listed bypass fails: tests/adversarial/tests/t6_miner.rs,
# t6_miner_r2.rs and t6_followup.rs. Needs python3 >= 3.11 (tomllib) for the manifest check.
# Rationale: SECURITY.md ("GPU driver FFI").
set -euo pipefail
cd "$(dirname "$0")/.."
FFI_CRATE="crates/bbc-gpu-ffi"
fail=0
bad() { echo "FAIL: $*"; fail=1; }

# Lint lines of a TOML section, normalised (no comments/blank lines/spaces, sorted).
section() { # file header
  awk -v h="$2" '$0==h{on=1;next} /^\[/{on=0} on' "$1" | sed 's/#.*//' | tr -d ' \t' | grep -v '^$' | sort || true
}

# Every attribute (`#[...]` / `#![...]`, bracket-matched, newlines folded) of a Rust file,
# one per line.
# (Comments and string/char literals are blanked first by code_only, so a `//` or `/*`
# inside a string can no longer hide an attribute: R4-M1.)
attrs() { # file
  code_only "$1" | perl -0777 -ne '
    while (/#\s*!?\s*\[/g) {
      my ($start, $depth, $i) = (pos($_) - 1, 1, pos($_));
      while ($i < length($_) && $depth > 0) {
        my $c = substr($_, $i, 1);
        $depth++ if $c eq "["; $depth-- if $c eq "]"; $i++;
      }
      my $a = substr($_, $start, $i - $start); $a =~ s/\s+/ /g; print "$a\n";
    }'
}

# Every .rs file of a crate directory. Only that crate's own top-level `target` (should it
# exist) is skipped, never a module directory named `target` (R2-L1c).
rs_files() { # dir
  find "$1" -path "$1/target" -prune -o -name '*.rs' -print
}

# Rust source with comments and string/char literals blanked (so words inside them are
# not mistaken for code, and code is never hidden as a "string").
code_only() { # file
  perl -0777 -pe '
    s{ (//[^\n]*) | (/\*.*?\*/) | (b?r(\#*)".*?"\4) | (b?"(?:\\.|[^"\\])*") | (b?\x27(?:\\u\{[0-9a-fA-F_]+\}|\\x[0-9a-fA-F]{2}|\\.|[^\x27\\])\x27) }
     { defined $1 || defined $2 ? " " : "\"\"" }gsex' "$1"
}

ws_rust=$(section Cargo.toml '[workspace.lints.rust]')
ws_clippy=$(section Cargo.toml '[workspace.lints.clippy]')
grep -qx 'unsafe_code="forbid"' <<<"$ws_rust" || bad 'workspace lints must set unsafe_code = "forbid"'
[[ -d "$FFI_CRATE" ]] || bad "$FFI_CRATE missing"

# The only workspace members outside crates/: exact paths, scanned with the same rules.
for t in tests/agent-vm tests/agent-regtest; do
  [[ -f "$t/Cargo.toml" ]] || bad "$t/Cargo.toml missing"
done
# crates/bbc-types/build.rs came from #8 (b3c894e). It only runs git rev-parse and sets
# BBC_COMMIT for --version; it generates and compiles no code. Any change to its bytes fails
# until this pin is reviewed and updated.
VERSION_BUILD="crates/bbc-types/build.rs"
VERSION_BUILD_SHA256="db1fa55ea553f2926379d260bcbf1c90951bf9e2bed027fba53d9ac97682e0a4"
for toml in crates/*/Cargo.toml tests/agent-vm/Cargo.toml tests/agent-regtest/Cargo.toml; do
  if [[ ! -f "$toml" && ( "$toml" == tests/agent-vm/Cargo.toml || "$toml" == tests/agent-regtest/Cargo.toml ) ]]; then continue; fi
  dir=$(dirname "$toml")
  if [[ "$dir" == "$FFI_CRATE" ]]; then
    want_rust=$( (sed 's/^unsafe_code="forbid"$/unsafe_code="allow"/' <<<"$ws_rust"; echo 'unsafe_op_in_unsafe_fn="deny"') | sort)
    want_clippy=$( (cat <<<"$ws_clippy"; echo 'undocumented_unsafe_blocks="deny"') | sort)
    [[ "$(section "$toml" '[lints.rust]')" == "$want_rust" ]] ||
      bad "$dir [lints.rust] must equal the workspace table with unsafe_code=\"allow\" + unsafe_op_in_unsafe_fn=\"deny\""
    [[ "$(section "$toml" '[lints.clippy]')" == "$want_clippy" ]] ||
      bad "$dir [lints.clippy] must equal the workspace table + undocumented_unsafe_blocks=\"deny\""
    grep -qE '^\[lints\]' "$toml" && bad "$dir must use its own [lints.rust]/[lints.clippy] tables"
  else
    [[ "$(section "$toml" '[lints]')" == 'workspace=true' ]] || bad "$dir does not inherit workspace lints ([lints] workspace = true)"
    grep -qE '^\[lints\.' "$toml" && bad "$dir has its own lint tables"
    while IFS= read -r f; do
      grep -q 'unsafe_code' "$f" && bad "$f mentions unsafe_code (only $FFI_CRATE may relax it)"
    done < <(rs_files "$dir")
  fi
  # Build scripts.
  if [[ -e "$dir/build.rs" || -L "$dir/build.rs" ]]; then
    if [[ "$dir/build.rs" == "$VERSION_BUILD" && -f "$VERSION_BUILD" && ! -L "$VERSION_BUILD" ]]; then
      [[ "$(sha256sum < "$VERSION_BUILD" | cut -d' ' -f1)" == "$VERSION_BUILD_SHA256" ]] \
        || bad "$VERSION_BUILD: differs from the pinned source-commit build script"
    else
      bad "$dir/build.rs: build scripts are not allowed"
    fi
  fi
  awk '/^\[package\]/{on=1;next} /^\[/{on=0} on' "$toml" | grep -qE '^\s*build\s*=' && bad "$toml sets a build script"
  # Out-of-tree source.
  while IFS= read -r f; do
    attrs "$f" | grep -qE '\bpath\s*=' && bad "$f uses #[path = ...]"
    # An attribute built from macro fragments (`#[$($a)*]`, `#[$m]`, `cfg_attr(.., $a)`) can
    # become #[path = ...] after expansion: no `$` inside any attribute (R4-M1). The
    # dep-info cross-check in ci.sh (scripts/check-build-inputs.py) is the backstop.
    attrs "$f" | grep -q '\$' && bad "$f builds an attribute from macro fragments (#[\$...])"
    perl -0777 -ne 's{//[^\n]*}{}g; s{/\*.*?\*/}{}gs; exit(/\binclude\s*!\s*[\(\[\{]/ ? 0 : 1)' "$f" &&
      bad "$f uses include!(...)"
    code_only "$f" | grep -qE '(^|[^A-Za-z0-9_])include([^A-Za-z0-9_]|$)' &&
      bad "$f names \`include\` (include!/alias): source from outside the checked tree"
  done < <(rs_files "$dir")
done

# No symlinks among crate sources: `find` does not follow them, so a linked file or crate
# directory would be compiled but never scanned.
while IFS= read -r l; do bad "$l is a symlink (crate sources must be plain files)"; done < <(find crates -type l)
[[ -L tests ]] && bad "tests is a symlink (crate sources must be plain files)"
for t in tests/agent-vm tests/agent-regtest; do
  if [[ -e "$t" || -L "$t" ]]; then
    while IFS= read -r l; do bad "$l is a symlink (crate sources must be plain files)"; done < <(find "$t" -type l)
  fi
done

# Manifest paths stay in the checked tree (R2-L1a). Parsed with a real TOML parser
# (python3 tomllib), so quoted/dotted keys and multi-line strings cannot hide a path.
command -v python3 >/dev/null || { echo "FAIL: python3 (3.11+, tomllib) is required"; exit 1; }
python3 - "$FFI_CRATE" <<'PY' || fail=1
import os, sys, tomllib
ffi = sys.argv[1]
root = os.path.realpath(".")
crates = sorted(d for d in os.listdir("crates") if os.path.isfile(os.path.join("crates", d, "Cargo.toml")))
members = {os.path.realpath(os.path.join("crates", d)) for d in crates}
targets = {"lib", "bin", "test", "bench", "example"}
dep_tables = {"dependencies", "dev-dependencies", "build-dependencies", "dev_dependencies", "build_dependencies"}
bad = 0
def fail(m):
    global bad
    print(f"FAIL: {m}")
    bad = 1
def walk(v, keys, out):
    if isinstance(v, dict):
        for k, x in v.items():
            walk(x, keys + [k], out)
    elif isinstance(v, list):
        for x in v:
            walk(x, keys, out)
    elif keys and keys[-1] == "path":
        out.append((keys, v))
with open("Cargo.toml", "rb") as f:
    rootm = tomllib.load(f)
ws = rootm.get("workspace", {})
# R4-L1: members are exactly crates/* plus two named test crates (cargo metadata re-checks
# this in ci.sh). No other path or glob is accepted.
AGENT_TESTS = ["tests/agent-vm", "tests/agent-regtest"]
WANT_MEMBERS = ["crates/*"] + AGENT_TESTS
if ws.get("members") != WANT_MEMBERS:
    fail(f"Cargo.toml: workspace.members must be exactly {WANT_MEMBERS!r}, got {ws.get('members')!r}")
for dm in ws.get("default-members", []) or []:
    if not isinstance(dm, str) or not os.path.realpath(dm).startswith(os.path.realpath("crates") + os.sep):
        fail(f"Cargo.toml: default-members entry {dm!r} is outside crates/")
# FFI crate lint tables, compared as data (INFO from the 2843932 re-check).
wl = ws.get("lints", {})
try:
    with open(os.path.join(ffi, "Cargo.toml"), "rb") as f:
        fl = tomllib.load(f).get("lints", {})
    want_rust = dict(wl.get("rust", {}), unsafe_code="allow", unsafe_op_in_unsafe_fn="deny")
    want_clippy = dict(wl.get("clippy", {}), undocumented_unsafe_blocks="deny")
    if fl != {"rust": want_rust, "clippy": want_clippy}:
        fail(f"{ffi}/Cargo.toml: [lints] must be the workspace tables with only the pinned FFI exceptions")
except Exception as e:
    fail(f"{ffi}/Cargo.toml: {e}")
for toml in ["Cargo.toml"] + [os.path.join("crates", d, "Cargo.toml") for d in crates] + [os.path.join(t, "Cargo.toml") for t in AGENT_TESTS]:
    here = os.path.realpath(os.path.dirname(toml) or ".")
    try:
        with open(toml, "rb") as f:
            m = tomllib.load(f)
    except Exception as e:
        fail(f"{toml}: not parseable as TOML: {e}")
        continue
    for k in ("patch", "replace"):
        if k in m:
            fail(f"{toml} has [{k}] (source substitution outside the policy)")
    pkg = m.get("package", {})
    if pkg.get("build") not in (None, False):
        fail(f"{toml} sets a build script (package.build)")
    if toml != "Cargo.toml" and here != os.path.realpath(ffi) and m.get("lints") != {"workspace": True}:
        fail(f"{toml}: [lints] must be exactly `workspace = true`")
    found = []
    walk(m, [], found)
    for keys, p in found:
        where = ".".join(str(k) for k in keys)
        if not isinstance(p, str) or not p:
            fail(f"{toml}: {where} is not a non-empty string")
            continue
        a = os.path.realpath(os.path.join(here, p))
        if len(keys) == 2 and keys[0] in targets:
            if not a.startswith(here + os.sep):
                fail(f"{toml}: {where} = {p!r} leaves the crate directory")
        elif (len(keys) == 3 and keys[0] in dep_tables) or \
             (len(keys) == 5 and keys[0] == "target" and keys[2] in dep_tables) or \
             (len(keys) == 4 and keys[:2] == ["workspace", "dependencies"]):
            if a not in members:
                fail(f"{toml}: path dependency {where} = {p!r} is not a workspace member under crates/ (no workspace lints, not scanned)")
        else:
            fail(f"{toml}: unexpected path key {where} = {p!r}")
sys.exit(bad)
PY

# FFI crate: no lowering of the unsafe-documentation lints; SAFETY comment on every unsafe.
if [[ -d "$FFI_CRATE" ]]; then
  while IFS= read -r f; do
    attrs "$f" | grep -E '\b(allow|expect|warn)\b' |
      grep -qE 'undocumented_unsafe_blocks|unsafe_op_in_unsafe_fn|clippy::(all|restriction|style|pedantic)\b|\bwarnings\b|\bunsafe_code\b' &&
      bad "$f lowers an unsafe-related lint"
    awk -v f="$f" '
      { line[NR]=$0 }
      /unsafe[ ]*(\{|impl)/ && $0 !~ /^[ ]*\/\// {
        ok=0; for (i=NR-15; i<=NR; i++) if (i>0 && line[i] ~ /SAFETY:/) ok=1
        if (!ok) { print "FAIL: " f ":" NR " unsafe without SAFETY comment"; bad=1 }
      }
      END { exit bad }' "$f" || fail=1
  done < <(rs_files "$FFI_CRATE")
fi

# Cargo configuration (R4-M2): the repo ships none. A `.cargo/config(.toml)` anywhere in
# the tree may only set the harmless [term] / [net] tables (parsed with tomllib); [patch],
# paths, [source], linker/runner, [build] rustdoc/rustflags/rustc, [env], [alias], [target]
# and everything else fail. (Config in $CARGO_HOME or above the checkout is the builder's
# own environment and out of scope; CI runs on a clean runner.)
while IFS= read -r c; do
  python3 - "$c" <<'PY' || bad "$c: Cargo config outside the allowlist ([term], [net] only)"
import sys, tomllib
try:
    with open(sys.argv[1], "rb") as f:
        cfg = tomllib.load(f)
except Exception as e:
    print(f"FAIL: {sys.argv[1]}: not parseable: {e}")
    sys.exit(1)
extra = sorted(set(cfg) - {"term", "net"})
if extra:
    print(f"FAIL: {sys.argv[1]}: keys {extra} are not allowed")
    sys.exit(1)
PY
done < <(find . -path ./target -prune -o -path ./contracts/target -prune -o -path ./fuzz/target -prune \
  -o -path ./tests/adversarial/target -prune -o \( -path '*/.cargo/config' -o -path '*/.cargo/config.toml' \) -print)
# Compiler-flag escape hatches.
while IFS= read -r t; do
  sed 's/#.*//' "$t" | grep -qiE '\brustflags\b' && bad "$t sets rustflags"
done < <(find . -path ./target -prune -o -path ./contracts/target -prune -o -path ./fuzz/target -prune \
  -o -path ./tests/adversarial/target -prune -o -name Cargo.toml -print)
lowering='(^|[[:space:]"'"'"'=])(--cap-lints|--allow|--warn|-A|-W)([[:space:]=]|[a-z])'
while IFS= read -r s; do
  [[ "$s" == ./scripts/check-unsafe.sh ]] && continue
  while IFS= read -r l; do
    code=${l%%#*}
    grep -qiE 'rustc|rustflags|cargo|clippy|RUSTDOCFLAGS' <<<"$code" || continue
    grep -qE -- "$lowering" <<<"$code" && bad "$s: lint-lowering flag: $l"
  done <"$s"
  while IFS= read -r l; do
    [[ "$s" == ./scripts/build-contracts.sh && "$l" == 'export RUSTFLAGS="-C link-arg=--max-memory=4194304"' ]] && continue
    # Agent contracts: the same single 4 MiB wasm memory maximum, exact file and exact line.
    [[ "$s" == ./scripts/build-agent-contracts.sh && "$l" == 'export RUSTFLAGS="-C link-arg=--max-memory=4194304"' ]] && continue
    # Release builds (not CI): path remapping for reproducible binaries, + static CRT for
    # musl. Exact lines only; $remap itself is pinned to its exact text below.
    [[ "$s" == ./scripts/release.sh && "$l" == '  RUSTFLAGS="$remap -C target-feature=+crt-static" \' ]] && continue
    [[ "$s" == ./scripts/release.sh && "$l" == '  RUSTFLAGS="$remap" \' ]] && continue
    bad "$s: RUSTFLAGS/RUSTDOCFLAGS set: $l"
  done < <(sed 's/#.*//' "$s" | grep -E '(RUSTFLAGS|RUSTDOCFLAGS|CARGO_ENCODED_RUSTFLAGS|CARGO_BUILD_RUSTFLAGS)\s*[:=]' || true)
done < <(find ./scripts ./.github -type f \( -name '*.sh' -o -name '*.yml' -o -name '*.yaml' \) 2>/dev/null)
# The only flags release.sh may put in RUSTFLAGS: --remap-path-prefix (exact definition).
if [[ -f scripts/release.sh ]]; then
  remap_want='remap="--remap-path-prefix=$work=/work --remap-path-prefix=$src=/bbc --remap-path-prefix=$tgt=/target --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$rustup_home=/rustup"'
  [[ "$(grep -c '^remap=' scripts/release.sh)" == 1 && "$(grep '^remap=' scripts/release.sh)" == "$remap_want" ]] \
    || bad "scripts/release.sh: remap= must be exactly the reviewed --remap-path-prefix list"
  grep -qE '^[[:space:]]*(remap\+=|export[[:space:]]+remap|declare|readonly|local)' scripts/release.sh \
    && bad "scripts/release.sh: remap must not be modified after its definition"
fi

# Guest contracts (separate wasm32 workspace): the only unsafe allowed is the host-import
# FFI inside contracts/bbc-contract-env (`mod ffi` + the `export!` macro's no_mangle).
if [[ -d contracts ]]; then
  while IFS= read -r f; do
    [[ "$f" == contracts/bbc-contract-env/* ]] && continue
    if grep -qE '\bunsafe\b|allow\(unsafe_code' "$f"; then bad "unsafe in $f"; fi
  done < <(find contracts -path contracts/target -prune -o -name '*.rs' -print)
fi
[[ $fail -eq 0 ]] && echo "check-unsafe: OK (unsafe only in $FFI_CRATE)"
exit $fail
