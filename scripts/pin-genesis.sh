#!/usr/bin/env bash
# Launch-day step: pin the mainnet genesis headline, print the mainnet genesis id, pin that
# id too, and rebuild the Linux release artifacts + SHA256SUMS.
#
#   scripts/pin-genesis.sh "<headline>" [--timestamp EPOCH] [--out DIR] [--force] [--no-test] [--no-build] [--no-commit]
#   scripts/pin-genesis.sh --help
#
# Guards (a mistake changes the chain, so the script is strict):
#   * the headline is the first argument that is not an option; it may not start with "-"
#     (so `--help` can never become the headline); 1..=128 printable ASCII bytes, no
#     leading/trailing space;
#   * the git tree must be clean (tracked files) and MAINNET_GENESIS_MESSAGE must still be
#     `None`; a re-pin needs --force;
#   * after the edit, crates/bbc-types/src/params.rs must differ from HEAD ONLY in the three
#     marked statements (MAINNET_GENESIS_TIMESTAMP, MAINNET_GENESIS_MESSAGE and
#     MAINNET_GENESIS_ID); nothing else in that file or any other file may change (the tests
#     that mention the timestamp read the constant); a failure before the commit restores
#     the file;
#   * --timestamp EPOCH (Unix seconds, digits only) sets the genesis time in the same commit
#     as the headline and the id (the id commits the timestamp). It must be at most 10
#     minutes in the past and at most 7 days ahead of now: a genesis time in the past makes
#     ASERT think the chain is behind schedule (floor difficulty until it catches up);
#   * a build needs a fresh --out directory (empty or missing), so a pre-pin binary can never
#     be mixed into the launch release.
#
# Steps:
# 1. Check the headline and the tree. 2. Rewrite MAINNET_GENESIS_MESSAGE (the statement
# after the `PIN-GENESIS-MESSAGE` marker). 3. Print the mainnet genesis id
# (`bbc-node --print-genesis --network mainnet`) and write it to MAINNET_GENESIS_ID (the
# statement after `PIN-GENESIS-ID`): nodes and the miner then insist on that genesis.
# 4. rustfmt, verify the diff. 5. Run the genesis / mainnet-gate tests (unless --no-test).
# 6. Commit that one file locally (unless --no-commit). Never pushes.
# 7. scripts/release.sh (unless --no-build): Linux builds + SHA256SUMS in --out.
#    Windows: run scripts/release.ps1 on a Windows PC at the same commit, copy its
#    windows-x86_64/ folder into the same release dir, then `scripts/release.sh --sums-only
#    --out DIR` to refresh SHA256SUMS.
#
# Without --timestamp the timestamp already in params.rs is kept. Mainnet starts only when
# timestamp, message and id are pinned. Starting nodes is a separate, manual step.
set -euo pipefail
cd "$(dirname "$0")/.."

usage() {
  echo 'usage: scripts/pin-genesis.sh "<headline>" [--timestamp EPOCH] [--out DIR] [--force] [--no-test] [--no-build] [--no-commit]' >&2
  echo '       (the headline may not start with "-"; see the header of this script)' >&2
}
msg=""; have_msg=0; ts=""; out=""; force=0; do_test=1; do_build=1; do_commit=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) sed -n '2,/^set -euo pipefail/{/^set -euo/!p}' "$0"; exit 0 ;;
    --timestamp) ts="${2:?--timestamp needs Unix seconds}"; shift 2 ;;
    --out) out="${2:?--out needs a dir}"; shift 2 ;;
    --force) force=1; shift ;;
    --no-test) do_test=0; shift ;;
    --no-build) do_build=0; shift ;;
    --no-commit) do_commit=0; shift ;;
    -*) echo "unknown option: $1 (a headline may not start with \"-\")" >&2; usage; exit 2 ;;
    *)
      if [[ $have_msg == 1 ]]; then echo "more than one headline given (quote it)" >&2; usage; exit 2; fi
      msg="$1"; have_msg=1; shift ;;
  esac
done
if [[ $have_msg == 0 || -z "$msg" ]]; then usage; exit 2; fi
if [[ -n "$ts" ]]; then
  now="$(date +%s)"
  if ! [[ "$ts" =~ ^[1-9][0-9]{9}$ ]]; then echo "--timestamp must be Unix seconds (10 digits), got: $ts" >&2; exit 2; fi
  if (( ts < now - 600 )); then echo "refusing: --timestamp $ts is more than 10 minutes in the past (now $now); ASERT would treat the chain as behind schedule" >&2; exit 2; fi
  if (( ts > now + 604800 )); then echo "refusing: --timestamp $ts is more than 7 days ahead (now $now)" >&2; exit 2; fi
fi

params=crates/bbc-types/src/params.rs
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "not a git work tree" >&2; exit 1; }
if [[ $do_commit == 1 ]] && { [[ -z "$(git config user.name || true)" ]] || [[ -z "$(git config user.email || true)" ]]; }; then
  echo "refusing: no git identity (user.name / user.email) is set, so the commit would fail; set it, or pass --no-commit" >&2
  exit 1
fi
if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
  echo "refusing: tracked files have uncommitted changes (commit or stash first)" >&2
  exit 1
fi
if [[ $do_build == 1 ]]; then
  if [[ -z "$out" ]]; then echo "a build needs --out DIR (a fresh directory, e.g. /workspace/bbc-release/0.1.0-beta.1-launch)" >&2; exit 2; fi
  if [[ -e "$out" && -n "$(ls -A "$out" 2>/dev/null)" ]]; then
    echo "refusing: --out $out is not empty (use a fresh directory so no pre-pin file is mixed in)" >&2
    exit 1
  fi
fi

# Rewrites the statement after a marker; prints nothing. Env: BBC_PIN_MARK, BBC_PIN_NAME,
# BBC_PIN_VAL, BBC_PIN_FORCE.
rewrite() {
  python3 - "$params" <<'PY'
import os, re, sys
mark, name, val, force = (os.environ[k] for k in ("BBC_PIN_MARK", "BBC_PIN_NAME", "BBC_PIN_VAL", "BBC_PIN_FORCE"))
lit = val.replace("\\", "\\\\").replace('"', '\\"')
path = sys.argv[1]
src = open(path, encoding="utf-8").read()
pat = re.compile(
    r'(// ' + re.escape(mark) + r'[^\n]*\n)pub const ' + re.escape(name) + r': Option<&str> =\s*'
    r'(None|Some\(\s*"(?:[^"\\]|\\.)*"\s*,?\s*\));\n')
ms = list(pat.finditer(src))
if len(ms) != 1:
    sys.exit(f"{mark} marker / statement not found exactly once in {path}")
m = ms[0]
if m.group(2) != "None" and force != "1":
    sys.exit(f"{name} is already pinned: {m.group(2)}; a re-pin changes the chain, pass --force if that is intended")
new = m.group(1) + f'pub const {name}: Option<&str> = Some("{lit}");\n'
open(path, "w", encoding="utf-8").write(src[:m.start()] + new + src[m.end():])
PY
}

# Rewrites the MAINNET_GENESIS_TIMESTAMP statement to Some(<BBC_PIN_TS>), grouped with
# underscores like the rest of the file (1_797_195_600).
rewrite_ts() {
  python3 - "$params" <<'PY'
import os, re, sys
ts = os.environ["BBC_PIN_TS"]
path = sys.argv[1]
src = open(path, encoding="utf-8").read()
pat = re.compile(r'(// PIN-GENESIS-TIMESTAMP[^\n]*\n)pub const MAINNET_GENESIS_TIMESTAMP: Option<u64> = Some\([0-9_]+\);\n')
ms = list(pat.finditer(src))
if len(ms) != 1:
    sys.exit(f"PIN-GENESIS-TIMESTAMP marker / statement not found exactly once in {path}")
g = f"{int(ts):,}".replace(",", "_")
m = ms[0]
open(path, "w", encoding="utf-8").write(src[:m.start()] + m.group(1) + f"pub const MAINNET_GENESIS_TIMESTAMP: Option<u64> = Some({g});\n" + src[m.end():])
PY
}

# Only the three pin statements may differ from HEAD: blank both in the old and new text and
# compare the rest byte for byte; and no other file may have changed.
verify_diff() {
  local others
  others="$(git status --porcelain --untracked-files=no | grep -v " $params\$" || true)"
  if [[ -n "$others" ]]; then echo "unexpected changes outside $params:" >&2; echo "$others" >&2; return 1; fi
  git show "HEAD:$params" > "$tmpdir/old.rs"
  python3 - "$tmpdir/old.rs" "$params" <<'PY'
import re, sys
pat = re.compile(r'(// PIN-GENESIS-(?:MESSAGE|ID)[^\n]*\n)pub const MAINNET_GENESIS_(?:MESSAGE|ID): Option<&str> =\s*(?:None|Some\(\s*"(?:[^"\\]|\\.)*"\s*,?\s*\));\n|(// PIN-GENESIS-TIMESTAMP[^\n]*\n)pub const MAINNET_GENESIS_TIMESTAMP: Option<u64> = Some\([0-9_]+\);\n')
old, new = (open(p, encoding="utf-8").read() for p in sys.argv[1:3])
blank = lambda m: (m.group(1) or m.group(2)) + "<pin>\n"
bo, bn = pat.sub(blank, old), pat.sub(blank, new)
if len(pat.findall(old)) != 3 or len(pat.findall(new)) != 3 or bo != bn:
    sys.exit("params.rs differs from HEAD outside the three pin statements")
PY
}

tmpdir="$(mktemp -d)"
armed=1
cleanup() {
  local rc=$?
  rm -rf "$tmpdir"
  if [[ $rc != 0 && $armed == 1 ]]; then
    git reset -q -- "$params" 2>/dev/null || true   # unstage (a failed git commit leaves it staged)
    git checkout HEAD -- "$params" 2>/dev/null || true   # the tree was clean before the edit
    echo "failed: $params restored to HEAD (unstaged)" >&2
  fi
}
trap cleanup EXIT

# 0. The timestamp (optional): written first, because the genesis id commits it.
if [[ -n "$ts" ]]; then
  BBC_PIN_TS="$ts" rewrite_ts
  echo "pinned genesis timestamp: $ts ($(date -u -d "@$ts" '+%Y-%m-%dT%H:%M:%SZ'))"
fi

# 1. The headline.
BBC_GENESIS_MSG="$msg" python3 - <<'PY'
import os, sys
msg = os.environ["BBC_GENESIS_MSG"]
b = msg.encode("utf-8")
if msg.startswith("-"):
    sys.exit('headline may not start with "-"')
if not (1 <= len(b) <= 128) or any(c < 0x20 or c > 0x7e for c in b) or msg != msg.strip(" "):
    sys.exit("headline must be 1..128 printable ASCII characters, no leading/trailing space "
             f"(got {len(b)} bytes)")
PY
BBC_PIN_MARK=PIN-GENESIS-MESSAGE BBC_PIN_NAME=MAINNET_GENESIS_MESSAGE BBC_PIN_VAL="$msg" BBC_PIN_FORCE=$force rewrite
echo "pinned headline (${#msg} chars): $msg"
rustfmt --edition 2024 "$params"

# 2. The genesis id this headline gives, pinned as the expected id.
gen="$(cargo run --locked -q -p bbc-node --bin bbc-node -- --print-genesis --network mainnet)"
id="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["genesis_id"])' "$gen")"
[[ "$id" =~ ^[0-9a-f]{64}$ ]] || { echo "bad genesis id from --print-genesis: $gen" >&2; exit 1; }
BBC_PIN_MARK=PIN-GENESIS-ID BBC_PIN_NAME=MAINNET_GENESIS_ID BBC_PIN_VAL="$id" BBC_PIN_FORCE=1 rewrite
rustfmt --edition 2024 "$params"
verify_diff
echo "mainnet genesis:"
cargo run --locked -q -p bbc-node --bin bbc-node -- --print-genesis --network mainnet

# 3. Tests (they also check the pinned id equals the real genesis id).
if [[ $do_test == 1 ]]; then
  cargo test --locked -p bbc-types --lib params
  cargo test --locked -p bbc-node --lib config
  cargo test --locked -p bbc-node --test cli
  cargo test --locked -p bbc-miner --lib
  cargo test --locked -p bbc-miner-ui --lib settings
fi

# 4. Commit. The restore trap stays armed until the commit succeeded (LP-21).
if [[ $do_commit == 1 ]]; then
  git add "$params"
  git commit -q -m "launch: pin the mainnet genesis timestamp, headline and id" \
    -m "MAINNET_GENESIS_TIMESTAMP = $(sed -n 's/^pub const MAINNET_GENESIS_TIMESTAMP: Option<u64> = \(.*\);$/\1/p' "$params")" \
    -m "MAINNET_GENESIS_MESSAGE = \"$msg\"" -m "MAINNET_GENESIS_ID = \"$id\"" -- "$params"
  echo "committed $(git rev-parse --short HEAD) (local only; not pushed)"
fi
armed=0

if [[ $do_build == 1 ]]; then
  if [[ $do_commit == 1 ]]; then
    scripts/release.sh --out "$out"
  else
    scripts/release.sh --allow-dirty --out "$out"
  fi
fi
