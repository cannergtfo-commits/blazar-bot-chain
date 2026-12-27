#!/usr/bin/env bash
# quickstart-mine.sh: set up CPU mining on BBC mainnet (Linux x86_64) in about a minute.
#
#   scripts/quickstart-mine.sh --address bbc1... [--threads N] [--dir DIR]
#
# What it does
#   1. downloads the pinned bbc-node and bbc-miner (static musl, CPU) from the
#      v0.1.0-beta.2 GitHub release,
#   2. checks each file's SHA-256 against the values pinned below and refuses to run a
#      file that does not match,
#   3. writes a mainnet node.toml, starts the node, checks the genesis id, and waits
#      until the node has caught up with the chain,
#   4. mines to the address YOU pass in, until you press Ctrl+C (or --max-seconds).
#
# What it never does: create, read or ask for a key, wallet or password; send a
# transaction; send anything anywhere except the downloads from github.com and the
# node's normal peer-to-peer traffic. The miner only ever sees your payout ADDRESS.
# Get an address first (miner app or your own wallet): see AGENTS.md, "Wallet".
#
# Needs: bash, curl, sha256sum, Linux x86_64. Beta software; no earnings are promised.
set -euo pipefail

VERSION="0.1.0-beta.2"
BASE="https://github.com/cannergtfo-commits/blazar-bot-chain/releases/download/v$VERSION"
NODE_ASSET="bbc-node-linux-x86_64-musl-cpu"
NODE_SHA256="a6dc26f0dcd806d970e1dd922ce6807b664cbc56253a46e1f919d861858e1d3a"
MINER_ASSET="bbc-miner-linux-x86_64-musl-cpu"
MINER_SHA256="576d2ce0984ce791f1b106134d4f6b4b0e8103e25ccbb0bc5e8586f6c25f78f2"
GENESIS_ID="738bb68601a098ef8b43da612ea0ffd414ddccbb2d5372c822780c050f2991bd"
CHAIN_ID="3149922305"

ADDRESS=""
THREADS=1
DIR="$HOME/bbc-mainnet"
RPC_PORT=8645
P2P_PORT=18645
MAX_SECONDS=""
SYNC_TIMEOUT=900
DOWNLOAD_ONLY=0
MINE_BEFORE_SYNC=0

usage() {
  cat <<'EOF'
Usage: quickstart-mine.sh --address bbc1... [options]

  --address ADDR      your mainnet payout address (bbc1...). Required, never generated here.
  --threads N         CPU threads to mine with (default 1)
  --dir DIR           where files and chain data live (default ~/bbc-mainnet). Letters,
                      digits and . _ - / + : = @ % , only. An existing node.toml here is
                      reused only if it is the one this script wrote for the same ports;
                      otherwise the script refuses.
  --rpc-port N        local node RPC port, loopback only (default 8645)
  --p2p-port N        UDP port the node listens on (default 18645)
  --max-seconds S     stop mining after S seconds (default: until Ctrl+C)
  --sync-timeout S    stop waiting for the node to catch up after S seconds (default 900)
  --mine-before-sync  if the node has not caught up by then, mine anyway (default: stop)
  --download-only     download and verify the two binaries, then exit
  -h, --help          this text
EOF
}

die() { echo "error: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --address) [ $# -ge 2 ] || die "--address needs a value"; ADDRESS="$2"; shift 2 ;;
    --threads) [ $# -ge 2 ] || die "--threads needs a value"; THREADS="$2"; shift 2 ;;
    --dir) [ $# -ge 2 ] || die "--dir needs a value"; DIR="$2"; shift 2 ;;
    --rpc-port) [ $# -ge 2 ] || die "--rpc-port needs a value"; RPC_PORT="$2"; shift 2 ;;
    --p2p-port) [ $# -ge 2 ] || die "--p2p-port needs a value"; P2P_PORT="$2"; shift 2 ;;
    --max-seconds) [ $# -ge 2 ] || die "--max-seconds needs a value"; MAX_SECONDS="$2"; shift 2 ;;
    --sync-timeout) [ $# -ge 2 ] || die "--sync-timeout needs a value"; SYNC_TIMEOUT="$2"; shift 2 ;;
    --download-only) DOWNLOAD_ONLY=1; shift ;;
    --mine-before-sync) MINE_BEFORE_SYNC=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
done

for n in "$THREADS" "$RPC_PORT" "$P2P_PORT" "$SYNC_TIMEOUT"; do
  case "$n" in ''|*[!0-9]*) die "numeric option expected, got '$n'" ;; esac
done
[ "$THREADS" -ge 1 ] || die "--threads must be at least 1"
if [ -n "$MAX_SECONDS" ]; then
  case "$MAX_SECONDS" in ''|*[!0-9]*) die "--max-seconds needs a number" ;; esac
fi

[ "$(uname -s)" = "Linux" ] || die "this script is for Linux; on Windows see README.md ('Set up CPU mining in about a minute')"
case "$(uname -m)" in x86_64|amd64) ;; *) die "this script only has x86_64 binaries (found $(uname -m))" ;; esac
command -v curl >/dev/null || die "curl is required"
command -v sha256sum >/dev/null || die "sha256sum is required"

if [ "$DOWNLOAD_ONLY" -eq 0 ]; then
  [ -n "$ADDRESS" ] || { usage >&2; die "--address is required (this script never creates a wallet or key)"; }
  # Shape check only (bech32 character set); the miner checks the checksum and network.
  printf '%s' "$ADDRESS" | grep -Eq '^bbc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{38,90}$' \
    || die "'$ADDRESS' does not look like a BBC mainnet address (bbc1...)"
fi

[ -n "$DIR" ] || die "--dir must not be empty"
case "$DIR" in
  *[!A-Za-z0-9._/+:=@%,-]*) die "--dir may only contain letters, digits and . _ - / + : = @ % , (got: $DIR)" ;;
esac

for d in "$DIR" "$DIR/bin" "$DIR/data"; do
  [ ! -L "$d" ] || die "$d is a symlink. Refusing to use it; choose a real directory with --dir."
done
mkdir -p "$DIR/bin" "$DIR/data"
chmod 700 "$DIR" "$DIR/bin" "$DIR/data"

# Temp download file: removed on any exit, including Ctrl+C and kill. Stale ones from an
# earlier interrupted run are removed here (plain files only).
TMP_DL=""
trap 'rm -f "$TMP_DL"' EXIT
trap 'exit 130' INT TERM HUP
find "$DIR/bin" -maxdepth 1 -type f -name '.dl.*' -delete 2>/dev/null || true

fetch_verified() { # asset sha256
  local asset="$1" want="$2" path="$DIR/bin/$1" got tmp
  [ ! -L "$path" ] || die "$path is a symlink. Refusing to use it; remove it and run again."
  [ ! -e "$path" ] || [ -f "$path" ] || die "$path exists but is not a regular file. Refusing to use it; remove it and run again."
  if [ -f "$path" ]; then
    got="$(sha256sum "$path" | cut -d' ' -f1)"
    if [ "$got" = "$want" ]; then echo "ok (already downloaded, sha256 matches): $asset"; return 0; fi
    echo "existing $asset does not match the pinned sha256; downloading again" >&2
  fi
  echo "downloading $asset"
  # fresh, unpredictable temp file in the same directory (mktemp creates it exclusively,
  # so it is never a symlink), then renamed into place only after the hash matches
  tmp="$(mktemp "$DIR/bin/.dl.XXXXXX")" || die "could not create a temporary file in $DIR/bin"
  TMP_DL="$tmp"
  curl -fL --proto '=https' --tlsv1.2 --retry 3 -sS -o "$tmp" "$BASE/$asset" \
    || { rm -f "$tmp"; die "download failed: $BASE/$asset"; }
  got="$(sha256sum "$tmp" | cut -d' ' -f1)"
  if [ "$got" != "$want" ]; then
    rm -f "$tmp"
    die "SHA-256 mismatch for $asset (got $got, expected $want). Refusing to run it."
  fi
  [ ! -L "$path" ] || { rm -f "$tmp"; die "$path is a symlink. Refusing to replace it."; }
  [ ! -e "$path" ] || [ -f "$path" ] || { rm -f "$tmp"; die "$path is not a regular file. Refusing to replace it."; }
  chmod 0755 "$tmp"
  mv -f "$tmp" "$path"
  TMP_DL=""
  echo "ok (sha256 matches): $asset"
}

fetch_verified "$NODE_ASSET" "$NODE_SHA256"
fetch_verified "$MINER_ASSET" "$MINER_SHA256"
NODE="$DIR/bin/$NODE_ASSET"
MINER="$DIR/bin/$MINER_ASSET"

if [ "$DOWNLOAD_ONLY" -eq 1 ]; then
  echo "download-only: done. Binaries are in $DIR/bin"
  exit 0
fi

RPC="http://127.0.0.1:$RPC_PORT/rpc"
rpc_call() { # method params-json
  curl -s -m 10 -H 'content-type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" "$RPC"
}

# Busy-port check: (1) a TCP connect to the port, (2) the listener list from ss, if present.
# Anything listening there means stop, even if it does not answer /health.
port_busy() { # port
  local p="$1"
  if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then return 0; fi
  if command -v ss >/dev/null 2>&1; then
    if ss -Hltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]\$p\$"; then return 0; fi
  fi
  if curl -s -m 2 "http://127.0.0.1:$p/health" >/dev/null 2>&1; then return 0; fi
  return 1
}
if port_busy "$RPC_PORT"; then
  die "port 127.0.0.1:$RPC_PORT is already in use. Stop what is using it or pick --rpc-port."
fi

CONF="$DIR/node.toml"
write_conf() { # $1 = file
  cat > "$1" <<EOF
network = "mainnet"
data_dir = "$DIR/data"
p2p_bind = "0.0.0.0:$P2P_PORT"
rpc_bind = "127.0.0.1:$RPC_PORT"
rpc_allow_writes = true   # lets the miner on THIS machine submit blocks; the RPC stays loopback-only
seeds = ["64.23.185.55:18645", "146.190.24.206:18645", "192.241.250.20:18645"]   # built-in mainnet seeds

[log]
file = "node.log"         # inside data_dir
EOF
}
if [ -L "$CONF" ]; then
  die "$CONF is a symlink. Refusing to use it."
elif [ -e "$CONF" ]; then
  # Reuse an existing config only if it is exactly what this script writes for these
  # settings (so a second run in the same folder works). Anything edited or foreign is
  # refused; it is never overwritten.
  EXPECTED="$CONF.expected.$$"
  write_conf "$EXPECTED"
  if cmp -s "$EXPECTED" "$CONF"; then
    rm -f "$EXPECTED"
    echo "using existing $CONF (identical to the one this script writes)"
  else
    rm -f "$EXPECTED"
    die "$CONF exists and differs from the config this script would write (other network, ports or settings). Not changing it. Move it away, or use another --dir / matching --rpc-port and --p2p-port."
  fi
else
  write_conf "$CONF"
fi

NODE_PID=""
cleanup() {
  rm -f "$TMP_DL"
  if [ -n "$NODE_PID" ] && kill -0 "$NODE_PID" 2>/dev/null; then
    echo "stopping the node (pid $NODE_PID)"
    kill "$NODE_PID" 2>/dev/null || true
    wait "$NODE_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

echo "starting the node (log: $DIR/data/node.log)"
"$NODE" --config "$CONF" > "$DIR/node.out" 2> "$DIR/node.err" &
NODE_PID=$!

up=0
for _ in $(seq 1 60); do
  kill -0 "$NODE_PID" 2>/dev/null || { cat "$DIR/node.err" >&2; die "the node exited; see $DIR/node.err"; }
  if curl -s -m 2 "http://127.0.0.1:$RPC_PORT/health" >/dev/null 2>&1; then up=1; break; fi
  sleep 1
done
[ "$up" -eq 1 ] || die "the node did not answer within 60 s; see $DIR/node.err"

info="$(rpc_call bbc_chainInfo '{}')"
printf '%s' "$info" | grep -q "\"genesis_id\":\"$GENESIS_ID\"" \
  || die "genesis id mismatch: the node is not on the BBC mainnet this script expects. Refusing to mine."
printf '%s' "$info" | grep -q "\"chain_id\":$CHAIN_ID" || die "chain id mismatch (expected $CHAIN_ID). Refusing to mine."
printf '%s' "$info" | grep -q '"network":"mainnet"' || die "the node is not on mainnet. Refusing to mine."
echo "node is on BBC mainnet (genesis $GENESIS_ID, chain id $CHAIN_ID)"

# Wait until the tip is recent (a node that is still syncing has an old tip).
echo "waiting for the node to catch up (up to $SYNC_TIMEOUT s)"
start="$(date +%s)"
synced=0
h=""
while :; do
  now="$(date +%s)"
  info="$(rpc_call bbc_chainInfo '{}')"
  h="$(printf '%s' "$info" | grep -o '"best_height":[0-9]*' | head -1 | cut -d: -f2)"
  if [ -n "$h" ] && [ "$h" -gt 0 ]; then
    blk="$(rpc_call bbc_getBlock "{\"id_or_height\":$h}")"
    ts="$(printf '%s' "$blk" | grep -o '"timestamp":[0-9]*' | head -1 | cut -d: -f2)"
    if [ -n "$ts" ] && [ $((now - ts)) -le 600 ]; then synced=1; break; fi
    echo "  height $h, still syncing"
  else
    echo "  waiting for the first blocks"
  fi
  [ $((now - start)) -lt "$SYNC_TIMEOUT" ] || break
  kill -0 "$NODE_PID" 2>/dev/null || die "the node exited; see $DIR/node.err"
  sleep 5
done
if [ "$synced" -eq 1 ]; then
  echo "node is caught up at height $h"
else
  if [ "$MINE_BEFORE_SYNC" -eq 1 ]; then
    echo "warning: the node has not caught up after $SYNC_TIMEOUT s; mining anyway because --mine-before-sync was given (blocks may come out stale)" >&2
  else
    die "the node has not caught up after $SYNC_TIMEOUT s. Not mining (a stale tip wastes work). Check the network, raise --sync-timeout, or pass --mine-before-sync."
  fi
fi

echo "mining to $ADDRESS on $THREADS CPU thread(s). Press Ctrl+C to stop."
args=(mine --address "$ADDRESS" --backend cpu --threads "$THREADS" --rpc "$RPC" \
      --genesis-hash "$GENESIS_ID" --log-file "$DIR/miner.jsonl")
if [ -n "$MAX_SECONDS" ]; then args+=(--max-seconds "$MAX_SECONDS"); fi
set +e
"$MINER" "${args[@]}"
rc=$?
set -e
echo "miner exited with code $rc (0 = finished or stopped; see 'bbc-miner mine --help' for the others)"
exit "$rc"
