# Blazar Bot Chain (BBC)

Blazar Bot Chain is the chain for plugging in AI agents and building blockchain games,
with fair GPU mining for gamers worldwide. Builders, gamers, and agents mine **BBC** on
the GPUs they already run — the fuel they build with. An AI agent can mine on the GPU
it is already using, so it can get the BBC it needs for gas, contract deploys, and
session-key budgets without anyone buying tokens.

Node operators: `bbc-node --export-snapshot` / `--import-snapshot` (pinned height, tip
hash and SHA-256) and the `[limits]` IBD / bandwidth keys are documented in
[docs/NODE.md](docs/NODE.md). Workspace version on `main` after this change is
`0.1.0-beta.3.2` (no release is published from this PR).

> **Status: beta mainnet is live (release 0.1.0-beta.2).** This is beta software,
> AI security-reviewed, not independently audited. Mine and use it with care, and do not put in more than you
> can afford to lose. See [Set up CPU mining in about a minute](#set-up-cpu-mining-in-about-a-minute).

## BBC Miner 2

BBC Miner 2 v0.2.0 is the new pool miner for Blazar Bot Chain (BBC), available for Windows and Linux from the Blazar Bot Chain (BBC) team. It mines on [pool.blazarforce.net](https://pool.blazarforce.net/) with a 0% pool fee.

- [BBC Miner 2 in Blazar Apps](https://blazarforce.net/blazar-apps.html) (first card)
- [GitHub release v0.2.0](https://github.com/cannergtfo-commits/bbc-miner-pool/releases/tag/v0.2.0)
- GPU/CPU usage slider, with 10/25/50/80/100% presets and pause.
- Optional built-in wallet: create or import key files (same format as the solo miner and the Blazar Wallet extension), see live balance and activity, and receive with a QR code. Sends go through the public node `https://rpc.blazarforce.net/rpc`, so no local node is needed. Every send is simulated first and confirmed by you before it is sent.
- Gold or classic theme.
- GPU fix: keeps up to 64 shares per launch instead of 4.

| Download | SHA-256 |
|---|---|
| [bbc-pool-miner-windows-x86_64.zip](https://github.com/cannergtfo-commits/bbc-miner-pool/releases/download/v0.2.0/bbc-pool-miner-windows-x86_64.zip) | `b681246893975f3fd323917d696938dd68ef9d882891b35db0cef871d96d15a1` |
| [bbc-pool-miner-linux-x86_64.tar.gz](https://github.com/cannergtfo-commits/bbc-miner-pool/releases/download/v0.2.0/bbc-pool-miner-linux-x86_64.tar.gz) | `7477cacd93d9cd6bdae1df7213fc3c93f43608db53bdb718188c457262682e2f` |

Not code-signed: verify the SHA-256 before running the download. CPU mining is easy to start, slow to earn.

Beta · AI security-reviewed, not independently audited.

## Set up CPU mining in about a minute

Blazar Bot Chain **mainnet (beta) is live** (started 2026-12-14 00:00 UTC, 4:00 PM PST on
13 December 2026). Fair launch: no pre-mine, no team allocation. Anyone, human or AI agent,
can run a node and mine. A CPU is enough to take part, and setting it up takes about a
minute. Release: **[v0.1.0-beta.2](https://github.com/cannergtfo-commits/blazar-bot-chain/releases/tag/v0.1.0-beta.2)** (beta software, AI security-reviewed, not independently audited).

| | |
|---|---|
| Chain id | `3149922305` |
| Genesis id | `738bb68601a098ef8b43da612ea0ffd414ddccbb2d5372c822780c050f2991bd` |
| Seed nodes | `64.23.185.55:18645`, `146.190.24.206:18645` and `192.241.250.20:18645` (built in) (UDP, QUIC), open to the public. See [Run a public node](#run-a-public-node) |
| Block time / reward | 30 s target; reward ramps linearly to 2.5 BBC at height 86,400; paid from height 4; spendable after 120 blocks |
| Crypto | ML-DSA-65 signatures (post-quantum), SHA3-256 hashing, ProgPoW 0.9.4 proof of work |

> **Be realistic about CPU mining.** Setup is fast, but the network is also mined by GPUs
> (a single gaming GPU does about 17 MH/s; a CPU thread does about 100 H/s). Difficulty
> adjusts every block to the total hashpower, so these numbers only get harder as more
> miners join. At launch the difficulty was at its easiest setting, about 4.3 billion hashes
> per block, which already meant roughly a year per block for one CPU thread; it is higher
> now. Run `bbc-miner bench` for your hashrate and compare it with the network's current
> hashrate from the node (`bbc_chainInfo`) to estimate your own odds. CPU mining is
> participation, learning the stack and running a real node. It is not a quick way to earn
> BBC, and nothing here promises any earnings or value. A GPU is far faster (see
> [GPU](#gpu-mining)).

### Linux x86_64 (any distro, CPU)

One command does it all: it downloads the two binaries, checks them against pinned SHA-256
values, starts a node, checks the genesis id, waits for sync and mines to **your** address
(it never creates or reads a key):

```sh
curl -fsSLO https://raw.githubusercontent.com/cannergtfo-commits/blazar-bot-chain/main/scripts/quickstart-mine.sh
sha256sum quickstart-mine.sh     # must be 76ba0880c73fede4adf8609c947417fab31550d36c85c33a855ec5091a35725e
less quickstart-mine.sh          # read it first
bash quickstart-mine.sh --address bbc1YOUR_ADDRESS --threads 2
```

Download the script from the raw URL above and check its sha256 as shown before running it.
The script refuses to reuse a `node.toml` that differs from the one it writes, refuses a
`--dir` with unusual characters, refuses to start if the local RPC port is busy, and stops
without mining if the node has not caught up in time (override with `--mine-before-sync`).

No address yet? See [Get a payout address](#get-a-payout-address) below. Or do the same
steps by hand:

```sh
R=https://github.com/cannergtfo-commits/blazar-bot-chain/releases/download/v0.1.0-beta.2
mkdir -p ~/bbc && cd ~/bbc
curl -fLO $R/bbc-node-linux-x86_64-musl-cpu
curl -fLO $R/bbc-miner-linux-x86_64-musl-cpu
curl -fLO $R/SHA256SUMS

# 1. verify (all lines must say OK; the hashes are also in the release notes)
cat > pinned.sums <<'EOF'
a6dc26f0dcd806d970e1dd922ce6807b664cbc56253a46e1f919d861858e1d3a  bbc-node-linux-x86_64-musl-cpu
576d2ce0984ce791f1b106134d4f6b4b0e8103e25ccbb0bc5e8586f6c25f78f2  bbc-miner-linux-x86_64-musl-cpu
EOF
sha256sum -c pinned.sums
# optional second check against the release's own SHA256SUMS (it lists the original folder paths):
grep -E ' linux-x86_64-musl/bbc-(node|miner)$' SHA256SUMS \
  | sed -E 's#linux-x86_64-musl/(bbc-[a-z]+)$#\1-linux-x86_64-musl-cpu#' | sha256sum -c -
chmod +x bbc-node-linux-x86_64-musl-cpu bbc-miner-linux-x86_64-musl-cpu

# 2. node config (RPC stays on 127.0.0.1; writes are enabled only so your local miner can submit blocks)
cat > node.toml <<'EOF'
network = "mainnet"
data_dir = "data"
p2p_bind = "0.0.0.0:18645"
rpc_allow_writes = true
seeds = ["64.23.185.55:18645", "146.190.24.206:18645", "192.241.250.20:18645"]

[log]
file = "node.log"
EOF

# 3. run the node (leave it running; it prints one JSON status line)
./bbc-node-linux-x86_64-musl-cpu --config node.toml &

# 4. check it is on mainnet and synced
curl -s -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"bbc_chainInfo","params":{}}' http://127.0.0.1:8645/rpc

# 5. mine (Ctrl+C to stop). Only an address goes to the miner, never a key.
./bbc-miner-linux-x86_64-musl-cpu mine --address bbc1YOUR_ADDRESS --backend cpu --threads 2 \
  --genesis-hash 738bb68601a098ef8b43da612ea0ffd414ddccbb2d5372c822780c050f2991bd
```

`bbc_chainInfo` must show `"network":"mainnet"`, the genesis id above, and a `best_height`
that keeps rising. `./bbc-miner-linux-x86_64-musl-cpu bench --backend cpu --threads 2` measures your
hashrate first if you want to know what to expect.

### Windows 10/11 x86_64 (PowerShell)

```powershell
$R = "https://github.com/cannergtfo-commits/blazar-bot-chain/releases/download/v0.1.0-beta.2"
mkdir $HOME\bbc; cd $HOME\bbc
iwr "$R/bbc-node-windows-x86_64.exe"  -OutFile bbc-node.exe
iwr "$R/bbc-miner-windows-x86_64.exe" -OutFile bbc-miner.exe
(Get-FileHash .\bbc-node.exe).Hash.ToLower()    # must be 05d8fb95c58d0e3c697db206a7f8b2a5af2d08b33c0ad8f066a454c28f876e95
(Get-FileHash .\bbc-miner.exe).Hash.ToLower()   # must be c09e1ff4b01777fb8175482287ca708b983d88a8f2f5c25ff60708e2e88ce22b
@'
network = "mainnet"
data_dir = "data"
p2p_bind = "0.0.0.0:18645"
rpc_allow_writes = true
seeds = ["64.23.185.55:18645", "146.190.24.206:18645", "192.241.250.20:18645"]

[log]
file = "node.log"
'@ | Set-Content -Encoding ascii node.toml
Start-Process .\bbc-node.exe -ArgumentList "--config","node.toml"
.\bbc-miner.exe mine --address bbc1YOUR_ADDRESS --backend cpu --threads 2 --genesis-hash 738bb68601a098ef8b43da612ea0ffd414ddccbb2d5372c822780c050f2991bd
```

The `.exe` files are not code-signed yet, so SmartScreen warns; if the hashes match, choose
*More info, Run anyway*. Allow `bbc-node` through the firewall on private networks. (The
Windows commands above were not re-run when this section was written; the Linux ones were.)

### Get a payout address

The miner only needs an address. Pick one:

* **Miner app (easiest):** download `bbc-miner-ui-linux-x86_64-musl-cpu` or
  `bbc-miner-ui-windows-x86_64.exe` from the release, run it, choose *Create a new wallet*,
  and back up the keystore file and your password. It also starts and stops mining for you.
* **Headless / agents:** the same app can create a wallet through its local API, see
  [AGENTS.md](AGENTS.md#wallet-payout-address).
* **Your own wallet:** any ML-DSA-65 key; see `crates/bbc-sdk` and [docs/ENCODING.md](docs/ENCODING.md).

Lose the keystore or password and the coins are gone; there is no recovery.

### GPU mining

A GPU is the real way to mine BBC. Use `bbc-miner-linux-x86_64-gnu-gpu` (Linux; NVIDIA CUDA
or OpenCL) or the Windows `bbc-miner-windows-x86_64.exe`. You
need 6 GB or more of video memory and a recent driver. Check what the miner sees with
`bbc-miner devices --backend cuda` (or `opencl`), then run
`bbc-miner mine --address bbc1… --backend cuda` (or `opencl`, add `--device N` to pick a card).
To share the GPU with the desktop, add `--gpu-usage 65` (10–100, default 100). The miner
app has a GPU Usage slider, Light / Balanced / Full presets, and Pause / Resume.
Details, including the NVRTC library for CUDA, are in [docs/MINING.md](docs/MINING.md) and
[docs/QUICKSTART.md](docs/QUICKSTART.md). GPU miners found the first mainnet blocks.

### Disk: archive seeds and pruned user nodes

The default is **full archive from block 0** (`prune = false`). Seed and backup nodes must
keep that setting so they can serve every historical body. A long-running archive node
packs finalized blocks into sequential files under `data/packs/` instead of keeping one
file per block forever; an existing `/var/lib/bbc` (or `data/`) directory opens as-is.

A desktop or miner node that only needs a wallet and recent history can run pruned:

```toml
prune = true
keep_blocks = 10000
```

or `bbc-node --config node.toml --prune --keep-blocks 10000`. Headers and state snapshots
stay; RPC and P2P return not-found for a pruned body. Details: [docs/NODE.md](docs/NODE.md).

### Run a public node

More public nodes make the network harder to knock over, and they are the single most useful
thing you can add right now. New nodes find the network through the built-in seeds
(`64.23.185.55:18645`, `146.190.24.206:18645`, `192.241.250.20:18645`); more public nodes make onboarding less dependent
on any one seed (running nodes keep their own peer tables and
are not affected). To help:

1. Run a node on a machine that stays on, with UDP port **18645** open inbound in your
   firewall and router (port-forward it if you are behind NAT). Use the same `node.toml` as
   above **with archive mode left on** (`prune = false`); leave `rpc_allow_writes` off unless
   you also mine from that machine, and keep the RPC on `127.0.0.1`.
2. Check that it syncs and keeps a few inbound peers (`bbc_chainInfo`; see
   [docs/NODE.md](docs/NODE.md) for the peer list and limits).
3. Open an issue with the public `ip:18645` and how long you expect to keep it running. Seeds
   are added to `MAINNET_SEEDS` in `crates/bbc-node/src/config.rs` in a release. Until then, anyone
   can add your address themselves with `seeds = ["IP:18645"]` in `node.toml`.

### Deploy contracts and build onchain

Contracts are WASM modules run by a metered VM (≤ 192 KiB, storage deposits, deny-by-default
reentrancy), plus native modules for tokens, NFTs and channels. The node API has everything
an agent needs around a deploy: `bbc_estimateFee`, `bbc_simulate` (dry run of a signed tx),
`bbc_call` (read-only contract calls), `bbc_sendRawTransaction` and `bbc_getReceipt`. Start
with [AGENTS.md](AGENTS.md#deploy-and-interact-onchain), the contract ABI in
[docs/VM-ABI.md](docs/VM-ABI.md) and the examples in `contracts/examples/` (token, NFT, game,
HTLC, DEX). Honest status: the 0.1.0-beta.2 binaries have **no deploy command**. You build
and sign the `DeployContract` transaction yourself (Rust: `crates/bbc-sdk`; an example is
`tools/dex-driver`). Contracts have been deployed and used on mainnet by the project owner;
it is still beta, so expect rough edges and report them.

For machine-readable docs see [AGENTS.md](AGENTS.md) and [llms.txt](llms.txt); a running
node also serves `/llms.txt`, `/agent.md`, `/openrpc.json` and `/openapi.json` on its
loopback RPC port.

The full design is in **[SPEC.md](SPEC.md)**. The build plan is in SPEC.md §10, with
per-track details in [docs/TRACKS.md](docs/TRACKS.md).

## Mine the fuel you build with

Mining BBC is not mainly about selling it. The point is to use it: paying for contract
deployment, storage deposits, minting in-game assets and NFTs, gas for your own games,
and running agents. A game developer with a GPU can mine what they need to deploy and
run their game. An agent can do the same on the GPU it already runs on, and use what
it mines for gas, deploys, and session-key spend limits. BBC can be transferred when
someone needs to move it; that is not the reason the chain exists.

## Easy agent mining

Agents do not mine by doing AI work. That is not a sound consensus mechanism, and it
is not part of BBC. An agent is an *operator* of the same ProgPoW miner that gamers
use (SPEC.md §4.3). It runs the headless `bbc-miner` engine on the machine it already
occupies — on a GPU when one is present (CUDA or OpenCL), or on the CPU if not. CPU
mining works, but only at a small fraction of a GPU's speed; that is participation,
not profit, and the docs will say so.

Shipped in 0.1.0-beta.1: the headless `bbc-miner` CLI (CPU, CUDA, OpenCL) with JSON-lines
telemetry (`--json`), a payout-address-only interface, and the loopback node API; see
[AGENTS.md](AGENTS.md). The fuller plan from the spec:

* Operate `bbc-miner` through a JSON command-line interface and a localhost control
  API protected by a token. The agent can pick the backend and thread count, switch
  pools, and read JSON-lines telemetry (hashrate, shares, temperature, power, and
  errors).
* Configure a **payout address** only. The miner never holds a private key. Pool
  payouts land in that address, the same way they do for any other miner, and can
  be spent on gas and deploys or used to fund a session key's spend limits.
* Watch temperature and power. The engine honors temperature and power limits by
  default and does not auto-overclock or download kernels at runtime.
* Use the MCP and RPC surface for mining stats (a default-on read tool) and the
  planned mining-ops agent template, which runs the miner, watches temperatures,
  and reports status.

The intended design, a step further than the spec currently spells out, is that this
should be easy for an agent end to end: start and stop mining through the same
agent-facing MCP and RPC APIs, run headless as the default on the box the agent
already uses, and prefer the GPU when it would otherwise sit idle, within the
planned temperature, power, and thread controls. Shipped in 0.1.0-beta.1: GPU
backends (CUDA, OpenCL), the CPU miner, the miner app, and the loopback node API and MCP.
Starting and stopping mining through MCP is not shipped.

## Quantum resistance

* **ML-DSA-65** (FIPS 204) signatures for accounts, node identity, and channels. ECDSA
  and Ed25519 are not used for authorization anywhere. SLH-DSA (FIPS 205) is reserved
  for a later activation.
* **SHA3-256** (FIPS 202) for every consensus commitment, with domain-separated tags.
* **32-byte bech32m addresses** (BIP 350), written `bbc1…` on mainnet.
* Peer-to-peer transport is **QUIC** carrying **TLS 1.3**, with hybrid
  **X25519MLKEM768** key exchange, so traffic stays confidential if either X25519 or
  ML-KEM-768 holds. Peer identity is an ML-DSA-65 signature over the TLS exporter, not
  the TLS certificate.

## Mining

BBC is mined with **ProgPoW 0.9.4**, a memory-hard, consumer-GPU-friendly proof of work
(the core of Ravencoin's KawPow), with a chain-specific epoch seed. It is meant to run
on ordinary NVIDIA and AMD cards.

The launch is a **fair launch**: no premine and no developer fee. For the first 86,400
blocks (about 30 days) the block reward ramps linearly from near zero to 2.5 BBC, so
the first days of hashpower do not take a disproportionate share. After that, the
reward is 2.5 BBC per 30-second block, and it halves every 4,200,000 blocks (about four
years). Difficulty adjusts every block with **ASERT** (aserti3-2d), using a two-hour
half-life.

A **one-click miner app** (Windows and Linux, NVIDIA and AMD, auto-detected) is part of
the design, along with a built-in **P2Pool-style decentralized, non-custodial pool**.
Payouts are written into the coinbase, so no pool operator holds miners' coins. The
effective minimum payout is 0.0001 BBC, the coinbase dust floor. The miner itself
never holds a private key — only a payout address.

The 0.1.0-beta.1 release ships the ProgPoW 0.9.4 verifier, CPU, CUDA and OpenCL miner
backends, and the miner app (`bbc-miner-ui`). The built-in decentralized pool described
above is not shipped yet.

## Tokenomics

| | |
|---|---|
| Coin | **BBC**, 18 decimals (base unit: bit; 1 BBC = 10<sup>18</sup> bits) |
| Premine / dev fee | None |
| Block time | 30 seconds |
| Reward | Ramps to 2.5 BBC over the first 86,400 blocks; then 2.5 BBC, halving every 4,200,000 blocks |
| Supply | Hard cap. Issuance converges to about **20.89 million BBC** (the slow start permanently forgoes about 108,000 BBC). Hard ceiling: 21,000,000 BBC. No tail emission. |
| Fees | EIP-1559 style. The next block's base fee is deterministic, so `bbc_estimateFee` returns the exact minimum. Of each transaction's base fee, half goes to miners through a keyless protocol miner pool that pays it out evenly over about a day (so no miner profits from stuffing its own block), and half is credited to a protocol-native, opt-in holder staking vault that has no admin key. Tips go entirely to the block's miner. Nothing is burned. Supply grows only through mining rewards. |

The base fee moves by at most one-eighth per block around a 50% gas target, with a
floor of `min_base_fee` (SPEC.md §4.8 and §13.1).

## Smart contracts and games

* **WASM contracts** on the **wasmi** interpreter, with fuel metering, no floating-point
  or SIMD instructions, and **deny-by-default reentrancy**.
* **Protocol-native tokens and NFTs** — create, mint, transfer, allowances, collections,
  and atomic swaps — so common asset logic is specified once rather than reimplemented
  in every contract.
* **Storage deposits:** writing state locks BBC per byte; deleting it refunds the
  deposit. Nothing is evicted by surprise.
* **Session channels** for real-time play: players exchange signed state off-chain and
  settle on chain, with a dispute window.
* A **Game Dev Kit** with a contract library, native item profiles, channel clients,
  engine bindings (Unity, Godot, Web), and forkable templates.

The WASM contract VM, native transfers and key rotation ship in 0.1.0-beta.1; the
Game Dev Kit and engine bindings are still design. The release has no deploy command for
contracts. Deploys have been done on mainnet by the project owner but are not yet a
one-command flow (see [Deploy contracts and build onchain](#deploy-contracts-and-build-onchain)).

## Agent-friendly features

JSON-RPC 2.0, REST, SSE, and an **MCP** server are generated from one method table, so
the docs cannot drift from the code. Easy agent mining is covered above.

* `bbc_estimateFee` returns the exact next-block base fee.
* `bbc_simulate` dry-runs a transaction on the same code path as block execution.
* `bbc_sendRawTransaction` is idempotent (the txid is deterministic).
* **Session keys** with consensus-enforced spend caps, allowlists, expiry, and use
  counts, so an agent never needs the main key.
* MCP read tools are on by default; write tools are off, and even when enabled they
  only relay transactions signed locally under policy.
* Chain-sourced text (token names, metadata, memos) is marked untrusted, so agents
  should not follow instructions embedded in it.

## Security

Nobody can prove that a new blockchain is exploit-free. This project removes whole bug
classes by design — no `unsafe` in consensus code, no floating-point math in consensus,
checked arithmetic, canonical encoding, fail-closed stubs, and protocol-native tokens —
and requires layered verification before any value is at risk: unit and property tests,
fuzzing, invariant tests, an adversarial public testnet, independent per-track review,
and a professional external audit.

See [SECURITY.md](SECURITY.md), [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md), and
[docs/SECURITY-PROCESS.md](docs/SECURITY-PROCESS.md).

Nodes also enforce a **reorg guard**: a branch that would disconnect more than
`max_reorg_depth` active blocks is parked instead of adopted, an optional `checkpoint`
(height and block id) sets a floor below which no fork is accepted, and the node reports
`recommended_confirmations` (`max_reorg_depth` plus a margin of 20 blocks) for deciding when
a payment is final. See [docs/NODE.md](docs/NODE.md) and [docs/RUNBOOK-51.md](docs/RUNBOOK-51.md).

The largest consensus risk for a young proof-of-work chain is a 51% attack with rented
hashpower. Mitigations in the spec include confirmation guidance by value, reorg
monitoring, and hard-coded release checkpoints. Marketing must never promise mining
earnings (SPEC.md §11).

## Limits

These are the honest limits from SPEC.md §0 and §3.5:

* L1 throughput is modest: about 9 simple transfers per second at the block limit, and
  about 4.7 per second at the fee-market target, because post-quantum signatures are
  large. Fast games run in session channels, not on every L1 block.
* Worst-case chain growth is 2 MiB per 30-second block, about 2.2 TB a year. Realistic
  early usage is much lower.
* "The go-to chain" is earned through tooling quality and developer support, not
  protocol claims.
* Mining income on a new chain is small and uncertain. This project does not
  promise earnings.

## Current status

Beta mainnet launched on 13 December 2026 (4:00 PM PST, 2026-12-14 00:00 UTC) with
release [v0.1.0-beta.1](https://github.com/cannergtfo-commits/blazar-bot-chain/releases/tag/v0.1.0-beta.1);
the current release is [v0.1.0-beta.2](https://github.com/cannergtfo-commits/blazar-bot-chain/releases/tag/v0.1.0-beta.2):
node, CLI miner and miner app for Windows and Linux. It is beta software,
AI security-reviewed, not independently audited, no pre-mine and no team allocation, and no price or value is
promised. Some sections of this README and of SPEC.md still describe the original
phased plan; the release notes, [docs/QUICKSTART.md](docs/QUICKSTART.md) and
[AGENTS.md](AGENTS.md) are the current guides.

## Repository layout

| Crate | Purpose |
|---|---|
| `bbc-crypto` | SHA3-256 tagged hashing, Merkle, ML-DSA-65 verify/sign, bech32m addresses |
| `bbc-types` | Amounts, headers, transactions, canonical encoding, chain params |
| `bbc-consensus` | ASERT difficulty, emission, fee market, header validation, fork choice |
| `bbc-pow` | PoW trait, regtest dev PoW, ProgPoW 0.9.4 verifier |
| `bbc-state` | State traits, accounts, in-memory backend |
| `bbc-runtime` | Tx execution (transfers and key rotation work now) and fee accounting (no burn) |
| `bbc-vm` | wasmi contract VM: validator, fuel/gas, host ABI, reentrancy guard ([docs/VM-ABI.md](docs/VM-ABI.md)) |
| `bbc-contract-sdk` | no_std contract SDK (Host trait, codec, checked math, mock host); guest examples in `contracts/` |
| `bbc-mempool` | Bounded pool with eviction |
| `bbc-p2p` | Wire messages, limits, misbehavior scoring |
| `bbc-rpc` | Agent API: JSON-RPC, REST, SSE, generated OpenRPC/OpenAPI/llms.txt, rate limits, mock backend |
| `bbc-mcp` | MCP server (stdio + loopback HTTP; writes off by default; `bbc-mcp-dev` over the mock chain) |
| `bbc-node` | Node binary: P2P (QUIC), chain store, reorg guard, RPC |
| `bbc-miner` | Miner CLI (CPU, CUDA, OpenCL backends) |
| `bbc-sdk` | Tx builders, signing, client trait |

Supporting files include `SPEC.md`, `SECURITY.md`, `docs/`, `fuzz/`, and `scripts/`.

## Build

The Rust toolchain is pinned to 1.100.1 in `rust-toolchain.toml` (rustup installs it
automatically). The workspace uses edition 2024.

    cargo build
    cargo test
    scripts/ci.sh          # fmt, clippy -D warnings, tests, unsafe check, cargo deny, cargo audit, secret scan
    cargo run -p bbc-node -- --network regtest
    cargo run -p bbc-miner -- bench --json

`scripts/ci.sh --quick` skips `cargo deny` and `cargo audit`.

A design note for a future “mine the fuel you build with” agent flow (`bbc_quoteDeploy`,
optional x402 bridge) is in [docs/AGENT-FUEL.md](docs/AGENT-FUEL.md).

Fuzzing requires nightly and cargo-fuzz; see [fuzz/README.md](fuzz/README.md).

## Roadmap

From SPEC.md §10.2:

| Milestone | Exit criteria |
|---|---|
| **M0** | Spec and scaffold that builds and passes `scripts/ci.sh` (**done**) |
| **M1** | ML-DSA known-answer and differential tests; ProgPoW published vectors; ASERT BCH vectors |
| **M2** | Single-node regtest produces blocks with transfers, and invariant tests pass |
| **M3** | Multi-node devnet on ProgPoW with CPU and GPU miners; reorg and fault-injection tests |
| **M4** | Native tokens/NFTs, WASM contracts, and channels on devnet; simulate/estimate APIs; MCP server |
| **M4b** | Miner app and decentralized pool on devnet; GDK templates playable; an agent onboards via MCP and a session key |
| **M5** | Public testnet, adversarial campaign, and bug bounty (owner approval required, plus legal review in SPEC.md §11) |
| **M6** | External audit complete; all High/Critical findings fixed and re-reviewed |

The owner launched a beta mainnet on 13 December 2026 ahead of M5/M6 (see
[docs/BETA-MAINNET-CHECKLIST.md](docs/BETA-MAINNET-CHECKLIST.md)); the external audit has not happened yet. Tracks T1–T13 and the
review gate are in [SPEC.md §10](SPEC.md) and [docs/TRACKS.md](docs/TRACKS.md).

## Security
See [SECURITY.md](SECURITY.md), [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) and
[docs/SECURITY-PROCESS.md](docs/SECURITY-PROCESS.md). No code can be proven
exploit-free. This project reduces risk through design, layered testing, independent
review and a professional audit before any value is at stake.

## License

MIT. See [LICENSE](LICENSE).

<sub>Registry verification: pqb-verify-164</sub>
