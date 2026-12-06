# Blazar Bot Chain (BBC)

Blazar Bot Chain is the chain for plugging in AI agents and building blockchain games,
with fair GPU mining for gamers worldwide. Builders, gamers, and agents mine **BBC** on
the GPUs they already run — the fuel they build with. An AI agent can mine on the GPU
it is already using, so it can get the BBC it needs for gas, contract deploys, and
session-key budgets without anyone buying tokens.

> **Status: Phase 1 — design spec plus a compiling Rust scaffold.** There is no mainnet,
> no testnet, and no token. Do not send anything of value anywhere. There has been no
> professional audit.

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

The planned agent path, from the spec:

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
planned temperature, power, and thread controls. None of that ships in Phase 1.
GPU backends, the miner app, and agent onboarding are later tracks (T6, T11, and
T13).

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

In this Phase 1 scaffold, `bbc-miner` can bench the regtest development proof of work.
GPU backends and the miner app are later tracks (T6 and T11). On `main`, the ProgPoW
0.9.4 verifier is still a fail-closed stub.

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

Most of this is still design. In the scaffold, the contract VM is a fail-closed stub;
native transfers and key rotation already execute and are unit-tested.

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

Phase 1 is a written specification and a compiling Rust workspace (milestone M0 in
SPEC.md §10.2). Native transfers and key rotation execute and are unit-tested;
everything else returns `Unsupported` / `NotImplemented`. There is no testnet, no
mainnet, and no BBC token. Treat every binary as experimental and keep funds at zero.

## Repository layout

| Crate | Purpose |
|---|---|
| `bbc-crypto` | SHA3-256 tagged hashing, Merkle, ML-DSA-65 verify/sign, bech32m addresses |
| `bbc-types` | Amounts, headers, transactions, canonical encoding, chain params |
| `bbc-consensus` | ASERT difficulty, emission, fee market, header validation, fork choice |
| `bbc-pow` | PoW trait, regtest dev PoW, ProgPoW 0.9.4 (stub, fails closed) |
| `bbc-state` | State traits, accounts, in-memory backend |
| `bbc-runtime` | Tx execution (transfers and key rotation work now) and fee accounting (no burn) |
| `bbc-vm` | wasmi contract VM: validator, fuel/gas, host ABI, reentrancy guard ([docs/VM-ABI.md](docs/VM-ABI.md)) |
| `bbc-contract-sdk` | no_std contract SDK (Host trait, codec, checked math, mock host); guest examples in `contracts/` |
| `bbc-mempool` | Bounded pool with eviction |
| `bbc-p2p` | Wire messages, limits, misbehavior scoring |
| `bbc-rpc` | Agent API: JSON-RPC, REST, SSE, generated OpenRPC/OpenAPI/llms.txt, rate limits, mock backend |
| `bbc-mcp` | MCP server (stdio + loopback HTTP; writes off by default; `bbc-mcp-dev` over the mock chain) |
| `bbc-node` | Node binary (skeleton) |
| `bbc-miner` | Miner CLI (bench on dev PoW; GPU backends in T6) |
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

Mainnet is only on the owner's explicit decision, after M6. Tracks T1–T13 and the
review gate are in [SPEC.md §10](SPEC.md) and [docs/TRACKS.md](docs/TRACKS.md).

## Security
See [SECURITY.md](SECURITY.md), [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) and
[docs/SECURITY-PROCESS.md](docs/SECURITY-PROCESS.md). No code can be proven
exploit-free. This project reduces risk through design, layered testing, independent
review and a professional audit before any value is at stake.

## License

MIT. See [LICENSE](LICENSE).
