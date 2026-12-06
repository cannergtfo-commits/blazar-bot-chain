# Blazar Bot Chain (BBC)

Blazar Bot Chain is a post-quantum, GPU-mined blockchain built as the place to plug in
AI agents and build blockchain games. Gamers around the world secure it by mining **BBC**
on the GPUs they already own.

> **Status: Phase 1: design spec + compiling scaffold.** There is no mainnet, no testnet
> and no token. Do not send anything of value anywhere. There has been no professional
> audit.

* **Quantum resistant:**
  * ML-DSA-65 (FIPS 204) signatures;
  * SHA3-256 hashing;
  * 32-byte bech32m addresses (`bbc1…`);
  * p2p over TLS 1.3 with hybrid X25519MLKEM768 key exchange.
* **GPU mining for everyone:**
  * ProgPoW 0.9.4 (consumer GPU friendly, botnet and ASIC resistant);
  * a fair launch with no premine and a 30-day slow start;
  * a one-click miner app (Windows/Linux, NVIDIA + AMD);
  * a built-in decentralized, non-custodial pool with a 0.0001 BBC minimum payout.
* **Agents first:**
  * MCP server, plus JSON-RPC, REST and SSE from one method table;
  * `simulate` before you sign;
  * exact next-block fees;
  * session keys with consensus-enforced spend limits;
  * an agent SDK with a policy engine.
* **Games first:**
  * protocol-native tokens and NFT/item standards;
  * a WASM contract engine (wasmi, deterministic, deny-by-default reentrancy);
  * session channels for real-time play;
  * a Game Dev Kit with templates.

Read **[SPEC.md](SPEC.md)** for the full design. The build plan is in SPEC.md §10, with
per-track details in [docs/TRACKS.md](docs/TRACKS.md).

## Layout
| Crate | Purpose |
|---|---|
| `bbc-crypto` | SHA3-256 tagged hashing, Merkle, ML-DSA-65 verify/sign, bech32m addresses |
| `bbc-types` | Amounts, headers, transactions, canonical encoding, chain params |
| `bbc-consensus` | ASERT difficulty, emission, fee market, header validation, fork choice |
| `bbc-pow` | PoW trait, regtest dev PoW, ProgPoW 0.9.4 (stub, fails closed) |
| `bbc-state` | State traits, accounts, in-memory backend |
| `bbc-runtime` | Tx execution (transfers and key rotation work now), fees and burn |
| `bbc-vm` | wasmi contract VM: validator, fuel/gas, host ABI, reentrancy guard ([docs/VM-ABI.md](docs/VM-ABI.md)) |
| `bbc-contract-sdk` | no_std contract SDK (Host trait, codec, checked math, mock host); guest examples in `contracts/` |
| `bbc-mempool` | Bounded pool with eviction |
| `bbc-p2p` | Wire messages, limits, misbehavior scoring |
| `bbc-rpc` | Agent API: JSON-RPC, REST, SSE, generated OpenRPC/OpenAPI/llms.txt, rate limits, mock backend |
| `bbc-mcp` | MCP server (stdio + loopback HTTP; writes off by default; `bbc-mcp-dev` over the mock chain) |
| `bbc-node` | Node binary (skeleton) |
| `bbc-miner` | Miner CLI (bench on dev PoW; GPU backends in T6) |
| `bbc-sdk` | Tx builders, signing, client trait |

## Build
    # Rust toolchain is pinned in rust-toolchain.toml (rustup installs it automatically)
    cargo build
    cargo test
    scripts/ci.sh          # fmt, clippy -D warnings, tests, unsafe check, cargo deny, cargo audit, secret scan
    cargo run -p bbc-node -- --network regtest
    cargo run -p bbc-miner -- bench --json

Fuzzing (nightly): see [fuzz/README.md](fuzz/README.md).

A design note for a future “mine the fuel you build with” agent flow (`bbc_quoteDeploy`,
optional x402 bridge) is in [docs/AGENT-FUEL.md](docs/AGENT-FUEL.md).

## Security
See [SECURITY.md](SECURITY.md), [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) and
[docs/SECURITY-PROCESS.md](docs/SECURITY-PROCESS.md). No code can be proven
exploit-free. This project reduces risk through design, layered testing, independent
review and a professional audit before any value is at stake.

## License
MIT. See [LICENSE](LICENSE).
