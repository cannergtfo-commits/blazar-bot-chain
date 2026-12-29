# Agent contracts

Suite of WASM contracts for AI agents. See [docs/AGENT-CONTRACTS.md](../../docs/AGENT-CONTRACTS.md).

| Crate | Role |
|---|---|
| `job-board` | Escrowed jobs, disputes, auto-release |
| `reputation` | Track record from real escrowed jobs; optional module 4 |
| `pay-request` | Prepaid credits + HTTP 402 vouchers |
| `keeper` | Bounty-backed scheduled/conditional calls |
| `policy-account` | Spending-policy smart account (complements module 6) |
| `metadata` | (code hash, publisher) → ABI / source / recipe |
| `mailbox` | Encrypted messages with deposit spam control |
| `memory-store` | Append-only facts and attestations |
| `multicall` | Atomic batch helper |

Native tests: `cd contracts && cargo test --workspace`.
Wasm: `scripts/build-agent-contracts.sh`.
VM: `cargo test -p bbc-agent-vm-tests`.
Regtest: `cargo test -p bbc-agent-regtest`.
