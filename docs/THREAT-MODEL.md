# Threat model (v0, Phase 1)

## Assets
* Users' BBC and native tokens and NFTs.
* Correctness of consensus: no inflation, no invalid state accepted.
* Liveness.
* Miners' rewards.
* Privacy of peers (IP to identity).
* Agents' delegated authority (session keys).

## Adversaries
| Adversary | Capabilities assumed |
|---|---|
| Hashpower attacker | Rents or owns up to >50% of hashrate for hours (NiceHash-class) |
| Network attacker | Controls many IPs and ASNs, can delay or partition traffic, runs sybil nodes |
| Malicious peer | Sends arbitrary bytes and maximally expensive valid-looking data |
| Malicious contract author | Deploys any WASM that passes validation and calls host functions adversarially |
| Malicious user / bot | Sends any tx, front-runs, spams at fee floor, abuses RPC |
| Quantum adversary (future) | Breaks ECDH/ECDSA/RSA, Grover-speeds hashing; records traffic today |
| Supply-chain attacker | Publishes a malicious crate version or compromises a dependency |
| Prompt-injection attacker | Plants instructions in token names, metadata or memos to hijack agents |
| Fake-miner distributor | Ships a trojaned "BBC miner" to gamers |

## Trust assumptions
* An honest hashrate majority for safety beyond the confirmation depth.
* Standardized primitives (SHA3, ML-DSA, ML-KEM, X25519) are secure as specified. Hybrid
  key exchange needs only one of X25519 or ML-KEM to hold.
* At least one honest peer reachable (anti-eclipse design).
* Users protect their main keys. Session keys limit the damage when agents are
  compromised.

## Out of scope / residual risks (documented, not solved)
* Sustained 51% attacks reorg the chain (PoW property). See SPEC §4.11.
* Selfish mining above roughly 25–33% of hashrate.
* Miner-influenced timestamps and block hashes.
* Contract-level logic bugs in third-party contracts. Native modules reduce this risk for
  assets, but cannot remove it from custom DeFi.
* Off-chain game servers and centralized third-party pools.

See SPEC §8 for the threat → mitigation table. Each track appends its own delta here in
its PR.
