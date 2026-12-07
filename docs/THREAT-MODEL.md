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

## Delta: T1 crypto + T2 consensus (Wave 1, branch wave1-crypto-consensus)
* **ML-DSA single point of failure (R27-M1).** Every account's safety reduces to
  `verify_signature` on an unaudited crate. Mitigations: exact pin, NIST ACVP vectors,
  libcrux differential tests and fuzzing, 10^4 invalid-signature sweep. Residual: no
  audited, context-capable pure-Rust implementation exists; external audit required
  before mainnet.
* **Cross-scheme signature reuse (R27-L5).** Scheme id now bound into the tx signing
  message.
* **Key rotation to an unusable key (I-4).** Proof-of-possession message and check fixed in
  `bbc-crypto::keys`; `RotateKey` carries it (`pop`, verified against `key_epoch + 1`, so
  a proof cannot be replayed after the epoch moves) since T4.
* **Wallet seed theft at rest.** Argon2id + XChaCha20-Poly1305 keystore; bounded KDF params
  on open so a hostile file cannot exhaust memory; wrong password = tamper = one error.
* **PoW verifier mis-wiring (R27-L1).** `validate_header` rejects verifiers not bound to
  the chain params.
* **Fail-open consensus math (R27-L2).** Difficulty and base-fee failures reject the
  header.
* **ProgPoW epoch-cache DoS.** PoW checked last, only on connecting headers; epoch ≤
  parent epoch + 1 by construction; 4-slot LRU (~200 MiB at launch; tip-1..tip+1 pinned, single-flight builds); epochs above
  2047 fail closed. Residual: a peer can still force one 48 MiB cache build per new epoch
  on side branches at old epochs; T5 per-peer rate limiting must cover it.
* **ProgPoW conformance ambiguity.** Upstream prose/kernel/vectors disagree; we follow the
  published vectors. GPU miners (T6) must match the CPU verifier byte-for-byte or their
  blocks are rejected (lost revenue, not a consensus split, since all nodes run one
  verifier).
* **Rented hashpower at launch.** BBC-specific ProgPoW parameters raise switching cost; do
  not stop a determined attacker (SPEC §4.1.1, §4.11).
* **MTP under-supply (I-7).** MTP window derived from the header tree and length-checked.
* **Fee and vault accounting.** Nothing burned: base fee split exactly 50/50 per tx,
  miner half into the keyless miner smoothing pool (released `floor(pool/2880)` per block
  from the parent state, R-FE-M2), vault half to the vault, tips to the block's miner.
  Invariants: halves sum exactly; per-block and chain-level conservation including the
  pool; supply changes only by subsidy; release ≤ parent pool and never includes the
  block's own fees; exactly one settlement per height; vault payouts ≤ inflows (exact
  scaled accumulator, rounding down). Pool and vault have no admin key; the pool address
  and the vault address are refused as tx sender, recipient, call target, block miner,
  coinbase output, contract transfer/value target and genesis allocation (T4-3). Warm-up defeats
  just-in-time staking; unbonding delay bounds fast exits. Residual (SPEC §4.8.2,
  R-FM-M1): pure self-dealing recovers only ≈ (h + s)/2 per unit stuffed and is a loss at
  ε = 1; "always a loss" for a pure miner (`s = 0`) holds only for ε ≥ 0.25. At ε ≤ 0.1,
  base-fee ratcheting pays even at s = 0 (about +2% at h = 0.25 and +33% at h = 0.40
  under smoothing; the immediate rule is much worse). At ε ≥ 0.25, base-fee manipulation
  stays profitable only with very inelastic demand and a miner that also holds a large
  vault-stake share (e.g. h = 0.4, s = 0.25, ε = 0.25: +4.5%, down from +25.9% without
  smoothing). The ±12.5%/block fee-step denominator does not reduce that gain. Measured
  ε is a testnet go/no-go metric (revisit economics before mainnet if ε < about 0.25).
  Monitor, with alerts: top-1/5/10 effective vault-stake shares (alert if one entity has
  more than 25%); correlation of top miners with top stakers; sustained base-fee growth
  with blocks mostly above target from one miner; per-miner share of full blocks. Vault
  overflow is impossible for realistic supply (21 M BBC × 10^30 scale fits U256
  comfortably) but `MIN_STAKE` must be enforced by T4.
* **Block producer picks the env (review M-3 of 9e31795).** A producer lowering the base
  fee would move the pool/vault halves into tips it collects. `apply_block` derives the
  expected base fee from the parent record in state and rejects any other value; nodes
  build the env from the validated header (`BlockEnv::from_header`) and check the
  header's gas used, receipts root and state root after execution.
* **Storage deposits (review M-1/M-2 of 9e31795).** A contract cannot lock more of a
  caller's balance than the signed `max_storage_deposit`, and freeing someone else's
  storage refunds the original payer, so deposit farming pays nothing. State-dependent
  vault failures pay fees (L-1), so they cannot be spammed for free.
* **Regulatory.** Fee revenue to stakers raises securities risk (SPEC §11, lawyer
  question).

## Delta: T6 miner (Wave 2, branch wave2-t6-miner)

* **Unsafe surface.** GPU driver FFI is confined to `crates/bbc-gpu-ffi`; every other
  crate (including `bbc-miner-gpu` and `bbc-miner`) is `forbid(unsafe_code)`, and
  `scripts/check-unsafe.sh` rejects the out-of-band bypasses (build scripts, `#[path]`,
  `include!`, rustflags / `--cap-lints`, non-allowlisted `.cargo/config`, members outside
  `crates/`) as a text pass, and `scripts/check-build-inputs.py` backs it with the
  compiler's view (`cargo metadata` members/sources, rustc dep-info: every file a target
  read is inside its crate). Limits: Windows-only code and doctests are text-scanned only
  on the Linux CI runner; Cargo config outside the checkout is out of scope. Supply-chain item SC-7 (code that may use
  `unsafe`) should name `bbc-gpu-ffi`.
* **DLL planting (Windows).** Runtime DLLs load from System32 only; NVRTC only by absolute
  path after a pinned SHA3-256 check (or the user's explicit hash opt-in); no signature
  path (SECURITY.md, docs/MINING.md). A refused `SetDefaultDllDirectories` disables the GPU
  backends.
* **Lying node.** getwork v2 binds network, chain id, genesis and algorithm, and the miner
  rebuilds the header and coinbase commitment itself, so a node (or anyone on the path)
  cannot make it mine for another chain or payout. Plain-HTTP getwork is loopback-only.
* **Residual.** A malicious local node can still waste hashrate (stale or never-submitted
  work); pools need Stratum over TLS (not built).
