# Build tracks: interfaces, acceptance tests, gates

Every track:
* Works on branch `track/<id>-<name>`.
* Touches only its own crates, plus additive changes to shared types agreed in a PR to
  `bbc-types`.
* Passes `scripts/ci.sh` and the review gate in SPEC.md §10.3.

Interfaces that already exist in the scaffold are marked ✅. Anything consensus-critical
(encoding, hashing tags, params, gas constants) changes only through a reviewed PR that
updates SPEC.md in the same commit.

## T1 Crypto (`bbc-crypto`)
**Interfaces:**
* ✅ `hash::tagged_hash`, `hash::merkle_root`, `Hash32`.
* ✅ `sig::{SigScheme, verify_signature, contexts}`.
* ✅ `address::{Address, Network}`.
* ✅ `sig::signing::MlDsa65Keypair` (feature `signing`).

**Work:**
* Hedged signing (`sign_randomized` with OS RNG).
* NIST ACVP ML-DSA-65 keyGen/sigGen/sigVer vectors.
* Differential test vs `libcrux-ml-dsa` or `aws-lc-rs` (10^5 random cases plus edge
  cases).
* SLH-DSA-SHA2-128s behind an inactive scheme id.
* Encrypted keystore (Argon2id + XChaCha20-Poly1305), zeroize on drop.
* Fuzz targets for signature and PK decode.

**Acceptance:**
* All ACVP vectors pass.
* Zero differential mismatches.
* Verifying 10^4 random invalid signatures never panics.
* The keystore round-trips, and a wrong password fails in constant-ish time.
* `cargo deny` stays clean with the new deps.

**Wave 1 status (branch `wave1-crypto-consensus`):** ✅ hedged signing; ✅ ACVP keyGen
(25) / sigGen (60) / sigVer (30) pass; ✅ libcrux differential (0 mismatches; 10^3 per CI
run, 10^4 run once, 10^5 ignored test); ✅ 10^4 invalid signatures; ✅ keystore;
✅ `SecretSeed`, key-rotation types + PoP; ✅ fuzz `verify_sig_differential`.
Not done: SLH-DSA (scheme id stays reserved/inactive); PK-decode fuzz is covered by the
existing `verify_sig` target only.

## T2 Consensus + PoW (`bbc-consensus`, `bbc-pow`)
**Interfaces:**
* ✅ `PowAlgorithm`, `verifier_for`, `search`.
* ✅ `next_target`, `work_from_target`.
* ✅ `block_reward`, `total_issued`.
* ✅ `next_base_fee`.
* ✅ `validate_header`.
* ✅ `fork_choice::should_reorg`.

**Work:**
* ProgPoW 0.9.4: Keccak-f[800], KISS99, FNV1a, light cache and DAG, period program
  generation, light verification.
* Chain index with reorg handling, genesis builder, release checkpoints.
* Multi-output coinbase (≤1,024 outputs, 0.0001 BBC dust floor) for T11.
* Evaluate random tie-breaking.

**Acceptance:**
* The published ProgPoW 0.9.4 test vectors pass. Our seed tag is tested separately with
  vectors we generate and pin.
* BCH aserti3-2d vectors pass (ported to 30 s / 2 h).
* Property test: target always in `[1, pow_limit]`.
* Reorg tests: a deeper equal-work fork does not switch, and a more-work fork switches
  even if it has fewer blocks.
* Supply invariant: Σ coinbase ≤ `total_issued(h)` + fees.

**Wave 1 status (branch `wave1-crypto-consensus`):** ✅ ProgPoW 0.9.4 light verifier (all
8 published hash vectors + primitive vectors) with per-chain `ProgPowParams` (BBC proposal
flagged, own pinned vectors); ✅ BCH aserti3-2d runs 01–12 + 30 s/2 h port + properties;
✅ `ChainIndex` reorg tests; ✅ coinbase settlement, 50/50 fee split, vault math, supply
invariants; ✅ fail-closed math (R27-L2), verifier binding (R27-L1); ✅ fuzz
`verify_header_pow`. Not done: genesis builder, release checkpoints, random tie-breaking
(evaluated: SPEC §4.6 keeps first-seen; recommend uniform-random among equal-work tips
received within one block interval, decide with T3 relay data).

## T3 P2P + Mempool (`bbc-p2p`, `bbc-mempool`)
**Interfaces:** ✅ `Message`, limits, `Violation`/`penalty`; ✅ `Mempool`, `PoolLimits`.

**Work:**
* quinn + rustls (aws-lc-rs) with X25519MLKEM768 only.
* ML-DSA identity proof over the TLS exporter.
* Canonical message codec with caps.
* addrman (buckets by /16, /32, ASN), anchors, feelers.
* Header-first sync and compact blocks.
* Stateful mempool admission, RBF, expiry.
* **Storage-deposit UX (deferred from T4, review of 18007ae).** `bbc_simulate` (and
  `bbc_estimateFee` where a gas limit or call is given) must report the
  `max_storage_deposit` cap the tx would need for the writes it actually performs, so
  wallets can sign that full post-write slot deposit (SPEC §7.1, R2-L1) and warn when
  `cap + max fee > balance`. A mempool admission check that the sender can fund the
  signed cap is **not** required: the cap is an upper bound the sender agreed to, not a
  reservation, and reserving it would reject honest txs that sign a generous cap. A tx
  whose sender cannot fund the deposit still fails at execution, fee-paying, with
  nothing written. Leave any stricter mempool deposit check to a later, carefully
  designed T3 change if one is wanted at all.

**Acceptance:**
* Handshake fails when the exporter signature belongs to a different session (MITM
  test).
* Non-hybrid TLS groups are rejected.
* Each codec is fuzzed for at least 1 h with no crash.
* An eclipse simulation with 90% attacker addresses still keeps ≥1 honest outbound peer
  in ≥99% of runs.
* Mempool memory stays bounded under a 10^6-tx flood.

**Status (branch `wave2-t3-node`):** implemented; acceptance tests: `bbc-p2p`
`mitm_relay_of_identity_proof_is_rejected`, `non_hybrid_groups_rejected`,
`eclipse_simulation_keeps_an_honest_outbound_peer`; adversarial `million_tx_flood_stays_bounded`;
codec fuzz targets `p2p_decode` and `p2p_handshake`. 1 h acceptance runs (2026-12-06,
18:25:54–19:25:55 America/Los_Angeles, in parallel, one process each, address sanitizer,
binaries from HEAD 5c6527c, corpus and artifacts under `/var/tmp/bbc-t3-1hfuzz`; seeded
from the 45 s smoke corpora). Both clean: no crashes, no timeouts (`slowest_unit_time_sec`
0), no artifacts.

| Target | Runs | Time | cov | ft | corp | exec/s | peak RSS | new units |
|---|---:|---:|---:|---:|---|---:|---:|---:|
| `p2p_decode` | 231,321,880 | 3601 s | 1267 | 3810 | 530 / 107 KiB | 64,238 | 556 MiB | 368 |
| `p2p_handshake` | 216,696 | 3601 s | 1325 | 2936 | 300 / 30 KiB | 60 | 397 MiB | 241 |

`p2p_handshake` is slower because 1 in 8 inputs signs an ML-DSA-65 proof. A leftover
`crash-bcdeee15…` artifact from 16:59 PT on an older binary (15 bytes) does not reproduce
on 5c6527c.
Node wiring, limits and deferrals: [NODE.md](NODE.md).

**Merging with `wave2-t6-miner` (getwork v2 / coinbase).** This branch adopted T6's
c440ab5 proposal as consensus: `coinbase_id` (tag `BBC/v1/coinbase`, chain_id u32 ‖ height
u64 ‖ n u64 ‖ (addr ‖ amount u128)*), `merkle_branch_first` / `merkle_root_from_first` and
`PowKind::algo_name` are byte-identical; `Work::build` keeps T6's call shape (header by
value, tx leaves without the coinbase; it recomputes `tx_root`). The only semantic
difference: `tx_root` leaves after the coinbase are **wtxids** (R27-M2), not txids, which
the miner never checks. At merge keep this branch's side of `hash.rs` (tag docs),
`bbc-types/{coinbase,lib}.rs`, `bbc-rpc/{backend,mock}.rs` and `build-contracts.sh`; union
`fuzz/Cargo.toml`; regenerate both `Cargo.lock`s; update T6's `docs/MINING-RPC.md`
(coinbase id no longer a proposal; leaves are wtxids; the real node now exists).
This merge applies that resolution.

## T4 State + Runtime (`bbc-state`, `bbc-runtime`)
**Interfaces:**
* ✅ `StateView`/`StateWrite`, `Account`, `MemoryState`.
* ✅ `apply_tx`, `BlockEnv`, `Receipt`, `TxError`, `gas`, `modules`.
* ✅ (Wave 2, branch `wave2-t4-runtime`) `Journaled` undo-log state, `block::apply_block`
  (receipts + receipts root, coinbase via `MinerPool::settle`, one vault `on_block`),
  `genesis::apply_genesis`, `vault` (native module 5), `deposit`, `RotateKey { pop }`.

**Work:**
* JMT authenticated state over SHA3-256 (redb or RocksDB backend). **Open:** `MemoryState`
  still uses the placeholder sorted-leaf Merkle root (now committing every field).
* ✅ `apply_block` with receipts and the receipts root.
* ✅ Storage deposits (`bbc_runtime::deposit`; payer pays growth, refunds go to the
  recorded payer, capped by the signed `max_storage_deposit`; rate a proposal). **Open (R-B1-L1):** cold/warm read/write benchmarks on the
  real backend with a ≥10 GB state, needs the JMT backend first.
* Session keys with scopes, caps, expiry and revocation. **Open.**
* Native modules: tokens (1), NFTs/items (2), channels (3), agents registry (4).
  **Open** (`Unsupported`); the vault is module 5 (✅).
* ✅ Coinbase handling.
* **Vault drip (R-FE-L1, head of security).** The vault carry drips per *credit call*, not
  per height. The runtime must call `on_block` **exactly once per block**, with a
  consecutive-height guard (reject or no-op a repeated, skipped or out-of-order height).
  Otherwise state forks between nodes and inflow is stranded. `tests/adversarial/tests/vault_drip.rs`
  pins this behaviour and must stay.
* **Miner smoothing pool wiring (R-FE-M2, decided 2026-12-06).** The consensus math is done
  (`bbc_consensus::miner_pool`, `coinbase::BlockFees`); T4 wires it into block execution:
  * Store the pool balance as the native account at `miner_pool_address()`
    (`H("BBC/v1/miner-pool")`) inside the state root, so it follows reorgs. Store the
    `MinerPool` value (balance, height, lifetime in/released) alongside the block's
    post-state; the next block settles on **its parent's** value, never the tip's.
  * Per block, in order: (1) read `release = MinerPool::next_release` from the parent
    state, before executing any tx; (2) execute txs, accumulating
    `BlockFees::add_tx(gas_used_i × base_fee, tip_i)` **per tx** (miner half
    `floor(fee_i / 2)`); (3) `MinerPool::settle(params, height, coinbase_outputs, &fees)`
    validates `outputs ≤ subsidy + release + tips` and returns the child pool state;
    (4) apply `pool_after`, credit `vault_inflow` with exactly one vault `on_block` call.
    `settle` enforces `height == parent + 1`; do not bypass it with `settle_coinbase`.
  * Replace the Phase-1 base-fee debit-without-credit in `apply_tx` and the direct tip
    credit to `env.miner` with this flow (tips must be counted once: either credited per
    tx and excluded from the coinbase cap, or claimed only through the coinbase, not both).
  * Keep the keyless rules: `apply_tx` already rejects the pool as sender, transfer
    recipient and block miner (`TxError::ReservedAddress`), and the coinbase rejects it as
    an output. Contract value transfers (T5/T5b), native-module payouts, genesis
    allocations and any future account-creation path must reject it too. No RPC writes it.
  * Receipts: `base_fee_to_miner_pool` (deprecated serialized alias `base_fee_to_miner`,
    R-FM-L1) means "credited to the miner pool". `fee_split_live` is `true` on
    every network since pre-beta (the R-FM-M1 monitoring below is `bbc_getEconomicsMonitor`).
  * Acceptance additions: over a random block stream (10^5), the state's pool account
    equals `MinerPool::balance()`; `pool + Σ vault inflow + Σ fees paid to miners = Σ
    fees in`; total native supply = Σ minted ≤ cap; a reorg to a competing branch
    reproduces the branch's pool balance bit-for-bit (the `reorg_pool_follows_chain_state`
    unit test at state level); a block whose coinbase claims its own base fee is rejected.

**Must-fix (head of security, review of 5af7a67). Implemented on `wave2-t4-runtime`,
pending head-of-security review; `fee_split_live` was `false` until that review (now
per-network: live on regtest/mock only):**
- ✅ T4-1: tips are paid only through the coinbase (`apply_tx` never credits the miner).
- ✅ T4-2: per-tx split credited to the pool and vault accounts; `Receipt::burned` removed.
- ✅ T4-3: vault has its own tag `BBC/v1/vault`; both reserved addresses rejected
  everywhere listed below (VM `transfer`/sub-call value → `INVALID`).
- ✅ T4-4: pool record at `(miner_pool_address, "pool")`, validated `MinerPool::restore`,
  checked against the pool account at the parent and the child of every block.
- ✅ T4-5: `settle_coinbase` is `pub(crate)`.

**Must-fix (head of security, review of 9e31795: PASS with must-fixes). Implemented on
`wave2-t4-runtime`; head-of-security re-check of 18007ae: PASS, no new must-fix.
`fee_split_live` is now per-network (`true` on mock/regtest, `false` on testnet/mainnet).
A public multi-party testnet needs the R-FM-M1 monitoring implemented first:**
- ✅ M-1: signed `TxBody.max_storage_deposit` caps what a tx may lock (signing domain
  `BBC/v2/tx-sign`); above it the tx fails fee-paying (`StorageDepositLimit`). Receipts,
  simulations and RPC fees show `storage_deposit_charged` / `storage_deposit_refunded`.
- ✅ M-2: payer ledger per slot and per contract (`H("BBC/v1/deposit-ledger", contract)`);
  refunds go to the recorded payer, never the freer (SPEC §7.1).
- ✅ M-3: `apply_block` checks the env base fee against the parent record in state
  (`BaseFeeMismatch`), plus height and vault delays; `BlockEnv::from_header` and
  `check_header_commitments` bind execution to a validated header and parent.
- ✅ L-1: state-dependent vault failures are included fee-paying failed txs
  (`ExecFailure::Vault`); stateless malformed ops stay invalid.
- ✅ L-2: vault delays come from `ChainParams` via `BlockEnv`.
- ✅ L-3: documented: a second unstake restarts unbonding (SPEC §4.8.1).
- ✅ L-4: contracts and reorgs in the `apply_block` fuzz target and the block-stream
  proptest.

Original text:
- **T4-1:** count tips exactly once, either credited per tx and excluded from the coinbase cap, or paid only through the coinbase. Add a supply-conservation test across `apply_tx` plus settlement.
- **T4-2:** `apply_tx` still debits `gas_used × base_fee` and credits it nowhere (`burned`, a Phase-1 placeholder). This directly contradicts "nothing is burned". The RPC `fee_split_live: false` flag stops receipts claiming otherwise. Do not launch or flip the flag until this is replaced by the per-tx split into the pool and the vault.
- **T4-3:** extend the reserved-address rejection to the VM host `transfer` and sub-calls, `CallContract.value`, native-module payouts, genesis allocations and contract-address derivation. Give the vault address its own keyless tag. Add tests.
- **T4-4:** persist the pool as a state account and check `MinerPool.balance == pool account balance` at every block. `MinerPool` has no restore constructor. Add a validated one that checks `balance == total_in − total_released`, and put the value in the state root. The 10^5-block acceptance test in TRACKS covers this.
- **T4-5:** `settle_coinbase` is `pub` and re-exported from `bbc-consensus`, and it bypasses the consecutive-height guard. Demote it to `pub(crate)` or stop re-exporting it, so T4 can only call `MinerPool::settle`.

**Testnet go/no-go and monitoring (R-FM-M1, SPEC §4.8.2).** ✅ Pre-beta: implemented as
`bbc_getEconomicsMonitor` (REST `GET /v1/economics-monitor`, MCP
`bbc_get_economics_monitor`; `crates/bbc-node/src/monitor.rs`), with alert codes for the
thresholds below. Measuring ε itself still needs a demand experiment during the beta
(see docs/BETA-MAINNET-CHECKLIST.md). Original text: measured demand elasticity ε
is a go/no-go metric on testnet. If measured ε comes out below about 0.25, the economics
must be revisited before mainnet. The ±12.5%/block base-fee denominator does not help
(the gain is from the new equilibrium, not the ramp speed). Monitor, with alert
thresholds:
* the share of effective vault stake held by the top 1, 5 and 10 addresses (alert if one
  entity has more than 25%);
* correlation of top miners with top stakers;
* base fee vs utilisation (sustained base fee growth with blocks mostly above target from
  one miner);
* the per-miner share of full blocks.

**Acceptance:**
* Invariants under a random tx stream (proptest, 10^5 cases):
  * supply conservation (`before = after + burned − minted`);
  * no negative balances;
  * nonce strictly increasing;
  * the state root is independent of insertion order.
* A session key can never exceed its cap or act after expiry or revocation.
* Native token supply cap is never exceeded.

## T5 VM + Contract SDK (`bbc-vm`, new `bbc-contract-sdk`)
**Interfaces:** ✅ `Vm`, `HostApi`, `GasMeter`, `VmLimits`, `Reentrancy`, `CallRequest`,
`CallContext`.

**Work:**
* wasmi integration with fuel.
* `wasmparser` validator that rejects float, SIMD, threads and multi-memory and enforces
  an import allowlist.
* Host functions with gas-first charging.
* Reentrancy guard and per-frame revert journal.
* Gas benchmarks.
* `no_std` contract SDK with checked math.

**Acceptance:**
* Modules containing any float opcode are rejected.
* A reentrant call into a Deny contract fails.
* Out-of-gas leaves no state writes.
* Worst-case block (all-gas loops plus host calls) runs in under 1 s on a 5700G.
* Identical results across 3 OS/CPU combinations (determinism test).
* The validator and the instantiate path are fuzzed.

## T6 Miners engine (`bbc-miner`)
**Interfaces:** ✅ CLI shape and `--json` telemetry; ✅ `bbc_pow::search`.

**Work:**
* Multithreaded CPU backend.
* CUDA backend (cudarc, period kernels).
* OpenCL backend (opencl3).
* getwork client and stratum-TLS client.
* Localhost control API with token.
* Benchmarks.

**Acceptance:**
* GPU and CPU find identical (mix, value) results for 10^4 nonces against the T2
  reference.
* Telemetry JSON schema is validated in tests.
* No private key paths exist anywhere in the miner.
* RTX 2070 Super benchmark published.
* **Kernel-vs-verifier test (required, gate for any testnet miner release).** Upstream
  ProgPoW CUDA/OpenCL kernels apply Keccak padding words that the published 0.9.4 vectors
  (and therefore our verifier) do not, and KawPoW-derived kernels use other constants. CI
  must run the GPU kernel and `bbc_pow::progpow::hash` on the 5 pinned `BBC_VECTORS` in
  `bbc-pow/tests/progpow_vectors.rs` plus 10^4 random (header, nonce, height) triples
  across a period boundary and an epoch boundary, and require byte-identical `mix_hash`
  and `final_hash`. Publish the vectors in SPEC §4.1.1 for third-party miners. Hardware
  benchmarks must cover NVIDIA and AMD across 2-3 generations before the ProgPoW
  parameters are finalised (SPEC §4.1.1).

**Status (Wave 2, branch `wave2-t6-miner`, not yet reviewed):**
* ✅ Multithreaded CPU backend (`bbc-miner`, `unsafe` forbidden); mined headers verified by
  `bbc-pow` in tests; regtest dev-PoW mode for fast tests.
* ✅ getwork client + mock node end-to-end (spec: docs/MINING-RPC.md); bech32m payout
  address only, mainnet refused; `--json` telemetry validated against
  `telemetry.schema.json`; no-private-key scan test.
* ✅ Per-period CUDA/OpenCL kernel generation from the verifier's `period_program`;
  CPU proof: C-text emulator (10^4 random triples, 0 mismatches), host-compiled C
  helpers, libclang syntax check of both backends.
* 🟡 CUDA / OpenCL host backends compile (features off by default) but are **untested on
  hardware**; `tests/kernel_vs_verifier.rs` is written and skips without a GPU.
* 🟡 D7 benchmark tool + plan (docs/BENCHMARKS-D7.md); RTX 2070 Super run pending owner
  approval; AMD runs not scheduled.
* ❌ stratum-TLS client, localhost control API with token: not started.

## T7 Agent API (`bbc-rpc`, `bbc-mcp`)
**Interfaces:** ✅ `METHODS` table, `errors`, ✅ `bbc_mcp::tools`.

**Work:**
* axum server for JSON-RPC, REST and SSE.
* OpenRPC/OpenAPI generated from `METHODS`.
* Token-bucket rate limits with cost weights.
* `bbc_simulate` on the real runtime with a sandbox state.
* MCP server (stdio and streamable HTTP).
* Future: `bbc_quoteDeploy` and an optional x402 bridge so agents can mine (or pay)
  the BBC they will spend on deploys and mints — see [AGENT-FUEL.md](AGENT-FUEL.md).

**Acceptance:**
* Generated docs list exactly the `METHODS` set.
* `sendRawTransaction` with the same bytes twice returns the same txid and a single
  inclusion.
* Simulate and execute agree on 10^4 random txs.
* Admin methods are unreachable on non-loopback interfaces.

## T8 Node (`bbc-node`)
**Work:**
* Wiring, config (TOML) and data directory.
* Regtest/devnet scripts and Prometheus metrics.
* Structured logs that never contain secrets.

**Acceptance:**
* A 4-node devnet in CI mines 100 blocks, survives the kill/restart of one node and a
  network partition, and converges.

**Status (branch `wave2-t3-node`):** `crates/bbc-node/tests/devnet.rs` (in-process, real
QUIC, file stores; runs in `scripts/ci.sh`). R-FE-M1 / R-FE-M1b items below: epoch window,
max reorg depth and checkpoint floor, side-branch bound with least-work eviction plus IBD
headers presync under `min_chain_work`, per-peer and global off-window build budgets,
bounded verifier pool, separate pinned lane, `pin_tip_epoch` wired; tests listed in
[NODE.md](NODE.md). Metrics and structured logs are deferred.

**Header/PoW DoS requirements (security review R-FE-M1; T2 delivered the `bbc-pow` half:
claimed-mix pre-check, single-flight builds, LRU with a pinned tip window). The node must
add all of the following before testnet, each with a test:**
* **Epoch window.** Outside initial sync, reject a header whose epoch is outside
  `[tip_epoch - 1, tip_epoch + 1]` *before* any PoW call, and call
  `bbc_pow::progpow::pin_tip_epoch(tip_epoch)` whenever the tip's epoch changes. During
  IBD the epoch follows the header chain being synced (headers connect in order), and
  only one IBD peer's headers are verified at a time.
* **Max reorg depth / checkpoint floor.** Never accept a fork whose fork point is deeper
  than the configured max reorg depth (default 1,000 blocks) or below the last release
  checkpoint. This is a *storage/relay* rule for side branches, not a consensus rule
  (SPEC §4.6: a consensus max-depth rule can split the network); a node that is offline
  longer than the depth resyncs from its checkpoint.
* **Side-branch low-work limits.** Headers presync / minimum-chain-work before a side
  branch is stored (Bitcoin's low-difficulty header-spam lesson); bound `ChainIndex`
  side-branch memory (headers per branch and in total) and evict by least work.
* **Per-peer build budgets.** At most 1 off-window epoch-cache build per peer per hour
  (token bucket); invalid-PoW headers and shares count toward the ban score; disconnect on
  the first invalid mix after a passing pre-check (a passing pre-check costs the sender
  about target-difficulty work, so it is not free spam); P2Pool shares get their own
  token bucket.
* **Concurrency.** Header verification runs on a bounded worker pool; `EpochCache` already
  serialises builds, so waiting workers must not hold other locks.
* **Tests:** an adversarial run that cycles 100 distinct old epochs from many peers keeps
  the tip epoch cached, builds at most 1 cache at a time, and keeps header-accept
  latency for the tip bounded.

**R-FE-M1b (MEDIUM, node-level; head of security re-check of ca0fc54). Required T8
acceptance, each with a test:**
* **Separate build lock for pinned-window epochs.** Today one global build lock serialises
  all epoch-cache builds, so a pinned-window epoch that is not built yet (at tip+1 on an
  epoch boundary, or at node start) queues behind off-window builds. Measured: a real
  48 MiB cache miss took 1.6 s idle, 10.9 s with 4 flooders and 26.5 s with 8 flooders
  behind the global lock. Pinned-window builds must use their own lock (or lane) that
  off-window builds can never hold. It is not a standalone remote DoS (the attacker needs
  headers that pass the claimed-mix pre-check and have a known parent), but it delays the
  node's own line.
* **PoW only inside the window.** Verify PoW only for headers in the tip-epoch window
  (`[tip_epoch - 1, tip_epoch + 1]`) or within a bounded reorg depth.
* **Cheap checks first.** Check the expected difficulty target and the parent link
  *before* any PoW call.
* **Rate-limit cache misses.** Per-peer and global limits on epoch-cache misses (see the
  per-peer build budgets above).
* **Note:** `bbc_pow::progpow::pin_tip_epoch` has no caller until T8, so none of the
  pinning protection is active in a running node before then.

## T9 SDKs + Wallet (`bbc-sdk`, TS/Python)
**Work:**
* Hedged signing and a keystore wallet CLI.
* WASM bindings, then TS and Python packages.
* Docs site.

**Acceptance:**
* Cross-language golden vectors: the same tx encodes and ids identically in Rust, TS and
  Python.

## T10 Security (continuous)
**Work:**
* Fuzz harnesses for every decoder and state-transition entry point.
* Nightly fuzz runs and corpus management.
* Invariant suites.
* Adversarial devnet scenarios: 51% fork, selfish miner, timestamp games, eclipse, spam.
* Audit pack.

**Acceptance:**
* Each scenario has a scripted test and a documented expected outcome.
* The audit pack is complete per docs/SECURITY-PROCESS.md.

## T11 Miner app + decentralized pool (new `bbc-pool`, `apps/miner-app`)
**Work:**
* P2Pool-style share chain:
  * share header committing to the main template, ~3 s target, PPLNS window;
  * "mini" chain;
  * its own p2p topic and DoS limits.
* Local stratum-TLS endpoint.
* GUI app for Windows and Linux (Tauri or egui, decided in the spike):
  * NVIDIA and AMD detection;
  * pause-while-gaming, power presets, temperature ceiling;
  * earnings estimate with disclaimer;
  * electricity-cost calculator;
  * rewards CSV export.
* Signed, reproducible releases and an AV allowlisting process.

**Acceptance:**
* On devnet, 20 simulated small miners and 1 large miner each receive coinbase payouts
  proportional to shares within statistical tolerance.
* No custody path exists: payouts go only through the coinbase.
* Min payout is ≤ 0.0001 BBC.
* Share-chain fuzzing and a review gate (it is a consensus surface).
* A fresh Windows VM goes from install to mining in ≤ 3 clicks after entering an address.

## T12 Game Dev Kit (new `bbc-gamekit`, engine SDKs, `templates/`)
**Work:**
* Contract library:
  * entity/component storage;
  * turn state machine;
  * commit-reveal;
  * lobby/match escrow;
  * leaderboards;
  * crafting.
* BBC-Item asset profiles: unique, stackable and soulbound items, with lock/equip.
* Channel client library and watchtower.
* Unity, Godot and Web SDKs.
* Five templates.
* Devnet-in-one-command and an economy simulator.

**Acceptance:**
* Every template has end-to-end tests on devnet.
* Escrow always refunds on timeout (property test).
* A locked item can't be transferred.
* The channel dispute path settles to the highest valid co-signed state.
* The economy simulator flags unbounded emission.

## T13 Agent onboarding (`bbc-mcp`, new `bbc-agent-sdk`, agents registry)
**Work:**
* MCP packaging and client install snippets.
* Agent SDK (TS/Python) with a policy engine: caps, allowlists, simulate-before-sign,
  dry-run default, kill switch.
* Session-key grant/revoke UX.
* Agents registry module (with T4).
* `agent.md` and `llms.txt`.
* Testnet faucet (rate-limited, PoW-gated).
* Four agent templates.

**Acceptance:**
* A fresh agent onboards (key, session grant, faucet, simulated tx, real testnet tx) in
  under 10 minutes using only the docs.
* The policy engine blocks over-cap and off-allowlist sends in tests.
* Chain-sourced strings are delivered to MCP clients marked untrusted.
