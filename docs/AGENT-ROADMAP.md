# Agent-chain roadmap (protocol, runtime, RPC)

Audit of what Blazar Bot Chain already offers AI agents, what is missing, and
whether each gap needs a consensus change. Implementation status is at the
bottom of this file and is updated as features land.

Mainnet facts (unchanged by this work): chain id `3149922305`, genesis
`738bb68601a098ef8b43da612ea0ffd414ddccbb2d5372c822780c050f2991bd`, 30 s
blocks, 120 recommended confirmations.

## Parked: waiting for a future hard fork

**Owner decision (2026-12-28): no hard fork.** The consensus features on
this branch (`GRANT_EXT` / `ContractEntry` / session max fee,
`Action::Sponsored`, `Action::Batch`, `Action::DelayUntil`, and
`agent_fork_height` plumbing) are **parked**. They must not ship on
mainnet or testnet. They wait for a future hard fork that the owner
schedules. Do not merge this branch.

RPC-only work (unsigned plan simulation, `bbc.abi` metadata, SSE filters)
ships separately and does not change consensus.

## Fork policy (parked design)

If a later hard fork is scheduled, every consensus-changing feature in
this track stays gated behind `ChainParams::agent_fork_height`:

| Network | Activation height | Notes |
|---|---|---|
| mainnet | `None` (never) | Byte-identical execution until the owner schedules a fork. |
| testnet | `None` until the owner schedules | Live testnet history stays valid. |
| regtest | `1` | First block after genesis. Local e2e and unit tests. |

Before the fork, new action tags and new session methods are **invalid**
(never included). After the fork they become valid. Old transactions keep
the same encoding and the same execution result.

RPC-only features (unsigned simulation, contract metadata reads, richer
subscriptions) do not change consensus and ship on every network.

## Feature map

### 1. Scoped agent permission keys

**Exists today (module 6, live on mainnet):** GRANT / REVOKE / EXECUTE.
A session key already has expiry height, use count, BBC spend cap per
period, allowlisted contracts (whole contract), allowlisted native
methods on modules 1–4, recipient allowlists, token/item caps, and
immediate revocation. See `crates/bbc-runtime/src/session.rs` and
`docs/NATIVE-MODULES.md`.

**Missing:**
* allowlist of **contract entry points** (today a `Contract(addr)` scope
  can call any entry);
* an explicit **max fee per gas** on the session (today the period cap
  bounds worst-case `gas_limit × max_fee_per_gas`, but the owner cannot
  set a tighter fee ceiling);
* GRANT encoding for those two fields.

**Fork:** yes. New method `GRANT_EXT` (id 4) and scope tag 6
(`ContractEntry`). Method 1 GRANT stays byte-identical.

### 2. Sponsored fees

**Exists today:** none. The sender always pays `gas_limit × price`. A
0-balance agent cannot submit a transaction.

**Missing:** a fee payer that co-signs, with a sponsor-side spend cap.

**Fork:** yes. New action tag 6 `Sponsored`. The sponsor signs a
dedicated message (`BBC/v1/sponsor-tx`) that binds chain, genesis,
sender, nonce, fee fields, `max_sponsor_fee` and the inner action.
Fees (prepay and unused refund) move on the sponsor; value and storage
deposits stay on the sender. A 0-balance agent can call a contract with
`value = 0` if the sponsor covers fees.

### 3. Multi-action transactions and the mempool cap

**Exists today:**
* one action per signed transaction;
* sequential per-account nonce;
* `limits.mempool_per_sender` default **64**, already configurable in
  `node.toml` in the range 1..=10_000 (docs/NODE.md). The cap is node
  policy, not consensus.

**Missing:** an atomic batch so one signature and one nonce can carry
several actions. That is the right way around the 64-pending cap
without raising the cap (raising it weakens per-sender DoS bounds).
Nonce lanes would need a new account nonce vector and are deferred.

**Fork:** yes for `Action::Batch` (tag 5). Max 8 inner actions, no
nested batch. Any inner failure rolls the whole batch back; the fee is
still paid and the nonce still advances. The mempool cap stays
configurable; this track documents that and does not raise the default.

### 4. Unsigned simulation

**Exists today:** `bbc_simulate` dry-runs a **signed** transaction and
never broadcasts.

**Missing:** dry-run a write from an address **without** a signature, so
an agent can plan before it holds or unlocks a key.

**Fork:** no. New read method `bbc_simulatePlan`. It builds a dummy
witness, skips signature checks, never enters the mempool, and
`bbc_sendRawTransaction` still requires a real signature.

### 5. Contract metadata

**Exists today:** WASM custom section `bbc.reentrancy`. Other custom
sections, including a future `bbc.abi`, are ignored at validation.
`bbc_getAccount` returns `code_hash`. `bbc_call` is a read-only entry.

**Missing:** a standard `bbc.abi` section (entries, encodings, events,
optional source hash) and `bbc_getContractMetadata`.

**Fork:** no, if the section is advisory. Validation continues to ignore
unknown custom sections, so existing deploys stay valid. The RPC reads
the stored wasm and parses `bbc.abi` when present.

### 6. Event subscriptions

**Exists today:** `bbc_getLogs` filters by contract and topic, 1000-block
range, pagination. `GET /v1/events` SSE streams **new heads only**.
Reorgs are visible via `bbc_getReorgAlerts`, not on the SSE stream.

**Missing:** SSE filters (contract, topic) and reorg-aware notifications
so an agent can react without polling.

**Fork:** no.

### 7. Scheduled / conditional transactions

**Exists today:** `valid_until` (last inclusion height). Keepers can
already watch height and submit a pre-signed tx. There is no
`valid_after`.

**Evaluation:** putting `valid_after` on `TxBody` would change every
transaction encoding and is too invasive. A keeper contract can hold
intent off-chain and submit when a height or call condition is met.

**Minimal protocol piece (this track):** `Action::DelayUntil` (tag 7):
`valid_after ‖ inner`. The tx is invalid while `height < valid_after`.
Keepers resubmit; the mempool does not store not-yet-valid txs (same
fail-closed rule as other invalid txs). Conditional predicates beyond
height stay in contracts.

**Fork:** yes for tag 7.

### 8. Code-hash tag doc mismatch

**Exists today:** the VM hashes code as `H("BBC/v1/contract-code", code)`
(`crates/bbc-vm/src/validate.rs`). RPC docs and `docs/ATOMIC-SWAPS.md`
said `BBC/v1/code-hash`.

**Fork:** no. Documentation fix only.

### 9. ML-DSA-65 signature gas

**Exists today:** intrinsic gas =
`TX_BASE 21_000 + PER_BYTE 16 × encoded_len + SIG_VERIFY 30_000`.
A later plain transfer is about 106_552 gas: the 3309-byte signature
is ~52_944 of the per-byte charge, plus 30_000 verify, plus 21_000
base. First spend adds `KEY_WRITE 40_000` for the 1952-byte public key.

**Review:** `SIG_VERIFY = 30_000` matches the VM host verify cost and is
in family with a ~0.1–0.3 ms ML-DSA-65 verify. Most of the 107k is
**history bandwidth** (`PER_BYTE × signature bytes`), which is the
honest cost of post-quantum signatures. Cutting `SIG_VERIFY` would not
make transfers cheap; cutting `PER_BYTE` for witness bytes would
undercharge block space.

**Proposal:** leave the schedule unchanged on mainnet. A future fork
could charge witness bytes at a separate rate if measurements show
verify is cheaper than 16 gas/byte, but that needs a benchmark and an
owner decision. No gas change in this track.

## Implementation order

Highest value for agents, matching the requested fallback order:
1, then 4, then 5, then 3, then 2. Features 6–9 follow if the run has
room. Feature 8 is a doc fix and lands with the audit.

## Open design questions for the owner

1. **Testnet activation height.** This branch leaves testnet at `None`.
   Pick a height before any testnet release that should enable the fork.
2. **Mainnet fork schedule.** Mainnet stays `None` until you set a height.
3. **Mempool `mempool_per_sender`.** Default stays 64. Operators can
   already raise it; agents should prefer batches over a higher cap.
4. **Sponsor storage deposits.** This design charges deposits to the
   sender. A 0-balance agent can call with `value = 0` but cannot deploy
   unless the sponsor model is later extended to deposits.
5. **Gas schedule for PQ signatures.** Keep as-is unless a benchmark
   justifies a witness-byte discount.
6. **`bbc.abi` as consensus.** Advisory metadata is enough for agents.
   Making a missing or invalid section a deploy failure would be a fork.

## Status (parked branch)

Consensus items 1, 2, 3 and 7 are implemented here and **wait for a
future hard fork**. Do not activate them.

| # | Feature | Status |
|---|---|---|
| 1 | Session GRANT_EXT, ContractEntry, max fee | Implemented, fork-gated |
| 2 | Sponsored fees | Implemented, fork-gated |
| 3 | Atomic batch; mempool cap already configurable | Implemented, fork-gated |
| 4 | `bbc_simulatePlan` (unsigned dry-run) | Implemented, RPC only |
| 5 | `bbc.abi` + `bbc_getContractMetadata` | Implemented, RPC only |
| 6 | SSE filters + reorg events | Implemented, RPC only |
| 7 | `DelayUntil` | Implemented, fork-gated |
| 8 | Code-hash tag docs | Fixed |
| 9 | Signature gas | Reviewed; schedule unchanged |

Nonce lanes are deferred. Raising `mempool_per_sender` is already possible in
`node.toml` (1..=10_000); the default stays 64.
