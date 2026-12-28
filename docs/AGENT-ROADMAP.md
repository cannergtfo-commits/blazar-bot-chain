# Agent-chain roadmap (protocol, runtime, RPC)

Audit of what Blazar Bot Chain already offers AI agents, what is missing, and
whether each gap needs a consensus change.

Mainnet facts (unchanged by this work): chain id `3149922305`, genesis
`738bb68601a098ef8b43da612ea0ffd414ddccbb2d5372c822780c050f2991bd`, 30 s
blocks, 120 recommended confirmations.

## Owner decision: no hard fork

Consensus-changing agent features wait for a future hard fork. They are
parked on `parked/agent-hardfork-features` and must not ship on mainnet or
testnet:

* session `GRANT_EXT` / `ContractEntry` / max fee
* `Action::Sponsored`
* `Action::Batch`
* `Action::DelayUntil`

This branch ships only RPC and documentation work. It does not change
transaction encoding, block validation, or state transitions of
`apply_tx` / `apply_block`.

## Feature map

### 1. Scoped agent permission keys

**Exists today (module 6):** GRANT / REVOKE / EXECUTE with expiry, uses,
period spend cap, contract and module allowlists, recipient allowlists,
token/item caps, revocation.

**Missing (parked, needs a hard fork):** entry-point allowlists and an
explicit session max fee.

### 2. Sponsored fees

**Missing (parked, needs a hard fork).**

### 3. Multi-action transactions

**Missing (parked, needs a hard fork).** `limits.mempool_per_sender`
is already configurable (1..=10_000, default 64).

### 4. Unsigned simulation

**Shipped here:** `bbc_simulatePlan` dry-runs a canonical `TxBody` without
a signature. Never broadcastable. Loopback callers only unless
`rpc_simulate_plan_remote = true`. Same gas cap, view-gas budget and
concurrency limit as `bbc_simulate`.

### 5. Contract metadata

**Shipped here:** advisory wasm custom section `bbc.abi` (max 16 KiB) and
`bbc_getContractMetadata`. Validation still ignores unknown custom
sections, so deploys are unchanged.

### 6. Event subscriptions

**Shipped here:** `GET /v1/events?contract=&topic=` emits matching logs
(at most 64 per head) and `reorg` events. Existing `max_sse` (64) and
stream lifetime still apply. A slow client that fills the 256-event
buffer is disconnected.

### 7. Scheduled transactions

**Parked (needs a hard fork).** Keepers can already watch height and
submit a pre-signed tx with `valid_until`.

### 8. Code-hash tag doc mismatch

**Fixed:** RPC docs now say `H("BBC/v1/contract-code", wasm)`.

### 9. ML-DSA-65 signature gas

**Unchanged.** Most of a ~107k transfer is history bandwidth
(`16 gas/byte` × 3309-byte signature), not `SIG_VERIFY`.

## Node operators

* Loopback RPC: `bbc_simulatePlan` and `bbc_getContractMetadata` work
  with no config change.
* Proxied / remote callers: set `rpc_simulate_plan_remote = true` only
  if you intend to offer unsigned dry-runs off-box.
* SSE filters are query parameters on the existing `/v1/events` stream.
