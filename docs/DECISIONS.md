# Design decisions (where the spec is silent or ambiguous)

Each entry: what the spec says, what was chosen, why, and whether it is consensus-critical.
Default rule: when the spec is silent, take the **more conservative** option (refuse,
bound, charge, or authenticate) and record it here. The owner or head of security may
overturn any of these before launch.

## Wave 3 (`wave3-features`)

### W3-1 Receipt events are committed in the receipts root (consensus-critical)
* Spec: SPEC §6 says `bbc_simulate` returns events; nothing says how receipts commit them.
  Before wave 3 the receipt leaf committed only the event **count**.
* Chosen: the receipt leaf also commits `events_root = merkle_root(event_leaf…)` with
  `event_leaf = H("BBC/v1/event", contract ‖ topic ‖ len u32 LE ‖ data)` in emission
  order (`bbc_runtime::block::{event_leaf, events_root, receipt_leaf}`).
* Why: without it a node could serve arbitrary logs and nobody could prove otherwise;
  agents and indexers act on logs. With it, a node authenticates its own stored logs
  against `receipts_root`, and light clients can verify a single event by Merkle proof.
* Cost: nothing new for contracts; `emit` already charges `1500 + 8/byte` gas with data
  ≤ 4 KiB and ≤ 256 events per top-level call, before any work.

### W3-2 Node event storage: per-block files, authenticated on read
* Not consensus. One file per block that has events (`events/<id>.evt`); blocks with no
  events have no file, and the reader then checks "all empty" against `receipts_root`.
* A missing, corrupt or tampered file is reported, never papered over: `bbc_getReceipt`
  returns `events: []` with `events_available: false`, and `bbc_getLogs` lists such a
  block's height in `unavailable_blocks` and serves no logs for it (pre-beta, HoS W3-F:
  one bad file no longer fails the whole range; earlier it failed with `UNAVAILABLE`).
* Logs are served for the **active chain only**. Bounds: ≤ 1000 blocks per call, ≤ 256
  logs per page, opaque cursor `<height>-<tx>-<log>` that must lie inside the range.
  Residual (like HoS N11), fixed by review W3-A: the scan no longer reads files under
  the chain lock and stops at a 64 MiB / 100 ms per-call budget with a resume cursor.

### W3-3 Sub-call gas: the 63/64 rule (consensus-critical)
* Spec: SPEC §5.3/§5.5 fix call depth (64), deny-by-default reentrancy and a revert scope
  per frame; nothing says how much gas a sub-call may take. Before wave 3 a callee could
  take **all** remaining gas, so a looping or hostile callee left the caller unable to
  even record the failure (it died OUT_OF_GAS after the call returned).
* Chosen: after charging `CALL`, the callee's allowance is
  `min(requested, remaining − ⌊remaining/64⌋)`; `gas ≤ 0` means that maximum
  (`bbc_vm::exec::sub_call`). The callee's unused gas returns to the caller; its
  out-of-gas reverts only its own frame (status `OUT_OF_GAS`).
* Why: the conservative, well-understood bound (EIP-150). It also bounds how much a
  64-deep chain can make the outermost frame lose. Tests: `bbc-vm/tests/cross_contract.rs`.
* Already in place and only re-tested in wave 3: depth limit 64 (`max_call_depth`),
  deny-by-default reentrancy (custom section `bbc.reentrancy = allow` to opt in), and a
  per-frame checkpoint covering storage, events, storage deposits and **value**. Value
  moves `caller contract → callee` inside the callee's checkpoint, so a reverting callee
  returns it; reserved (keyless) addresses can never send or receive it; the callee sees
  `value()` and `caller() = calling contract`.

### W3-4 `bbc_call` on the node: a rolled-back execution, caller = zero address
* Spec: SPEC §6 lists contract views among MCP read tools; the method table says
  "writes are discarded". The caller identity and storage-deposit handling are silent.
* Chosen: `bbc_runtime::view_call` runs the **same** `call_contract` path as a
  transaction (next block's env on the active tip) inside a journal that is always
  rolled back. Caller is the zero address, `value = 0`. Storage growth is charged to the
  caller as in a transaction, so a view that grows storage fails (the zero address holds
  nothing) instead of getting free scratch space; views should not write.
* Gas is capped at the block gas limit by the API and the call shares the
  `max_concurrent_simulations` limiter and cost weight with `bbc_simulate`.
  Residual (like `bbc_simulate`): execution holds the chain lock, so a max-gas view
  delays block processing by up to the worst-case block execution time (< 1 s target).

### W3-5 Native modules: storage, reserved accounts, error classes (consensus-critical)
* Spec: SPEC §5.2 lists the modules and their features; it does not fix byte layouts,
  storage, gas or error handling. The vault (module 5, T4) is the precedent.
* Chosen (docs/NATIVE-MODULES.md):
  * Records are slots of a keyless account per module, `H("BBC/v1/native-module", m)`,
    written through `deposit::set_slot`: the **tx sender pays** storage deposits (also when
    a contract calls the module) within the signed `max_storage_deposit`, and freed bytes
    refund the recorded payer. No new storage mechanism, no unpaid growth.
  * The module accounts (1, 2, 3, 4 and 6 for session keys) are added to
    `bbc_consensus::is_reserved_address`, so no tx, coinbase, contract transfer, call
    value or genesis allocation can touch them; only module code moves the channel escrow.
    Address `0` and reserved addresses are refused as recipients / roles.
  * Arguments are parsed completely and strictly (exact length, flags, printable-ASCII
    names, bounded lengths) **before** gas is charged or state is read. Parse failures make
    a tx invalid; state-dependent failures are included and pay the fee; malformed stored
    records (`BadState`) fail closed (tx invalid / contract call aborts).
  * Gas is a fixed function of the parsed call (no state-dependent gas).
  * Native modules emit **no receipt events** in this wave (deferred; holders and
    indexers use the reads and `bbc_getTokenBalances`).
* Tokens: roles (mint / freeze) can only be the creator and never move; caps are
  protocol-enforced; per-period mint windows are aligned to `height / period_blocks`;
  allowances are exact (APPROVE overwrites) and expire after `expires_at`; a frozen
  account can neither send, receive, burn nor be spent from.

### W3-6 NFT method 1 `MINT(to ‖ id)` and the default collection
* Spec: silent; the game example (and `MemoryHost`) already call module 2 method 1 with
  `to[32] ‖ id u64`, "collection = calling contract".
* Chosen: method 1 mints a **unique** item into the caller's default collection
  `H("BBC/v1/collection-id", caller ‖ 0^32)`, auto-created on first use with the
  conservative defaults (unique, transferable, royalty 0, no metadata, empty name). A
  minted unique id can never be minted again, even after a burn. Locks: the locker can
  unlock any time, the holder only after its `until` height (a locker cannot trap an item
  forever). Swaps are escrow-free and re-check everything at acceptance.

### W3-7 Channels: who may participate, signatures, dispute window
* Spec: SPEC §7.2 (co-signed states, context `BBC/v1/channel-state`, strictly increasing
  seq, rules hash, dispute window "for example 240 blocks", optional WASM re-execution).
* Chosen: 2-8 participants, each a **key-holding non-contract account**; each joins and
  pays its own deposit; the participant's key is committed (`H("BBC/v1/channel-key",
  scheme ‖ pk)`) at OPEN/JOIN so a later rotation neither invalidates nor forges states.
  The signed message binds chain id, genesis, channel id, seq, rules, the final flag and
  every balance; balances must sum to the deposits. Dispute window 20-20,160 blocks
  (chosen per channel); each higher state restarts it; anyone may settle after it.
  **Deferred:** on-chain WASM re-execution of a disputed move.

### W3-8 Agents registry: one profile per owner, revocation one-way
* Spec: SPEC §6.1 item 3 (owner, name, manifest hash, endpoint URL, revocation flag;
  untrusted).
* Chosen: the profile key is the owner (caller); endpoint is empty or `https://` printable
  ASCII ≤ 256 bytes; name 1-64 printable ASCII; revocation is terminal (a revoked profile
  stays visible as revoked and cannot be updated), so a stolen-key revocation cannot be
  silently undone and clients never see a revoked identity "come back".

### W3-9 Session keys: carried as a native auth-module action, invalid on any auth failure
* Spec: SPEC §6 / §6.1 item 4 (scoped, expiring, spend-limited, revocable delegated
  ML-DSA keys; replay-protected; no scope escalation). Wire format and failure semantics
  are not specified.
* Chosen (**consensus-critical**): module 6 (`AUTH`), transactions only. GRANT/REVOKE are
  signed by the account key; EXECUTE is `Action::Native{6, 3, session_id ‖ inner Action}`
  signed by the session key with its own FIPS 204 context `BBC/v1/session-tx`, witness
  with no public key. The `Witness` format is unchanged and the txid commits to the
  session id. Replay protection is the account nonce (shared). Every session check
  (record exists, scheme, signature, expiry, uses, scope, worst-case spend
  `value + gas_limit·max_fee_per_gas + max_storage_deposit` within the period cap) runs
  before any write: a failure makes the tx **invalid** (not included, no fee), and it is
  never cached as a permanent reject. An included EXECUTE consumes one use and its
  worst-case spend even if the inner action fails (the record is updated before the
  execution checkpoint) — conservative: a key can never spend more than its cap.
  **No escalation:** rotate, deploy, the vault, module 6 itself (so no nested EXECUTE or
  self-REVOKE/GRANT), channel OPEN/JOIN, NFT ACCEPT_OFFER and NFT OFFER giving BBC are
  never in scope and can't be granted. A grant using the account's own key, an already
  expired grant, or a reused id is an included failed tx. Max 16 scopes; uses ≥ 1;
  period ≥ 1 block; cap ≥ 1. Contracts can't reach module 6.
* Residual: the cap is in base units of BBC only. Token amounts moved by an in-scope
  token method aren't capped beyond the use count; restrict with `Module(1, method)`
  scopes and short expiries.

### W3-10 MCP on a live node: off, loopback, read-only by default
* Spec: SPEC §8 (MCP mirrors the agent API, local transport). It doesn't say whether a
  node embeds it.
* Chosen: an optional `mcp_bind` (default off), which config validation and
  `bbc_mcp::http::serve` both require to be loopback. Writes need `mcp_allow_writes` and
  `rpc_allow_writes`, and only relay already-signed txs. Admin and subscribe methods are
  never exposed. No signing or wallet tool exists in any crate. A bind failure is fatal
  at start-up, the same as RPC.

### W3-9a Session scopes cover native assets; revoked ids are tombstoned (review 03e28a6 W3-B, W3-E)
* **Consensus-critical** amendment to W3-9. A `Module` scope alone no longer lets a session
  move native assets anywhere. Every counterparty of the inner native call (token `to`,
  `spender`, frozen account; item `to`, `locker`, offer `taker`) must be the account
  itself or a `Recipient` scope, and an open offer (taker 0) is never allowed. New scope
  tag 4, `TokenCap(token, cap)`, caps per period the token amount the call transfers,
  approves (the full allowance), burns, offers, or pulls by TRANSFER_FROM from the
  account; a token with no `TokenCap` is untouchable. Per-token usage is stored with
  the record and resets with the BBC period. Violations make the tx invalid (no fee).
* REVOKE writes a one-byte tombstone instead of deleting the record. GRANT on a
  tombstoned id is an included failed tx (`already exists`), so a reused salt can't revive
  EXECUTEs signed for the revoked key. Cost: one byte of deposit per revoked session.

### W3-12 Item caps, capped mint, revoke semantics (review d1a1606 R2-1, R2-2, R2-3)
* **Consensus-critical** amendment to W3-9a. New scope tag 5, `ItemCap(collection, cap)`:
  per period, the item units (all ids of the collection together) a session call
  mints (MINT counts 1 in the caller's default collection; MINT_TO its amount),
  transfers, burns or offers. LOCK moves nothing but needs an `ItemCap` for the
  collection too (conservative: a lock encumbers the item). A collection with no
  `ItemCap` is untouchable through a session. One cap per collection; usage is stored
  with the record (one u128 per `TokenCap`/`ItemCap`, scope order) and resets with the
  BBC period. Violations make the tx invalid.
* Token MINT through a session counts its amount against the token's `TokenCap` (R2-2);
  without one the session can't mint.
* Spec silent on what REVOKE undoes. Conservative choice (R2-3): REVOKE only kills the
  key. Offers, approvals and locks already made through it stay live; cancelling them
  needs ordinary account-signed txs (CANCEL_OFFER, APPROVE 0, UNLOCK by the locker or
  expiry). Wallets should offer that next to REVOKE. Pinned by
  `revoke_leaves_session_made_offers_and_approvals_live`.
* **Ships with a testnet/regtest regenesis, no fork height** (review d3d39c7 W3R3-a).
  09cbbdf changes transaction validity: scope tag 5 is new (old nodes reject such
  GRANTs), and NFT ops / token MINT through a session now need a cap scope (new nodes
  reject txs old nodes accepted). Records stay byte-compatible (old grants carry no
  `ItemCap`, so `cap_spent` has the same length), but replaying a history that contains
  session item ops or session MINTs is **invalid** under the new rules. We do not add
  an activation height: the only networks are private regtest/testnet devnets, and the
  rule set is defined from genesis. Deploying 09cbbdf (wave3-r2) means a **chain reset**
  of every long-lived devnet (new genesis, fresh data dirs); a network that must keep
  its history would need a fork height first, which is a new decision and a new review.
  *Pre-beta (P-1):* the regenesis is made concrete: the testnet genesis timestamp moves to
  `TESTNET_GENESIS_TIMESTAMP = 1_796_688_000` (2026-12-08T00:00:00Z), and the `CHAIN`
  data-dir marker makes a node refuse an old data dir instead of replaying it.
* Caps are **fixed windows** (`height / period_blocks`; the BBC cap, every `TokenCap`
  and every `ItemCap` reset together), so a session can spend up to **2× a cap** in two
  adjacent blocks across a boundary (review W3R3-e). Size caps for twice the per-period
  figure, or use a long `period_blocks`. Documented in NATIVE-MODULES.

### W3-13 bbc_simulate gas cap (review d1a1606 R2-4)
* `rpc_simulate_gas_cap` (default 5,000,000, range 100,000-30,000,000), same style as
  `rpc_call_gas_cap`. The dry run holds the chain lock. The tx is signed, so its gas
  can't be clamped: a tx with `gas_limit` above the cap is **refused**, not simulated
  (`ok: false`, reason `GasAboveSimulateCap`, detail with both numbers). The same applies
  to the simulation inside `bbc_estimateFee`. Admission and block building are
  unaffected.
* Review d3d39c7 W3R3-b/c (not consensus): `bbc_estimateFee` **with a `tx`** runs the same
  chain-lock dry run, so it is charged the rate-limit weight of `bbc_simulate` (10
  tokens; without a `tx` it stays 1). The weight is computed from the request
  (`bbc_rpc::api::call_cost`), for named and positional params and for every item of a
  batch. And when that dry run is refused (`GasAboveSimulateCap`) or fails validation,
  the estimate no longer says `storage_deposit_needed: "0"`: that field is **absent**
  and `storage_deposit_error` carries the same typed `Rejection` as `bbc_simulate`'s
  `error`. A wallet must not sign `max_storage_deposit` from an estimate that has it.
  (A *valid* tx that needs no deposit still reports `"0"`.)
* Review c89d733 W3R4-a: `call_cost` also applies to REST. `rest_handler` assembles
  query/body params first, then charges `call_cost` (so `GET /v1/fees?tx=` is 10,
  same as JSON-RPC).
* Review ce12e41 W3R5-a: REST request-shape errors (malformed or non-object body,
  GET with a body, POST with a query, duplicate key, or 415 unsupported media type)
  charge 1 rate token, matching JSON-RPC's parse-error charge, so those 400/415s
  cannot flood the limiter for free.
* Review c89d733 W3R4-b: `storage_deposit_needed` is present when the dry run
  *succeeded* (`ok` and `status == "success"`, including a real `"0"`), or when a
  failed run still computed a non-zero figure (typically `storage_deposit_limit`,
  so a wallet knows what to sign). A dry run that starts and then fails for
  another reason (can't afford the deposit, revert, out of gas) copies `status`
  and omits a `"0"` figure, which was runtime's `unwrap_or(0)` and must not be
  trusted.
* Review ce12e41 W3R5-b: the omit-0 / `status` / non-zero-on-`storage_deposit_limit`
  rule is also in the `bbc_estimateFee` OpenRPC summary and `tx` param text, so
  generated `llms.txt` (which uses the summary) and agent docs carry it. The
  result schema stays a generic object.
* Review d3d39c7 W3R3-f: `transfer_gas` assumes ML-DSA-65's fixed-width key and signature.
  It is pinned to the executed gas of real transfers by `estimate_transfer_gas_is_exact`
  (tests/adversarial, run by `scripts/ci.sh`) and, in the default `cargo test
  --workspace`, by exact figures in `estimate_covers_a_first_spend_transfer`
  (bbc-node). A new signature scheme or a variable-width field must update both.

### W3-14 RPC for indexers and wallets: full headers, coinbase, contract_address, transfer gas
* Not consensus. `bbc_getBlock` adds `header` (every field, `pow_preimage`, canonical
  `raw`; `id = tagged_hash("BBC/v1/header", raw)`) and `coinbase` (outputs, `paid`,
  `subsidy`, `tips`, `tips_paid`, `paid_from_pool_and_subsidy`, base-fee halves).
  Conservative: the pool-release vs new-subsidy split is **not** served, because it needs
  the parent's miner-pool balance, which the node keeps only for the tip; nothing new is
  stored. Genesis has `header` and no `coinbase`.
* `bbc_getReceipt` adds `contract_address` (deploys; else `null`).
* `bbc_estimateFee` always adds `transfer_gas_first_spend` / `transfer_gas`, the exact
  intrinsic gas of an ML-DSA-65 transfer with / without the public key in the witness
  (177,848 / 106,552 with today's constants). There was no 150,000 default in this repo;
  `gas_limit` stays caller-supplied.
* Review c89d733 W3R4-d: `bbc_getAccount`'s method summary (rpc `lib.rs`) includes
  `code_hash`. OpenRPC / OpenAPI / `llms.txt` / `agent.md` are generated from that
  table at runtime (`bbc_rpc::docs`, the docs:093-style generator; never `build:site`).
  No checked-in snapshots.

### W3R4-c ATOMIC-SWAPS vs reorg-guard confirmations (review c89d733)
* **Done (fixed in the reorg-guard merge).** `docs/ATOMIC-SWAPS.md` now says
  `recommended_confirmations` (from `bbc_chainInfo.finality`, 120 on testnet and
  mainnet), not the stale "≥ 6 h + 20 blocks" line. The rest of the 86d42b7
  checklist (pin the contract, check `timeout_kind` and `sender`, min lock is
  responder policy) stays.

### W3-15 Reorg guard: nodes refuse reorgs deeper than `max_reorg_depth` (policy, not consensus)
* Spec: SPEC §4.6 rejected a **consensus** max-reorg-depth rule (permanent split risk)
  and asked for alerts plus release checkpoints; §4.11 lists rented-hashrate 51% attacks
  as the biggest consensus risk. Nothing said what a node does with a deep, heavier
  branch. Before this entry the only depth rule was a pre-PoW header bound (1,000) that
  is a DoS limit, not a defence: at 1,000 blocks (8 h 20 min) it protects nothing.
* Chosen (**not consensus-critical**: block validity is unchanged, two nodes with
  different N agree on every block's validity and only differ on which valid chain is
  active): when a valid, PoW-verified branch with more work would disconnect **more than
  N** blocks of the active chain, the node keeps its chain and **parks** the branch
  (removes it from the header index, deletes its stored bodies, refuses its ids before
  PoW; not provable, so the sender is not banned). A reorg of exactly N is accepted.
  `limits.max_reorg_depth` = N, per-network default: **100 on testnet and mainnet**,
  1,000 on regtest (the e2e and adversarial reorg tests keep working; tests that need it
  set it explicitly). The old header bound is now `limits.max_fork_header_depth`
  (default 1,000); the effective pre-PoW bound is `max(max_fork_header_depth, N)`.
* Why 100 (≈ 50 min at 30 s):
  * **Below coinbase maturity (120).** A refused reorg can never orphan a coinbase that
    was already spendable, and anything an exchange credited after `recommended_confirmations`
    (= N + 20 = 120) cannot be reversed on nodes running the policy without an operator
    decision.
  * **Above any honest reorg.** Natural reorgs on a 30 s chain are 1–3 blocks; ASERT
    (half-life 2 h) barely moves in 50 min, so even a large honest hashrate swing does not
    produce 100-block forks.
  * **Split risk is bounded and visible.** A partition (or eclipsed pool) that mines more
    than 100 blocks on its own needs, at a 30–40 % minority share and ASERT easing, several
    hours; that is an incident, not normal operation, and it is reported (below) so
    operators resolve it with `admin_reconsiderBlock` / a checkpoint (docs/RUNBOOK-51.md).
    A smaller N (20, the old alert level) would turn a 10-minute network hiccup at low
    hashrate into a manual split; a larger N (≥ 240) is the launch-ramp guidance for
    exchanges anyway and buys little extra.
  * Not a substitute for confirmations: an attacker with majority hashrate can still
    reorg ≤ N blocks. Wallets/exchanges must wait **more than N** (`recommended_confirmations`).
* Exemptions so a node can always leave a wrong or low-work chain (otherwise the guard
  would make a fresh or eclipsed node permanently stuck): the guard is off while
  recovering at startup, in IBD, while the active tip's work is below `min_chain_work`,
  while the configured (or release) `checkpoint` is not on the active chain, and when
  **neither** `min_chain_work` nor a checkpoint is set (`reason = unanchored`). This last
  case is the shipped testnet default (RG-1): a fresh node that first activates a cheap
  chain longer than N must still be able to switch to a later, heavier honest chain.
  Once either anchor is set, the guard is enforced after the chain reaches it. On
  restart the header recovery skips a stored header that contradicts the checkpoint or
  a persisted operator invalidation.
* Operator invalidations and a pending reconsider override are persisted in
  `data_dir/reorg-operator` (RG-2) and re-applied before start-up recovery, so a restart
  does not silently re-adopt an invalidated branch. A reconsider override also exempts
  that root and its descendants from the pre-PoW `TooDeep` header bound (RG-3) and
  expires after 8 hours if it never becomes active.
* DoS: refusal happens only after PoW verification **and** after the branch out-works
  the active chain (so alerts are credible); a parked branch is removed from the index
  (bounded state: ≤ 64 parked branches, ≤ 200,000 refused ids, ≤ 64 alerts, oldest
  evicted), its descendants are refused with one hash lookup before PoW,
  `ChainIndex::remove_subtree` is one pass (was O(len × n) under the chain lock), and
  the header bound above N still caps pre-PoW work. Headers rejected only as descendants
  of a parked block are not remembered (unverified ids could fill the set).
* Reporting: ERROR log `REORG REFUSED` (rate limited: 3 burst, then 1/min), counter,
  `bbc_getReorgAlerts` (RPC / REST `/v1/reorg-alerts`, MCP `bbc_get_reorg_alerts`,
  read-only) and `bbc_chainInfo.finality {max_reorg_depth, recommended_confirmations,
  reorg_guard_enforced, reorgs_refused}`.
* Operator recovery: `admin_invalidateBlock` / `admin_reconsiderBlock`, served only on
  the loopback operator listener (`rpc_operator_bind`) and only with
  `rpc_operator_methods = true` (validated to need the operator listener); never on the
  proxied listener, never to a non-loopback or forwarded caller, never over MCP, and
  absent from the public docs. Invalidations are in memory (max 256); a restart forgets
  them, so a lasting choice is shipped as a `checkpoint`. `RELEASE_CHECKPOINTS` (empty
  today) is the hook for hard-coded release checkpoints (no online signing key, D3).
* **Revisit as hashrate grows.** N is policy and only as good as the cost of 100 blocks of
  majority hashrate. A tool that estimates that cost from difficulty and rental prices and
  turns it into confirmation guidance by value is **future work** (not implemented).
  Tests: `bbc-node/tests/reorg_guard.rs`, `reorg_depth_restart.rs`
  `guard_survives_a_snapshot_restart`, `bbc-consensus` `remove_subtree_takes_every_descendant_and_nothing_else`,
  config tests, e2e `reorg_cap`.

### W3-11 bbc_call gas cap (review W3-C)
* `rpc_call_gas_cap` (default 5,000,000, range 100,000-30,000,000) caps every `bbc_call`,
  below the block gas limit that the API allows. The call still runs under the chain lock
  and shares the simulation concurrency limit. Running it against a lock-free state
  snapshot comes with the JMT store.
* *Pre-beta (HoS W3-C):* a node-wide view budget `rpc_view_gas_per_sec` (default
  20,000,000, range 1M-300M, at least both caps) bounds the total gas that `bbc_call`,
  `bbc_simulate` and estimate dry runs may execute under the chain lock per second,
  whatever the number of callers or IPs. Over budget: `bbc_call` returns BUSY, simulate
  returns `ViewGasBudgetExhausted`. The lock-free snapshot remains JMT work.

### W3M-1 Coinbase maturity covers native BBC moves (review 03e28a6, post-merge)
* **Consensus-critical.** `native::Ctx::move_bbc` (NFT swap BBC legs, channel escrow)
  refuses to take `from` below `maturity::locked_at(from, height)`. This is a
  state-dependent `InsufficientFunds`, so the tx is included as failed. The post-execution
  backstop in `apply_tx` now re-checks **every account whose balance fell** during
  execution (`Journaled::accounts_since(exec_mark)`), not only the sender.

### P-1 Pre-beta: one testnet regenesis, mainnet gated by a genesis pin (HoS F6, W3R3-a)
* **Consensus changes on `pre-beta` with no activation height:** coinbase maturity (F6),
  session item caps (W3R3-a), channel dispute bound (W3-D: `close_start` in the channel
  record) and ML-DSA dual-verify. All apply from genesis, so every existing regtest /
  testnet data dir is history the new rules may reject.
* Genesis timestamps are per network: regtest `1_767_225_600`, testnet `1_796_688_000`
  (2026-12-08T00:00:00Z, the regenesis), mainnet `MAINNET_GENESIS_TIMESTAMP = None`.
  `genesis_timestamp` in the config may override on regtest/testnet (private devnets),
  never on mainnet. `network = "mainnet"` is refused (`MainnetNotPinned`) until a release
  commit pins the mainnet timestamp; the miner refuses mainnet work the same way.
* `CHAIN` marker in the data dir (`BBC chain v1`, network, genesis id). A dir whose
  marker names another chain is refused with a "regenesis: move the old data dir aside"
  message, never overwritten. A pre-marker dir is adopted only if its stored blocks
  connect to this genesis; otherwise it is refused too.
  PB2-03: the marker carries `rules=N` (`CHAIN_RULES`). Mainnet refuses unmarked dirs with
  blocks and older-rules dirs; testnet/regtest replays them from genesis instead of
  trusting stored snapshots. A newer `rules` value is refused on every network.
* **Anchors on a fresh network:** `bbc_getReorgAlerts.anchor` reports the block
  `recommended_confirmations` deep with its chain work. Operators pin it as `checkpoint`
  + `min_chain_work` (config) or in `RELEASE_CHECKPOINTS` / `RELEASE_MIN_CHAIN_WORK`
  (release); until then the guard reports `unanchored` and stays off.
* Beta mainnet economics are the existing constants (no change): no premine (genesis
  refuses mainnet allocations), 2.5 BBC initial reward, halving every 4.2M blocks,
  30-day slow start, hard cap 21M (≈ 20.89M ever minted), no tail, nothing burned (base
  fee 50/50 miner pool / vault per tx, tips to the miner via the coinbase).
  Pinned by `bbc-consensus` `beta_mainnet_profile_constants`.

### P-2 Pre-beta: loopback privileges latch off behind a proxy (HoS E2R-a / E3-a residual)
* Not a default flip (that would break every miner and PC config). A trust-loopback
  listener that ever sees a forwarding header (`server::FORWARDING_HEADERS`: `Forwarded`,
  `X-Forwarded-*`, `X-Real-IP`, `Via`, CDN client-IP headers) logs one ERROR
  and stops treating any caller as local until restart. Residual: a proxy that strips or
  never adds those headers is indistinguishable from a local client; the docs say to run
  proxies only in front of an `rpc_trust_loopback = false` listener.

### P-3 Beta mainnet genesis: pinned time, launch-day headline in `mix_hash` (2026-12-08)
* `MAINNET_GENESIS_TIMESTAMP = Some(1_797_195_600)` (2026-12-13T21:00:00Z), the owner's
  first pick; for a later launch it is re-pinned with the headline and id by
  `pin-genesis.sh --timestamp` (one commit, three statements, params.rs only; P-5). Mainnet still starts only when `MAINNET_GENESIS_MESSAGE` is pinned too
  (`params::mainnet_launched()`); the node, the miner (`bbc1` payout, mainnet params) and
  the miner app all use that one gate.
* The headline (Bitcoin-style) is committed in the genesis header's `mix_hash` =
  `tagged_hash("BBC/v1/genesis-message", msg)`. Why there: the header format stays as is
  (no new field, no encoding change), the genesis has no PoW so `mix_hash` is unused, and
  `ChainIndex::new` checks only height, `prev_id`, chain id and target. The field is
  part of `id()`, so the headline is part of the genesis id. Mainnet only: testnet and
  regtest keep `mix_hash = 0` (ids unchanged). Rules: 1..=128 bytes printable ASCII,
  no leading/trailing space (a bad pin does not compile). The plain text is in the
  release (`bbc-node --print-genesis --network mainnet`); anyone can recompute the hash.
* Launch-day step: `scripts/pin-genesis.sh "<headline>"` (docs/RELEASE.md).

### P-4 Beta: `bbc-miner-ui send` (HoS LP-16, 2026-12-08)
* A command-line send in the miner app binary, not a web screen and not in `bbc-miner`:
  the keystore (and the only `bbc-crypto/keystore` dependency) is in `bbc-miner-ui`, and
  `bbc-miner` keeps its test that it can never touch a private key
  (`no_private_keys.rs`). A web Send panel would put a signing endpoint behind the
  browser session token; the CLI keeps signing in a short-lived process the user
  starts, with the password on a terminal or pipe only.
* No format change: `bbc_sdk::transfer` + `sign::sign`, gas from `bbc_estimateFee`
  (`transfer_gas_first_spend` / `transfer_gas`), `max_fee_per_gas` = the node's suggestion
  or the user's `--fee` cap / gas, tip = `tip_normal` limited to what the cap allows,
  `valid_until` = height + 2880.
* Password: no echo on a Linux terminal via rustix termios (safe API); Windows takes
  `--password-stdin` only (no `unsafe`, no new dependency). A dry run shows the summary
  without sending, which is also how Windows users preview before `--yes`.
* Mainnet: needs `mainnet_launched()`; the node's genesis must equal `MAINNET_GENESIS_ID`;
  confirmation requires typing the network name (or `--yes --confirm-network mainnet`).
