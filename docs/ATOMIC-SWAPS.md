# Cross-chain atomic swaps (HTLC)

Contract: `contracts/examples/htlc` (fixture `crates/bbc-vm/tests/fixtures/htlc.wasm`).
Status: **testnet / regtest only, not audited.** There is no bridge pool: each swap is two
independent hash-time-locked escrows, one per chain, filled by agents and market-maker
bots. Nobody but the two parties of a swap can move its funds; the contract has no admin,
fee, pause, sweep or upgrade path.

## Contract identity: pin it (review HT-a)

Anyone can deploy look-alike code that emits identical `HtlcLocked` events and answers
`get(id)` however it likes. A bot or wallet that keys on "topic + recipient" would lock
real funds on the other chain against a fake escrow. **Only act on events and state of
the HTLC you pinned.**

| What | Value |
|---|---|
| Fixture | `crates/bbc-vm/tests/fixtures/htlc.wasm`, 28,081 bytes, reproducible (`scripts/build-contracts.sh --check`, run by `scripts/ci.sh`) |
| sha256 of the wasm | `b840395c27bafe4c93d39bb4343f28b8995e730b2ca6894eb1dad6bb06e450f6` |
| BBC code hash | `6507177f382e1c469c1c6004f23e258621f63736d577801440c8dfd4ca6b1b7e` (`H("BBC/v1/contract-code", wasm)`; pinned by the test `htlc_fixture_code_hash_is_pinned`) |
| Canonical address | **None is published yet**: nothing has been deployed to a shared network. Whoever deploys the canonical HTLC on a testnet publishes `bbc1…` + deployer + salt here and in the quote protocol; until then a bot is configured with the address its operator deployed itself. |

How to pin, in order of preference:

1. **Pinned address**: configure the one HTLC address you trust and ignore every other
   emitter. Accept an event only if its `contract` field equals it (an event log entry
   names the emitting contract).
2. **Recompute the address**: `contract_address(deployer, salt, code_hash)` =
   `H("BBC/v1/contract-address", deployer ‖ salt ‖ code_hash)`. The address commits to
   the code and contract code is immutable, so an address you recomputed from the
   reviewed code hash can only ever run that wasm.
3. **Check the chain**: `bbc_getAccount(address).code_hash` returns the deployed code
   hash (`null` for a key account). Compare it with the table; any mismatch means
   "not our HTLC".

Do this before the first quote and re-check at startup. The sha256 above only
identifies the *file*; the code hash (or the address derived from it) identifies what
runs on chain.

## Contract interface

All integers little-endian, fixed width, no trailing bytes. Revert data is the SDK
`Error` code (4 bytes LE): `3 Unauthorized`, `4 NotFound`, `5 AlreadyExists`,
`7 InvalidState` (wrong side of the timeout), `9 InvalidArgument`, `0x1000+s` host status.

| entry | args → return | who / when |
|---|---|---|
| `lock` | `recipient[32] hashlock[32] hash_alg u8 timeout_kind u8 timeout u64 bbc_amount u128 token[32] token_amount u128` → `id[32]` | anyone; call `value` must equal `bbc_amount` |
| `claim` | `id[32] preimage[32]` | recipient only, while `now < timeout` |
| `refund` | `id[32]` | sender only, once `now >= timeout` |
| `get` | `id[32]` → record (170 B: `sender recipient hashlock alg kind timeout bbc token token_amount`) | read-only; `NotFound` once settled |
| `next_nonce` | `sender[32]` → `u64` | read-only |
| `swap_id` | `sender[32] nonce u64` → `id[32]` | read-only |

* `hash_alg` 0 = SHA3-256 (FIPS 202), 1 = Keccak-256 (EVM `keccak256`), always over
  exactly the 32 secret bytes. **Use 1 against an EVM chain**: EVM has no SHA3-256
  opcode and its `sha256` precompile is SHA-2, which is *not* compatible.
* `timeout_kind` 0 = block height (recommended), 1 = block timestamp (seconds). The claim
  window `[lock, timeout)` and the refund window `[timeout, ∞)` are disjoint with no gap.
  `timeout` must be in the future and at most 172,800 blocks / 60 days away.
* `lock` rejects: a zero hashlock, unknown alg/kind, recipient `0^32` / the contract /
  the sender, a past or current timeout, nothing locked, `value ≠ bbc_amount`, a token
  id without amount (or the reverse), and **freezable** native tokens (their issuer could
  freeze the escrow). For a token leg the sender first signs module-1
  `APPROVE(token, htlc, amount, expires_at)`; `lock` pulls with
  `TRANSFER_FROM(owner = caller)`, so nobody can lock another account's approval.
* Ids: `H("BBC/v1/contract-hash", "BBC/htlc/v1/swap-id" ‖ contract ‖ sender ‖ nonce)`, the
  nonce counting the sender's locks. Unique, never reused, and not choosable by anyone
  but the sender. Bots can predict an id with `swap_id(sender, next_nonce(sender))`.
* Events (contract = the HTLC): `HtlcLocked(id ‖ record)`, `HtlcClaimed(id ‖ recipient ‖
  preimage)`, `HtlcRefunded(id ‖ sender)`. Topics are the ASCII names zero-padded to 32
  bytes. Watch them with `bbc_getLogs` / `bbc_subscribe`; read state with `bbc_call`.
* Storage deposits: the locker pays for the record slot (33 B key + 170 B value) and, once
  ever, its 8-byte nonce slot. Claim and refund delete the record **before** paying out,
  and the record deposit refunds to the locker (the recorded payer) whoever settles.
* Native NFTs / items are **not** supported yet: module 2 has no allowance /
  `TRANSFER_FROM`, and `OFFER` (which needs a non-zero `want` the contract cannot read
  back) would let a crafted offer make the contract pay out of other swaps' escrow. A
  follow-up needs either an item allowance in module 2 or a read method for offers.

## Protocol against a Polygon / EVM HTLC

Roles: the **initiator** (A) generates the secret and locks first; the **responder** (B,
usually a market-maker bot) locks second. Example: A sells BBC for USDC on Polygon.

1. **Quote** (off-chain): A asks B for a quote; B answers with price, size, quote
   expiry, its BBC and Polygon addresses, `hash_alg = 1`, and the timeouts it accepts.
2. **Secret**: A draws 32 bytes from a CSPRNG, keeps them private, computes
   `H = keccak256(secret)`. Never reuse a secret or a hash across swaps.
3. **A locks on BBC**: `lock(recipient = B, H, alg 1, height, T_A, amount)`.
4. **B verifies and locks on Polygon**: after the BBC lock has enough confirmations, B
   reads it with `get(id)` on the **pinned HTLC** (above) and checks: `sender` (the
   party it is trading with; a lock from anyone else is not this swap), `recipient`
   (B), `hashlock` (= `H`), `hash_alg` (1), `timeout_kind` (**require 0 = height** unless
   both sides agreed on timestamps in the quote; a timestamp `T_A` ≈ 1.7×10⁹ read as a
   height makes `(T_A − h) × 15 s` look like centuries while the real deadline may be
   minutes away), the BBC amount and token leg, and `T_A` against its minimum window
   (below). Then it locks USDC on the Polygon HTLC for recipient A under the **same
   `H`** with timeout `T_B`, where `T_B` ends well before `T_A`.
5. **A claims on Polygon** after B's lock is final there, revealing `secret` in calldata
   and in the Polygon claim event.
6. **B claims on BBC** with the same `secret` (read from the Polygon event, or the
   mempool), long before `T_A`.
7. **Failure paths**: B never locks ⇒ A refunds on BBC at `T_A`. A never claims ⇒ B
   refunds on Polygon at `T_B` and A refunds on BBC at `T_A`. Whoever holds the secret
   either reveals it (both sides can claim) or does not (both sides refund).

Requirements for the EVM-side HTLC: `bytes32` preimage (**exactly 32 bytes**: if one
side accepted other lengths, the initiator could reveal a preimage the other chain
rejects), `keccak256(abi.encodePacked(preimage)) == hashlock`, recipient fixed at lock,
state cleared before the transfer (CEI) plus `nonReentrant`, `SafeERC20` with a
balance-delta check (refuse fee-on-transfer / rebasing tokens), and `block.timestamp`
deadlines with the same `<` / `>=` boundaries.

### Timeout asymmetry and safety margin

The initiator's timeout is the longer one: `T_A (BBC) > T_B (Polygon) + Δ`. After A
reveals at the last moment before `T_B`, B still needs Δ to see the secret, get a claim
included on BBC and have it survive reorgs. Recommendations (testnet defaults):

* Express both in wall time and convert conservatively. BBC targets 30 s blocks but
  hashrate jumps can make blocks faster: B should assume BBC blocks **twice as fast**
  as target when turning `T_A − now` into time (`(T_A − h) × 15 s`).
* `Δ ≥ 6 h` (and ≥ 2 × the worst confirmation + inclusion time on both chains under
  congestion). Typical: `T_A = now + 48 h` (5,760 blocks), `T_B = now + 24 h`.
* Confirmations before acting on a lock: BBC **more than `max_reorg_depth`**, i.e. at
  least `recommended_confirmations` from `bbc_chainInfo.finality` (120 on testnet and
  mainnet: `max_reorg_depth` 100 + 20 margin, DECISIONS W3-15); Polygon: finalized
  (milestone) blocks. Read the value from your own node, never hard-code it: it is node
  policy and will change as hashrate grows. Nodes refuse (and report through
  `bbc_getReorgAlerts`) reorgs deeper than `max_reorg_depth`, so a lock buried deeper
  than that cannot be reorged out on your node without an operator action; a shallower
  one can, by anyone who rents enough hashrate. During the launch ramp exchanges and
  bridges use ≥ 240 (SPEC §4.11).
* **Claims must be buried before the timeout, not just included.** A reorg that starts
  below a claim and passes `T_A` lets the initiator mine a refund instead. B therefore
  claims on BBC no later than height `T_A − recommended_confirmations` (with blocks
  assumed twice as fast, 120 blocks are 30 min of wall time) and treats the swap as done
  only once the claim has `recommended_confirmations` itself. Likewise A treats a
  refund as final only after `recommended_confirmations`.
* Window check (testnet numbers): B waits 120 blocks (≤ 2 h at half speed, ≥ 30 min at
  double speed) for A's lock before locking on Polygon, so `T_B − now` must leave A time
  to claim after that; then B needs `Δ` ≥ secret detection + inclusion + 120 blocks
  before `T_A`. At worst (half-speed blocks) that is about 2 h + inclusion, so `Δ ≥ 6 h`
  still covers twice it, and the typical 48 h / 24 h split leaves ≥ 20 h either way.
  Do not shorten `Δ` below `2 × recommended_confirmations × 60 s` (blocks at half speed)
  plus your inclusion budget; re-check it whenever `recommended_confirmations` changes.
* Swap bots must read `bbc_chainInfo.finality.reorg_guard_enforced` (or
  `bbc_getReorgAlerts.enforced`) on **their own** node and must not treat depth as
  final while it is false (initial sync, below `min_chain_work`, checkpoint not yet
  active, or `reason = unanchored` when neither is configured). The guard is local
  policy: a counterparty's node may use a different `max_reorg_depth`, or have the
  guard off. On `deep_reorg_refused`, stop quoting until operators resolve it.
* The HTLC contract only requires `timeout > now` (and at most 172,800 blocks away); it
  does **not** enforce these minimums. Responders refuse to quote or lock when
  `T_A − h < recommended_confirmations` (lock) `+ (T_B − now)` (in blocks at 15 s) `+ Δ`
  (in blocks at 15 s), and initiators refuse `T_B` windows shorter than their own
  confirmation wait on Polygon plus a claim.
* Responders refuse to lock when the remaining `T_A` window is below their policy, and
  claim as soon as the secret appears (with a fee bump), never "near" `T_A`.
* Prefer height timeouts on BBC. A timestamp timeout can be moved by miners within the
  consensus bounds (`> MTP-11`, `≤ local time + 120 s`): a miner can pull a refund up to
  ~2 minutes early, and with majority hashrate can also hold timestamps back and delay
  a refund (that hurts only the refunder, and difficulty adjustment makes it costly).
  Add at least 10 minutes margin.
* **Minimum lock duration is responder policy, not a contract rule** (review HT-c). The
  contract accepts any timeout in the future (`now + 1` is claimable only in its own
  block) up to 60 days. A lock that is too short to act on is the responder's to refuse:
  require `T_A − now` ≥ `Δ` plus its own confirmation, relay and claim time
  (`recommended_confirmations` from `bbc_chainInfo.finality`, 120 on testnet and
  mainnet with the default N = 100, plus the `Δ ≥ 6 h` guidance above) and never
  lock on the other chain otherwise. We did
  not add an on-chain floor: it would change the audited wasm (hash, address and review)
  for a check every responder already needs for its own reasons.

## Market-maker bot: quoting and filling

* **Quote**: `{pair, side, size, price, expires_at (≤ 60 s), bot addresses, hash_alg,
  min T_A, T_B, fee}`. Reserve inventory for open quotes, cap size per counterparty, and
  price the option value of the timeout (below).
* **Fill**: watch `HtlcLocked` **emitted by the pinned HTLC** with `recipient = bot`; match
  the hashlock to an open quote; verify every field (incl. `sender`, `timeout_kind`) with
  `get(id)` on that contract; wait for confirmations; check the remaining
  `T_A` window; then lock on Polygon. Watch Polygon for the claim, extract the preimage,
  claim on BBC at once. If the counterparty does not claim by `T_B`, refund on Polygon
  and stop quoting them.
* **Keys**: the bot's signing keys live only in the bot process (session keys with
  narrow scopes where possible). Quote / status surfaces (RPC, MCP) are **read-only**:
  `get`, `next_nonce`, `swap_id` via `bbc_call`, event logs. No signing tool is exposed
  on any public surface, and the secret is never sent to a node or a shared service
  (compute `H` locally; do not "simulate" a claim with the real secret on a public node).

## Security notes and residual risks

| Risk | Handling / residual |
|---|---|
| Double claim, claim-then-refund, reentrancy | Record deleted and event emitted before any payout (CEI); a second call finds nothing (`NotFound`). The module has no `bbc.reentrancy` section, so the VM also denies re-entry. Tested with a hostile payout hook. |
| Preimage front-running | On BBC only the recipient can claim, so copying a revealed secret gains nothing. Publishing the secret is the design: it lets the counterparty finish. |
| Free-option griefing | The initiator can wait until just before `T_B` and claim only if the price moved in their favour; locks also tie up the responder's inventory. Mitigate with short `T_B`, priced premiums, per-counterparty limits and reputation; bots take the initiator role when they can. Residual. |
| Censorship / congestion near a deadline | A miner (or a full mempool) can delay a claim past the timeout. Mitigated only by margins and early claims. Residual. |
| Timestamp manipulation | Bounded by MTP-11 and the +120 s future limit; heights are recommended. |
| Hashrate swings | Height deadlines drift in wall time; responders convert conservatively (above). |
| Reorgs | BBC has no finality. Nodes refuse reorgs deeper than `max_reorg_depth` (policy, not consensus; 100 on testnet/mainnet), so act only after `recommended_confirmations` (> `max_reorg_depth`; 120) and claim at least that many blocks before `T_A`. Shallower reorgs remain possible for anyone with majority hashrate: that is what the confirmations are for. A reorg after a claim can resurrect the escrow until the claim is re-mined: re-broadcast. Watch `bbc_getReorgAlerts`: a `deep_reorg_refused` alert means the network may be split; stop quoting until operators resolve it (docs/RUNBOOK-51.md). |
| Id collisions | Ids are derived from contract, sender and a per-sender nonce, with a domain tag; a stored id is never overwritten (`AlreadyExists`). |
| Hash / length mismatch across chains | Both sides must use the same algorithm (stored in the record) and exactly 32-byte preimages. |
| Secret reuse | The contract cannot prevent it; reusing a secret exposes every swap under that hash once revealed. |
| Token issuer powers | Freezable tokens are refused. Mintable tokens are accepted (inflation is a price risk, not an escrow risk). |
| Coinbase maturity | Immature coinbase BBC cannot be locked (the tx is invalid). A coinbase paid to the HTLC address is locked there, but escrow stays the spendable part, so claims and refunds keep working (tested). |
| Stray funds | BBC or tokens sent to the contract outside `lock` (direct transfers, coinbases) are permanently stuck: there is deliberately no sweep or admin. |
| Immutability | Bugs cannot be patched in place; a fix is a new deployment and swaps migrate by expiring. |
| Deposits | The 8-byte nonce slot deposit is never refunded (one per sender, ever). |
| Not audited | Internal tests and review only. No mainnet value before an external audit. |
