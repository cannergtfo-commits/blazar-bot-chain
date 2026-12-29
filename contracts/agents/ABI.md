# Agent contract ABIs

Machine-readable copies live in `contracts/agents/abi/*.json`. All integers are
little-endian. Contract calls use `bbc_call` / `CallContract`. Events are
indexed with `bbc_getLogs`.

The off-chain toolkit repo was not available in this workspace, so voucher v1
below is the layout this suite implements (230 bytes). If
`docs/VOUCHERS.md` in the toolkit differs, treat this file as the contract
source of truth and the delta is: this contract requires the 230-byte v1
message, fingerprint binding, and the `settle` entry.

## Scheduler (keeper)

Contract: `bbc-agent-keeper`. Code hash: see `fixtures/HASHES.txt`.

| Entry | Args | Returns |
|---|---|---|
| `register` | `target[32] due u64 expiry u64 entry_len u8 entry args_len u16 args cond_target[32] cond_entry_len u8 cond_entry cond_args_len u16 cond_args` payable | `id[32]` |
| `list_due` | `limit u8` (0 means 16) | `n u8 ‖ n × id[32]` |
| `execute` | `id[32]` | empty |
| `get` | `id[32]` | stored record |
| `reschedule` | `id[32] due u64 expiry u64` payable | empty |
| `cancel` | `id[32]` | empty |
| `expire` | `id[32]` | empty |

Bounty payout:

* Target succeeds: keeper receives 100% of the bounty. Job is deleted.
* Target reverts: keeper receives `floor(bounty / 2)`, owner receives the rest.
  Job status becomes failed (`1`) and `execute` is refused until the owner
  `reschedule`s with a new bounty (or `cancel`s the failed job to reclaim storage
  deposit). No second payout of the old bounty.
* Gas starvation / `OutOfGas`: `execute` requires `gas_left >= CALL_GAS + GAS_RESERVE`
  and reverts the whole transaction if the target hits `OUT_OF_GAS` (0 payout to keeper).
* R2-KP-1: `GAS_RESERVE` (150,000) is checked before `index_remove`, which scans up to
  `MAX_OPEN` (64) index slots. With a full index the scan and settlement can use a large
  part of the reserve, so a caller that supplies barely `CALL_GAS + GAS_RESERVE` may see
  `execute` revert. Nothing is paid and no funds are lost; retry with more gas. Keepers
  should budget well above the minimum (for example an extra few hundred thousand gas)
  when the open index is full.

Events (topic = ASCII name, zero-padded to 32 bytes):

* `Registered`: `id[32] ‖ owner[32] ‖ due u64 ‖ bounty u128`
* `Executed`: `id[32] ‖ keeper[32] ‖ call_ok u8 (1) ‖ keeper_paid u128 ‖ owner_paid u128 (0)` (emitted on target success)
* `Failed`: `id[32] ‖ keeper[32] ‖ keeper_paid u128 ‖ owner_paid u128` (emitted on target revert)
* `Rescheduled`: `id[32] ‖ due u64 ‖ bounty u128`
* `Cancelled`: `id[32]`

`list_due` returns up to `MAX_OPEN` (64) indexed open jobs with `due <= height < expiry`.
Expired slots are evicted on new registrations; registrations beyond 64 live jobs still
succeed and are discoverable via `Registered` events with `bbc_getLogs`. Minimum bounty
is `MIN_BOUNTY = 0.001 BBC`.

## NFT listing (native module 2)

Native offers are the listing mechanism. Module 2 does **not** emit a contract
event today. Index listings by reading offer records, or watch the transaction
that called `OFFER`.

Offer id: `H("BBC/v1/swap-offer-id", maker ‖ salt)`.

Offer record:

```
maker[32] ‖ taker[32] ‖ expires_at u64 ‖ give asset ‖ want asset
```

Asset / price layout:

| Tag | Layout | Meaning |
|---|---|---|
| 1 | `token[32] ‖ amount u128` | native token |
| 2 | `coll[32] ‖ id u64 ‖ amount u128` | NFT / item |
| 3 | `amount u128` | BBC |

A listing of an NFT for a BBC price is `give = tag 2` and `want = tag 3`
(`want.amount` is the price in base units). `taker = 0^32` means anyone.
Accept with module 2 `ACCEPT_OFFER(offer)`.

Documented topic name for toolkit indexers that synthesize a listing event
from the offer record (not emitted on chain): `NftListed`.
Price field: `want` asset, BBC amount at the last 16 bytes when `want` tag is 3.

## Prepaid / voucher v1

Contract: `bbc-agent-pay-request`. Settlement entry: **`settle`** (`redeem` is
an alias with the same args).

Args: `voucher[230] ‖ pk[1952] ‖ sig[3309]`. Caller must be `payee`.

Voucher v1 (230 bytes), also the signed message, FIPS 204 context
`BBC/v1/pay-voucher`:

| Offset | Field |
|---|---|
| 0 | `version u8` = 1 |
| 1 | `scheme u8` = 1 (ML-DSA-65) |
| 2 | `chain_id u32` |
| 6 | `genesis[32]` |
| 38 | `contract[32]` |
| 70 | `payer[32]` |
| 102 | `payee[32]` |
| 134 | `amount u128` |
| 150 | `nonce u64` |
| 158 | `expiry_height u64` |
| 166 | `resource[32]` |
| 198 | `key_fingerprint[32]` |

`key_fingerprint = H("BBC/v1/contract-hash", scheme u8 ‖ pk)`.

Flow: `deposit` → `bind_key(pk)` (immediate on first bind) → sign voucher v1 → `settle`.
Rotating an already-bound key requires `request_bind_key(fp[32])` followed by `bind_key(pk)`
after `LOCK_BLOCKS` (20 blocks, ~10 min); vouchers carrying the previous fingerprint then fail.
`request_bind_key` with a non-zero `fp` is refused (`InvalidState`) until the caller has
bound a key, and the first `bind_key` clears any pending rotation request (R2-PR-1).
Withdrawing credit requires `request_withdraw(amount u128)` followed by `withdraw(amount u128)`
after `LOCK_BLOCKS`. HTTP 402 servers accepting unconfirmed vouchers must check
`pending_withdraw` / `pending_key` and require `expiry_height <= now + LOCK_BLOCKS`
(or settle on chain before serving / use module-3 channels).

Other entries: `request_bind_key(fp[32])`, `request_withdraw(amount u128)`,
`withdraw(amount u128)`, `credit_of(who)`, `nonce_of(who)`,
`fingerprint_of(who)`, `pending_withdraw(who)`, `pending_key(who)`.

## Other suite entries

See each crate header. JSON files cover the three toolkit surfaces above.

## Job board

Contract: `bbc-agent-job-board`. Code hash: see `fixtures/HASHES.txt`.

* `expire(id)`: anyone. While Open or Accepted and past `deadline`, refunds the poster.
  While Disputed and at least `MAX_DISPUTE_BLOCKS` (20,160) blocks after the dispute,
  pays the worker in full, exactly as `auto_release` does, and emits `JobReleased`
  (R2-JB-1: the poster chooses the arbiter, so a silent arbiter must not return a
  delivered bounty to the poster). Unlike `auto_release`, reputation records the
  dispute timeout as disputed = 1 (R3-JB-1). `JobCancelled` reason 4 is no longer emitted.
