# Native modules 1-4 (wave 3)

SPEC §5.2, §6.1, §7.2, §7.4. Code: `crates/bbc-runtime/src/native/` (the module docs there
are the normative byte layouts). Module 5 (vault) is `bbc_runtime::vault`. Decisions:
docs/DECISIONS.md W3-5 … W3-8.

## Calling
* **Transactions:** `Action::Native { module, method, args }`. The caller is the sender.
  Malformed args or an unknown method make the tx **invalid** (never included,
  `NativeRejected`). A state-dependent failure (not found, unauthorized, balance, cap,
  frozen, expired, locked, soulbound, bad signature, wrong phase …) is an **included,
  fee-paying failed** tx (`status: failed`, message `native <m>: <error>`) with every module
  effect rolled back.
* **Contracts:** host import `native(module, method, args)`; the caller is the contract.
  Gas `NATIVE 5000 + 8/byte` (VM) plus the method's gas below; failure returns
  `NATIVE_FAILED` (or `INSUFFICIENT_FUNDS`) with the call's effects rolled back. Contracts
  cannot reach the vault (5) or the auth module.
* **Encoding:** little-endian integers, 32-byte addresses / ids, `u8`-length-prefixed
  names, `u16`-length-prefixed URLs / keys / signatures. Every record has exactly one
  valid encoding; no trailing bytes.
* **Storage:** records are slots of the module's keyless reserved account
  `H("BBC/v1/native-module", m u32 LE)`. Growth is paid as a storage deposit by the **tx
  sender** (within `max_storage_deposit`), freed bytes refund the recorded payer.
* **Gas** (proposal, benchmarked in T5): reads 5,000; writes `10,000 + 20,000 × slots`
  (fixed per method); channel states add `30,000 + 20,000` per signature.

## Module 1: tokens
| id | method | args → return |
|---|---|---|
| 1 | CREATE | `salt[32] decimals u8 max_supply u128 initial u128 flags u8 period_blocks u64 period_cap u128 name symbol` → `id[32]` |
| 2 | MINT | `id to amount` (creator, flag MINTABLE; `supply ≤ max_supply`; ≤ `period_cap` per window) |
| 3 | BURN | `id amount` |
| 4 | TRANSFER | `id to amount` |
| 5 | APPROVE | `id spender amount expires_at u64` (exact; 0 revokes) |
| 6 | TRANSFER_FROM | `id owner to amount` |
| 7 | SET_FROZEN | `id account 0/1` (creator, flag FREEZABLE) |
| 8/9/10 | BALANCE_OF / INFO / ALLOWANCE | reads |

`id = H("BBC/v1/token-id", creator ‖ salt)`. Roles belong to the creator and never move.
Names: 1-32 printable ASCII; symbols 1-12 printable ASCII without spaces; decimals ≤ 18.

## Module 2: NFTs / items
| id | method | args |
|---|---|---|
| 1 | MINT | `to id u64` — unique item in the caller's default collection (game ABI) |
| 2 | OWNER_OF | `coll id` → `owner[32]` (unique) |
| 3 | CREATE_COLLECTION | `salt flags(1 semi-fungible, 2 soulbound) royalty_bps u16 metadata[32] name` → `coll[32]` |
| 4 | MINT_TO | `coll to id amount metadata[32]` (creator) |
| 5 | TRANSFER | `coll id to amount` |
| 6 | BURN | `coll id amount` |
| 7 | SET_METADATA | `coll id metadata freeze` (creator, until frozen) |
| 8 | LOCK | `coll id locker until` (holder) |
| 9 | UNLOCK | `owner coll id` (locker any time, holder after `until`) |
| 10 | OFFER | `salt give want taker(0 = anyone) expires_at` → `offer[32]` |
| 11 | CANCEL_OFFER | `offer` (maker) |
| 12 | ACCEPT_OFFER | `offer` (taker): both legs move or nothing |
| 13/14/15 | BALANCE_OF / ITEM / COLLECTION | reads |

Assets: `1 token[32] amount` | `2 coll[32] id u64 amount` | `3 amount` (BBC). Royalty is a
signalled field only. A burned unique id is never re-minted.

## Module 3: channels
| id | method | args |
|---|---|---|
| 1 | OPEN | `salt rules[32] dispute_blocks(20..=20160) n(2..=8) n×(addr deposit)` → `channel[32]` |
| 2 | JOIN | `channel` |
| 3 | CANCEL | `channel` (before all joined; refunds) |
| 4 | CLOSE | `channel state sigs` (final, everyone signed) |
| 5 | SUBMIT_STATE | `channel state sigs` (higher seq; first one opens the window, later ones extend it to `height + dispute_blocks`, capped at `close_start + 2 × dispute_blocks`, HoS W3-D; refused with `Expired` at or after the deadline, PB-09) |
| 6 | START_CLOSE | `channel` (participant) |
| 7 | SETTLE | `channel` (anyone, after the window) |
| 8 | INFO | `channel` → record: `phase rules dispute_blocks n n×(addr key deposit joined) seq m m×balance deadline close_start` |

`state = seq u64 final u8 n u8 n×balance u128`, `sig = scheme u8 pk(u16) sig(u16)` per
participant in channel order, signed over `H("BBC/v1/channel-state-msg", chain_id ‖ genesis
‖ channel ‖ seq ‖ rules ‖ final ‖ n ‖ balances)` with FIPS 204 context
`BBC/v1/channel-state`. Participants must be key-holding (non-contract) accounts; their key
is committed at OPEN/JOIN. On-chain WASM re-execution of a disputed move is deferred.

## Module 4: agents registry
`1 REGISTER(name(1..=64) manifest[32] endpoint(empty or https://…, ≤ 256))`,
`2 REVOKE()` (one-way), `3 GET(owner)`. Self-asserted and **untrusted**.

## Module 6 extensions (agent fork)

After the agent-features fork (regtest height 1; mainnet/testnet unset):
`4 GRANT_EXT` is GRANT plus `max_fee_per_gas u128` after the scopes (`0` rejected).
Scope tag 6 is `ContractEntry(addr, entry)`: the session may call only that entry
unless a whole-contract `Contract(addr)` scope is also present.

## Holdings
`bbc_getTokenBalances` lists module 1 balances then module 2 holdings of an address
(owner-first key ranges; cursor `<module>-<hex>`). Names/symbols are untrusted text.

## Module 6: session keys (auth)
Transactions only. GRANT (1) and REVOKE (2) are signed by the account key. EXECUTE (3) is
`session_id[32] ‖ inner Action`, signed by the session key over the normal signing
message with context `BBC/v1/session-tx`, with a witness that has no public key. The
details (scopes, caps, what is never in scope, failure semantics) are in the
`bbc_runtime::session` module docs and DECISIONS W3-9. RPC rejections show up as
`SessionRejected`.

## Notes for clients (review W3-I)
* Agent names are **not unique** and are not verified: anyone can register any name. Always
  identify an agent by its owner address, never by its name.
* Module 5 is the vault, whose account is `vault_address()`. `native_module_address(5)` is
  not used by any module and is not reserved: it is an ordinary address with no key, so BBC
  sent there is lost.
* Session keys (module 6): native token and item methods also need `Recipient` scopes for
  every counterparty, a `TokenCap` per token (MINT counts too) and an `ItemCap` per item
  collection (DECISIONS W3-9a, W3-12).
* Caps are fixed windows (`height / period_blocks`): a session can spend **up to 2× a cap
  across two adjacent blocks** straddling a boundary (the BBC cap, `TokenCap` and
  `ItemCap` alike; review W3R3-e). Size caps for double, or pick a long period.
* REVOKE kills a session key, **not what it did**: offers, approvals and locks made
  through it stay live. Cancel them with account-signed CANCEL_OFFER / APPROVE 0 /
  UNLOCK (review R2-3).
