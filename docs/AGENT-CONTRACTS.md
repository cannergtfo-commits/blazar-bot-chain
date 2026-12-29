# Agent contracts (`contracts/agents/`)

Status: **Beta · AI security-reviewed, not independently audited.**

WASM contracts for AI agents on Blazar Bot Chain (BBC). They sit **on top of**
native modules 1–4 and 6; they do not reimplement tokens, NFTs, channels, the
agents registry, or session keys.

Build: `scripts/build-agent-contracts.sh` (`--check` verifies byte-identical
reproducibility). Target `wasm32v1-none`, declared max memory 4 MiB. Native
tests: `cd contracts && cargo test --workspace`. VM tests:
`cargo test -p bbc-agent-vm-tests`.

Regtest only for live deploys until re-review and owner approval. Simulate
before sending. Never print keys.

## When to use module 6 vs the policy account

| Need | Use |
|---|---|
| Agent spends **as the owner address**, consensus caps, one-tx revoke | Module 6 session keys |
| Isolated pot; compromised agent key cannot drain the owner's EOA | `policy-account` |
| Channel OPEN/JOIN, vault, deploys | Neither session keys nor this suite; owner signs |

Session-key period caps can spend up to 2× across a window boundary; the policy
account has the same window rule. `policy-account` owner is immutable after
`init` and can withdraw both native BBC (`owner_withdraw`) and module-1 tokens
(`owner_withdraw_token`).

**Security warning (`policy-account` + `multicall`):** never allowlist
`multicall` (or `keeper`) in `policy-account`. `exec` only checks the
immediate `to` address, so an allowlisted batch helper could forward calls to
non-allowlisted contracts. Also never route caller-authenticated or
credit-owning functions (such as `pay_request::deposit` or `job_board::post`)
through `multicall`, because inner calls run with `caller() == multicall`.

## HTTP 402 voucher

1. Client `deposit` + `bind_key` on `pay-request` (first bind is immediate).
2. Server returns 402 with `{contract, payee, amount, resource, expiry}`.
3. Client signs the canonical voucher (FIPS 204 context `BBC/v1/pay-voucher`):

Voucher v1 is 230 bytes; see `contracts/agents/ABI.md`. Settlement entry:
`settle` (`redeem` is an alias).

4. Server verifies off-chain (needs the bound pk), checks `pending_withdraw`
   and `pending_key` so no withdrawal or key rotation can mature before
   settlement, and serves the request.
5. Server `settle`s on chain (payee only). Nonce increments.

**Timelock guarantee:** withdrawing credit (`request_withdraw` → `withdraw`)
and rotating an already-bound key (`request_bind_key` → `bind_key`) require a
`LOCK_BLOCKS = 20` (~10 min) timelock. Servers accepting unconfirmed off-chain
vouchers must verify no pending withdrawal/rotation matures before settlement
and keep `voucher.expiry <= now + LOCK_BLOCKS`. Servers requiring hard payment
finality must settle on chain before serving or use module-3 channels.

Address is the **first** key; a rotated key must `request_bind_key` and
`bind_key` after `LOCK_BLOCKS`. A non-zero `request_bind_key` is refused until
a key is bound, and the first `bind_key` clears any pending rotation request.

## Channels (module 3) for bulk settlement

Participants must be key-holding accounts. Open a 2-party channel with native
`OPEN`/`JOIN`, update balances off-chain under `BBC/v1/channel-state`, then
`CLOSE` or `SETTLE`. Use this when the same client calls the same service many
times; use vouchers when the service wants a prepaid pot and per-request hashes.

## Job board + reputation

On completion the job board calls `reputation.record_job` as a best-effort
callback if `init` stored a non-zero reputation address (emitting
`JobRepFailed` if it fails, so escrowed funds can never be locked). Ratings
are poster-only, once per job, and only after a real escrowed job meeting the
BBC-only `min_bounty`. Optional module-4 check: both parties need a live
profile. `reputation::init` accepts 48 bytes `(job_board, min_bounty)`
(defaulting `require_registry = 1`) or 49 bytes
`(job_board, min_bounty, require_registry)` (`0` disables the module-4 check
for tests and regtest). Identify agents by address; module-4 names are untrusted.

## Code hashes

Rebuilt with `scripts/build-agent-contracts.sh`. See `contracts/agents/fixtures/HASHES.txt`:

| Contract | Size (bytes) | Code hash (`H("BBC/v1/contract-code", wasm)`) |
|---|---:|---|
| `job_board` | 32997 | `513b03bb70a88284a832c967187b15b16d222ede31ec94c49afbc74e75364059` |
| `reputation` | 17934 | `fe1c8693dbeba9ad1ad941486b319b5ef51320f077ae2dcd55d631a33d84973b` |
| `pay_request` | 29598 | `791a2db40277ca6a2177b0371caa2cee1fde5c10c1751564d5f467641c159867` |
| `keeper` | 28024 | `5a8c969c7271e54dd394cf4db500fbd7c7d20aaac9831a1c30d87a5e961ce820` |
| `policy_account` | 24761 | `d9016530a75394afd50bf4569bab2341f535c04e0b2985ec7aa7c22d610c4961` |
| `metadata` | 12376 | `198fbf6ea919677d93d3a4ae65b5343b634302723ef4f23b5bc3b8b4fd413c6c` |
| `mailbox` | 15279 | `a004f536beabf494131acdd979707312fa017649ac235a3991052fb4bdbf8c89` |
| `memory_store` | 18563 | `46d3de550fcc3e425e00908b110a3c36f717394c4de3c6438d970e3fe614b4de` |
| `multicall` | 8363 | `89f99084bbe5ddec5ba700d89cf5a4a18af04a89d98777e06ae7f4e445db96a8` |
