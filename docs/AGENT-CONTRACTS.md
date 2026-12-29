# Agent contracts (`contracts/agents/`)

WASM contracts for AI agents on Blazar Bot Chain. They sit **on top of** native
modules 1–4 and 6; they do not reimplement tokens, NFTs, channels, the agents
registry, or session keys.

Build: `scripts/build-agent-contracts.sh` (`--check` in CI once wired). Target
`wasm32v1-none`, declared max memory 4 MiB. Native tests:
`cd contracts && cargo test --workspace`. VM tests:
`cargo test --manifest-path tests/agent-vm/Cargo.toml`.

Regtest only for live deploys. Simulate before sending. Never print keys.

## When to use module 6 vs the policy account

| Need | Use |
|---|---|
| Agent spends **as the owner address**, consensus caps, one-tx revoke | Module 6 session keys |
| Isolated pot; compromised agent key cannot drain the owner's EOA | `policy-account` |
| Channel OPEN/JOIN, vault, deploys | Neither session keys nor this suite; owner signs |

Session-key period caps can spend up to 2× across a window boundary; the policy
account has the same window rule.

## HTTP 402 voucher

1. Client `deposit` + `bind_key` on `pay-request`.
2. Server returns 402 with `{contract, payee, amount, resource, expiry}`.
3. Client signs the canonical voucher (FIPS 204 context `BBC/v1/pay-voucher`):

Voucher v1 is 230 bytes; see `contracts/agents/ABI.md`. Settlement entry:
`settle` (`redeem` is an alias).

4. Server verifies off-chain (needs the bound pk) and serves the request.
5. Server `redeem`s on chain (payee only). Nonce increments.

Address is the **first** key; a rotated key must `bind_key` again.

## Channels (module 3) for bulk settlement

Participants must be key-holding accounts. Open a 2-party channel with native
`OPEN`/`JOIN`, update balances off-chain under `BBC/v1/channel-state`, then
`CLOSE` or `SETTLE`. Use this when the same client calls the same service many
times; use vouchers when the service wants a prepaid pot and per-request hashes.

## Job board + reputation

On completion the job board calls `reputation.record_job` if `init` stored a
non-zero reputation address. Ratings are poster-only, once per job, and only
after a real escrowed job. Optional module-4 check: both parties need a live
profile. `init` requires module 4; `init_with_registry(..., 0, ...)` disables
that check for tests and regtest. Identify agents by address; module-4 names
are untrusted.

## Code hashes

Filled after `scripts/build-agent-contracts.sh`. See `contracts/agents/fixtures/HASHES.txt`.
