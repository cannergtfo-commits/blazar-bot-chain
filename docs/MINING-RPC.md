# Mining RPC: getwork / submit (v2)

Status: **spec for testnet/regtest**. The methods exist in `bbc-rpc` (`bbc_getWork`,
`bbc_submitWork`). The real node backend in `bbc-node` serves this exact v2 interface
(loopback-only; writes must be enabled for submit). `bbc-miner` is also tested against a
mock node (`crates/bbc-miner/tests/mock_node.rs`) that verifies submissions with `bbc-pow`.
Stratum over TLS (pools) is a later T6 item and is **not** implemented. v2 (this document)
replaces v1: a v1 node's work is refused (`version` is mandatory).

## Transport

* JSON-RPC 2.0 over HTTP `POST /rpc`, default `http://127.0.0.1:8645/rpc`. REST mirrors:
  `GET /v1/mining/work?address=…`, `POST /v1/mining/submit`.
* The node binds loopback by default and rejects any `Host` header that is not
  `localhost`, `127.0.0.1`, `[::1]` or an operator-configured name (DNS-rebinding guard).
* `bbc_submitWork` is a **write**: nodes reject it unless started with writes enabled
  (`allow_writes`, error `-32006`); the miner maps that to exit code 5.
* **Plain-HTTP getwork is loopback-only.** `bbc-miner` refuses any `--rpc` host that is
  not, or does not resolve only to, a loopback address (127.0.0.0/8, `::1`,
  `::ffff:127.x`): LAN / private / link-local / CGNAT / public addresses all exit 3
  (config). The old `--allow-remote` switch is refused (exit 3). Plain HTTP carries no
  secrets here, but anyone on the path could rewrite work; to mine against a node on
  another machine, tunnel it, for example
  `ssh -N -L 8645:127.0.0.1:8645 user@node-host` and then `--rpc http://127.0.0.1:8645/rpc`.
  The miner never sends credentials, caps responses at 256 KiB and applies its 10 s
  timeout as one deadline per request (connect + send + full response), not per read.

## `bbc_getWork`

Request:

```json
{"jsonrpc":"2.0","id":1,"method":"bbc_getWork","params":{"address":"tbbc1…"}}
```

`address` is the **payout address** (bech32m, HRP `tbbc` testnet / `rbbc` regtest; `bbc`
mainnet is refused by the miner because mainnet is not launched). The node builds a
template paying the block reward to that address. No key or signature is involved.

Result (every field is **mandatory**; unknown fields are ignored):

| field | type | meaning / miner check |
|---|---|---|
| `version` | number | `2`. Anything else is refused (BadWork). |
| `network` | string | `testnet` / `regtest`; must equal the payout address's network (config error, exit 3). |
| `chain_id` | u32 | Must equal the miner's chain params for that network (exit 3). |
| `genesis_hash` | hex32 | Must equal `--genesis-hash` if given; otherwise pinned from the first work and every later template must match (exit 3 on mismatch). |
| `algo` | string | `progpow-0.9.4-bbc` / `dev-sha3`; must equal the chain params' PoW (exit 3). |
| `epoch` | u64 | Must equal `height / epoch_length`. |
| `template` | hex32 | Opaque template id; echo it back in `bbc_submitWork`. |
| `pow_preimage` | hex32 | `BlockHeader::pow_preimage_hash()`; the miner **recomputes** it from `header` and refuses a mismatch. |
| `height` | u64 (number or decimal string) | Must equal `header.height`. |
| `target` | hex32 | 256-bit big-endian target, non-zero; must equal `header.target`. |
| `header` | object | The header fields that feed the PoW preimage (below). |
| `coinbase` | object | `{"outputs":[{"address":"tbbc1…","amount":"<u128 decimal>"}]}`. Zero outputs when the claim is below the dust floor; otherwise at least one. **Every** output must pay the miner's `--address` (config error otherwise: the node tried to pay someone else). The miner refuses `height` 0 as `BadWork` ("height 0 is genesis, not a mining template") before the payout-address check, so a height-0 template that also pays another address is `BadWork`, not `Config`. It accepts an empty list only when `block_reward(params, height)` is below the dust floor (`COINBASE_DUST_FLOOR`); a consistent empty coinbase at a height that should pay is refused. Any non-empty output amount below `COINBASE_DUST_FLOOR` (including zero) is refused. |
| `coinbase_branch` | [hex32] | Merkle branch from the coinbase leaf (leaf 0) to `header.tx_root`. |
| `tx_count` | u64 | Number of tx_root leaves, ≥ 1 (coinbase included). |

`header` = `{version, chain_id, height, prev_id, timestamp, tx_root, state_root,
receipts_root, target, base_fee, gas_used, gas_limit}` with hex32 hashes, `target` as
hex32, `base_fee` as a u128 **decimal string**, the rest JSON numbers. `header.chain_id`
must equal `chain_id`.

Before mining, the miner rebuilds the header (`nonce` = 0, `mix_hash` = 0), recomputes
`pow_preimage`, computes `coinbase_id` from the outputs, and checks that it folds with
`coinbase_branch` to `header.tx_root` (`bbc_crypto::hash::merkle_root_from_first`, same
odd-leaf rule as `merkle_root`). A node can therefore not make the miner work for a block
that pays someone else, sits on another chain, or does not match the header it claims.

**Coinbase id (adopted as consensus by T3):**

```
coinbase_id = tagged_hash("BBC/v1/coinbase",
    chain_id u32 LE ‖ height u64 LE ‖ n_outputs u64 LE ‖ (address 32 B ‖ amount u128 LE)*)
```

(`bbc_types::coinbase_id`). It is leaf 0 of `tx_root`; the other leaves are the block's
transaction **wtxids** (witness-committing, R27-M2) in block order. The miner checks only
leaf 0 (who is paid) via `merkle_root_from_first` and does not inspect the other leaves.
The miner refuses `height` 0 (genesis). It refuses any non-empty output whose amount
is below `COINBASE_DUST_FLOOR`, including zero (consensus `settle_coinbase` does the
same). It does not otherwise check non-empty amounts against the emission schedule.
An empty output list is accepted only when the official subsidy at `height` is below
the coinbase dust floor.
Hex fields accept an optional `0x` prefix, either case, hex digits only (`+`/`-` signs are
refused). Proposed optional later fields: `period`, `expires_ms`.

## `bbc_submitWork`

```json
{"jsonrpc":"2.0","id":2,"method":"bbc_submitWork",
 "params":{"template":"<hex32>","nonce":"1234567890123","mix":"<hex32>"}}
```

* `nonce`: u64 as a JSON number or a **decimal string** (the miner sends a string so
  values above 2^53 survive JavaScript clients and proxies).
* `mix`: the ProgPoW `mix_hash` (32 bytes hex) that goes into the header.

Result: `{"status":"accepted"|"stale"|"invalid"}`.

* `accepted`: block built and accepted by the node.
* `stale`: template no longer extends the tip; fetch new work.
* `invalid`: header failed verification (the miner re-verifies every candidate with
  `bbc-pow` first, so this indicates a node/miner parameter mismatch: report it).

## Error codes and miner behaviour (reference client `bbc-miner`)

`bbc-rpc` error codes the miner treats specially:

| code | meaning | getwork | submit |
|---|---|---|---|
| `-32005` | rate limited | retry with backoff | retry with backoff |
| `-32006` | writes disabled | retry with backoff | **fatal**, exit 5 |
| `-32007` | backend unavailable | retry with backoff | retry with backoff |
| `-32008` | busy | retry with backoff | retry with backoff |
| `-32601` / `-32602` | method not found / bad params | **fatal**, exit 5 | **fatal**, exit 5 |
| `-32603` | internal error | retry with backoff | retry with backoff |
| transport error / timeout | — | retry; exit 4 after `--max-retries` | retry with backoff |

* Polls `bbc_getWork` every `--poll-ms` (default 2000) and switches jobs when the
  template changes; every template goes through the checks above first.
* Re-verifies every CPU/GPU candidate with the consensus verifier before submitting.
* A submit that fails with a retryable error is retried up to 4 attempts in total
  (backoff 0.5 s, 1 s, 2 s); if it still fails, the solution is dropped with a non-fatal
  `error` event and **mining continues**. Other RPC rejections of one solution are
  likewise dropped non-fatally.
* **Re-sent solutions (idempotency).** A retry re-sends the identical
  `(template, nonce, mix)`, so a node can accept a block at most once. After a transport
  error or `-32603` the first attempt's outcome is unknown: the node may already have
  accepted the block. Nodes **must** answer such a duplicate with `stale` (the template
  no longer extends the tip once its block is in), never `invalid`. The miner does not
  count an `invalid` answer to a re-sent solution towards its 3-`invalid` mismatch limit
  (it emits a non-fatal `error` event instead), so a node that gets this wrong cannot make
  the miner exit; it can only under-count `accepted` (the block is still in the chain).
  The T3 node (`bbc-node`, `Node::submit_work`) follows this rule: a template whose
  `prev_id` is no longer the tip, which includes one whose block was already accepted,
  is answered `stale`.
* Failed getwork calls (transport errors and any RPC error except `-32601`/`-32602`) are
  retried with backoff (0.5 s doubling, capped at 30 s; `error` events with `retry_ms`);
  after `--max-retries` the miner exits 4 (unreachable) or 5 (node rejected). Work that
  fails the template checks is never retried: exit 3 (chain/payout mismatch) or 5 (bad
  work).
* Telemetry: one JSON object per line with `--json`; schema in
  `crates/bbc-miner/telemetry.schema.json` (tested).
