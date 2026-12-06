# Mining RPC: getwork / submit (v1)

Status: **spec for testnet/regtest**. The methods exist in `bbc-rpc` (`bbc_getWork`,
`bbc_submitWork`) against a backend trait; the real node backend is track T3 and is not
built yet, so `bbc-miner` is tested against a mock node that serves this exact interface
and verifies submissions with `bbc-pow` (`crates/bbc-miner/tests/mock_node.rs`). Stratum
over TLS (pools) is a later T6 item and is **not** implemented.

## Transport

* JSON-RPC 2.0 over HTTP `POST /rpc`, default `http://127.0.0.1:8645/rpc`. REST mirrors:
  `GET /v1/mining/work?address=…`, `POST /v1/mining/submit`.
* The node binds loopback by default and rejects any `Host` header that is not
  `localhost`, `127.0.0.1`, `[::1]` or an operator-configured name (DNS-rebinding guard).
* `bbc_submitWork` is a **write**: nodes reject it unless started with writes enabled
  (`allow_writes`). Error code returned otherwise: see `bbc-rpc` errors; the miner maps it
  to exit code 5.
* Plain HTTP carries no secrets in this protocol (an address, a template id, a nonce and a
  mix hash), but a remote node can lie about work. `bbc-miner` therefore refuses
  non-loopback / non-private hosts unless `--allow-remote` is given, never sends
  credentials, and caps responses at 256 KiB.

## `bbc_getWork`

Request:

```json
{"jsonrpc":"2.0","id":1,"method":"bbc_getWork","params":{"address":"tbbc1…"}}
```

`address` is the **payout address** (bech32m, HRP `tbbc` testnet / `rbbc` regtest; `bbc`
mainnet is refused by the miner because mainnet is not launched). The node builds a
template paying the block reward to that address. No key or signature is involved.

Result:

| field | type | meaning |
|---|---|---|
| `template` | hex32 | Opaque template id; echo it back in `bbc_submitWork`. |
| `pow_preimage` | hex32 | `BlockHeader::pow_preimage_hash()`: the 32-byte ProgPoW header input. |
| `height` | u64 (number or decimal string) | Block height; selects epoch (DAG) and period (kernel). |
| `target` | hex32 | 256-bit big-endian target; a solution needs `final_hash <= target`. |
| `network` | string, optional (proposed) | `testnet` / `regtest`. If present the miner refuses work whose network does not match the address HRP. |

Hex fields accept an optional `0x` prefix. Proposed optional v1.1 fields (open question
for T3): `chain_id`, `algo` (`progpow-0.9.4-bbc` / `dev-sha3`), `epoch`, `period`,
`expires_ms` — today the miner derives the algorithm from the address network.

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

## Miner behaviour (reference client `bbc-miner`)

* Polls `bbc_getWork` every `--poll-ms` (default 2000) and switches jobs when the
  template changes.
* Re-verifies every CPU/GPU candidate with the consensus verifier before submitting.
* Retries unreachable nodes with backoff and emits `error` events with `retry_ms`; exits
  4 after `--max-retries`.
* Telemetry: one JSON object per line with `--json`; schema in
  `crates/bbc-miner/telemetry.schema.json` (tested).
