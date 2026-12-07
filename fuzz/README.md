# Fuzzing

Requires nightly + cargo-fuzz: `cargo install cargo-fuzz`, then from repo root:

    cargo +nightly fuzz run <target> -- -max_total_time=600

| Target | Entry point | Properties checked |
|---|---|---|
| `decode_tx` | `SignedTx::decode_untrusted` | no panic; decode ⇒ re-encode is byte-identical (canonical) |
| `decode_header` | `BlockHeader::from_canonical_bytes` | same |
| `parse_address` | `Address::decode` | no panic; lowercase canonical round trip |
| `verify_sig` | `bbc_crypto::verify_signature` (ML-DSA-65) | no panic on any input; random/mutated signature, key, message or context never verifies (malleability / domain-separation smoke test) |
| `asert` | `difficulty::next_target` | always in `1..=pow_limit`; monotone in time and height; on-schedule = anchor target |
| `emission` | `emission::{block_reward,total_issued}` | no premine; reward non-increasing after slow start; closed form = running sum; ≤ 21 M BBC |
| `base_fee` | `fees::{next_base_fee,effective_tip}` | ≥ floor; ≤ 1/8 step; direction follows gas vs target; tip bounds |
| `validate_header` | `validate::validate_header` | no panic; accepted ⇒ real child with ASERT target and valid PoW; nothing validates off regtest in Phase 1 |
| `apply_tx` | `bbc_runtime::apply_tx` | error ⇒ state unchanged; success ⇒ correct signature by the authoritative key, supply − tip conserved (nothing burned; the tip is paid by the coinbase), base fee split exactly into the pool/vault accounts as the receipt says, miner untouched, reserved addresses unreachable, rotation only with a valid PoP, nonce +1, gas bounds, deposits ≤ signed `max_storage_deposit`, malformed vault ops never accepted and failed vault receipts only for state-dependent errors |
| `apply_block` | `bbc_runtime::apply_block` on `apply_genesis`, with contracts (deploy, storage put/delete/revert, tight deposit caps) and reorgs | error ⇒ state root unchanged; success ⇒ consecutive height, base fee == parent-derived and vault delays == params (M-3/L-2), supply += minted ≤ subsidy, coinbase ≤ subsidy + release + tips and never to a reserved address, pool account == pool record, one vault hook per block, fee flow conserved, no receipt charges above its signed `max_storage_deposit`, deposit ledger == locked deposits per contract; reorg ⇒ replay from the fork is bit-identical |
| `mempool` | `Mempool::{insert,remove}` | no panic; count cap; duplicate handling; accounting drains to empty |
| `events_file` | bbc-node per-block events file decode | no panic or over-allocation; accepted ⇒ canonical re-encode (wave 3: 600 s, 67.7 M runs, cov 194, no crash) |
| `native_ops` | native modules 1-4 call sequences | no panic; failure ⇒ state root unchanged; no integrity errors on module-built state; BBC conserved; deposit ledgers exact (wave 3: 600 s, 4.88 M runs, cov 1730, no crash; after the W3M-1/W3-B fixes at ab5bd7b: 300 s, 2.79 M runs, cov 1752, no crash) |
| `session_args` | session-key GRANT/REVOKE/EXECUTE parsing, stored records | no panic; EXECUTE inner action canonical, modules 1-4 only, never a forbidden method; records decode canonically (review 03e28a6: 600 s, 101.9 M runs, cov 1346, no crash; re-runs of events_file 51.8 M / native_ops 19.8 M, no crash; with TokenCap scopes + tombstones at ab5bd7b: 300 s, 49.6 M runs, cov 1505, no crash) |

`apply_tx` and `verify_sig` sign/verify ML-DSA per run, so they are slow (~200–300 exec/s);
give them the longest budgets. Pending until the code exists: block/body decoding,
WASM validator + gas metering (T5), p2p message parsers (T3), ProgPoW verifier (T2),
pool share-chain messages (T11).

Every consensus-facing decoder, the ASERT function, the runtime `apply_tx`, the WASM
validator and every p2p message parser gets a target (see docs/SECURITY-PROCESS.md).
Crashes found are committed as regression tests in the owning crate (or in
`tests/adversarial/`).
