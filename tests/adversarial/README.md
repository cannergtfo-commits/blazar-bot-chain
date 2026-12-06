# Adversarial tests (security track T10)

Property, invariant and negative tests that attack the consensus-critical code paths
from the outside. Stand-alone crate (own `[workspace]`), so it never edits the root
workspace. Run on the pinned toolchain:

    cd tests/adversarial && cargo test --release

| File | Attacks |
|---|---|
| `tests/auth_replay.rs` | cross-chain / cross-genesis / cross-context replay, wrong key, key substitution on first spend, witness-key games after registration, rotate-key replay, in-chain nonce replay |
| `tests/state_invariants.rs` | random signed tx sequences: supply conservation (minus burn), no state change on error, nonce monotonicity, no balance overflow |
| `tests/consensus_props.rs` | ASERT monotonicity and range, emission closed form vs running sum and supply cap, base-fee bounds, header validation fail-closed off regtest |
| `tests/encoding.rs` | hostile length prefixes, truncation at every byte, trailing bytes, tag fuzz, txid witness-independence |
| `tests/mempool_dos.rs` | caps under flood, per-sender cap, fee-bump eviction, duplicate handling |

Fuzz counterparts live in `fuzz/fuzz_targets/` (nightly, `cargo +nightly fuzz run <target>`).
Tests that document a known gap are marked `#[ignore = "GAP: ..."]` with the review id,
so they flip to passing when the owning track fixes it.
