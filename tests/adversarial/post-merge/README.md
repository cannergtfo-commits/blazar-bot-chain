# Post-merge checks (wave3 03e28a6 + e2e-suite)

Not compiled on this branch (wave3 has no `bbc_runtime::maturity`). After merging
e2e-suite, copy `merge_native_maturity.rs` into `tests/adversarial/tests/` and run:

    cd tests/adversarial && cargo test --release --test merge_native_maturity

`finding_nft_offer_bbc_leg_moves_immature_coinbase` PASSES while W3M-1 (review-03e28a6.md)
is open: an NFT swap's BBC give-leg debits the maker inside the taker's tx through
`native::Ctx::move_bbc`, which has no `locked_at` check, and the e2e backstop re-checks
only the tx sender. Flip it (expect the accept to fail) once `move_bbc` enforces the lock.
