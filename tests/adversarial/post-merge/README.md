# Post-merge checks (wave3 + e2e-suite)

`merge_native_maturity.rs` was enabled after the merge: it now lives in
`tests/adversarial/tests/`. W3M-1 is fixed (`native::Ctx::move_bbc` checks the maturity
lock, and the post-execution backstop re-checks every debited account), so the former
`finding_nft_offer_bbc_leg_moves_immature_coinbase` is now
`nft_offer_bbc_leg_cannot_move_immature_coinbase` and expects the accept to fail.
