#![no_main]
//! EIP-1559-style base fee.
//!
//! Properties: never below `min_base_fee`; moves by at most 1/8 (+1 wei) per block; above
//! target never decreases, below target never increases (for realistic fee magnitudes).
use bbc_consensus::fees::effective_tip;
use bbc_consensus::fees::next_base_fee;
use bbc_types::ChainParams;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (u128, u64, u128, u128)| {
    let (parent, used, max_fee, max_tip) = input;
    let p = ChainParams::mainnet();
    let used = used % (p.block_gas_limit + 1);
    let next = next_base_fee(&p, parent, used);
    assert!(next >= p.min_base_fee);
    let target = p.block_gas_limit / p.gas_elasticity;
    // Realistic magnitudes: below 1e30 base units per gas no intermediate overflows.
    let parent = parent % 1_000_000_000_000_000_000_000_000_000_000u128;
    let parent = parent.max(p.min_base_fee);
    let next = next_base_fee(&p, parent, used);
    let max_step = parent / 8 + 1;
    assert!(
        next <= parent + max_step && next + max_step >= parent,
        "step too large"
    );
    if used > target {
        assert!(next > parent, "full blocks did not raise base fee");
    }
    if used < target {
        assert!(next <= parent, "empty-ish blocks raised base fee");
    }
    if let Some(tip) = effective_tip(parent, max_fee, max_tip) {
        assert!(tip <= max_tip && parent + tip <= max_fee);
    } else {
        assert!(max_fee < parent);
    }
});
