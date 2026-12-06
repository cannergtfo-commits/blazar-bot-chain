#![no_main]
//! Emission schedule.
//!
//! Properties: no premine (h = 0 pays 0); reward never exceeds the full reward; after the
//! slow start the reward never increases; `total_issued` (closed form) equals the running
//! sum `total_issued(h - 1) + block_reward(h)`; mainnet total never exceeds 21 M BBC.
use arbitrary::Arbitrary;
use bbc_consensus::emission::{block_reward, total_issued};
use bbc_types::{BASE_UNITS_PER_BBC, ChainParams};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    height: u64,
    custom: bool,
    halving_interval: u32,
    slow_start: u16,
    tail: u64,
}

fuzz_target!(|i: Input| {
    let mut p = ChainParams::mainnet();
    if i.custom {
        p.halving_interval = 1_000 + u64::from(i.halving_interval % 100_000);
        p.slow_start_blocks = u64::from(i.slow_start % 2_000);
        p.tail_emission = u128::from(i.tail % 1_000_000);
    }
    // With a tail emission `total_issued` walks one era per loop iteration, so bound the
    // height for custom params (tiny intervals) to keep each run fast.
    let h = if i.custom {
        i.height % (1 << 32)
    } else {
        i.height
    };
    assert_eq!(block_reward(&p, 0), 0, "premine");
    let r = block_reward(&p, h);
    assert!(r <= p.initial_reward.max(p.tail_emission));
    if h >= p.slow_start_blocks.max(1) && h < u64::MAX {
        assert!(
            block_reward(&p, h + 1) <= r,
            "reward increased after slow start"
        );
    }
    if h >= 1 {
        if let (Some(a), Some(b)) = (total_issued(&p, h - 1), total_issued(&p, h)) {
            assert_eq!(a + r, b, "closed-form total disagrees with running sum");
        }
    }
    if !i.custom {
        let t = total_issued(&p, h).unwrap_or(0);
        assert!(t <= 21_000_000 * BASE_UNITS_PER_BBC, "supply cap exceeded");
    }
});
