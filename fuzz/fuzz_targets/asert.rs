#![no_main]
//! ASERT (aserti3-2d) difficulty.
//!
//! Properties:
//! * any inputs: result in `1..=pow_limit`, never panics;
//! * sane parameters: target is monotone non-decreasing in parent time (slower blocks never
//!   make mining harder) and monotone non-increasing in height at a fixed time (more blocks
//!   never make mining easier);
//! * exactly on schedule the target equals the anchor target.
use arbitrary::Arbitrary;
use bbc_consensus::difficulty::{AsertAnchor, next_target};
use bbc_types::U256;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    anchor_height: u64,
    anchor_parent_time: u64,
    anchor_target: [u8; 32],
    parent_height: u64,
    parent_time: u64,
    spacing: u64,
    half_life: u64,
    limit_shift: u8,
    dt: u32,
    dh: u16,
}

fuzz_target!(|i: Input| {
    let limit = U256::MAX >> usize::from(i.limit_shift);
    let anchor = AsertAnchor {
        height: i.anchor_height,
        parent_time: i.anchor_parent_time,
        target: U256::from_be_bytes(i.anchor_target),
    };
    // Any input: bounded output.
    let t = next_target(
        &anchor,
        i.parent_height,
        i.parent_time,
        i.spacing,
        i.half_life,
        limit,
    );
    assert!(t >= U256::from(1u8) && t <= limit, "out of range");

    // Sane-parameter region (what consensus actually uses, with wide margins).
    let spacing = 1 + i.spacing % 3_600;
    let half_life = 1 + i.half_life % (1 << 24);
    let anchor_target = (U256::from_be_bytes(i.anchor_target) % limit).max(U256::from(1u8));
    let anchor = AsertAnchor {
        height: i.anchor_height % (1 << 32),
        parent_time: i.anchor_parent_time % (1 << 40),
        target: anchor_target,
    };
    let h = anchor.height + i.parent_height % (1 << 32);
    let time = i.parent_time % (1 << 41);
    let base = next_target(&anchor, h, time, spacing, half_life, limit);
    let later = next_target(
        &anchor,
        h,
        time + u64::from(i.dt),
        spacing,
        half_life,
        limit,
    );
    assert!(later >= base, "target decreased when parent time increased");
    let higher = next_target(
        &anchor,
        h + u64::from(i.dh),
        time,
        spacing,
        half_life,
        limit,
    );
    assert!(higher <= base, "target increased when height increased");

    // On schedule: parent_time - anchor_parent_time == spacing * (h - anchor_h + 1).
    let on = anchor.parent_time + spacing * (h - anchor.height + 1);
    assert_eq!(
        next_target(&anchor, h, on, spacing, half_life, limit),
        anchor.target,
        "on-schedule target drifted"
    );
});
