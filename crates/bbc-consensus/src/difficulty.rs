//! ASERT difficulty adjustment (Bitcoin Cash `aserti3-2d`, integer-only).
//!
//! Every block's target is computed from a fixed anchor block and the parent's height and
//! timestamp: `target = anchor_target * 2^((t_parent - t_anchor_parent - T*(h + 1)) / half_life)`.
//! It reacts every block, has no averaging window to game, and because it is anchored to an
//! absolute schedule the classic Bitcoin "timewarp" (manipulating window boundary
//! timestamps) does not apply; median-time-past and future-drift rules still bound
//! timestamps (see [`crate::validate`]).

use bbc_types::U256;
use ruint::aliases::U512;

/// Anchor for ASERT: normally the genesis block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsertAnchor {
    /// Anchor block height.
    pub height: u64,
    /// Timestamp of the anchor's parent (for genesis: genesis time - target spacing).
    pub parent_time: u64,
    /// Anchor block target.
    pub target: U256,
}

/// **Consensus entry point.** Target for the block after `parent` (height
/// `parent_height`, time `parent_time`), or `None` if the computation is impossible
/// (zero spacing/half-life, zero anchor target, parent below the anchor, or an internal
/// overflow). Consensus rejects the header on `None` (security review R27-L2): an error
/// never turns into the easiest difficulty. Results are always in `1..=pow_limit`.
pub fn try_next_target(
    anchor: &AsertAnchor,
    parent_height: u64,
    parent_time: u64,
    spacing_secs: u64,
    half_life_secs: u64,
    pow_limit: U256,
) -> Option<U256> {
    if pow_limit.is_zero() {
        return None;
    }
    compute(
        anchor,
        parent_height,
        parent_time,
        spacing_secs,
        half_life_secs,
        pow_limit,
    )
}

/// Convenience wrapper for miners, tools and tests: like [`try_next_target`], but on
/// failure returns the **hardest** target (1), which no honest block can meet, never
/// `pow_limit`. Consensus code must call [`try_next_target`] and reject on `None`.
pub fn next_target(
    anchor: &AsertAnchor,
    parent_height: u64,
    parent_time: u64,
    spacing_secs: u64,
    half_life_secs: u64,
    pow_limit: U256,
) -> U256 {
    compute(
        anchor,
        parent_height,
        parent_time,
        spacing_secs,
        half_life_secs,
        pow_limit,
    )
    .unwrap_or(U256::from(1u8))
}

fn compute(
    anchor: &AsertAnchor,
    parent_height: u64,
    parent_time: u64,
    spacing: u64,
    half_life: u64,
    pow_limit: U256,
) -> Option<U256> {
    let time_diff = i128::from(parent_time).checked_sub(i128::from(anchor.parent_time))?;
    let height_diff = i128::from(parent_height).checked_sub(i128::from(anchor.height))?;
    asert_raw(
        anchor.target,
        time_diff,
        height_diff,
        spacing,
        half_life,
        pow_limit,
    )
}

/// The aserti3-2d core on raw differences (BCH reference semantics), exposed so the BCH
/// test vectors (which use signed times and heights near `i64::MAX`) can be checked
/// directly. `time_diff` = parent time - anchor parent time; `height_diff` = parent height
/// - anchor height (must be >= 0). `None` on invalid parameters or overflow.
pub fn asert_raw(
    anchor_target: U256,
    time_diff: i128,
    height_diff: i128,
    spacing: u64,
    half_life: u64,
    pow_limit: U256,
) -> Option<U256> {
    if spacing == 0 || half_life == 0 || anchor_target.is_zero() || height_diff < 0 {
        return None;
    }
    let ideal = i128::from(spacing).checked_mul(height_diff.checked_add(1)?)?;
    // exponent in 16.16 fixed point; truncating division as in the BCH spec.
    let exponent = time_diff
        .checked_sub(ideal)?
        .checked_mul(65_536)?
        .checked_div(i128::from(half_life))?;
    let shifts = exponent >> 16; // arithmetic shift = floor
    let frac = u64::try_from(exponent.checked_sub(shifts.checked_mul(65_536)?)?).ok()?;
    // 2^x for x in [0,1) via cubic approximation (BCH constants), result in 16.16.
    let f2 = frac.checked_mul(frac)?;
    let f3 = f2.checked_mul(frac)?;
    let poly = 195_766_423_245_049u128
        .checked_mul(u128::from(frac))?
        .checked_add(971_821_376u128.checked_mul(u128::from(f2))?)?
        .checked_add(5_127u128.checked_mul(u128::from(f3))?)?
        .checked_add(1u128 << 47)?;
    let factor = 65_536u128.checked_add(poly >> 48)?;

    let mut t = U512::from(anchor_target).checked_mul(U512::from(factor))?;
    let net_shift = shifts.checked_sub(16)?;
    if net_shift <= 0 {
        let s = usize::try_from(net_shift.checked_neg()?).ok()?;
        t = if s >= 512 {
            U512::ZERO
        } else {
            t.wrapping_shr(s)
        };
    } else {
        // Left shift that would exceed 256 significant bits is certainly above any
        // pow_limit: clamp (BCH semantics) without relying on `checked_shl` overflow
        // flags (RUSTSEC-2026-0220 affected them in older `ruint`).
        let s = usize::try_from(net_shift).ok()?;
        if t.bit_len().saturating_add(s) > 256 {
            return Some(pow_limit);
        }
        t = t.wrapping_shl(s);
    }
    let limit = U512::from(pow_limit);
    if t > limit {
        return Some(pow_limit);
    }
    if t.is_zero() {
        return Some(U256::from(1u8));
    }
    let bytes: [u8; 64] = t.to_be_bytes::<64>();
    let low: [u8; 32] = bytes.get(32..)?.try_into().ok()?;
    Some(U256::from_be_bytes(low))
}

/// Expected work represented by `target`: `floor(2^256 / (target + 1))`.
pub fn work_from_target(target: U256) -> U256 {
    // (!target / (target + 1)) + 1, as in Bitcoin, avoids needing 2^256.
    match target.checked_add(U256::from(1u8)) {
        None => U256::from(1u8), // target == MAX
        Some(d) => (!target)
            .checked_div(d)
            .and_then(|q| q.checked_add(U256::from(1u8)))
            .unwrap_or(U256::from(1u8)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 30;
    const HL: u64 = 7200;

    fn limit() -> U256 {
        U256::MAX >> 32
    }

    fn anchor() -> AsertAnchor {
        AsertAnchor {
            height: 0,
            parent_time: 1_000_000 - T,
            target: U256::from(1u8) << 200,
        }
    }

    #[test]
    fn on_schedule_is_stable() {
        let a = anchor();
        for h in [0u64, 1, 10, 1000, 100_000] {
            let t = next_target(&a, h, 1_000_000 + h * T, T, HL, limit());
            assert_eq!(t, a.target, "height {h}");
        }
    }

    #[test]
    fn one_half_life_late_doubles_target() {
        let a = anchor();
        let t = next_target(&a, 100, 1_000_000 + 100 * T + HL, T, HL, limit());
        assert_eq!(t, a.target << 1);
        let t = next_target(&a, 100, 1_000_000 + 100 * T - HL, T, HL, limit());
        assert_eq!(t, a.target >> 1);
    }

    #[test]
    fn fast_blocks_get_harder_and_slow_get_easier() {
        let a = anchor();
        let fast = next_target(&a, 100, 1_000_000 + 100 * 20, T, HL, limit());
        let slow = next_target(&a, 100, 1_000_000 + 100 * 40, T, HL, limit());
        assert!(fast < a.target);
        assert!(slow > a.target);
    }

    #[test]
    fn clamps() {
        let a = anchor();
        // absurdly late -> clamp to limit
        assert_eq!(next_target(&a, 1, u64::MAX, T, HL, limit()), limit());
        // absurdly early (timestamps far in the past) -> at least 1
        let t = next_target(&a, 1_000_000, 0, T, HL, limit());
        assert!(t >= U256::from(1u8));
        // zero params fail safe
        assert_eq!(next_target(&a, 1, 1, 0, HL, limit()), U256::from(1u8)); // R27-L2: hardest, not easiest
    }

    #[test]
    fn work_is_monotone() {
        assert!(
            work_from_target(U256::from(1u8) << 100) > work_from_target(U256::from(1u8) << 101)
        );
        assert_eq!(work_from_target(U256::MAX), U256::from(1u8));
    }

    #[test]
    fn failures_reject_instead_of_easiest() {
        let a = anchor();
        // Zero spacing / half-life / anchor target, parent below anchor: None.
        assert_eq!(try_next_target(&a, 10, 0, 0, HL, limit()), None);
        assert_eq!(try_next_target(&a, 10, 0, T, 0, limit()), None);
        let z = AsertAnchor {
            target: U256::ZERO,
            ..a
        };
        assert_eq!(try_next_target(&z, 10, 0, T, HL, limit()), None);
        let high = AsertAnchor { height: 100, ..a };
        assert_eq!(try_next_target(&high, 10, 0, T, HL, limit()), None);
        assert_eq!(try_next_target(&a, 10, 0, T, HL, U256::ZERO), None);
        // The convenience wrapper falls back to the HARDEST target, never pow_limit.
        assert_eq!(next_target(&a, 10, 0, 0, HL, limit()), U256::from(1u8));
        // Clamping (not a failure) still reaches pow_limit for very late blocks.
        assert_eq!(
            try_next_target(&a, 1, u64::MAX, T, HL, limit()),
            Some(limit())
        );
    }

    #[test]
    fn asert_timewarp_holding_timestamps_back_only_hardens() {
        // A majority keeps every timestamp at MTP+1 (as slow as the rules allow) while
        // mining at the real 30 s pace: difficulty rises, it never falls.
        let a = anchor();
        let mut times: Vec<u64> = vec![1_000_000];
        for h in 1u64..500 {
            let mut w: Vec<u64> = times.iter().rev().take(11).copied().collect();
            w.sort_unstable();
            let mtp = w[w.len() / 2];
            times.push(mtp + 1);
            let t = next_target(&a, h, mtp + 1, T, HL, limit());
            assert!(t <= a.target, "height {h}");
        }
    }

    #[test]
    fn asert_timewarp_forward_drift_bounded() {
        // Timestamps pushed the full 120 s into the future on every block cannot lower
        // difficulty by more than 2^(120/7200) (one-time, not cumulative): the schedule is
        // absolute, so the lead does not compound.
        let a = anchor();
        for h in [1u64, 100, 10_000, 1_000_000] {
            let honest = 1_000_000 + h * T;
            let t = next_target(&a, h, honest + 120, T, HL, limit());
            // 2^(120/7200) < 1.0117
            assert!(t <= a.target + a.target / U256::from(85u8), "height {h}");
        }
    }

    proptest::proptest! {
        // Later parent timestamp => easier (or equal) target; never the reverse.
        #[test]
        fn monotone_in_time(h in 0u64..5_000_000, t1 in 0u64..1u64 << 40, d in 0u64..1u64 << 20) {
            let a = anchor();
            let x = next_target(&a, h, t1, T, HL, limit());
            let y = next_target(&a, h, t1 + d, T, HL, limit());
            proptest::prop_assert!(x <= y);
        }

        // More blocks by the same time => harder (or equal) target.
        #[test]
        fn monotone_in_height(h in 0u64..5_000_000, dh in 0u64..10_000, t in 0u64..1u64 << 40) {
            let a = anchor();
            let x = next_target(&a, h, t, T, HL, limit());
            let y = next_target(&a, h + dh, t, T, HL, limit());
            proptest::prop_assert!(y <= x);
        }

        // Range holds for any anchor target and any pow limit.
        #[test]
        fn in_range_any_anchor(bits in 1usize..255, h in 0u64..u64::MAX, t in 0u64..u64::MAX, lim in 1usize..255) {
            let limit = U256::MAX >> lim;
            let a = AsertAnchor { height: 0, parent_time: 0, target: (U256::from(1u8) << bits).min(limit) };
            let v = next_target(&a, h, t, T, HL, limit);
            proptest::prop_assert!(v >= U256::from(1u8) && v <= limit);
        }

        #[test]
        fn never_panics_and_in_range(h in 0u64..10_000_000, t in 0u64..u64::MAX) {
            let v = next_target(&anchor(), h, t, T, HL, limit());
            proptest::prop_assert!(v >= U256::from(1u8) && v <= limit());
        }
    }
}
