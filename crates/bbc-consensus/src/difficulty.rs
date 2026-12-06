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

/// Target for the block after `parent` (height `parent_height`, time `parent_time`).
///
/// Always returns a value in `1..=pow_limit`; never panics. `half_life_secs` and
/// `spacing_secs` must be non-zero (enforced: zero falls back to `pow_limit`).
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
    .unwrap_or(pow_limit)
}

fn compute(
    anchor: &AsertAnchor,
    parent_height: u64,
    parent_time: u64,
    spacing: u64,
    half_life: u64,
    pow_limit: U256,
) -> Option<U256> {
    if spacing == 0 || half_life == 0 || anchor.target.is_zero() {
        return None;
    }
    let time_diff = i128::from(parent_time).checked_sub(i128::from(anchor.parent_time))?;
    let height_diff = i128::from(parent_height).checked_sub(i128::from(anchor.height))?;
    if height_diff < 0 {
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

    let mut t = U512::from(anchor.target).checked_mul(U512::from(factor))?;
    let net_shift = shifts.checked_sub(16)?;
    if net_shift <= 0 {
        let s = usize::try_from(net_shift.checked_neg()?).ok()?;
        t = if s >= 512 {
            U512::ZERO
        } else {
            t.wrapping_shr(s)
        };
    } else {
        let s = usize::try_from(net_shift).ok()?;
        t = match t.checked_shl(s) {
            Some(v) => v,
            None => return Some(pow_limit),
        };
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
        assert_eq!(next_target(&a, 1, 1, 0, HL, limit()), limit());
    }

    #[test]
    fn work_is_monotone() {
        assert!(
            work_from_target(U256::from(1u8) << 100) > work_from_target(U256::from(1u8) << 101)
        );
        assert_eq!(work_from_target(U256::MAX), U256::from(1u8));
    }

    proptest::proptest! {
        #[test]
        fn never_panics_and_in_range(h in 0u64..10_000_000, t in 0u64..u64::MAX) {
            let v = next_target(&anchor(), h, t, T, HL, limit());
            proptest::prop_assert!(v >= U256::from(1u8) && v <= limit());
        }
    }
}
