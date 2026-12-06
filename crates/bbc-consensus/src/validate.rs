//! Contextual header validation (everything except transaction execution).
//!
//! Order matters for DoS resistance: cheap structural checks first, PoW before anything
//! that touches state, full block execution last (in the node/runtime).

use crate::difficulty::{AsertAnchor, try_next_target};
use crate::fees::try_next_base_fee;
use bbc_pow::{PowAlgorithm, PowError};
use bbc_types::BlockHeader;
use bbc_types::header::HEADER_VERSION;
use bbc_types::params::ChainParams;

/// Header rejection reasons.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HeaderError {
    /// Unknown header version.
    #[error("bad version")]
    Version,
    /// Wrong chain id.
    #[error("wrong chain id")]
    ChainId,
    /// Height is not parent + 1.
    #[error("bad height")]
    Height,
    /// prev_id does not match the parent.
    #[error("bad parent")]
    Parent,
    /// Timestamp not above median-time-past.
    #[error("timestamp too old")]
    TimeTooOld,
    /// Timestamp too far in the future.
    #[error("timestamp too far in future")]
    TimeTooNew,
    /// Target does not equal the ASERT result.
    #[error("bad target")]
    Target,
    /// Base fee does not equal the fee-market result.
    #[error("bad base fee")]
    BaseFee,
    /// Gas accounting invalid.
    #[error("bad gas fields")]
    Gas,
    /// Caller passed an ancestor-timestamp window of the wrong shape (fail closed).
    #[error("bad median-time-past context")]
    MtpContext,
    /// Proof of work failed.
    #[error("pow: {0}")]
    Pow(#[from] PowError),
    /// The PoW verifier passed in is not the one the chain params mandate.
    #[error("pow verifier does not match chain params")]
    PowMismatch,
    /// Difficulty or base-fee computation failed (impossible params or overflow).
    #[error("consensus arithmetic failed")]
    ConsensusMath,
}

/// Median of the last `mtp_window` timestamps (caller passes them, newest last).
pub fn median_time_past(recent: &[u64]) -> Option<u64> {
    let mut v = recent.to_vec();
    v.sort_unstable();
    v.get(v.len().checked_div(2)?).copied()
}

/// Validate `header` as the child of `parent`.
///
/// * `recent_times`: timestamps of the `min(mtp_window, parent.height + 1)` most recent
///   ancestors, oldest first, **ending with the parent's**. Any other shape is rejected
///   (a short or empty window would weaken the median-time-past rule).
/// * `now`: local adjusted time (seconds); only used for the future-drift rule.
///
/// Timestamp rules (SPEC §4.5): `timestamp > MTP(recent_times)` and
/// `timestamp <= now + max_future_drift`. With ASERT's absolute schedule these bound
/// timestamp games: running ahead of real time is capped at the drift (≤ 120 s, i.e. at
/// most a 2^(120/7200) ≈ 1.16% easier target), and holding timestamps back only makes
/// the next target *harder*. There is no window boundary, so the classic timewarp does
/// not exist; `asert_timewarp_*` tests check both directions.
pub fn validate_header(
    params: &ChainParams,
    anchor: &AsertAnchor,
    parent: &BlockHeader,
    header: &BlockHeader,
    recent_times: &[u64],
    now: u64,
    pow: &dyn PowAlgorithm,
) -> Result<(), HeaderError> {
    // R27-L1: the verifier must be the one these params mandate (no dev work on
    // mainnet/testnet, no ProgPoW with other tuning), whatever the caller passed in.
    if !pow.binds_to(params) {
        return Err(HeaderError::PowMismatch);
    }
    if header.version != HEADER_VERSION {
        return Err(HeaderError::Version);
    }
    if header.chain_id != params.chain_id {
        return Err(HeaderError::ChainId);
    }
    if Some(header.height) != parent.height.checked_add(1) {
        return Err(HeaderError::Height);
    }
    if header.prev_id != parent.id() {
        return Err(HeaderError::Parent);
    }
    let want_len = usize::try_from(parent.height.saturating_add(1))
        .unwrap_or(usize::MAX)
        .min(params.mtp_window);
    if params.mtp_window == 0
        || recent_times.len() != want_len
        || recent_times.last() != Some(&parent.timestamp)
    {
        return Err(HeaderError::MtpContext);
    }
    let mtp = median_time_past(recent_times).ok_or(HeaderError::MtpContext)?;
    if header.timestamp <= mtp {
        return Err(HeaderError::TimeTooOld);
    }
    if header.timestamp > now.saturating_add(params.max_future_drift_secs) {
        return Err(HeaderError::TimeTooNew);
    }
    // R27-L2: a failed computation rejects the header; it never means "easiest".
    let expected = try_next_target(
        anchor,
        parent.height,
        parent.timestamp,
        params.target_block_time_secs,
        params.asert_half_life_secs,
        params.pow_limit,
    )
    .ok_or(HeaderError::ConsensusMath)?;
    if header.target != expected {
        return Err(HeaderError::Target);
    }
    let base_fee = try_next_base_fee(params, parent.base_fee, parent.gas_used)
        .ok_or(HeaderError::ConsensusMath)?;
    if header.base_fee != base_fee {
        return Err(HeaderError::BaseFee);
    }
    if header.gas_limit != params.block_gas_limit || header.gas_used > header.gas_limit {
        return Err(HeaderError::Gas);
    }
    pow.verify(header)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::difficulty::next_target;
    use crate::fees::next_base_fee;
    use bbc_crypto::Hash32;
    use bbc_pow::{DevSha3, search};
    use bbc_types::U256;

    fn anchor(g: &BlockHeader, _p: &ChainParams) -> AsertAnchor {
        AsertAnchor {
            height: 0,
            parent_time: g.timestamp - 30,
            target: g.target,
        }
    }

    fn genesis(p: &ChainParams) -> BlockHeader {
        BlockHeader {
            version: HEADER_VERSION,
            chain_id: p.chain_id,
            height: 0,
            prev_id: Hash32::ZERO,
            timestamp: 1_000_000,
            tx_root: Hash32::ZERO,
            state_root: Hash32::ZERO,
            receipts_root: Hash32::ZERO,
            target: p.pow_limit,
            base_fee: p.min_base_fee,
            gas_used: 0,
            gas_limit: p.block_gas_limit,
            nonce: 0,
            mix_hash: Hash32::ZERO,
        }
    }

    fn child(p: &ChainParams, a: &AsertAnchor, g: &BlockHeader) -> BlockHeader {
        let mut h = g.clone();
        h.height = 1;
        h.prev_id = g.id();
        h.timestamp = g.timestamp + 30;
        h.target = next_target(a, 0, g.timestamp, 30, p.asert_half_life_secs, p.pow_limit);
        h.base_fee = next_base_fee(p, g.base_fee, g.gas_used);
        let (n, out) = search(&DevSha3, &h, 0, 1_000).unwrap().unwrap();
        h.nonce = n;
        h.mix_hash = out.mix_hash;
        h
    }

    #[test]
    fn valid_child_passes_and_each_rule_bites() {
        let p = ChainParams::regtest();
        let g = genesis(&p);
        let a = AsertAnchor {
            height: 0,
            parent_time: g.timestamp - 30,
            target: g.target,
        };
        let h = child(&p, &a, &g);
        let now = h.timestamp;
        let ok = |x: &BlockHeader| validate_header(&p, &a, &g, x, &[g.timestamp], now, &DevSha3);
        assert_eq!(ok(&h), Ok(()));

        let mut x = h.clone();
        x.chain_id = 1;
        assert_eq!(ok(&x), Err(HeaderError::ChainId));
        let mut x = h.clone();
        x.height = 2;
        assert_eq!(ok(&x), Err(HeaderError::Height));
        let mut x = h.clone();
        x.prev_id = Hash32([1; 32]);
        assert_eq!(ok(&x), Err(HeaderError::Parent));
        let mut x = h.clone();
        x.timestamp = g.timestamp;
        assert_eq!(ok(&x), Err(HeaderError::TimeTooOld));
        let mut x = h.clone();
        x.timestamp = now + 121;
        assert_eq!(ok(&x), Err(HeaderError::TimeTooNew));
        let mut x = h.clone();
        x.target = U256::from(5u8);
        assert_eq!(ok(&x), Err(HeaderError::Target));
        let mut x = h.clone();
        x.base_fee += 1;
        assert_eq!(ok(&x), Err(HeaderError::BaseFee));
        let mut x = h.clone();
        x.gas_used = x.gas_limit + 1;
        assert_eq!(ok(&x), Err(HeaderError::Gas));
        let mut x = h.clone();
        x.mix_hash = Hash32([0; 32]);
        assert!(matches!(ok(&x), Err(HeaderError::Pow(_))));
    }

    #[test]
    fn mtp_context_must_be_exact() {
        let p = ChainParams::regtest();
        let g = genesis(&p);
        let a = AsertAnchor {
            height: 0,
            parent_time: g.timestamp - 30,
            target: g.target,
        };
        let h = child(&p, &a, &g);
        let v = |rt: &[u64]| validate_header(&p, &a, &g, &h, rt, h.timestamp, &DevSha3);
        assert_eq!(v(&[]), Err(HeaderError::MtpContext));
        assert_eq!(v(&[g.timestamp - 1]), Err(HeaderError::MtpContext));
        assert_eq!(v(&[1, g.timestamp]), Err(HeaderError::MtpContext));
        assert_eq!(v(&[g.timestamp]), Ok(()));
    }

    #[test]
    fn mtp() {
        assert_eq!(median_time_past(&[5, 1, 9]), Some(5));
        assert_eq!(median_time_past(&[]), None);
    }

    #[test]
    fn verifier_must_match_params() {
        // R27-L1: DevSha3 handed in with mainnet params is rejected before anything else.
        let mut p = ChainParams::mainnet();
        p.pow_limit = U256::MAX >> 1;
        let g = genesis(&p);
        let a = anchor(&g, &p);
        let h = child(&p, &a, &g);
        assert_eq!(
            validate_header(&p, &a, &g, &h, &[g.timestamp], h.timestamp, &DevSha3),
            Err(HeaderError::PowMismatch)
        );
    }

    #[test]
    fn math_failure_rejects() {
        // R27-L2: impossible params reject instead of falling back.
        let p = ChainParams::regtest();
        let g = genesis(&p);
        let a = anchor(&g, &p);
        let h = child(&p, &a, &g);
        let mut bad = p.clone();
        bad.base_fee_change_denominator = 0;
        assert_eq!(
            validate_header(&bad, &a, &g, &h, &[g.timestamp], h.timestamp, &DevSha3),
            Err(HeaderError::ConsensusMath)
        );
        let mut bad = p.clone();
        bad.asert_half_life_secs = 0;
        assert_eq!(
            validate_header(&bad, &a, &g, &h, &[g.timestamp], h.timestamp, &DevSha3),
            Err(HeaderError::ConsensusMath)
        );
    }
}
