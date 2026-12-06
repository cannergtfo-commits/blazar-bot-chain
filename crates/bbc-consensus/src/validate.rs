//! Contextual header validation (everything except transaction execution).
//!
//! Order matters for DoS resistance: cheap structural checks first, PoW before anything
//! that touches state, full block execution last (in the node/runtime).

use crate::difficulty::{AsertAnchor, next_target};
use crate::fees::next_base_fee;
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
    /// Proof of work failed.
    #[error("pow: {0}")]
    Pow(#[from] PowError),
}

/// Median of the last `mtp_window` timestamps (caller passes them, newest last).
pub fn median_time_past(recent: &[u64]) -> Option<u64> {
    let mut v = recent.to_vec();
    v.sort_unstable();
    v.get(v.len().checked_div(2)?).copied()
}

/// Validate `header` as the child of `parent`.
///
/// * `recent_times`: timestamps of up to `mtp_window` most recent ancestors (incl. parent).
/// * `now`: local adjusted time (seconds); only used for the future-drift rule.
pub fn validate_header(
    params: &ChainParams,
    anchor: &AsertAnchor,
    parent: &BlockHeader,
    header: &BlockHeader,
    recent_times: &[u64],
    now: u64,
    pow: &dyn PowAlgorithm,
) -> Result<(), HeaderError> {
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
    let mtp = median_time_past(recent_times).unwrap_or(parent.timestamp);
    if header.timestamp <= mtp {
        return Err(HeaderError::TimeTooOld);
    }
    if header.timestamp > now.saturating_add(params.max_future_drift_secs) {
        return Err(HeaderError::TimeTooNew);
    }
    let expected = next_target(
        anchor,
        parent.height,
        parent.timestamp,
        params.target_block_time_secs,
        params.asert_half_life_secs,
        params.pow_limit,
    );
    if header.target != expected {
        return Err(HeaderError::Target);
    }
    if header.base_fee != next_base_fee(params, parent.base_fee, parent.gas_used) {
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
    use bbc_crypto::Hash32;
    use bbc_pow::{DevSha3, search};
    use bbc_types::U256;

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
    fn mtp() {
        assert_eq!(median_time_past(&[5, 1, 9]), Some(5));
        assert_eq!(median_time_past(&[]), None);
    }
}
