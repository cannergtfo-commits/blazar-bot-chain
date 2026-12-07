//! Coinbase commitment (getwork v2, R-T6-M3; adopted by T3 as consensus, see
//! [`crate::block`]).
//!
//! The coinbase is committed as leaf 0 of the header's `tx_root`
//! ([`bbc_crypto::hash::merkle_root`] over `[coinbase_id, wtxid_1, ...]`), and
//!
//! ```text
//! coinbase_id = H("BBC/v1/coinbase", chain_id u32 LE || height u64 LE || n u64 LE ||
//!                 (address 32 bytes || amount u128 LE) * n)
//! ```
//!
//! A miner checks only leaf 0 (who is paid) via `merkle_root_from_first`; the other
//! leaves are the block's transactions by **wtxid** (T3 choice, see `block`).

use crate::encode::put;
use crate::{Address, Hash32, Height};
use bbc_crypto::hash::{tagged_hash, tags};

/// Commitment to a block's coinbase outputs.
pub fn coinbase_id(chain_id: u32, height: Height, outputs: &[(Address, u128)]) -> Hash32 {
    let mut v = Vec::with_capacity(outputs.len().saturating_mul(48).saturating_add(20));
    put::u32(&mut v, chain_id);
    put::u64(&mut v, height);
    put::u64(&mut v, u64::try_from(outputs.len()).unwrap_or(u64::MAX));
    for (a, amount) in outputs {
        put::b32(&mut v, &a.0);
        put::u128(&mut v, *amount);
    }
    tagged_hash(tags::COINBASE, &[&v])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coinbase_id_binds_every_field() {
        let a = Address([1; 32]);
        let b = Address([2; 32]);
        let base = coinbase_id(7, 9, &[(a, 100)]);
        assert_ne!(base, coinbase_id(8, 9, &[(a, 100)]));
        assert_ne!(base, coinbase_id(7, 10, &[(a, 100)]));
        assert_ne!(base, coinbase_id(7, 9, &[(b, 100)]));
        assert_ne!(base, coinbase_id(7, 9, &[(a, 101)]));
        assert_ne!(base, coinbase_id(7, 9, &[(a, 100), (a, 0)]));
        assert_ne!(
            coinbase_id(7, 9, &[(a, 1), (b, 2)]),
            coinbase_id(7, 9, &[(b, 2), (a, 1)])
        );
        assert_eq!(base, coinbase_id(7, 9, &[(a, 100)]));
    }
}
