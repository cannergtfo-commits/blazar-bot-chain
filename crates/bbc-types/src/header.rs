//! Block header.
//!
//! Two hashes come from a header:
//! * `pow_preimage_hash()`: every field except `nonce` and `mix_hash`; this is what the
//!   miner works on (ProgPoW `header_hash`).
//! * `id()`: hash of the full header including PoW fields; this is the block id.

use crate::encode::{Canonical, DecodeError, Reader, put};
use crate::{Hash32, Height, U256};
use bbc_crypto::hash::{tagged_hash, tags};

/// Current header version.
pub const HEADER_VERSION: u32 = 1;

/// A block header. Field order is consensus-critical.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    /// Header format version.
    pub version: u32,
    /// Chain id (replay protection between networks/forks).
    pub chain_id: u32,
    /// Height (genesis = 0).
    pub height: Height,
    /// Parent block id.
    pub prev_id: Hash32,
    /// Unix seconds. Must be > median of the previous 11 and <= now + max drift.
    pub timestamp: u64,
    /// Merkle root of transaction ids (wtxid), coinbase first.
    pub tx_root: Hash32,
    /// State root after executing this block.
    pub state_root: Hash32,
    /// Merkle root of receipts.
    pub receipts_root: Hash32,
    /// PoW target: valid iff `pow_value <= target`. Full 256-bit, big-endian encoded.
    pub target: U256,
    /// Base fee per gas (split 50/50 miner pool / vault; nothing is burned).
    pub base_fee: u128,
    /// Gas used by all transactions.
    pub gas_used: u64,
    /// Gas limit for this block.
    pub gas_limit: u64,
    /// PoW nonce.
    pub nonce: u64,
    /// ProgPoW mix digest (lets light verification reject bad work cheaply).
    pub mix_hash: Hash32,
}

impl BlockHeader {
    fn encode_without_pow(&self, out: &mut Vec<u8>) {
        put::u32(out, self.version);
        put::u32(out, self.chain_id);
        put::u64(out, self.height);
        put::b32(out, self.prev_id.as_bytes());
        put::u64(out, self.timestamp);
        put::b32(out, self.tx_root.as_bytes());
        put::b32(out, self.state_root.as_bytes());
        put::b32(out, self.receipts_root.as_bytes());
        put::b32(out, &self.target.to_be_bytes::<32>());
        put::u128(out, self.base_fee);
        put::u64(out, self.gas_used);
        put::u64(out, self.gas_limit);
    }

    /// Hash the miner works on (excludes `nonce` and `mix_hash`).
    pub fn pow_preimage_hash(&self) -> Hash32 {
        let mut v = Vec::with_capacity(256);
        self.encode_without_pow(&mut v);
        tagged_hash(tags::POW_HEADER, &[&v])
    }

    /// Block id.
    pub fn id(&self) -> Hash32 {
        tagged_hash(tags::HEADER, &[&self.to_canonical_bytes()])
    }
}

impl Canonical for BlockHeader {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.encode_without_pow(out);
        put::u64(out, self.nonce);
        put::b32(out, self.mix_hash.as_bytes());
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let version = r.u32()?;
        if version != HEADER_VERSION {
            return Err(DecodeError::Invalid("unknown header version"));
        }
        Ok(BlockHeader {
            version,
            chain_id: r.u32()?,
            height: r.u64()?,
            prev_id: Hash32(r.b32()?),
            timestamp: r.u64()?,
            tx_root: Hash32(r.b32()?),
            state_root: Hash32(r.b32()?),
            receipts_root: Hash32(r.b32()?),
            target: U256::from_be_bytes(r.b32()?),
            base_fee: r.u128()?,
            gas_used: r.u64()?,
            gas_limit: r.u64()?,
            nonce: r.u64()?,
            mix_hash: Hash32(r.b32()?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn sample() -> BlockHeader {
        BlockHeader {
            version: HEADER_VERSION,
            chain_id: 0xBBC0_0003,
            height: 42,
            prev_id: Hash32([1; 32]),
            timestamp: 1_800_000_000,
            tx_root: Hash32([2; 32]),
            state_root: Hash32([3; 32]),
            receipts_root: Hash32([4; 32]),
            target: U256::from(1u64) << 240,
            base_fee: 1_000,
            gas_used: 10,
            gas_limit: 30_000_000,
            nonce: 7,
            mix_hash: Hash32([5; 32]),
        }
    }

    #[test]
    fn roundtrip() {
        let h = sample();
        let b = h.to_canonical_bytes();
        assert_eq!(BlockHeader::from_canonical_bytes(&b).unwrap(), h);
    }

    #[test]
    fn nonce_changes_id_not_pow_preimage() {
        let a = sample();
        let mut b = sample();
        b.nonce = 8;
        assert_eq!(a.pow_preimage_hash(), b.pow_preimage_hash());
        assert_ne!(a.id(), b.id());
    }

    #[test]
    fn trailing_and_truncated_rejected() {
        let mut b = sample().to_canonical_bytes();
        b.push(0);
        assert_eq!(
            BlockHeader::from_canonical_bytes(&b),
            Err(DecodeError::TrailingBytes)
        );
        b.truncate(b.len() - 2);
        assert_eq!(BlockHeader::from_canonical_bytes(&b), Err(DecodeError::Eof));
    }

    proptest::proptest! {
        #[test]
        fn decode_never_panics(bytes in proptest::collection::vec(0u8.., 0..400)) {
            let _ = BlockHeader::from_canonical_bytes(&bytes);
        }
    }
}
