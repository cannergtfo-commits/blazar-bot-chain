//! Block body and the block `tx_root` (track T3/T8).
//!
//! A block is a header plus its body: the coinbase payout outputs and the transactions.
//! The header's `tx_root` commits to the body:
//!
//! ```text
//! tx_root = merkle_root([coinbase_commitment, wtxid_0, wtxid_1, ...])
//! coinbase_commitment = H("BBC/v1/coinbase", height_le64 || count_le32 || (addr || amount_le128)*)
//! ```
//!
//! Transactions are committed by **wtxid** (witness included), so a block's witness bytes
//! cannot be swapped after the fact (SPEC §6, review R27-M2).
//!
//! Wire encoding (canonical, see docs/ENCODING.md): `header || u32 n_outputs ||
//! (b32 address || u128 amount)* || u32 n_txs || (bytes tx)*`, every count capped before
//! anything is allocated, each tx length-prefixed and capped at [`MAX_TX_BYTES`].

use crate::encode::{Canonical, DecodeError, Reader, put};
use crate::tx::MAX_TX_BYTES;
use crate::{Address, BlockHeader, Hash32, SignedTx};
use bbc_crypto::hash::{merkle_root, tagged_hash, tags};

/// Max coinbase outputs (must equal `bbc_consensus::coinbase::MAX_COINBASE_OUTPUTS`).
pub const MAX_COINBASE_OUTPUTS: usize = 1_024;
/// Hard decode cap on the encoded size of any block (the largest `max_block_bytes` of a
/// shipped network). Nodes additionally enforce `ChainParams::max_block_bytes`.
pub const MAX_BLOCK_BYTES: usize = 2 * 1024 * 1024;
/// Max transactions in a block (the smallest valid tx is well above 2 MiB / 16 Ki bytes).
pub const MAX_BLOCK_TXS: usize = 16_384;

/// One coinbase payout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoinbaseOutput {
    /// Recipient.
    pub address: Address,
    /// Amount in base units.
    pub amount: u128,
}

/// A full block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// Header.
    pub header: BlockHeader,
    /// Coinbase payouts (validated by `MinerPool::settle` at execution).
    pub coinbase: Vec<CoinbaseOutput>,
    /// Transactions in execution order.
    pub txs: Vec<SignedTx>,
}

/// Coinbase commitment (first `tx_root` leaf).
pub fn coinbase_commitment(height: u64, outputs: &[CoinbaseOutput]) -> Hash32 {
    let mut v = Vec::with_capacity(outputs.len().saturating_mul(48).saturating_add(12));
    put::u64(&mut v, height);
    put::u32(&mut v, u32::try_from(outputs.len()).unwrap_or(u32::MAX));
    for o in outputs {
        put::b32(&mut v, &o.address.0);
        put::u128(&mut v, o.amount);
    }
    tagged_hash(tags::COINBASE, &[&v])
}

/// `tx_root` for a body at `height`.
pub fn tx_root(height: u64, coinbase: &[CoinbaseOutput], txs: &[SignedTx]) -> Hash32 {
    let mut leaves = Vec::with_capacity(txs.len().saturating_add(1));
    leaves.push(coinbase_commitment(height, coinbase));
    leaves.extend(txs.iter().map(SignedTx::wtxid));
    merkle_root(&leaves)
}

impl Block {
    /// Block id (the header id).
    pub fn id(&self) -> Hash32 {
        self.header.id()
    }

    /// `tx_root` recomputed from this body.
    pub fn computed_tx_root(&self) -> Hash32 {
        tx_root(self.header.height, &self.coinbase, &self.txs)
    }

    /// Coinbase outputs as `(address, amount)` pairs for `apply_block`.
    pub fn coinbase_pairs(&self) -> Vec<(Address, u128)> {
        self.coinbase
            .iter()
            .map(|o| (o.address, o.amount))
            .collect()
    }

    /// The miner address used for the execution environment: the first coinbase output,
    /// or the all-zero address for a block that pays no coinbase.
    pub fn miner(&self) -> Address {
        self.coinbase
            .first()
            .map(|o| o.address)
            .unwrap_or(Address([0; 32]))
    }

    /// Decode from untrusted bytes with the hard size cap applied first.
    pub fn decode_untrusted(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() > MAX_BLOCK_BYTES {
            return Err(DecodeError::TooLong);
        }
        Self::from_canonical_bytes(bytes)
    }
}

fn count(r: &mut Reader<'_>, max: usize) -> Result<usize, DecodeError> {
    let n = usize::try_from(r.u32()?).map_err(|_| DecodeError::TooLong)?;
    if n > max {
        return Err(DecodeError::TooLong);
    }
    Ok(n)
}

impl Canonical for Block {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.header.encode_to(out);
        put::u32(out, u32::try_from(self.coinbase.len()).unwrap_or(u32::MAX));
        for o in &self.coinbase {
            put::b32(out, &o.address.0);
            put::u128(out, o.amount);
        }
        put::u32(out, u32::try_from(self.txs.len()).unwrap_or(u32::MAX));
        for t in &self.txs {
            put::bytes(out, &t.to_canonical_bytes());
        }
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let header = BlockHeader::decode_from(r)?;
        let n = count(r, MAX_COINBASE_OUTPUTS)?;
        let mut coinbase = Vec::with_capacity(n.min(64));
        for _ in 0..n {
            coinbase.push(CoinbaseOutput {
                address: Address(r.b32()?),
                amount: r.u128()?,
            });
        }
        let n = count(r, MAX_BLOCK_TXS)?;
        let mut txs = Vec::with_capacity(n.min(64));
        for _ in 0..n {
            let b = r.bytes(MAX_TX_BYTES)?;
            txs.push(SignedTx::from_canonical_bytes(&b)?);
        }
        Ok(Block {
            header,
            coinbase,
            txs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::HEADER_VERSION;
    use crate::{Action, Amount, TxBody, U256, Witness};

    fn header() -> BlockHeader {
        BlockHeader {
            version: HEADER_VERSION,
            chain_id: 3,
            height: 5,
            prev_id: Hash32([1; 32]),
            timestamp: 9,
            tx_root: Hash32::ZERO,
            state_root: Hash32::ZERO,
            receipts_root: Hash32::ZERO,
            target: U256::from(7u64),
            base_fee: 1,
            gas_used: 0,
            gas_limit: 30_000_000,
            nonce: 0,
            mix_hash: Hash32::ZERO,
        }
    }

    fn tx(sig: u8) -> SignedTx {
        SignedTx {
            body: TxBody {
                chain_id: 3,
                sender: Address([2; 32]),
                nonce: 0,
                valid_until: 10,
                gas_limit: 1,
                max_fee_per_gas: 1,
                max_priority_fee_per_gas: 1,
                action: Action::Transfer {
                    to: Address([3; 32]),
                    amount: Amount(1),
                },
                max_storage_deposit: 0,
            },
            witness: Witness {
                scheme: 1,
                public_key: None,
                signature: vec![sig; 8],
            },
        }
    }

    fn block() -> Block {
        Block {
            header: header(),
            coinbase: vec![CoinbaseOutput {
                address: Address([4; 32]),
                amount: 10,
            }],
            txs: vec![tx(1), tx(2)],
        }
    }

    #[test]
    fn roundtrip_and_trailing() {
        let b = block();
        let bytes = b.to_canonical_bytes();
        assert_eq!(Block::decode_untrusted(&bytes), Ok(b));
        let mut more = bytes.clone();
        more.push(0);
        assert_eq!(
            Block::decode_untrusted(&more),
            Err(DecodeError::TrailingBytes)
        );
    }

    #[test]
    fn tx_root_commits_to_witness_coinbase_height_and_order() {
        let b = block();
        let r = b.computed_tx_root();
        let mut w = b.clone();
        w.txs[0].witness.signature[0] ^= 1; // same txid, different wtxid
        assert_eq!(w.txs[0].body.txid(), b.txs[0].body.txid());
        assert_ne!(w.computed_tx_root(), r);
        let mut c = b.clone();
        c.coinbase[0].amount += 1;
        assert_ne!(c.computed_tx_root(), r);
        let mut h = b.clone();
        h.header.height += 1;
        assert_ne!(h.computed_tx_root(), r);
        let mut o = b.clone();
        o.txs.swap(0, 1);
        assert_ne!(o.computed_tx_root(), r);
    }

    #[test]
    fn count_caps_rejected_before_allocation() {
        let mut v = header().to_canonical_bytes();
        put::u32(&mut v, u32::MAX);
        assert_eq!(Block::decode_untrusted(&v), Err(DecodeError::TooLong));
        let mut v = header().to_canonical_bytes();
        put::u32(&mut v, 0);
        put::u32(&mut v, u32::try_from(MAX_BLOCK_TXS + 1).unwrap());
        assert_eq!(Block::decode_untrusted(&v), Err(DecodeError::TooLong));
        assert_eq!(
            Block::decode_untrusted(&vec![0; MAX_BLOCK_BYTES + 1]),
            Err(DecodeError::TooLong)
        );
    }

    proptest::proptest! {
        #[test]
        fn decode_never_panics(bytes in proptest::collection::vec(0u8.., 0..2000)) {
            let _ = Block::decode_untrusted(&bytes);
        }
    }
}
