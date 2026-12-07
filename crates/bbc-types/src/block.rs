//! Block body and the block `tx_root` (track T3/T8).
//!
//! A block is a header plus its body: the coinbase payout outputs and the transactions.
//! The header's `tx_root` commits to the body:
//!
//! ```text
//! tx_root = merkle_root([coinbase_id, wtxid_0, wtxid_1, ...])
//! coinbase_id = H("BBC/v1/coinbase", chain_id u32 LE || height u64 LE || n u64 LE ||
//!                 (address 32 B || amount u128 LE)*)
//! ```
//!
//! `coinbase_id` is exactly the getwork v2 commitment (docs/MINING-RPC.md, [`crate::coinbase`]),
//! so a miner can check its payout from `coinbase_branch` alone.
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
use bbc_crypto::hash::merkle_root;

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

/// Coinbase commitment (first `tx_root` leaf): [`crate::coinbase_id`].
pub fn coinbase_commitment(chain_id: u32, height: u64, outputs: &[CoinbaseOutput]) -> Hash32 {
    let pairs: Vec<(Address, u128)> = outputs.iter().map(|o| (o.address, o.amount)).collect();
    crate::coinbase_id(chain_id, height, &pairs)
}

/// `tx_root` leaves for a body: `[coinbase_id, wtxid...]`.
pub fn tx_root_leaves(
    chain_id: u32,
    height: u64,
    coinbase: &[CoinbaseOutput],
    txs: &[SignedTx],
) -> Vec<Hash32> {
    let mut leaves = Vec::with_capacity(txs.len().saturating_add(1));
    leaves.push(coinbase_commitment(chain_id, height, coinbase));
    leaves.extend(txs.iter().map(SignedTx::wtxid));
    leaves
}

/// `tx_root` for a body at `height` on `chain_id`.
pub fn tx_root(
    chain_id: u32,
    height: u64,
    coinbase: &[CoinbaseOutput],
    txs: &[SignedTx],
) -> Hash32 {
    merkle_root(&tx_root_leaves(chain_id, height, coinbase, txs))
}

impl Block {
    /// Block id (the header id).
    pub fn id(&self) -> Hash32 {
        self.header.id()
    }

    /// `tx_root` recomputed from this body.
    pub fn computed_tx_root(&self) -> Hash32 {
        tx_root(
            self.header.chain_id,
            self.header.height,
            &self.coinbase,
            &self.txs,
        )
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
        let mut k = b.clone();
        k.header.chain_id += 1;
        assert_ne!(k.computed_tx_root(), r);
    }

    /// The getwork v2 miner check (MINING-RPC.md): leaf 0 + branch folds to `tx_root`.
    #[test]
    fn coinbase_branch_folds_to_tx_root() {
        use bbc_crypto::hash::{merkle_branch_first, merkle_root_from_first};
        let b = block();
        let leaves = tx_root_leaves(b.header.chain_id, b.header.height, &b.coinbase, &b.txs);
        let pairs: Vec<_> = b.coinbase.iter().map(|o| (o.address, o.amount)).collect();
        assert_eq!(
            leaves[0],
            crate::coinbase_id(b.header.chain_id, b.header.height, &pairs)
        );
        let branch = merkle_branch_first(&leaves);
        assert_eq!(
            merkle_root_from_first(&leaves[0], &branch, leaves.len() as u64),
            Some(b.computed_tx_root())
        );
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
