//! # bbc-mempool
//!
//! Bounded transaction pool. Phase 1: size/count caps, txid de-duplication, per-sender
//! cap, and lowest-fee eviction. Track T3 adds stateful admission (nonce/balance against
//! head state), replace-by-fee (same sender+nonce, >= 10% higher tip), and expiry.
//!
//! DoS principle: never do expensive work (signature verification) for a tx that would
//! be evicted or rejected by a cheap check, and bound every collection.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

use bbc_types::encode::Canonical;
use bbc_types::{Address, Hash32, SignedTx};
use std::collections::BTreeMap;

/// Pool limits.
#[derive(Clone, Copy, Debug)]
pub struct PoolLimits {
    /// Max transactions.
    pub max_txs: usize,
    /// Max total encoded bytes.
    pub max_bytes: usize,
    /// Max pending transactions per sender.
    pub max_per_sender: usize,
}

impl Default for PoolLimits {
    fn default() -> Self {
        PoolLimits {
            max_txs: 50_000,
            max_bytes: 256 * 1024 * 1024,
            max_per_sender: 64,
        }
    }
}

/// Admission errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PoolError {
    /// Already in pool.
    #[error("duplicate")]
    Duplicate,
    /// Sender has too many pending txs.
    #[error("sender limit")]
    SenderLimit,
    /// Pool full and this tx pays less than the cheapest one.
    #[error("pool full, fee too low")]
    PoolFull,
}

#[derive(Clone, Debug)]
struct Entry {
    tx: SignedTx,
    bytes: usize,
}

/// The pool.
#[derive(Debug, Default)]
pub struct Mempool {
    limits: PoolLimits,
    by_id: BTreeMap<Hash32, Entry>,
    total_bytes: usize,
}

impl Mempool {
    /// New pool.
    pub fn new(limits: PoolLimits) -> Self {
        Mempool {
            limits,
            by_id: BTreeMap::new(),
            total_bytes: 0,
        }
    }

    /// Number of transactions.
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Whether empty.
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    fn sender_count(&self, s: &Address) -> usize {
        self.by_id
            .values()
            .filter(|e| e.tx.body.sender == *s)
            .count()
    }

    fn cheapest(&self) -> Option<(Hash32, u128)> {
        self.by_id
            .iter()
            .map(|(k, e)| (*k, e.tx.body.max_priority_fee_per_gas))
            .min_by_key(|(_, f)| *f)
    }

    /// Insert a transaction that already passed stateless + signature checks.
    pub fn insert(&mut self, tx: SignedTx) -> Result<Hash32, PoolError> {
        let id = tx.body.txid();
        if self.by_id.contains_key(&id) {
            return Err(PoolError::Duplicate);
        }
        if self.sender_count(&tx.body.sender) >= self.limits.max_per_sender {
            return Err(PoolError::SenderLimit);
        }
        let bytes = tx.to_canonical_bytes().len();
        while self.by_id.len() >= self.limits.max_txs
            || self.total_bytes.saturating_add(bytes) > self.limits.max_bytes
        {
            match self.cheapest() {
                Some((cid, fee)) if fee < tx.body.max_priority_fee_per_gas => {
                    if let Some(e) = self.by_id.remove(&cid) {
                        self.total_bytes = self.total_bytes.saturating_sub(e.bytes);
                    }
                }
                _ => return Err(PoolError::PoolFull),
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        self.by_id.insert(id, Entry { tx, bytes });
        Ok(id)
    }

    /// Remove (e.g. after inclusion in a block).
    pub fn remove(&mut self, id: &Hash32) -> Option<SignedTx> {
        let e = self.by_id.remove(id)?;
        self.total_bytes = self.total_bytes.saturating_sub(e.bytes);
        Some(e.tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bbc_types::{Action, Amount, TxBody, Witness};

    fn tx(sender: u8, nonce: u64, tip: u128) -> SignedTx {
        SignedTx {
            body: TxBody {
                chain_id: 3,
                sender: Address([sender; 32]),
                nonce,
                valid_until: 10,
                gas_limit: 1,
                max_fee_per_gas: tip,
                max_priority_fee_per_gas: tip,
                action: Action::Transfer {
                    to: Address([0; 32]),
                    amount: Amount(1),
                },
                max_storage_deposit: 0,
            },
            witness: Witness {
                scheme: 1,
                public_key: None,
                signature: vec![],
            },
        }
    }

    #[test]
    fn caps_and_eviction() {
        let mut p = Mempool::new(PoolLimits {
            max_txs: 2,
            max_bytes: usize::MAX,
            max_per_sender: 1,
        });
        p.insert(tx(1, 0, 5)).unwrap();
        assert_eq!(p.insert(tx(1, 0, 5)), Err(PoolError::Duplicate));
        assert_eq!(p.insert(tx(1, 1, 5)), Err(PoolError::SenderLimit));
        p.insert(tx(2, 0, 6)).unwrap();
        assert_eq!(p.insert(tx(3, 0, 1)), Err(PoolError::PoolFull));
        p.insert(tx(4, 0, 9)).unwrap(); // evicts tip 5
        assert_eq!(p.len(), 2);
    }
}
