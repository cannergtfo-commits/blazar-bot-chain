//! # bbc-mempool
//!
//! Bounded, DoS-resistant transaction pool (track T3). The pool stores only transactions
//! that the node has already admitted (stateless checks, nonce/balance against head state
//! and the signature, in that order: THREAT-MODEL MP-1; see `bbc-node` admission). What
//! this crate guarantees:
//!
//! * **Witness-twin safety (R27-M2, TX-4).** Entries are keyed by **wtxid**. The txid
//!   index exists only to answer "is this body already pending"; relay, announcements and
//!   the [`RejectCache`] use wtxids, and the reject cache must never be filled for a
//!   witness (signature) failure, so an invalid-witness twin cannot poison the honest tx.
//!   Replace-by-fee identity is `(sender, nonce)`.
//! * **Atomic eviction (R27-M3, MP-2).** An insert first computes its whole plan (the
//!   replaced entry, the eviction set) and checks every condition; only then does it
//!   mutate. A rejected insert changes nothing.
//! * **Fee-per-byte priority with a minimum bump (R27-L3).** Entries are ranked by
//!   [`fee_rate`]: the *guaranteed* tip (tip cap × the gas the tx must at least burn) per
//!   encoded byte. A newcomer may evict only entries whose fee rate it beats by at least
//!   [`MIN_BUMP_PERCENT`], at most [`MAX_EVICTIONS_PER_INSERT`] of them.
//! * **No full scans (R27-L4, MP-3).** Per-sender `(sender, nonce)` index, fee-ordered
//!   index and expiry index; every operation is O(log n) (eviction O(k log n)).
//! * **Bounded memory.** `max_txs`, and `max_bytes` counting encoded bytes plus a fixed
//!   per-entry overhead ([`ENTRY_OVERHEAD_BYTES`]) for the index nodes.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

use bbc_types::encode::Canonical;
use bbc_types::{Address, Hash32, SignedTx};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};

/// A replacement or evicting tx must beat the fee rate it displaces by this much (%).
pub const MIN_BUMP_PERCENT: u128 = 10;
/// Max entries one insert may evict.
pub const MAX_EVICTIONS_PER_INSERT: usize = 64;
/// Bytes charged per entry on top of the encoded tx (index nodes, ids, bookkeeping).
pub const ENTRY_OVERHEAD_BYTES: usize = 512;
/// Lower bound of the gas every tx burns (`bbc_runtime::gas::TX_BASE + SIG_VERIFY`), used
/// for the guaranteed tip. Checked against the runtime in tests.
pub const MIN_TX_GAS: u64 = 21_000 + 30_000;
/// Per-byte gas (`bbc_runtime::gas::PER_BYTE`).
pub const PER_BYTE_GAS: u64 = 16;
/// Fixed-point scale of [`fee_rate`].
pub const FEE_RATE_SCALE: u128 = 1_024;

/// Pool limits.
#[derive(Clone, Copy, Debug)]
pub struct PoolLimits {
    /// Max transactions.
    pub max_txs: usize,
    /// Max accounted bytes (encoded size + [`ENTRY_OVERHEAD_BYTES`] per entry).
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

/// Admission errors. None of them changes the pool.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PoolError {
    /// Same wtxid, or the same body (txid) is already pending.
    #[error("duplicate")]
    Duplicate,
    /// Sender has too many pending txs.
    #[error("sender limit")]
    SenderLimit,
    /// Pool full and this tx does not out-bid enough cheaper entries.
    #[error("pool full, fee too low")]
    PoolFull,
    /// Same `(sender, nonce)` pending and this tx does not bump it by the minimum.
    #[error("replacement underpriced")]
    ReplacementUnderpriced,
    /// The tx alone exceeds the pool's byte budget.
    #[error("too large for the pool")]
    TooLarge,
}

/// Guaranteed tip per encoded byte (scaled by [`FEE_RATE_SCALE`]): `min(max_priority_fee,
/// max_fee) × min(gas_limit, MIN_TX_GAS + PER_BYTE_GAS × bytes) / bytes`. Base-fee
/// independent, and it cannot be inflated with an unused gas limit: only gas the tx must
/// burn counts. Saturating, never panics.
pub fn fee_rate(tx: &SignedTx, bytes: usize) -> u128 {
    let b = u64::try_from(bytes.max(1)).unwrap_or(u64::MAX);
    let floor_gas = MIN_TX_GAS.saturating_add(PER_BYTE_GAS.saturating_mul(b));
    let gas = tx.body.gas_limit.min(floor_gas);
    let tip = tx
        .body
        .max_priority_fee_per_gas
        .min(tx.body.max_fee_per_gas);
    tip.saturating_mul(u128::from(gas))
        .saturating_mul(FEE_RATE_SCALE)
        .checked_div(u128::from(b))
        .unwrap_or(0)
}

fn bumped(old: u128) -> u128 {
    old.saturating_add(
        old.saturating_mul(MIN_BUMP_PERCENT)
            .checked_div(100)
            .unwrap_or(0),
    )
    .max(old.saturating_add(1))
}

/// Fee-index key: lowest fee rate first; on equal rate the newest (highest seq) first, so
/// eviction prefers keeping first-seen txs.
type FeeKey = (u128, Reverse<u64>, Hash32);

#[derive(Clone, Debug)]
struct Entry {
    tx: SignedTx,
    txid: Hash32,
    bytes: usize,
    rate: u128,
    seq: u64,
}

impl Entry {
    fn cost(&self) -> usize {
        self.bytes.saturating_add(ENTRY_OVERHEAD_BYTES)
    }
    fn fee_key(&self, wtxid: Hash32) -> FeeKey {
        (self.rate, Reverse(self.seq), wtxid)
    }
}

/// The pool.
#[derive(Debug, Default)]
pub struct Mempool {
    limits: PoolLimits,
    by_wtxid: BTreeMap<Hash32, Entry>,
    by_txid: BTreeMap<Hash32, Hash32>,
    by_sender: BTreeMap<(Address, u64), Hash32>,
    sender_count: BTreeMap<Address, usize>,
    by_fee: BTreeSet<FeeKey>,
    by_expiry: BTreeSet<(u64, Hash32)>,
    total_bytes: usize,
    seq: u64,
}

/// What a successful insert did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inserted {
    /// Txid of the new entry.
    pub txid: Hash32,
    /// Wtxid of the new entry.
    pub wtxid: Hash32,
    /// Wtxid of the entry it replaced (same sender and nonce), if any.
    pub replaced: Option<Hash32>,
    /// Wtxids it evicted to make room.
    pub evicted: Vec<Hash32>,
}

impl Mempool {
    /// New pool.
    pub fn new(limits: PoolLimits) -> Self {
        Mempool {
            limits,
            ..Mempool::default()
        }
    }

    /// Limits in force.
    pub fn limits(&self) -> PoolLimits {
        self.limits
    }

    /// Number of transactions.
    pub fn len(&self) -> usize {
        self.by_wtxid.len()
    }

    /// Whether empty.
    pub fn is_empty(&self) -> bool {
        self.by_wtxid.is_empty()
    }

    /// Accounted bytes (encoded size + per-entry overhead).
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Whether a tx with this wtxid is pending.
    pub fn contains_wtxid(&self, wtxid: &Hash32) -> bool {
        self.by_wtxid.contains_key(wtxid)
    }

    /// Pending tx by wtxid.
    pub fn get_by_wtxid(&self, wtxid: &Hash32) -> Option<&SignedTx> {
        self.by_wtxid.get(wtxid).map(|e| &e.tx)
    }

    /// Pending tx by txid (whichever witness variant was admitted).
    pub fn get_by_txid(&self, txid: &Hash32) -> Option<&SignedTx> {
        self.by_txid
            .get(txid)
            .and_then(|w| self.by_wtxid.get(w))
            .map(|e| &e.tx)
    }

    /// Wtxid of the pending variant of `txid`.
    pub fn wtxid_of(&self, txid: &Hash32) -> Option<Hash32> {
        self.by_txid.get(txid).copied()
    }

    /// Wtxid of `sender`'s highest pending nonce, if any.
    fn highest_nonce_wtxid(&self, sender: &Address) -> Option<Hash32> {
        self.by_sender
            .range((*sender, 0)..=(*sender, u64::MAX))
            .next_back()
            .map(|(_, w)| *w)
    }

    /// Pending txs of `sender`, in nonce order (at most `max_per_sender`).
    pub fn sender_txs(&self, sender: &Address) -> Vec<&SignedTx> {
        self.by_sender
            .range((*sender, 0)..=(*sender, u64::MAX))
            .filter_map(|(_, w)| self.by_wtxid.get(w))
            .map(|e| &e.tx)
            .collect()
    }

    /// Every sender with at least one pending tx (ordered).
    pub fn senders(&self) -> Vec<Address> {
        self.sender_count.keys().copied().collect()
    }

    /// Number of pending txs of `sender`.
    pub fn sender_len(&self, sender: &Address) -> usize {
        self.sender_count.get(sender).copied().unwrap_or(0)
    }

    /// Pending entry at `(sender, nonce)`.
    pub fn at_nonce(&self, sender: &Address, nonce: u64) -> Option<&SignedTx> {
        self.by_sender
            .get(&(*sender, nonce))
            .and_then(|w| self.by_wtxid.get(w))
            .map(|e| &e.tx)
    }

    /// Cheap pre-check before signature verification (MP-1): would `tx` be refused for
    /// pool reasons alone? Mirrors [`Self::insert`] without mutating.
    pub fn precheck(&self, tx: &SignedTx) -> Result<(), PoolError> {
        self.plan(tx).map(|_| ())
    }

    /// Insert a tx that already passed stateless, stateful and signature checks.
    /// Returns its txid.
    pub fn insert(&mut self, tx: SignedTx) -> Result<Hash32, PoolError> {
        self.insert_detailed(tx).map(|i| i.txid)
    }

    /// [`Self::insert`] reporting replacements and evictions (for relay bookkeeping).
    pub fn insert_detailed(&mut self, tx: SignedTx) -> Result<Inserted, PoolError> {
        let plan = self.plan(&tx)?;
        // Every check passed: mutate.
        if let Some(r) = plan.replaced {
            self.remove_wtxid(&r);
        }
        for v in &plan.evicted {
            self.remove_wtxid(v);
        }
        self.seq = self.seq.wrapping_add(1);
        let e = Entry {
            txid: plan.txid,
            bytes: plan.bytes,
            rate: plan.rate,
            seq: self.seq,
            tx,
        };
        self.total_bytes = self.total_bytes.saturating_add(e.cost());
        self.by_fee.insert(e.fee_key(plan.wtxid));
        self.by_expiry.insert((e.tx.body.valid_until, plan.wtxid));
        self.by_sender
            .insert((e.tx.body.sender, e.tx.body.nonce), plan.wtxid);
        let c = self.sender_count.entry(e.tx.body.sender).or_insert(0);
        *c = c.saturating_add(1);
        self.by_txid.insert(plan.txid, plan.wtxid);
        self.by_wtxid.insert(plan.wtxid, e);
        Ok(Inserted {
            txid: plan.txid,
            wtxid: plan.wtxid,
            replaced: plan.replaced,
            evicted: plan.evicted,
        })
    }

    fn plan(&self, tx: &SignedTx) -> Result<Plan, PoolError> {
        let wtxid = tx.wtxid();
        let txid = tx.body.txid();
        if self.by_wtxid.contains_key(&wtxid) || self.by_txid.contains_key(&txid) {
            return Err(PoolError::Duplicate);
        }
        let bytes = tx.to_canonical_bytes().len();
        let cost = bytes.saturating_add(ENTRY_OVERHEAD_BYTES);
        if cost > self.limits.max_bytes || self.limits.max_txs == 0 {
            return Err(PoolError::TooLarge);
        }
        let rate = fee_rate(tx, bytes);
        let sender = tx.body.sender;
        // Replace-by-fee: identity (sender, nonce), >= MIN_BUMP_PERCENT on fee rate and
        // on the tip cap.
        let replaced = match self.by_sender.get(&(sender, tx.body.nonce)) {
            Some(old_w) => {
                let old = self.by_wtxid.get(old_w).ok_or(PoolError::Duplicate)?;
                let old_tip = old.tx.body.max_priority_fee_per_gas;
                if rate < bumped(old.rate)
                    || tx.body.max_priority_fee_per_gas < bumped(old_tip)
                    || tx.body.max_fee_per_gas < old.tx.body.max_fee_per_gas
                {
                    return Err(PoolError::ReplacementUnderpriced);
                }
                Some((*old_w, old.cost()))
            }
            None => None,
        };
        if replaced.is_none() && self.sender_len(&sender) >= self.limits.max_per_sender {
            return Err(PoolError::SenderLimit);
        }
        let mut count = self.len().saturating_sub(usize::from(replaced.is_some()));
        let mut used = self
            .total_bytes
            .saturating_sub(replaced.map(|(_, c)| c).unwrap_or(0));
        let mut evicted = Vec::new();
        let fits = |count: usize, used: usize| {
            count < self.limits.max_txs && used.saturating_add(cost) <= self.limits.max_bytes
        };
        if !fits(count, used) {
            for (vrate, _, vw) in &self.by_fee {
                if Some(*vw) == replaced.map(|(w, _)| w) {
                    continue;
                }
                if evicted.len() >= MAX_EVICTIONS_PER_INSERT || rate < bumped(*vrate) {
                    return Err(PoolError::PoolFull);
                }
                let v = self.by_wtxid.get(vw).ok_or(PoolError::PoolFull)?;
                // Evict a sender's highest nonce first so a cheap parent cannot strand
                // its descendants (T3R-M2).
                let victim = self.highest_nonce_wtxid(&v.tx.body.sender).unwrap_or(*vw);
                if evicted.contains(&victim) {
                    continue;
                }
                let v = self.by_wtxid.get(&victim).ok_or(PoolError::PoolFull)?;
                count = count.saturating_sub(1);
                used = used.saturating_sub(v.cost());
                evicted.push(victim);
                if fits(count, used) {
                    break;
                }
            }
            if !fits(count, used) {
                return Err(PoolError::PoolFull);
            }
        }
        Ok(Plan {
            txid,
            wtxid,
            bytes,
            rate,
            replaced: replaced.map(|(w, _)| w),
            evicted,
        })
    }

    fn remove_wtxid(&mut self, wtxid: &Hash32) -> Option<SignedTx> {
        let e = self.by_wtxid.remove(wtxid)?;
        self.total_bytes = self.total_bytes.saturating_sub(e.cost());
        self.by_fee.remove(&e.fee_key(*wtxid));
        self.by_expiry.remove(&(e.tx.body.valid_until, *wtxid));
        let key = (e.tx.body.sender, e.tx.body.nonce);
        if self.by_sender.get(&key) == Some(wtxid) {
            self.by_sender.remove(&key);
        }
        if let Some(c) = self.sender_count.get_mut(&e.tx.body.sender) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.sender_count.remove(&e.tx.body.sender);
            }
        }
        if self.by_txid.get(&e.txid) == Some(wtxid) {
            self.by_txid.remove(&e.txid);
        }
        Some(e.tx)
    }

    /// Remove by txid (e.g. after inclusion in a block).
    pub fn remove(&mut self, txid: &Hash32) -> Option<SignedTx> {
        let w = self.by_txid.get(txid).copied()?;
        self.remove_wtxid(&w)
    }

    /// Remove by wtxid.
    pub fn remove_by_wtxid(&mut self, wtxid: &Hash32) -> Option<SignedTx> {
        self.remove_wtxid(wtxid)
    }

    /// Drop `sender`'s entries with a nonce below `next_nonce` (already mined or
    /// replaced on chain). O(k log n).
    pub fn remove_stale(&mut self, sender: &Address, next_nonce: u64) -> usize {
        let stale: Vec<Hash32> = self
            .by_sender
            .range((*sender, 0)..(*sender, next_nonce))
            .map(|(_, w)| *w)
            .collect();
        for w in &stale {
            self.remove_wtxid(w);
        }
        stale.len()
    }

    /// Drop every entry whose `valid_until` is below `height` (it can no longer be
    /// included). O(k log n).
    pub fn expire(&mut self, height: u64) -> usize {
        let old: Vec<Hash32> = self
            .by_expiry
            .range(..(height, Hash32::ZERO))
            .map(|(_, w)| *w)
            .collect();
        for w in &old {
            self.remove_wtxid(w);
        }
        old.len()
    }

    /// Up to `max` txs for a block template: highest fee rate first, but each sender's
    /// txs in nonce order (a sender's next tx competes with its own fee rate). O(n log n).
    pub fn select(&self, max: usize) -> Vec<SignedTx> {
        let mut heap: BinaryHeap<(u128, Reverse<u64>, Address, u64)> = BinaryHeap::new();
        for s in self.sender_count.keys() {
            let first = self.by_sender.range((*s, 0)..=(*s, u64::MAX)).next();
            if let Some(((_, n), e)) = first.and_then(|(k, w)| Some((k, self.by_wtxid.get(w)?))) {
                heap.push((e.rate, Reverse(e.seq), *s, *n));
            }
        }
        let mut out = Vec::new();
        while out.len() < max {
            let Some((_, _, s, n)) = heap.pop() else {
                break;
            };
            let Some(e) = self
                .by_sender
                .get(&(s, n))
                .and_then(|w| self.by_wtxid.get(w))
            else {
                continue;
            };
            out.push(e.tx.clone());
            let next = n
                .checked_add(1)
                .and_then(|m| Some((m, self.by_sender.get(&(s, m))?)))
                .and_then(|(m, w)| Some((m, self.by_wtxid.get(w)?)));
            if let Some((m, ne)) = next {
                heap.push((ne.rate, Reverse(ne.seq), s, m));
            }
        }
        out
    }

    /// Internal consistency check (tests and fuzzing): every index agrees.
    pub fn check_invariants(&self) -> bool {
        let bytes: usize = self.by_wtxid.values().map(Entry::cost).sum();
        let senders: usize = self.sender_count.values().sum();
        bytes == self.total_bytes
            && self.by_fee.len() == self.by_wtxid.len()
            && self.by_expiry.len() == self.by_wtxid.len()
            && self.by_sender.len() == self.by_wtxid.len()
            && self.by_txid.len() == self.by_wtxid.len()
            && senders == self.by_wtxid.len()
            && self.len() <= self.limits.max_txs
            && self.total_bytes <= self.limits.max_bytes
            && self
                .sender_count
                .values()
                .all(|c| *c <= self.limits.max_per_sender)
    }
}

struct Plan {
    txid: Hash32,
    wtxid: Hash32,
    bytes: usize,
    rate: u128,
    replaced: Option<Hash32>,
    evicted: Vec<Hash32>,
}

/// Bounded cache of **wtxids** that were provably invalid for reasons that do not depend
/// on the witness being forged by a third party (for example a stale nonce or an expired
/// tx). Never key it by txid, and never insert a wtxid because its signature failed: a
/// twin with a bad witness must not block the honest tx (R27-M2). FIFO eviction.
#[derive(Debug)]
pub struct RejectCache {
    cap: usize,
    set: BTreeSet<Hash32>,
    order: VecDeque<Hash32>,
}

impl RejectCache {
    /// Cache holding at most `cap` wtxids.
    pub fn new(cap: usize) -> Self {
        RejectCache {
            cap: cap.max(1),
            set: BTreeSet::new(),
            order: VecDeque::new(),
        }
    }

    /// Remember a rejected wtxid.
    pub fn insert(&mut self, wtxid: Hash32) {
        if !self.set.insert(wtxid) {
            return;
        }
        self.order.push_back(wtxid);
        while self.order.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
    }

    /// Was this wtxid rejected recently?
    pub fn contains(&self, wtxid: &Hash32) -> bool {
        self.set.contains(wtxid)
    }

    /// Forget everything (for example after a reorg, when stateful verdicts change).
    pub fn clear(&mut self) {
        self.set.clear();
        self.order.clear();
    }

    /// Entries held.
    pub fn len(&self) -> usize {
        self.set.len()
    }

    /// Whether empty.
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bbc_types::{Action, Amount, TxBody, Witness};

    fn txs(sender: u8, nonce: u64, tip: u128, sig_len: usize) -> SignedTx {
        SignedTx {
            body: TxBody {
                chain_id: 3,
                sender: Address([sender; 32]),
                nonce,
                valid_until: 10 + nonce,
                gas_limit: 1_000_000,
                max_fee_per_gas: tip + 1,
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
                signature: vec![0; sig_len],
            },
        }
    }

    fn tx(sender: u8, nonce: u64, tip: u128) -> SignedTx {
        txs(sender, nonce, tip, 64)
    }

    fn cap_for(n: usize, sig: usize) -> usize {
        n * (txs(1, 0, 1, sig).to_canonical_bytes().len() + ENTRY_OVERHEAD_BYTES)
    }

    #[test]
    fn gas_constants_match_runtime() {
        use bbc_runtime::gas;
        assert_eq!(MIN_TX_GAS, gas::TX_BASE + gas::SIG_VERIFY);
        assert_eq!(PER_BYTE_GAS, gas::PER_BYTE);
        let t = tx(1, 0, 5);
        let len = t.to_canonical_bytes().len();
        let intrinsic = bbc_runtime::intrinsic_gas(&t, len).unwrap();
        assert!(MIN_TX_GAS + PER_BYTE_GAS * len as u64 <= intrinsic);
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
        // tip 9 vs 5: > 10 % bump, evicts the cheapest.
        let ins = p.insert_detailed(tx(4, 0, 9)).unwrap();
        assert_eq!(ins.evicted, vec![tx(1, 0, 5).wtxid()]);
        assert_eq!(p.len(), 2);
        assert!(p.check_invariants());
    }

    #[test]
    fn eviction_requires_min_bump() {
        let mut p = Mempool::new(PoolLimits {
            max_txs: 1,
            max_bytes: usize::MAX,
            max_per_sender: 4,
        });
        p.insert(tx(1, 0, 100)).unwrap();
        assert_eq!(p.insert(tx(2, 0, 109)), Err(PoolError::PoolFull));
        assert!(p.insert(tx(2, 0, 110)).is_ok());
    }

    #[test]
    fn rejected_insert_changes_nothing() {
        let mut p = Mempool::new(PoolLimits {
            max_txs: 100,
            max_bytes: cap_for(3, 3309),
            max_per_sender: 4,
        });
        p.insert(txs(1, 0, 10, 3309)).unwrap();
        p.insert(txs(2, 0, 10, 3309)).unwrap();
        p.insert(txs(3, 0, 1_000, 3309)).unwrap();
        let before = p.total_bytes();
        assert_eq!(
            p.insert(txs(4, 0, 500, 3 * 3_300)),
            Err(PoolError::PoolFull)
        );
        assert_eq!(p.len(), 3);
        assert_eq!(p.total_bytes(), before);
        assert!(p.check_invariants());
    }

    #[test]
    fn witness_twin_is_duplicate_and_wtxid_indexed() {
        let mut p = Mempool::new(PoolLimits::default());
        let a = tx(1, 0, 10);
        let mut b = a.clone();
        b.witness.signature[0] = 1;
        p.insert(a.clone()).unwrap();
        assert_eq!(p.insert(b.clone()), Err(PoolError::Duplicate));
        assert!(p.contains_wtxid(&a.wtxid()));
        assert!(!p.contains_wtxid(&b.wtxid()));
        assert_eq!(p.wtxid_of(&a.body.txid()), Some(a.wtxid()));
    }

    #[test]
    fn rbf_by_sender_nonce_with_bump() {
        let mut p = Mempool::new(PoolLimits::default());
        p.insert(tx(1, 0, 100)).unwrap();
        assert_eq!(
            p.insert(tx(1, 0, 105)),
            Err(PoolError::ReplacementUnderpriced)
        );
        let r = p.insert_detailed(tx(1, 0, 120)).unwrap();
        assert_eq!(r.replaced, Some(tx(1, 0, 100).wtxid()));
        assert_eq!(p.len(), 1);
        assert_eq!(p.at_nonce(&Address([1; 32]), 0), Some(&tx(1, 0, 120)));
        assert!(p.check_invariants());
    }

    #[test]
    fn expiry_stale_and_select_order() {
        let mut p = Mempool::new(PoolLimits::default());
        for n in 0..5 {
            p.insert(tx(1, n, 1)).unwrap(); // valid_until 10..14
        }
        p.insert(tx(2, 0, 50)).unwrap();
        p.insert(tx(2, 1, 50)).unwrap();
        let sel = p.select(100);
        assert_eq!(sel.len(), 7);
        assert_eq!(sel[0], tx(2, 0, 50));
        assert_eq!(sel[1], tx(2, 1, 50));
        assert_eq!(sel[2], tx(1, 0, 1));
        assert_eq!(p.remove_stale(&Address([1; 32]), 2), 2);
        assert_eq!(p.expire(13), 3); // sender 1 nonce 2 (12) and sender 2 (10, 11)
        assert_eq!(p.sender_len(&Address([1; 32])), 2);
        assert!(p.check_invariants());
    }

    #[test]
    fn one_big_tx_cannot_evict_many_small_ones() {
        let mut p = Mempool::new(PoolLimits {
            max_txs: 10_000,
            max_bytes: cap_for(100, 3309),
            max_per_sender: 1,
        });
        let mut n = 0u8;
        while p.insert(txs(n, 0, 100, 3309)).is_ok() {
            n = n.wrapping_add(1);
        }
        let before = p.len();
        let _ = p.insert(txs(250, 0, 101, 200_000));
        assert_eq!(p.len(), before);
    }

    #[test]
    fn reject_cache_bounded_fifo() {
        let mut c = RejectCache::new(2);
        c.insert(Hash32([1; 32]));
        c.insert(Hash32([2; 32]));
        c.insert(Hash32([3; 32]));
        assert!(!c.contains(&Hash32([1; 32])));
        assert!(c.contains(&Hash32([3; 32])));
        assert_eq!(c.len(), 2);
    }

    /// Memory stays bounded under a flood (10^5 here in debug; the 10^6 acceptance run is
    /// `tests/adversarial/tests/mempool_dos.rs::million_tx_flood_*`, release mode).
    #[test]
    fn tx_flood_stays_bounded() {
        let limits = PoolLimits {
            max_txs: 20_000,
            max_bytes: 8 * 1024 * 1024,
            max_per_sender: 16,
        };
        let mut p = Mempool::new(limits);
        let mut accepted = 0u64;
        for i in 0..100_000u64 {
            let mut t = tx(0, i % 16, u128::from(i % 997) + 1);
            t.body.sender =
                Address(bbc_crypto::hash::tagged_hash("t", &[&(i / 16).to_le_bytes()]).0);
            if p.insert(t).is_ok() {
                accepted += 1;
            }
            assert!(p.len() <= limits.max_txs && p.total_bytes() <= limits.max_bytes);
        }
        assert!(accepted >= 20_000);
        assert!(p.check_invariants());
    }
}
