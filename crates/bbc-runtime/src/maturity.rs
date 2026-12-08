//! Coinbase maturity (SPEC §4.6, `ChainParams::coinbase_maturity`).
//!
//! BBC is an account chain, so "which coins came from a coinbase" cannot be read off the
//! balance. Every coinbase output is therefore recorded in a per-address ledger kept in
//! the miner-pool account's protocol storage (so it is part of the state root, survives
//! snapshots and is rolled back with the block on a reorg):
//!
//! * `maturity/<address>` -> sorted entries `(unlock_height u64 LE, amount u128 LE)`;
//! * `maturity-due/<height u64 BE>` -> the 32-byte addresses with an entry unlocking at
//!   that height (pruning index, so a block only touches what matures in it).
//!
//! An output paid by the block at height `h` unlocks at `h + coinbase_maturity`: it is
//! spendable by transactions in block `h + coinbase_maturity` and later (Bitcoin rule).
//! At any height `H` the address's *locked* amount is the sum of its entries with
//! `unlock_height > H`, and no debit may take its balance below that amount.

use bbc_state::{StateView, StateWrite};
use bbc_types::Address;

use bbc_consensus::miner_pool::miner_pool_address;

use crate::block::load_parent;

/// Ledger key prefix (followed by the 32-byte address).
pub const LEDGER_PREFIX: &[u8] = b"maturity/";
/// Due-index key prefix (followed by the unlock height, u64 big-endian).
pub const DUE_PREFIX: &[u8] = b"maturity-due/";

const ENTRY_LEN: usize = 8 + 16;

fn ledger_key(a: &Address) -> Vec<u8> {
    let mut k = LEDGER_PREFIX.to_vec();
    k.extend_from_slice(&a.0);
    k
}

fn due_key(height: u64) -> Vec<u8> {
    let mut k = DUE_PREFIX.to_vec();
    k.extend_from_slice(&height.to_be_bytes());
    k
}

/// Decoded ledger of `a` (`None` = malformed record, treated as fully locked).
fn entries<S: StateView>(s: &S, a: &Address) -> Option<Vec<(u64, u128)>> {
    let Some(b) = s.storage(&miner_pool_address(), &ledger_key(a)) else {
        return Some(Vec::new());
    };
    if b.len() % ENTRY_LEN != 0 {
        return None;
    }
    let (chunks, _) = b.as_chunks::<ENTRY_LEN>();
    let mut out = Vec::with_capacity(chunks.len());
    for c in chunks {
        let (h, v) = c.split_first_chunk::<8>()?;
        out.push((
            u64::from_le_bytes(*h),
            u128::from_le_bytes(v.try_into().ok()?),
        ));
    }
    Some(out)
}

fn save_entries<S: StateWrite>(s: &mut S, a: &Address, e: &[(u64, u128)]) {
    let v = if e.is_empty() {
        None
    } else {
        let mut b = Vec::with_capacity(e.len().saturating_mul(ENTRY_LEN));
        for (h, amt) in e {
            b.extend_from_slice(&h.to_le_bytes());
            b.extend_from_slice(&amt.to_le_bytes());
        }
        Some(b)
    };
    s.set_storage(miner_pool_address(), ledger_key(a), v);
}

/// Coinbase amount of `a` still locked at `height` (fail closed: a malformed record
/// locks everything).
pub fn locked_at<S: StateView>(s: &S, a: &Address, height: u64) -> u128 {
    match entries(s, a) {
        Some(e) => e
            .iter()
            .filter(|(h, _)| *h > height)
            .fold(0u128, |acc, (_, v)| acc.saturating_add(*v)),
        None => u128::MAX,
    }
}

/// Earliest height at which `balance - locked >= needed` (`u64::MAX` if never, e.g. the
/// balance itself is too small or the record is malformed).
pub fn spendable_from<S: StateView>(s: &S, a: &Address, balance: u128, needed: u128) -> u64 {
    let Some(e) = entries(s, a) else {
        return u64::MAX;
    };
    if balance < needed {
        return u64::MAX;
    }
    let mut locked: u128 = e.iter().fold(0u128, |acc, (_, v)| acc.saturating_add(*v));
    if balance.saturating_sub(locked) >= needed {
        return 0;
    }
    // Entries are sorted by unlock height: release them in order.
    for (h, v) in &e {
        locked = locked.saturating_sub(*v);
        if balance.saturating_sub(locked) >= needed {
            return *h;
        }
    }
    u64::MAX
}

/// Height of the block being executed on top of `s` (parent + 1). Without a parent
/// record (bare test states) nothing can have been recorded, so any value works.
pub fn current_height<S: StateView>(s: &S) -> u64 {
    load_parent(s).map_or(0, |p| p.height.saturating_add(1))
}

/// Does `a` hold less than its locked coinbase amount at the current height?
pub fn violated<S: StateView>(s: &S, a: &Address) -> bool {
    s.account(a).balance.0 < locked_at(s, a, current_height(s))
}

/// Record every coinbase output of one block (all unlocking at `unlock`). Same state as
/// recording the outputs one by one in order (zero amounts skipped, a new address is
/// appended to the due index in first-seen order), but each ledger and the due index are
/// read and written once, with set lookups instead of list scans (HoS F5: linear in the
/// number of outputs instead of quadratic).
pub(crate) fn record_block<S: StateWrite>(s: &mut S, outputs: &[(Address, u128)], unlock: u64) {
    use std::collections::{BTreeMap, BTreeSet};
    // Per-address totals, and addresses in first-seen order (non-zero outputs only).
    let mut totals: BTreeMap<Address, u128> = BTreeMap::new();
    let mut order: Vec<Address> = Vec::new();
    for (a, v) in outputs {
        if *v == 0 {
            continue;
        }
        match totals.get_mut(a) {
            Some(t) => *t = t.saturating_add(*v),
            None => {
                totals.insert(*a, *v);
                order.push(*a);
            }
        }
    }
    if order.is_empty() {
        return;
    }
    let k = due_key(unlock);
    let mut due = s.storage(&miner_pool_address(), &k).unwrap_or_default();
    let mut in_due: BTreeSet<[u8; 32]> = due.as_chunks::<32>().0.iter().copied().collect();
    let due_len = due.len();
    for a in &order {
        let amount = totals.get(a).copied().unwrap_or(0);
        let mut e = entries(s, a).unwrap_or_default();
        match e.binary_search_by_key(&unlock, |(h, _)| *h) {
            Ok(i) => {
                if let Some(x) = e.get_mut(i) {
                    x.1 = x.1.saturating_add(amount);
                }
            }
            Err(i) => {
                e.insert(i, (unlock, amount));
                if in_due.insert(a.0) {
                    due.extend_from_slice(&a.0);
                }
            }
        }
        save_entries(s, a, &e);
    }
    if due.len() != due_len {
        s.set_storage(miner_pool_address(), k, Some(due));
    }
}

/// Prune the entries unlocking at `height` (run at the start of block `height`).
pub(crate) fn mature<S: StateWrite>(s: &mut S, height: u64) {
    let k = due_key(height);
    let Some(due) = s.storage(&miner_pool_address(), &k) else {
        return;
    };
    for c in due.as_chunks::<32>().0 {
        let a = Address(*c);
        if let Some(mut e) = entries(s, &a) {
            e.retain(|(h, _)| *h > height);
            save_entries(s, &a, &e);
        }
    }
    s.set_storage(miner_pool_address(), k, None);
}

#[cfg(test)]
mod tests {
    use super::*;
    use bbc_state::MemoryState;

    /// The pre-F5 per-output algorithm, kept as the reference.
    fn record_one(s: &mut MemoryState, a: &Address, unlock: u64, amount: u128) {
        if amount == 0 {
            return;
        }
        let mut e = entries(s, a).unwrap_or_default();
        match e.binary_search_by_key(&unlock, |(h, _)| *h) {
            Ok(i) => e[i].1 = e[i].1.saturating_add(amount),
            Err(i) => {
                e.insert(i, (unlock, amount));
                let k = due_key(unlock);
                let mut due = s.storage(&miner_pool_address(), &k).unwrap_or_default();
                if !due.as_chunks::<32>().0.contains(&a.0) {
                    due.extend_from_slice(&a.0);
                    s.set_storage(miner_pool_address(), k, Some(due));
                }
            }
        }
        save_entries(s, a, &e);
    }

    #[test]
    fn record_block_matches_per_output_recording() {
        // Repeated addresses, zero amounts, a pre-existing ledger and due entry.
        let addr = |b: u8| Address([b; 32]);
        let outs = vec![
            (addr(3), 0),
            (addr(1), 5),
            (addr(2), 7),
            (addr(1), 11),
            (addr(3), 2),
            (addr(4), 0),
            (addr(2), 1),
        ];
        let mut base = MemoryState::default();
        record_one(&mut base, &addr(2), 130, 9);
        record_one(&mut base, &addr(5), 130, 4);
        record_one(&mut base, &addr(1), 90, 1);
        let mut a = base.clone();
        let mut b = base;
        for (x, v) in &outs {
            record_one(&mut a, x, 130, *v);
        }
        record_block(&mut b, &outs, 130);
        assert_eq!(a.state_root(), b.state_root());
        assert_eq!(locked_at(&b, &addr(1), 0), 17);
        assert_eq!(locked_at(&b, &addr(4), 0), 0);
        // Empty and all-zero blocks write nothing.
        let mut c = b.clone();
        record_block(&mut c, &[], 131);
        record_block(&mut c, &[(addr(9), 0)], 131);
        assert_eq!(c.state_root(), b.state_root());
    }

    #[test]
    fn record_block_is_linear_for_max_outputs() {
        // 1,024 distinct outputs (MAX_COINBASE_OUTPUTS): one due-index write.
        let outs: Vec<(Address, u128)> = (0u16..1_024)
            .map(|i| {
                let mut b = [0u8; 32];
                b[..2].copy_from_slice(&i.to_be_bytes());
                (Address(b), 1)
            })
            .collect();
        let mut s = MemoryState::default();
        record_block(&mut s, &outs, 10);
        let due = s.storage(&miner_pool_address(), &due_key(10)).unwrap();
        assert_eq!(due.len(), 1_024 * 32);
    }
}
