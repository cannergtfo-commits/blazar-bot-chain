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

/// Record a coinbase output of `amount` to `a` unlocking at `unlock`.
pub(crate) fn record<S: StateWrite>(s: &mut S, a: &Address, unlock: u64, amount: u128) {
    if amount == 0 {
        return;
    }
    let mut e = entries(s, a).unwrap_or_default();
    match e.binary_search_by_key(&unlock, |(h, _)| *h) {
        Ok(i) => {
            if let Some(x) = e.get_mut(i) {
                x.1 = x.1.saturating_add(amount);
            }
        }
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
