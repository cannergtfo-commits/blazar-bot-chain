//! Reorg guard state (node policy, not consensus; DECISIONS W3-15, docs/RUNBOOK-51.md).
//!
//! [`crate::chain::ChainManager`] refuses ("parks") a branch whose adoption would
//! disconnect more than `limits.max_reorg_depth` active blocks, and lets the operator
//! invalidate / reconsider blocks for split recovery. This module holds the bounded
//! bookkeeping: which header ids are refused, the operator's records, the alert ring and
//! the counters served by `bbc_getReorgAlerts`.
//!
//! Bounds (every set here is capped; an attacker must out-work the active chain by more
//! than `max_reorg_depth` blocks for each parked branch, so parking is not cheap to
//! trigger):
//! * [`MAX_PARKED`] parked-branch records (oldest evicted), [`MAX_OPERATOR`] operator
//!   records (never evicted: the operator reconsiders), [`MAX_REFUSED_IDS`] refused ids;
//! * [`MAX_ALERTS`] alerts kept, newest last;
//! * the ERROR line is rate limited ([`ALERT_LOG`]).

use crate::logging::Budget;
use bbc_types::Hash32;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};

/// Parked (policy-refused) branch records kept; the oldest is forgotten first.
pub const MAX_PARKED: usize = 64;
/// Operator-invalidated records kept (an invalidation past this is refused).
pub const MAX_OPERATOR: usize = 256;
/// Refused header ids remembered across all records.
pub const MAX_REFUSED_IDS: usize = 200_000;
/// Alerts kept for `bbc_getReorgAlerts`.
pub const MAX_ALERTS: usize = 64;
/// The refused-reorg ERROR line: 3 at once, then one a minute (with a suppressed count).
pub static ALERT_LOG: Budget = Budget::new(1.0 / 60.0, 3.0);

/// What an alert reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlertKind {
    /// A branch with more work was refused: adopting it would disconnect more than
    /// `max_reorg_depth` active blocks (possible 51% attack, or a network split).
    DeepReorgRefused,
    /// The operator invalidated a block (`admin_invalidateBlock`).
    OperatorInvalidate,
    /// The operator reconsidered a parked or invalidated block (`admin_reconsiderBlock`).
    OperatorReconsider,
}

impl AlertKind {
    /// Stable string for RPC / logs.
    pub fn as_str(self) -> &'static str {
        match self {
            AlertKind::DeepReorgRefused => "deep_reorg_refused",
            AlertKind::OperatorInvalidate => "operator_invalidate",
            AlertKind::OperatorReconsider => "operator_reconsider",
        }
    }
}

/// One alert.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReorgAlert {
    /// Monotonic sequence number (first alert = 1).
    pub seq: u64,
    /// Unix seconds (node clock).
    pub unix_time: u64,
    /// Kind.
    pub kind: AlertKind,
    /// Height of the last block shared by the active chain and the branch.
    pub fork_height: u64,
    /// Active blocks the switch would have disconnected (refused), or did disconnect
    /// (operator invalidate).
    pub depth: u64,
    /// Guard depth at the time.
    pub max_reorg_depth: u64,
    /// Active tip height and id when the alert was raised (after an operator action).
    pub active_height: u64,
    /// Active tip id.
    pub active_tip: Hash32,
    /// First block of the refused / invalidated / reconsidered branch.
    pub branch_root: Hash32,
    /// Tip of the refused branch (= `branch_root` for operator records).
    pub branch_tip: Hash32,
    /// Height of `branch_tip`.
    pub branch_height: u64,
    /// Headers taken out of (or put back into) the header tree.
    pub headers: u64,
}

/// Why ids are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordKind {
    /// Parked by the guard (bodies deleted; peers re-send after a reconsider).
    Parked,
    /// Invalidated by the operator (bodies kept, so a reconsider restores them locally).
    Operator,
}

/// A refused subtree.
#[derive(Clone, Debug)]
pub struct Record {
    /// Root (first block after the fork, or the invalidated block).
    pub root: Hash32,
    /// Height of `root`.
    pub root_height: u64,
    /// Every id removed with it (root first, then by height).
    pub ids: Vec<Hash32>,
    /// Kind.
    pub kind: RecordKind,
}

/// Guard bookkeeping (owned by the chain manager, under the chain lock).
#[derive(Debug, Default)]
pub struct ReorgGuard {
    records: VecDeque<Record>,
    refused: HashMap<Hash32, Hash32>,
    /// Operator override from a reconsider: a branch containing `(height, id)` may be
    /// adopted however deep the switch (cleared once it is active or replaced).
    pub allow: Option<(u64, Hash32)>,
    alerts: VecDeque<ReorgAlert>,
    seq: u64,
    /// Deep reorgs refused (parked branches) since start.
    pub refused_total: u64,
    /// Unix time of the last refused reorg.
    pub last_refused_unix: Option<u64>,
    /// Headers refused before PoW because their fork point is deeper than the header
    /// bound (unverified: counted, never alerted).
    pub deep_headers_refused: AtomicU64,
}

impl ReorgGuard {
    /// Whether `id` belongs to a refused (parked or operator-invalidated) subtree.
    pub fn is_refused(&self, id: &Hash32) -> bool {
        self.refused.contains_key(id)
    }

    /// Count one header refused before PoW as too deep.
    pub fn note_deep_header(&self) {
        self.deep_headers_refused.fetch_add(1, Ordering::Relaxed);
    }

    /// Headers refused before PoW as too deep.
    pub fn deep_headers(&self) -> u64 {
        self.deep_headers_refused.load(Ordering::Relaxed)
    }

    /// Records of one kind.
    pub fn count(&self, kind: RecordKind) -> usize {
        self.records.iter().filter(|r| r.kind == kind).count()
    }

    /// Room for another operator record?
    pub fn operator_full(&self) -> bool {
        self.count(RecordKind::Operator) >= MAX_OPERATOR
    }

    /// Add a record. Returns parked records evicted to stay within the bounds (their
    /// stored bodies may be deleted by the caller).
    pub fn add(&mut self, rec: Record) -> Vec<Record> {
        for id in &rec.ids {
            self.refused.insert(*id, rec.root);
        }
        self.refused.insert(rec.root, rec.root);
        self.records.push_back(rec);
        let mut evicted = Vec::new();
        while self.count(RecordKind::Parked) > MAX_PARKED || self.refused.len() > MAX_REFUSED_IDS {
            let Some(pos) = self
                .records
                .iter()
                .position(|r| r.kind == RecordKind::Parked)
            else {
                break;
            };
            if let Some(r) = self.records.remove(pos) {
                self.forget_ids(&r);
                evicted.push(r);
            }
        }
        evicted
    }

    fn forget_ids(&mut self, r: &Record) {
        for id in &r.ids {
            if self.refused.get(id) == Some(&r.root) {
                self.refused.remove(id);
            }
        }
        if self.refused.get(&r.root) == Some(&r.root) {
            self.refused.remove(&r.root);
        }
    }

    /// Remove and return the record containing `id` (as root or member).
    pub fn take(&mut self, id: &Hash32) -> Option<Record> {
        let root = *self.refused.get(id)?;
        let pos = self.records.iter().position(|r| r.root == root)?;
        let r = self.records.remove(pos)?;
        self.forget_ids(&r);
        Some(r)
    }

    /// Append an alert (bounded ring). Returns its sequence number.
    pub fn push_alert(&mut self, mut a: ReorgAlert) -> u64 {
        self.seq = self.seq.saturating_add(1);
        a.seq = self.seq;
        if a.kind == AlertKind::DeepReorgRefused {
            self.refused_total = self.refused_total.saturating_add(1);
            self.last_refused_unix = Some(a.unix_time);
        }
        if self.alerts.len() >= MAX_ALERTS {
            self.alerts.pop_front();
        }
        self.alerts.push_back(a);
        self.seq
    }

    /// Alerts, newest first.
    pub fn alerts(&self) -> Vec<ReorgAlert> {
        self.alerts.iter().rev().cloned().collect()
    }
}

/// Snapshot of the guard for RPC / MCP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReorgStatus {
    /// Guard depth.
    pub max_reorg_depth: u64,
    /// `max_reorg_depth + CONFIRMATION_MARGIN`.
    pub recommended_confirmations: u64,
    /// Whether the guard is enforced right now (off in IBD, below `min_chain_work` or the
    /// configured checkpoint).
    pub enforced: bool,
    /// Deep reorgs refused since start.
    pub refused_total: u64,
    /// Unverified deep-fork headers refused before PoW since start.
    pub deep_headers_refused: u64,
    /// Unix time of the last refused reorg.
    pub last_refused_unix: Option<u64>,
    /// Parked branches currently remembered.
    pub parked_branches: usize,
    /// Operator invalidations in force.
    pub operator_invalidated: usize,
    /// Alerts, newest first (at most [`MAX_ALERTS`]).
    pub alerts: Vec<ReorgAlert>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(tag: u8, n: u8, kind: RecordKind) -> Record {
        let root = Hash32([tag; 32]);
        let mut ids = vec![root];
        for i in 1..n {
            let mut b = [tag; 32];
            b[0] = i;
            ids.push(Hash32(b));
        }
        Record {
            root,
            root_height: 5,
            ids,
            kind,
        }
    }

    #[test]
    fn records_are_bounded_and_operator_records_survive() {
        let mut g = ReorgGuard::default();
        g.add(rec(1, 3, RecordKind::Operator));
        for t in 2..(2 + MAX_PARKED as u8 + 5) {
            g.add(rec(t, 3, RecordKind::Parked));
        }
        assert_eq!(g.count(RecordKind::Parked), MAX_PARKED);
        assert_eq!(g.count(RecordKind::Operator), 1);
        assert!(g.is_refused(&Hash32([1; 32])));
        // The 5 oldest parked records were forgotten.
        assert!(!g.is_refused(&Hash32([2; 32])));
        assert!(g.is_refused(&Hash32([2 + 5 + 1; 32])));
        let r = g.take(&rec(1, 3, RecordKind::Operator).ids[2]).unwrap();
        assert_eq!(r.root, Hash32([1; 32]));
        assert!(!g.is_refused(&Hash32([1; 32])));
        assert!(g.take(&Hash32([1; 32])).is_none());
    }

    #[test]
    fn alerts_ring_counts_refusals() {
        let mut g = ReorgGuard::default();
        let a = ReorgAlert {
            seq: 0,
            unix_time: 7,
            kind: AlertKind::DeepReorgRefused,
            fork_height: 1,
            depth: 2,
            max_reorg_depth: 1,
            active_height: 3,
            active_tip: Hash32::ZERO,
            branch_root: Hash32::ZERO,
            branch_tip: Hash32::ZERO,
            branch_height: 4,
            headers: 3,
        };
        for _ in 0..(MAX_ALERTS + 10) {
            g.push_alert(a.clone());
        }
        let mut op = a.clone();
        op.kind = AlertKind::OperatorInvalidate;
        g.push_alert(op);
        assert_eq!(g.alerts().len(), MAX_ALERTS);
        assert_eq!(g.alerts()[0].kind, AlertKind::OperatorInvalidate);
        assert_eq!(g.alerts()[0].seq, (MAX_ALERTS + 11) as u64);
        assert_eq!(g.refused_total, (MAX_ALERTS + 10) as u64);
        assert_eq!(g.last_refused_unix, Some(7));
    }
}
