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
use bbc_crypto::tagged_hash;
use bbc_types::Hash32;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::Path;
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
/// A reconsider override expires after this many seconds if it never becomes active (RG-6).
pub const ALLOW_TTL_SECS: u64 = 8 * 60 * 60;
/// File name under `data_dir` for persisted operator records and the allow override.
pub const OPERATOR_FILE: &str = "reorg-operator";
/// Domain tag of the persist-file checksum.
const PERSIST_TAG: &str = "BBC/node/reorg-operator/v1";

/// Why the reorg guard is on or off (RPC `reason` / `reorg_guard_reason`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardReason {
    /// Policy is active.
    Enforced,
    /// Start-up recovery (headers are being rebuilt).
    Recovering,
    /// Best header work is still below `min_chain_work`.
    Ibd,
    /// The active tip's work is below `min_chain_work`.
    BelowMinWork,
    /// A checkpoint is configured but is not yet on the active chain.
    CheckpointPending,
    /// Neither `min_chain_work` nor a checkpoint is set: a fresh node must still be
    /// able to leave a cheap chain (RG-1).
    Unanchored,
}

impl GuardReason {
    /// Whether the policy is applied.
    pub fn enforced(self) -> bool {
        matches!(self, GuardReason::Enforced)
    }

    /// Stable string for RPC / logs.
    pub fn as_str(self) -> &'static str {
        match self {
            GuardReason::Enforced => "enforced",
            GuardReason::Recovering => "recovering",
            GuardReason::Ibd => "ibd",
            GuardReason::BelowMinWork => "below_min_chain_work",
            GuardReason::CheckpointPending => "checkpoint_pending",
            GuardReason::Unanchored => "unanchored",
        }
    }
}

/// Operator override from a reconsider: a branch containing `(height, id)` may be
/// adopted however deep the switch. Cleared once it is active, replaced, expired, or
/// covered by a later invalidation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Allow {
    /// Height of the reconsidered root.
    pub height: u64,
    /// Reconsidered root.
    pub id: Hash32,
    /// Unix time the override was set.
    pub set_unix: u64,
    /// Active tip height when it was set (informational).
    pub set_tip: u64,
}

impl Allow {
    /// Still in force at `now`.
    pub fn live(self, now: u64) -> bool {
        now.saturating_sub(self.set_unix) <= ALLOW_TTL_SECS
    }
}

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
    /// Operator override from a reconsider (see [`Allow`]).
    pub allow: Option<Allow>,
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

    /// Set the one-shot reconsider override.
    pub fn set_allow(&mut self, height: u64, id: Hash32, now: u64, tip: u64) {
        self.allow = Some(Allow {
            height,
            id,
            set_unix: now,
            set_tip: tip,
        });
    }

    /// Drop the override.
    pub fn clear_allow(&mut self) {
        self.allow = None;
    }

    /// Drop the override if its TTL has passed. Returns true if it was dropped.
    pub fn expire_allow(&mut self, now: u64) -> bool {
        if self.allow.is_some_and(|a| !a.live(now)) {
            self.allow = None;
            true
        } else {
            false
        }
    }

    /// The live override at `now`, if any.
    pub fn live_allow(&self, now: u64) -> Option<Allow> {
        self.allow.filter(|a| a.live(now))
    }

    /// Encode operator records and the allow override for the persist file.
    pub fn persist_bytes(&self) -> Result<Vec<u8>, &'static str> {
        let records: Vec<PersistRecord> = self
            .records
            .iter()
            .filter(|r| r.kind == RecordKind::Operator)
            .map(|r| PersistRecord {
                root: r.root.to_hex(),
                root_height: r.root_height,
                ids: r.ids.iter().map(Hash32::to_hex).collect(),
                kind: "operator".into(),
            })
            .collect();
        let allow = self.allow.map(|a| PersistAllow {
            height: a.height,
            id: a.id.to_hex(),
            set_unix: a.set_unix,
            set_tip: a.set_tip,
        });
        let body = PersistBody {
            v: 1,
            records,
            allow,
        };
        let json = serde_json::to_vec(&body).map_err(|_| "encode")?;
        let mac = tagged_hash(PERSIST_TAG, &[&json]);
        let mut out = mac.to_hex().into_bytes();
        out.push(b'\n');
        out.extend_from_slice(&json);
        Ok(out)
    }

    /// Whether there is anything to keep across a restart.
    pub fn has_persistable(&self) -> bool {
        self.allow.is_some() || self.records.iter().any(|r| r.kind == RecordKind::Operator)
    }

    /// Load operator records and the allow override from a persist file (replaces any
    /// existing operator records).
    pub fn load_persist(&mut self, bytes: &[u8]) -> Result<(), &'static str> {
        let nl = bytes.iter().position(|b| *b == b'\n').ok_or("truncated")?;
        let (mac_line, json) = bytes.split_at(nl);
        let json = json.get(1..).ok_or("truncated")?;
        let mac_hex = std::str::from_utf8(mac_line).map_err(|_| "checksum")?;
        let mac_bytes = hex::decode(mac_hex).map_err(|_| "checksum")?;
        if mac_bytes.len() != 32 {
            return Err("checksum");
        }
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&mac_bytes);
        let expect = tagged_hash(PERSIST_TAG, &[json]);
        if mac != expect.0 {
            return Err("checksum");
        }
        let body: PersistBody = serde_json::from_slice(json).map_err(|_| "json")?;
        if body.v != 1 {
            return Err("version");
        }
        if body.records.len() > MAX_OPERATOR {
            return Err("too many records");
        }
        let mut recs = Vec::new();
        let mut ids = 0usize;
        for r in body.records {
            if r.kind != "operator" {
                return Err("kind");
            }
            let root = parse_hex32(&r.root).ok_or("hash")?;
            let mut rec_ids = Vec::with_capacity(r.ids.len());
            for h in r.ids {
                rec_ids.push(parse_hex32(&h).ok_or("hash")?);
            }
            if !rec_ids.contains(&root) {
                rec_ids.insert(0, root);
            }
            ids = ids.saturating_add(rec_ids.len());
            if ids > MAX_REFUSED_IDS {
                return Err("too many ids");
            }
            recs.push(Record {
                root,
                root_height: r.root_height,
                ids: rec_ids,
                kind: RecordKind::Operator,
            });
        }
        let allow = match body.allow {
            None => None,
            Some(a) => Some(Allow {
                height: a.height,
                id: parse_hex32(&a.id).ok_or("hash")?,
                set_unix: a.set_unix,
                set_tip: a.set_tip,
            }),
        };
        // Install only after the whole file validated.
        let parked: Vec<Record> = self
            .records
            .iter()
            .filter(|r| r.kind == RecordKind::Parked)
            .cloned()
            .collect();
        self.records.clear();
        self.refused.clear();
        self.allow = allow;
        for r in recs {
            let _ = self.add(r);
        }
        for r in parked {
            let _ = self.add(r);
        }
        Ok(())
    }
}

fn parse_hex32(s: &str) -> Option<Hash32> {
    let t = s.strip_prefix("0x").unwrap_or(s);
    let b = hex::decode(t).ok()?;
    let a: [u8; 32] = b.try_into().ok()?;
    Some(Hash32(a))
}

#[derive(Serialize, Deserialize)]
struct PersistBody {
    v: u32,
    records: Vec<PersistRecord>,
    allow: Option<PersistAllow>,
}

#[derive(Serialize, Deserialize)]
struct PersistRecord {
    root: String,
    root_height: u64,
    ids: Vec<String>,
    kind: String,
}

#[derive(Serialize, Deserialize)]
struct PersistAllow {
    height: u64,
    id: String,
    set_unix: u64,
    set_tip: u64,
}

/// Atomically write `bytes` to `path` (same pattern as the block store).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    match std::fs::write(&tmp, bytes) {
        Ok(()) => {}
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.kind().to_string());
        }
    }
    if let Ok(f) = std::fs::File::open(&tmp) {
        let _ = f.sync_all();
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.kind().to_string()
    })?;
    if let Some(parent) = path.parent()
        && let Ok(d) = std::fs::File::open(parent)
    {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Snapshot of the guard for RPC / MCP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReorgStatus {
    /// Guard depth.
    pub max_reorg_depth: u64,
    /// `max_reorg_depth + CONFIRMATION_MARGIN`.
    pub recommended_confirmations: u64,
    /// Whether the guard is enforced right now.
    pub enforced: bool,
    /// Why it is on or off ([`GuardReason::as_str`]).
    pub reason: &'static str,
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

    #[test]
    fn persist_roundtrip_keeps_operator_records_and_allow() {
        let mut g = ReorgGuard::default();
        g.add(rec(1, 3, RecordKind::Operator));
        g.add(rec(2, 2, RecordKind::Parked));
        g.set_allow(9, Hash32([9; 32]), 100, 8);
        let bytes = g.persist_bytes().unwrap();
        let mut h = ReorgGuard::default();
        h.load_persist(&bytes).unwrap();
        assert!(h.is_refused(&Hash32([1; 32])));
        assert!(
            !h.is_refused(&Hash32([2; 32])),
            "parked records are not persisted"
        );
        let a = h.live_allow(100).unwrap();
        assert_eq!(a.height, 9);
        assert_eq!(a.id, Hash32([9; 32]));
        assert!(h.expire_allow(100 + ALLOW_TTL_SECS + 1));
        assert!(h.live_allow(100 + ALLOW_TTL_SECS + 1).is_none());
        let mut bad = bytes.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(ReorgGuard::default().load_persist(&bad).is_err());
    }
}
