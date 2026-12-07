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
use std::io::{Read, Write};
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
/// Max bytes read from [`OPERATOR_FILE`] (RG2-1). Enough for [`MAX_OPERATOR`] records
/// and [`MAX_REFUSED_IDS`] hex ids, with slack.
pub const PERSIST_MAX_BYTES: usize = 32 * 1024 * 1024;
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

/// Open `path` as a regular file without following symlinks (Unix: `O_NOFOLLOW`;
/// Windows: open the reparse point and refuse it). Used for the operator persist
/// file (RG2-1).
///
/// Unix also sets `O_NONBLOCK`, so a FIFO swapped in between the caller's `lstat` and
/// this `open` (or into the write temp after `remove_file`) cannot block start-up
/// (RG3-1): a read-only open of a FIFO returns at once, a write-only open returns
/// `ENXIO` when no reader is attached, and the `fstat` below refuses anything that is
/// not a regular file. `O_NONBLOCK` has no effect on reads or writes of a regular file,
/// so it is left set (clearing it would need an `unsafe` `fcntl`).
fn open_regular_nofollow(path: &Path, write: bool) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    if write {
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
    } else {
        opts.read(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // libc O_NOFOLLOW | O_NONBLOCK: Linux/Android 0x20000 | 0x800,
        // macOS/*BSD 0x100 | 0x4 (RG3-1: a FIFO swap must not block `open`).
        #[cfg(any(target_os = "linux", target_os = "android"))]
        opts.custom_flags(0x0002_0000 | 0x0800);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        opts.custom_flags(0x0100 | 0x0004);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT: open the reparse point itself, do not follow it.
        opts.custom_flags(0x0020_0000);
    }
    let f = opts.open(path)?;
    let meta = f.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "reparse point",
            ));
        }
    }
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(f)
}

fn not_a_usable_persist(meta: &std::fs::Metadata) -> Option<&'static str> {
    if meta.file_type().is_symlink() {
        return Some("symlink");
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Some("reparse point");
        }
    }
    if !meta.is_file() {
        return Some("not a regular file");
    }
    None
}

/// Read [`OPERATOR_FILE`], if present: regular file, no symlink follow, at most
/// [`PERSIST_MAX_BYTES`]. `Ok(None)` if the path does not exist.
///
/// `lstat` first so a pre-existing FIFO or symlink is refused without `open`; the
/// `open` itself is `O_NOFOLLOW | O_NONBLOCK` and the opened fd is `fstat`ed, so a FIFO
/// swapped in after the `lstat` is refused too, without blocking (RG3-1).
pub fn read_persist_file(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    if let Some(why) = not_a_usable_persist(&meta) {
        return Err(why.into());
    }
    let cap = u64::try_from(PERSIST_MAX_BYTES).unwrap_or(u64::MAX);
    if meta.len() > cap {
        return Err("too large".into());
    }
    let f = open_regular_nofollow(path, false).map_err(|e| e.to_string())?;
    let opened = f.metadata().map_err(|e| e.to_string())?;
    if let Some(why) = not_a_usable_persist(&opened) {
        return Err(why.into());
    }
    if opened.len() > cap {
        return Err("too large".into());
    }
    let mut buf = Vec::new();
    f.take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > cap {
        return Err("too large".into());
    }
    Ok(Some(buf))
}

fn set_owner_read_write(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    let _ = path;
}

/// Atomically write `bytes` to `path` (same pattern as the block store), mode 0600.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    match (|| -> Result<(), String> {
        let mut f = open_regular_nofollow(&tmp, true).map_err(|e| e.to_string())?;
        f.write_all(bytes).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        set_owner_read_write(&tmp);
        Ok(())
    })() {
        Ok(()) => {}
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.kind().to_string()
    })?;
    set_owner_read_write(path);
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

    fn persist_tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "bbc-persist-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn persist_write_is_0600_and_round_trips() {
        let d = persist_tmp("ok");
        let path = d.join(OPERATOR_FILE);
        write_atomic(&path, b"hello").unwrap();
        let got = read_persist_file(&path).unwrap().unwrap();
        assert_eq!(got, b"hello");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{mode:o}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn persist_read_refuses_a_huge_file() {
        let d = persist_tmp("huge");
        let path = d.join(OPERATOR_FILE);
        let mut f = std::fs::File::create(&path).unwrap();
        use std::io::Seek;
        f.seek(std::io::SeekFrom::Start(PERSIST_MAX_BYTES as u64))
            .unwrap();
        f.write_all(&[1]).unwrap();
        drop(f);
        let e = read_persist_file(&path).unwrap_err();
        assert!(e.contains("too large"), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn persist_read_refuses_a_symlink() {
        let d = persist_tmp("sym");
        let path = d.join(OPERATOR_FILE);
        let target = d.join("target");
        std::fs::write(&target, b"secret").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(
            read_persist_file(&path).is_err(),
            "symlink must not be followed"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn persist_read_refuses_a_fifo() {
        let d = persist_tmp("fifo");
        let path = d.join(OPERATOR_FILE);
        let status = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .expect("mkfifo");
        assert!(status.success(), "{status}");
        assert!(
            read_persist_file(&path).is_err(),
            "FIFO must not be read (would hang)"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// RG3-1: the `open` itself (past the `lstat` pre-check) must not block on a FIFO,
    /// for the read path and for the write temp. Runs the opens on a thread and fails
    /// if they do not return within 5 s.
    #[cfg(unix)]
    #[test]
    fn persist_open_refuses_a_fifo_swapped_in_without_hanging() {
        let d = persist_tmp("fifo-open");
        let path = d.join(OPERATOR_FILE);
        let tmp = path.with_extension("tmp");
        for p in [&path, &tmp] {
            let status = std::process::Command::new("mkfifo")
                .arg(p)
                .status()
                .expect("mkfifo");
            assert!(status.success(), "{status}");
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let (rp, wp) = (path.clone(), tmp.clone());
        std::thread::spawn(move || {
            let read = open_regular_nofollow(&rp, false)
                .map(|_| ())
                .map_err(|e| e.to_string());
            let write = open_regular_nofollow(&wp, true)
                .map(|_| ())
                .map_err(|e| e.to_string());
            let full = read_persist_file(&rp).map(|_| ());
            let _ = tx.send((read, write, full));
        });
        let (read, write, full) = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("opening a FIFO at the reorg-operator path blocked");
        assert!(read.is_err(), "read open of a FIFO must be refused");
        assert!(write.is_err(), "write open of a FIFO temp must be refused");
        assert!(full.is_err(), "read_persist_file must refuse a FIFO");

        // RG4-b: hold a reader on the FIFO so a write-only O_NONBLOCK open does
        // not fail with ENXIO. The refusal must then be the fstat regular-file
        // check ("not a regular file").
        let reader_path = tmp.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            use std::os::unix::fs::OpenOptionsExt;
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true);
            #[cfg(any(target_os = "linux", target_os = "android"))]
            opts.custom_flags(0x0800);
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            opts.custom_flags(0x0004);
            let opened = opts.open(&reader_path);
            let _ = ready_tx.send(opened.is_ok());
            let _ = done_rx.recv_timeout(std::time::Duration::from_secs(5));
            drop(opened);
        });
        let reader_ok = ready_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("FIFO reader did not open");
        assert!(reader_ok, "could not attach a reader to the FIFO");
        let with_reader = open_regular_nofollow(&tmp, true)
            .map(|_| ())
            .map_err(|e| e.to_string());
        let _ = done_tx.send(());
        let _ = reader.join();
        let err = with_reader.expect_err("write open with a reader must still refuse a FIFO");
        assert!(
            err.contains("not a regular file"),
            "expected fstat regular-file refusal, got {err}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
