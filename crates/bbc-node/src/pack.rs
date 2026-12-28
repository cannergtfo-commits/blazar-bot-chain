//! Append-only packfiles for finalized block bodies and contract events.
//!
//! Loose files (`blocks/<id>.blk`, `events/<id>.evt`) stay the write path for recent
//! blocks so a reorg can delete them cheaply, and so a data dir written by an older
//! release is readable with no migration step. Once a block is deeper than the
//! confirmation window it is copied into a sequential pack and the loose file is
//! removed. Reads look at the loose file first, then the pack index.
//!
//! Crash safety:
//! * during normal runtime, a record is appended and the pack is fsynced before the
//!   loose file is removed; the index is flushed lazily every `INDEX_FLUSH_EVERY`
//!   appends (or immediately when a pruned id is unpruned) instead of rewriting the
//!   whole index on every block;
//! * during batched migration / compaction, records are appended through a
//!   `PackWriter`, the pack is fsynced once per batch (and on rotation) before any
//!   loose files in that batch are removed, and the index is written once at the end;
//! * on open, a torn pack tail is truncated and any complete record missing from the
//!   index is adopted (crash after the append/fsync, before the index rename);
//! * leftover `.tmp` files are deleted; pack files not named by the index are removed
//!   after a compaction swap.

use crate::store::StoreError;
use bbc_crypto::hash::tagged_hash;
use bbc_types::Hash32;
use bbc_types::block::MAX_BLOCK_BYTES;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Pack-file magic.
pub const PACK_MAGIC: &[u8; 8] = b"BBCPACK1";
/// Index-file magic.
pub const INDEX_MAGIC: &[u8; 8] = b"BBCIDX01";
/// Domain tag of a pack-record checksum.
const RECORD_TAG: &str = "BBC/node/pack-record/v1";
/// Domain tag of the index checksum.
const INDEX_TAG: &str = "BBC/node/pack-index/v1";
/// Record kind: canonical block bytes.
pub const KIND_BLOCK: u8 = 1;
/// Record kind: encoded contract events.
pub const KIND_EVENTS: u8 = 2;
/// Bytes before the payload (`magic | kind | id | len`).
const REC_HEAD: usize = 8 + 1 + 32 + 4;
/// Checksum bytes after the payload.
const REC_CHECK: usize = 8;
/// Rotate to a new pack once the active file would pass this size.
const PACK_ROTATE_BYTES: u64 = 128 * 1024 * 1024;
/// Max pack files considered when scanning.
const MAX_PACKS: u32 = 1_000_000;
/// Max index records (bounds a corrupt length).
const MAX_INDEX_RECORDS: usize = 50_000_000;
/// Normal-runtime index flush cadence (blocks packed between full index rewrites).
/// Crash-safe: `open()` scans packs and adopts any complete record appended after the
/// last index write.
const INDEX_FLUSH_EVERY: usize = 256;

/// I/O error mapper used by the pack layer.
fn io(e: std::io::Error) -> StoreError {
    StoreError::Io(e.kind().to_string())
}

/// Location of one packed payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Loc {
    /// Pack number (`pack-NNNNNN.dat`).
    pub pack: u32,
    /// Byte offset of the record header.
    pub offset: u64,
    /// Payload length.
    pub len: u32,
}

/// In-memory pack index plus the active pack cursor.
#[derive(Debug, Default)]
pub struct PackState {
    /// Next pack number to allocate.
    pub next_pack: u32,
    /// Active pack number (`None` until the first append).
    pub active: Option<u32>,
    /// Bytes already written to the active pack.
    pub active_len: u64,
    /// Live block bodies.
    pub blocks: BTreeMap<Hash32, Loc>,
    /// Live events payloads.
    pub events: BTreeMap<Hash32, Loc>,
    /// Ids forgotten by prune. Scan must not revive them (B3-7).
    pub pruned: BTreeSet<Hash32>,
    /// Number of packed records appended since the last `persist_index`.
    pub dirty_since_index: usize,
}

impl PackState {
    /// Whether `id`'s body is packed.
    pub fn has_block(&self, id: &Hash32) -> bool {
        self.blocks.contains_key(id)
    }
}

fn packs_dir(root: &Path) -> PathBuf {
    root.join("packs")
}

fn pack_path(root: &Path, n: u32) -> PathBuf {
    packs_dir(root).join(format!("pack-{n:06}.dat"))
}

fn index_path(root: &Path) -> PathBuf {
    packs_dir(root).join("index")
}

fn record_check(kind: u8, id: &Hash32, payload: &[u8]) -> [u8; 8] {
    let h = tagged_hash(RECORD_TAG, &[&[kind], id.as_bytes(), payload]);
    let mut out = [0u8; 8];
    if let Some(src) = h.as_bytes().get(..8) {
        out.copy_from_slice(src);
    }
    out
}

fn encode_record(kind: u8, id: &Hash32, payload: &[u8]) -> Result<Vec<u8>, StoreError> {
    let len =
        u32::try_from(payload.len()).map_err(|_| StoreError::Io("payload too large".into()))?;
    let mut out = Vec::with_capacity(
        REC_HEAD
            .saturating_add(payload.len())
            .saturating_add(REC_CHECK),
    );
    out.extend_from_slice(PACK_MAGIC);
    out.push(kind);
    out.extend_from_slice(id.as_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&record_check(kind, id, payload));
    Ok(out)
}

fn payload_cap(kind: u8) -> usize {
    match kind {
        KIND_EVENTS => crate::events::MAX_FILE_BYTES,
        _ => MAX_BLOCK_BYTES,
    }
}

/// One decoded pack record: kind, id, payload, encoded length.
type Record = (u8, Hash32, Vec<u8>, u64);

/// Read one record at `offset`. `Ok(None)` on a clean EOF at `offset`.
fn read_record_at(f: &mut File, offset: u64) -> Result<Option<Record>, StoreError> {
    f.seek(SeekFrom::Start(offset)).map_err(io)?;
    let mut head = [0u8; REC_HEAD];
    match read_full(f, &mut head).map_err(io)? {
        0 => return Ok(None),
        n if n < REC_HEAD => return Ok(None), // torn tail
        _ => {}
    }
    if head.get(..8) != Some(PACK_MAGIC.as_slice()) {
        return Ok(None);
    }
    let kind = *head.get(8).unwrap_or(&0);
    if kind != KIND_BLOCK && kind != KIND_EVENTS {
        return Ok(None);
    }
    let mut id_bytes = [0u8; 32];
    if let Some(src) = head.get(9..41) {
        id_bytes.copy_from_slice(src);
    }
    let id = Hash32(id_bytes);
    let mut len_b = [0u8; 4];
    if let Some(src) = head.get(41..45) {
        len_b.copy_from_slice(src);
    }
    let len = u32::from_le_bytes(len_b);
    let cap = payload_cap(kind);
    let n = usize::try_from(len).unwrap_or(usize::MAX);
    if n == 0 || n > cap {
        return Ok(None);
    }
    let mut payload = vec![0u8; n];
    if read_full(f, &mut payload).map_err(io)? != n {
        return Ok(None);
    }
    let mut check = [0u8; 8];
    if read_full(f, &mut check).map_err(io)? != 8 {
        return Ok(None);
    }
    if check != record_check(kind, &id, &payload) {
        return Ok(None);
    }
    let rec_len = u64::try_from(REC_HEAD.saturating_add(n).saturating_add(REC_CHECK)).unwrap_or(0);
    Ok(Some((kind, id, payload, rec_len)))
}

fn read_full(r: &mut dyn Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut got = 0usize;
    while got < buf.len() {
        let Some(rest) = buf.get_mut(got..) else {
            break;
        };
        match r.read(rest) {
            Ok(0) => break,
            Ok(k) => got = got.saturating_add(k),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(got)
}

fn encode_index(st: &PackState) -> Vec<u8> {
    let n = st.blocks.len().saturating_add(st.events.len());
    let mut body = Vec::new();
    body.extend_from_slice(INDEX_MAGIC);
    body.extend_from_slice(&2u32.to_le_bytes());
    body.extend_from_slice(&st.next_pack.to_le_bytes());
    body.extend_from_slice(&u32::try_from(n).unwrap_or(u32::MAX).to_le_bytes());
    let mut write_map = |kind: u8, map: &BTreeMap<Hash32, Loc>| {
        for (id, loc) in map {
            body.extend_from_slice(id.as_bytes());
            body.push(kind);
            body.extend_from_slice(&loc.pack.to_le_bytes());
            body.extend_from_slice(&loc.offset.to_le_bytes());
            body.extend_from_slice(&loc.len.to_le_bytes());
        }
    };
    write_map(KIND_BLOCK, &st.blocks);
    write_map(KIND_EVENTS, &st.events);
    body.extend_from_slice(
        &u32::try_from(st.pruned.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for id in &st.pruned {
        body.extend_from_slice(id.as_bytes());
    }
    let check = tagged_hash(INDEX_TAG, &[&body]);
    body.extend_from_slice(check.as_bytes().get(..8).unwrap_or(&[]));
    body
}

fn decode_index(bytes: &[u8]) -> Option<PackState> {
    if bytes.len() < 8 + 4 + 4 + 4 + 8 {
        return None;
    }
    let (body, check) = bytes.split_at(bytes.len().saturating_sub(8));
    let want = tagged_hash(INDEX_TAG, &[body]);
    if want.as_bytes().get(..8) != Some(check) {
        return None;
    }
    if body.get(..8) != Some(INDEX_MAGIC.as_slice()) {
        return None;
    }
    let ver = u32::from_le_bytes(body.get(8..12)?.try_into().ok()?);
    if ver != 1 && ver != 2 {
        return None;
    }
    let next_pack = u32::from_le_bytes(body.get(12..16)?.try_into().ok()?);
    let n = usize::try_from(u32::from_le_bytes(body.get(16..20)?.try_into().ok()?)).ok()?;
    if n > MAX_INDEX_RECORDS {
        return None;
    }
    let mut st = PackState {
        next_pack,
        ..PackState::default()
    };
    let mut off = 20usize;
    for _ in 0..n {
        let rec = body.get(off..off.saturating_add(32 + 1 + 4 + 8 + 4))?;
        let mut id_bytes = [0u8; 32];
        id_bytes.copy_from_slice(rec.get(..32)?);
        let kind = *rec.get(32)?;
        let pack = u32::from_le_bytes(rec.get(33..37)?.try_into().ok()?);
        let offset = u64::from_le_bytes(rec.get(37..45)?.try_into().ok()?);
        let len = u32::from_le_bytes(rec.get(45..49)?.try_into().ok()?);
        let loc = Loc { pack, offset, len };
        match kind {
            KIND_BLOCK => {
                st.blocks.insert(Hash32(id_bytes), loc);
            }
            KIND_EVENTS => {
                st.events.insert(Hash32(id_bytes), loc);
            }
            _ => return None,
        }
        off = off.saturating_add(49);
    }
    if ver == 2 {
        let np = usize::try_from(u32::from_le_bytes(
            body.get(off..off.saturating_add(4))?.try_into().ok()?,
        ))
        .ok()?;
        off = off.saturating_add(4);
        if np > MAX_INDEX_RECORDS {
            return None;
        }
        for _ in 0..np {
            let rec = body.get(off..off.saturating_add(32))?;
            let mut id_bytes = [0u8; 32];
            id_bytes.copy_from_slice(rec);
            st.pruned.insert(Hash32(id_bytes));
            off = off.saturating_add(32);
        }
    }
    if off != body.len() {
        return None;
    }
    Some(st)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = File::create(&tmp).map_err(io)?;
        f.write_all(bytes).map_err(io)?;
        f.sync_all().map_err(io)?;
    }
    std::fs::rename(&tmp, path).map_err(io)?;
    if let Some(parent) = path.parent()
        && let Ok(d) = File::open(parent)
    {
        let _ = d.sync_all();
    }
    Ok(())
}

fn persist_index(root: &Path, st: &mut PackState) -> Result<(), StoreError> {
    atomic_write(&index_path(root), &encode_index(st))?;
    st.dirty_since_index = 0;
    Ok(())
}

/// Persist the index if any records were appended since the last flush.
pub fn flush_index(root: &Path, st: &mut PackState) -> Result<(), StoreError> {
    if st.dirty_since_index > 0 {
        persist_index(root, st)?;
    }
    Ok(())
}

fn parse_pack_name(name: &str) -> Option<u32> {
    let n = name.strip_prefix("pack-")?.strip_suffix(".dat")?;
    n.parse().ok()
}

fn list_packs(root: &Path) -> Vec<u32> {
    let mut v: Vec<u32> = std::fs::read_dir(packs_dir(root))
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| e.file_name().to_str().and_then(parse_pack_name))
                .collect()
        })
        .unwrap_or_default();
    v.sort_unstable();
    v.retain(|n| *n < MAX_PACKS);
    v
}

fn scan_pack(root: &Path, n: u32, st: &mut PackState) -> Result<u64, StoreError> {
    let path = pack_path(root, n);
    let mut f = match OpenOptions::new().read(true).write(true).open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(io(e)),
    };
    let file_len = f.seek(SeekFrom::End(0)).map_err(io)?;
    let mut off = 0u64;
    while let Some((kind, id, _, rec_len)) = read_record_at(&mut f, off)? {
        let len = u32::try_from(
            rec_len.saturating_sub(u64::try_from(REC_HEAD.saturating_add(REC_CHECK)).unwrap_or(0)),
        )
        .unwrap_or(0);
        let loc = Loc {
            pack: n,
            offset: off,
            len,
        };
        if st.pruned.contains(&id) {
            off = off.saturating_add(rec_len);
            continue;
        }
        match kind {
            KIND_BLOCK => {
                st.blocks.entry(id).or_insert(loc);
            }
            KIND_EVENTS => {
                st.events.entry(id).or_insert(loc);
            }
            _ => {}
        }
        off = off.saturating_add(rec_len);
    }
    if off < file_len {
        f.set_len(off).map_err(io)?;
        f.sync_all().map_err(io)?;
    }
    Ok(off)
}

/// Open (creating) the packs directory and recover the index.
pub fn open(root: &Path) -> Result<PackState, StoreError> {
    std::fs::create_dir_all(packs_dir(root)).map_err(io)?;
    if let Ok(rd) = std::fs::read_dir(packs_dir(root)) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "tmp") {
                let _ = std::fs::remove_file(p);
            }
        }
    }
    let mut st = std::fs::read(index_path(root))
        .ok()
        .and_then(|b| decode_index(&b))
        .unwrap_or_default();
    let packs = list_packs(root);
    for n in &packs {
        let len = scan_pack(root, *n, &mut st)?;
        if st.active.is_none() || st.active.is_some_and(|a| *n >= a) {
            st.active = Some(*n);
            st.active_len = len;
        }
        st.next_pack = st.next_pack.max(n.saturating_add(1));
    }
    if packs.is_empty() {
        st.active = None;
        st.active_len = 0;
    }
    persist_index(root, &mut st)?;
    Ok(st)
}

fn ensure_active(root: &Path, st: &mut PackState, need: u64) -> Result<u32, StoreError> {
    let rotate = st.active.is_none_or(|_| {
        st.active_len.saturating_add(need) > PACK_ROTATE_BYTES && st.active_len > 0
    });
    if rotate {
        let n = st.next_pack;
        st.next_pack = st.next_pack.saturating_add(1);
        let path = pack_path(root, n);
        File::create(&path).map_err(io)?.sync_all().map_err(io)?;
        st.active = Some(n);
        st.active_len = 0;
    }
    st.active
        .ok_or_else(|| StoreError::Io("no active pack".into()))
}

/// Open handle to the active packfile for batched appends (migration, compaction).
/// Does not fsync on every record; callers must call [`Self::sync`] before removing
/// loose source files.
pub struct PackWriter {
    pack: u32,
    file: File,
}

impl PackWriter {
    fn open_for(root: &Path, pack: u32) -> Result<Self, StoreError> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(pack_path(root, pack))
            .map_err(io)?;
        Ok(Self { pack, file })
    }

    /// Fsync the currently open packfile.
    pub fn sync(&mut self) -> Result<(), StoreError> {
        self.file.sync_all().map_err(io)
    }
}

/// Fsync the writer's active packfile if one is open.
pub fn sync_writer(writer: &mut Option<PackWriter>) -> Result<(), StoreError> {
    if let Some(w) = writer.as_mut() {
        w.sync()?;
    }
    Ok(())
}

/// Append `payload` through `writer` without per-record fsync (fsyncs the old pack
/// before rotating to a new one).
fn append_record_batched(
    writer: &mut Option<PackWriter>,
    root: &Path,
    st: &mut PackState,
    kind: u8,
    id: &Hash32,
    payload: &[u8],
) -> Result<Loc, StoreError> {
    let rec = encode_record(kind, id, payload)?;
    let need = u64::try_from(rec.len()).unwrap_or(u64::MAX);
    let prev = st.active;
    let pack = ensure_active(root, st, need)?;
    if prev != Some(pack) {
        sync_writer(writer)?;
        *writer = None;
    }
    let reopen = writer.as_ref().is_none_or(|w| w.pack != pack);
    if reopen {
        *writer = Some(PackWriter::open_for(root, pack)?);
    }
    let offset = st.active_len;
    if let Some(w) = writer.as_mut() {
        w.file.write_all(&rec).map_err(io)?;
    }
    st.active_len = st.active_len.saturating_add(need);
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    Ok(Loc { pack, offset, len })
}

/// Append `payload` as `kind`/`id` and fsync the packfile. Does not update the index.
#[cfg(test)]
fn append_record(
    root: &Path,
    st: &mut PackState,
    kind: u8,
    id: &Hash32,
    payload: &[u8],
) -> Result<Loc, StoreError> {
    let mut writer = None;
    let loc = append_record_batched(&mut writer, root, st, kind, id, payload)?;
    sync_writer(&mut writer)?;
    Ok(loc)
}

/// Read a packed payload.
pub fn read_payload(root: &Path, loc: Loc, kind: u8) -> Option<Vec<u8>> {
    let mut f = File::open(pack_path(root, loc.pack)).ok()?;
    let (k, _, payload, _) = read_record_at(&mut f, loc.offset).ok()??;
    (k == kind && u32::try_from(payload.len()).ok() == Some(loc.len)).then_some(payload)
}

/// Outcome of [`pack_one_unsynced`].
#[derive(Clone, Copy, Debug, Default)]
pub struct PackOutcome {
    /// Whether any new record was appended.
    pub appended: bool,
    /// Whether `id` was removed from `st.pruned` (requires an index flush before
    /// relying on restart scan).
    pub unpruned: bool,
}

/// Append one block body (and optional events) into `writer` without fsyncing or
/// rewriting the index. Caller must call [`sync_writer`] before deleting loose files,
/// and [`flush_index`] when the batch finishes.
pub fn pack_one_unsynced(
    writer: &mut Option<PackWriter>,
    root: &Path,
    st: &mut PackState,
    id: &Hash32,
    block: Option<&[u8]>,
    events: Option<&[u8]>,
) -> Result<PackOutcome, StoreError> {
    let unpruned = st.pruned.remove(id);
    let mut appended = false;
    if let Some(b) = block
        && !st.blocks.contains_key(id)
    {
        let loc = append_record_batched(writer, root, st, KIND_BLOCK, id, b)?;
        st.blocks.insert(*id, loc);
        appended = true;
    }
    if let Some(ev) = events
        && !st.events.contains_key(id)
    {
        let loc = append_record_batched(writer, root, st, KIND_EVENTS, id, ev)?;
        st.events.insert(*id, loc);
        appended = true;
    }
    if appended || unpruned {
        st.dirty_since_index = st.dirty_since_index.saturating_add(1);
    }
    Ok(PackOutcome { appended, unpruned })
}

/// Pack one block body (and optional events). Idempotent. Fsyncs the packfile, and
/// persists the index lazily every `INDEX_FLUSH_EVERY` blocks (or immediately if a
/// previously pruned id is re-packed).
pub fn pack_one(
    root: &Path,
    st: &mut PackState,
    id: &Hash32,
    block: &[u8],
    events: Option<&[u8]>,
) -> Result<(), StoreError> {
    let mut writer = None;
    let out = pack_one_unsynced(&mut writer, root, st, id, Some(block), events)?;
    sync_writer(&mut writer)?;
    if out.unpruned || st.dirty_since_index >= INDEX_FLUSH_EVERY {
        persist_index(root, st)?;
    }
    Ok(())
}

/// Drop packed body and events of `id` (prune or reorg of a packed block).
pub fn forget(root: &Path, st: &mut PackState, id: &Hash32) -> Result<(), StoreError> {
    let a = st.blocks.remove(id).is_some();
    let b = st.events.remove(id).is_some();
    let c = st.pruned.insert(*id);
    if a || b || c {
        persist_index(root, st)?;
    }
    Ok(())
}

/// Rewrite live records into fresh packs and drop unreferenced pack files.
pub fn compact(root: &Path, st: &mut PackState) -> Result<(), StoreError> {
    if st.blocks.is_empty() && st.events.is_empty() {
        // Nothing live: drop every pack and write an empty index.
        for n in list_packs(root) {
            let _ = std::fs::remove_file(pack_path(root, n));
        }
        st.active = None;
        st.active_len = 0;
        persist_index(root, st)?;
        return Ok(());
    }
    let old_packs: BTreeSet<u32> = list_packs(root).into_iter().collect();
    let live_blocks: Vec<(Hash32, Loc)> = st.blocks.iter().map(|(k, v)| (*k, *v)).collect();
    let live_events: Vec<(Hash32, Loc)> = st.events.iter().map(|(k, v)| (*k, *v)).collect();
    let mut next = PackState {
        next_pack: st.next_pack,
        ..PackState::default()
    };
    let mut writer = None;
    for (id, loc) in live_blocks {
        let Some(payload) = read_payload(root, loc, KIND_BLOCK) else {
            continue;
        };
        let new_loc =
            append_record_batched(&mut writer, root, &mut next, KIND_BLOCK, &id, &payload)?;
        next.blocks.insert(id, new_loc);
    }
    for (id, loc) in live_events {
        let Some(payload) = read_payload(root, loc, KIND_EVENTS) else {
            continue;
        };
        let new_loc =
            append_record_batched(&mut writer, root, &mut next, KIND_EVENTS, &id, &payload)?;
        next.events.insert(id, new_loc);
    }
    sync_writer(&mut writer)?;
    persist_index(root, &mut next)?;
    let keep: BTreeSet<u32> = next
        .blocks
        .values()
        .chain(next.events.values())
        .map(|l| l.pack)
        .chain(next.active)
        .collect();
    for n in old_packs {
        if !keep.contains(&n) {
            let _ = std::fs::remove_file(pack_path(root, n));
        }
    }
    *st = next;
    Ok(())
}

/// Test helper: append a record without writing the index (crash after fsync).
#[cfg(test)]
pub fn append_without_index(
    root: &Path,
    st: &mut PackState,
    kind: u8,
    id: &Hash32,
    payload: &[u8],
) -> Result<Loc, StoreError> {
    append_record(root, st, kind, id, payload)
}

/// Test helper: truncate the active pack (torn tail).
#[cfg(test)]
pub fn truncate_active(root: &Path, st: &PackState, len: u64) -> Result<(), StoreError> {
    let Some(n) = st.active else {
        return Ok(());
    };
    let f = OpenOptions::new()
        .write(true)
        .open(pack_path(root, n))
        .map_err(io)?;
    f.set_len(len).map_err(io)?;
    f.sync_all().map_err(io)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "bbc-pack-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn id(n: u8) -> Hash32 {
        Hash32([n; 32])
    }

    #[test]
    fn pack_round_trip_and_reopen() {
        let dir = tmp("rt");
        let mut st = open(&dir).unwrap();
        pack_one(&dir, &mut st, &id(1), b"block-one", Some(b"events-one")).unwrap();
        pack_one(&dir, &mut st, &id(2), b"block-two", None).unwrap();
        let loc = *st.blocks.get(&id(1)).unwrap();
        assert_eq!(
            read_payload(&dir, loc, KIND_BLOCK).as_deref(),
            Some(&b"block-one"[..])
        );
        let eloc = *st.events.get(&id(1)).unwrap();
        assert_eq!(
            read_payload(&dir, eloc, KIND_EVENTS).as_deref(),
            Some(&b"events-one"[..])
        );
        drop(st);
        let st = open(&dir).unwrap();
        assert!(st.has_block(&id(1)) && st.has_block(&id(2)));
        let loc = *st.blocks.get(&id(2)).unwrap();
        assert_eq!(
            read_payload(&dir, loc, KIND_BLOCK).as_deref(),
            Some(&b"block-two"[..])
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn torn_tail_is_truncated_and_index_recovers_unindexed_record() {
        let dir = tmp("crash");
        let mut st = open(&dir).unwrap();
        pack_one(&dir, &mut st, &id(1), b"aaaa", None).unwrap();
        // Crash after append+fsync, before the index rename.
        let loc = append_without_index(&dir, &mut st, KIND_BLOCK, &id(2), b"bbbb").unwrap();
        let _ = loc;
        // Torn extra bytes.
        {
            let n = st.active.unwrap();
            let mut f = OpenOptions::new()
                .append(true)
                .open(pack_path(&dir, n))
                .unwrap();
            f.write_all(b"torn").unwrap();
            f.sync_all().unwrap();
        }
        drop(st);
        let st = open(&dir).unwrap();
        assert!(st.has_block(&id(1)));
        assert!(st.has_block(&id(2)), "unindexed complete record adopted");
        let loc = *st.blocks.get(&id(2)).unwrap();
        assert_eq!(
            read_payload(&dir, loc, KIND_BLOCK).as_deref(),
            Some(&b"bbbb"[..])
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn forget_and_compact_drop_dead_records() {
        let dir = tmp("gc");
        let mut st = open(&dir).unwrap();
        pack_one(&dir, &mut st, &id(1), b"keep-me", None).unwrap();
        pack_one(&dir, &mut st, &id(2), b"drop-me", Some(b"evt")).unwrap();
        forget(&dir, &mut st, &id(2)).unwrap();
        compact(&dir, &mut st).unwrap();
        assert!(st.has_block(&id(1)));
        assert!(!st.has_block(&id(2)));
        let loc = *st.blocks.get(&id(1)).unwrap();
        assert_eq!(
            read_payload(&dir, loc, KIND_BLOCK).as_deref(),
            Some(&b"keep-me"[..])
        );
        drop(st);
        let st = open(&dir).unwrap();
        assert!(st.has_block(&id(1)) && !st.has_block(&id(2)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_index_is_rebuilt_from_packs() {
        let dir = tmp("idx");
        let mut st = open(&dir).unwrap();
        pack_one(&dir, &mut st, &id(7), b"payload7", None).unwrap();
        std::fs::write(index_path(&dir), b"garbage").unwrap();
        drop(st);
        let st = open(&dir).unwrap();
        assert!(st.has_block(&id(7)));
        let loc = *st.blocks.get(&id(7)).unwrap();
        assert_eq!(
            read_payload(&dir, loc, KIND_BLOCK).as_deref(),
            Some(&b"payload7"[..])
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lazy_runtime_index_recovers_after_crash_without_flush() {
        let dir = tmp("lazy");
        let mut st = open(&dir).unwrap();
        for n in 1u8..=10 {
            pack_one(
                &dir,
                &mut st,
                &id(n),
                format!("blk-{n}").as_bytes(),
                Some(format!("evt-{n}").as_bytes()),
            )
            .unwrap();
        }
        // Index was NOT rewritten for 10 blocks (< INDEX_FLUSH_EVERY).
        assert_eq!(st.dirty_since_index, 10);
        // Simulate crash before any index flush.
        drop(st);
        let st = open(&dir).unwrap();
        assert_eq!(st.dirty_since_index, 0);
        for n in 1u8..=10 {
            let loc = *st.blocks.get(&id(n)).expect("block adopted on open");
            assert_eq!(
                read_payload(&dir, loc, KIND_BLOCK).as_deref(),
                Some(format!("blk-{n}").as_bytes())
            );
            let eloc = *st.events.get(&id(n)).expect("events adopted on open");
            assert_eq!(
                read_payload(&dir, eloc, KIND_EVENTS).as_deref(),
                Some(format!("evt-{n}").as_bytes())
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn batched_migration_crash_mid_way_recovers_and_finishes() {
        let dir = tmp("batch-crash");
        let mut st = open(&dir).unwrap();
        let mut writer = None;
        // Chunk 1 (1..=10): appended, synced, NO index written yet.
        for n in 1u8..=10 {
            pack_one_unsynced(
                &mut writer,
                &dir,
                &mut st,
                &id(n),
                Some(format!("block-{n}").as_bytes()),
                Some(format!("event-{n}").as_bytes()),
            )
            .unwrap();
        }
        sync_writer(&mut writer).unwrap();
        // Chunk 2 (11..=15): appended, followed by a torn record tail, crash before sync/index.
        for n in 11u8..=15 {
            pack_one_unsynced(
                &mut writer,
                &dir,
                &mut st,
                &id(n),
                Some(format!("block-{n}").as_bytes()),
                None,
            )
            .unwrap();
        }
        {
            let n = st.active.unwrap();
            let mut f = OpenOptions::new()
                .append(true)
                .open(pack_path(&dir, n))
                .unwrap();
            f.write_all(b"BBCPACK1\x01partial-torn-record").unwrap();
            f.sync_all().unwrap();
        }
        drop(writer);
        drop(st);

        // Reopen after crash: torn tail truncated, complete records adopted.
        let mut st = open(&dir).unwrap();
        for n in 1u8..=15 {
            assert!(st.has_block(&id(n)), "block {n} recovered");
        }
        // Resume migration across all 1..=25: already-packed ids are no-ops, 16..=25 are appended.
        let mut writer = None;
        for n in 1u8..=25 {
            pack_one_unsynced(
                &mut writer,
                &dir,
                &mut st,
                &id(n),
                Some(format!("block-{n}").as_bytes()),
                Some(format!("event-{n}").as_bytes()),
            )
            .unwrap();
        }
        sync_writer(&mut writer).unwrap();
        flush_index(&dir, &mut st).unwrap();
        drop(writer);
        drop(st);

        // Final reopen: all 25 blocks + events present and readable.
        let st = open(&dir).unwrap();
        for n in 1u8..=25 {
            let loc = *st.blocks.get(&id(n)).unwrap();
            assert_eq!(
                read_payload(&dir, loc, KIND_BLOCK).as_deref(),
                Some(format!("block-{n}").as_bytes())
            );
            let eloc = *st.events.get(&id(n)).unwrap();
            assert_eq!(
                read_payload(&dir, eloc, KIND_EVENTS).as_deref(),
                Some(format!("event-{n}").as_bytes())
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
