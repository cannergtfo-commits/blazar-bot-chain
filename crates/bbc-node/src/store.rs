//! Block storage behind a trait (T3/T8 persistence).
//!
//! There is no state database yet (T4 brings the JMT). The node keeps **state in memory**;
//! reorgs restore a bounded in-memory snapshot and replay forward. What is persisted:
//!
//! * block bodies (header included) and the active-tip pointer;
//! * a **header log** (`headers.log`): every connected header, appended in connect order
//!   with a per-record checksum. It is a cache: start-up reads it sequentially instead of
//!   opening one block file per height, and anything missing or torn is recovered from the
//!   block files themselves (see [`crate::chain::ChainManager::recover`]);
//! * periodic **state snapshots** ([`crate::snapshot`]) so start-up replays only the tail.
//!
//! A JMT-backed state store slots in behind [`ChainStore`] (plus a state trait) without
//! touching the chain manager's logic: a snapshot then becomes a pointer to a persisted
//! root version, and the recovery checks (root vs. the canonical header) stay the same.
//!
//! [`FileStore`] writes each new block to `<dir>/blocks/<id>.blk`, the tip to `<dir>/tip` and
//! snapshots to `<dir>/snapshots/<height>-<id>.snap` via write-to-temp, fsync, rename
//! (atomic on POSIX; leftover temp files are deleted at open), and re-verifies ids and
//! hashes when reading, so a torn or edited file is ignored instead of trusted. Reads are
//! capped (`MAX_BLOCK_BYTES` for blocks). Finalized bodies and events are copied into
//! sequential packfiles (`<dir>/packs/`, see [`crate::pack`]) so long-running archive
//! nodes do not accumulate millions of loose files. Existing loose files are still read,
//! so a data dir from an older release opens without a resync.

use bbc_crypto::hash::tagged_hash;
use bbc_types::block::MAX_BLOCK_BYTES;
use bbc_types::encode::Canonical;
use bbc_types::{Block, BlockHeader, Hash32};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{BufRead, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Storage errors (never carry file contents).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// I/O failure.
    #[error("store i/o error: {0}")]
    Io(String),
}

/// Domain tag of the header-log record checksum.
const HEADER_LOG_TAG: &str = "BBC/node/header-log/v1";
/// Max encoded header bytes accepted from the header log or a block file prefix.
const MAX_HEADER_BYTES: usize = 1_024;

/// A snapshot writer callback: streams the snapshot bytes into the given sink.
pub type SnapshotWriter<'a> = &'a mut dyn FnMut(&mut dyn Write) -> std::io::Result<()>;

/// Persistent block store.
pub trait ChainStore: Send + Sync {
    /// Store a validated-structure block (idempotent).
    fn put_block(&self, block: &Block) -> Result<(), StoreError>;
    /// Load a block by id (verified against its id; `None` if missing or corrupt).
    fn get_block(&self, id: &Hash32) -> Option<Block>;
    /// Whether a block is stored.
    fn has_block(&self, id: &Hash32) -> bool;
    /// Delete a block (invalid or pruned side branch).
    fn remove_block(&self, id: &Hash32) -> Result<(), StoreError>;
    /// Persist the active tip id (the chain is recovered by following `prev_id` links).
    fn put_tip(&self, id: &Hash32) -> Result<(), StoreError>;
    /// The persisted active tip.
    fn tip(&self) -> Option<Hash32>;

    /// Header of a stored block, verified against its id (cheaper than [`Self::get_block`]:
    /// no body decode, no `tx_root`).
    fn get_header(&self, id: &Hash32) -> Option<BlockHeader> {
        self.get_block(id).map(|b| b.header)
    }
    /// Append connected headers to the header log (a cache; losing its tail is harmless).
    fn append_headers(&self, headers: &[BlockHeader]) -> Result<(), StoreError>;
    /// Visit the header log in append order until `f` returns `false`. A torn or corrupt
    /// record ends the log (and is cut off, so later appends are readable). Returns the
    /// number of records visited.
    fn for_each_header(&self, f: &mut dyn FnMut(BlockHeader) -> bool) -> u64;
    /// Atomically replace the header log with `headers` (compaction).
    fn rewrite_headers(
        &self,
        headers: &mut dyn Iterator<Item = BlockHeader>,
    ) -> Result<(), StoreError>;
    /// Atomically store the state snapshot taken after block `id` at `height`.
    fn put_snapshot(
        &self,
        height: u64,
        id: &Hash32,
        write: SnapshotWriter<'_>,
    ) -> Result<(), StoreError>;
    /// Stored snapshots `(height, block id)`, newest first.
    fn snapshots(&self) -> Vec<(u64, Hash32)>;
    /// Open a stored snapshot for streaming (integrity is checked by the reader).
    fn open_snapshot(&self, height: u64, id: &Hash32) -> Option<Box<dyn BufRead + Send>>;
    /// Delete a stored snapshot.
    fn remove_snapshot(&self, height: u64, id: &Hash32) -> Result<(), StoreError>;
    /// Store the encoded contract events of block `id` ([`crate::events`]). Idempotent:
    /// a block's events are deterministic, so an existing file is kept.
    fn put_events(&self, id: &Hash32, bytes: &[u8]) -> Result<(), StoreError>;
    /// Encoded events of block `id` (size-capped; authenticated by the caller against the
    /// header's receipts root, see [`crate::events`]).
    fn get_events(&self, id: &Hash32) -> Option<Vec<u8>>;
    /// Copy a finalized loose block (and its events, if any) into packfiles and remove
    /// the loose files. No-op when the body is already packed or missing. Default: no-op.
    fn pack_block(&self, id: &Hash32) -> Result<(), StoreError> {
        let _ = id;
        Ok(())
    }
    /// Pack a slice of finalized block ids in batches, logging progress for large
    /// migrations. Default calls [`Self::pack_block`] on each id.
    fn pack_blocks(&self, ids: &[Hash32]) -> Result<u64, StoreError> {
        let mut packed = 0u64;
        for id in ids {
            self.pack_block(id)?;
            packed = packed.saturating_add(1);
        }
        Ok(packed)
    }
    /// Drop the body and events of `id` (pruned). Headers stay in the header log.
    /// Default: [`Self::remove_block`].
    fn prune_body(&self, id: &Hash32) -> Result<(), StoreError> {
        self.remove_block(id)
    }
    /// Fsync the header log so pruned nodes can recover headers without block bodies.
    fn sync_headers(&self) -> Result<(), StoreError> {
        Ok(())
    }
    /// Rewrite live pack records and drop dead bytes after pruning. Default: no-op.
    fn compact_packs(&self) -> Result<(), StoreError> {
        Ok(())
    }
    /// During IBD, skip per-block fsync (crash recovery re-fetches missing bodies).
    fn set_bulk(&self, on: bool) {
        let _ = on;
    }
    /// Fsync deferred writes (tip, block files, header index). Default: no-op.
    fn flush(&self) -> Result<(), StoreError> {
        Ok(())
    }
    /// Number of headers in the on-disk index (0 if the store has none).
    fn header_index_len(&self) -> u64 {
        0
    }
}

/// One header-log record: `u16 len | header bytes | first 8 bytes of
/// tagged_hash(HEADER_LOG_TAG, header bytes)`.
fn header_record(h: &BlockHeader) -> Vec<u8> {
    let bytes = h.to_canonical_bytes();
    let len = u16::try_from(bytes.len()).unwrap_or(u16::MAX);
    let check = tagged_hash(HEADER_LOG_TAG, &[&bytes]);
    let mut out = Vec::with_capacity(bytes.len().saturating_add(10));
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&bytes);
    out.extend_from_slice(check.as_bytes().get(..8).unwrap_or(&[]));
    out
}

/// Read one header-log record. `Ok(None)` at a clean end; `Err(())` for a torn or corrupt
/// record. Returns the header and the record length.
#[allow(clippy::result_unit_err)]
fn read_header_record(r: &mut dyn Read) -> Result<Option<(BlockHeader, u64)>, ()> {
    let mut len = [0u8; 2];
    match read_full(r, &mut len) {
        Ok(0) => return Ok(None),
        Ok(2) => {}
        _ => return Err(()),
    }
    let n = usize::from(u16::from_le_bytes(len));
    if n == 0 || n > MAX_HEADER_BYTES {
        return Err(());
    }
    let mut buf = vec![0u8; n.saturating_add(8)];
    if read_full(r, &mut buf).map_err(|_| ())? != buf.len() {
        return Err(());
    }
    let (bytes, check) = buf.split_at(n);
    let want = tagged_hash(HEADER_LOG_TAG, &[bytes]);
    if want.as_bytes().get(..8) != Some(check) {
        return Err(());
    }
    let h = BlockHeader::from_canonical_bytes(bytes).map_err(|_| ())?;
    let rec = u64::try_from(n.saturating_add(10)).map_err(|_| ())?;
    Ok(Some((h, rec)))
}

/// Read until `buf` is full or EOF; returns the bytes read.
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

/// In-memory store (tests, `data_dir = None`).
#[derive(Default)]
pub struct MemStore {
    blocks: Mutex<BTreeMap<Hash32, Block>>,
    tip: Mutex<Option<Hash32>>,
    headers: Mutex<Vec<u8>>,
    snapshots: Mutex<BTreeMap<(u64, Hash32), Vec<u8>>>,
    events: Mutex<BTreeMap<Hash32, Vec<u8>>>,
}

impl MemStore {
    /// Empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl ChainStore for MemStore {
    fn put_block(&self, block: &Block) -> Result<(), StoreError> {
        lock(&self.blocks).insert(block.id(), block.clone());
        Ok(())
    }
    fn get_block(&self, id: &Hash32) -> Option<Block> {
        lock(&self.blocks).get(id).cloned()
    }
    fn has_block(&self, id: &Hash32) -> bool {
        lock(&self.blocks).contains_key(id)
    }
    fn remove_block(&self, id: &Hash32) -> Result<(), StoreError> {
        lock(&self.blocks).remove(id);
        lock(&self.events).remove(id);
        Ok(())
    }
    fn put_tip(&self, id: &Hash32) -> Result<(), StoreError> {
        *lock(&self.tip) = Some(*id);
        Ok(())
    }
    fn tip(&self) -> Option<Hash32> {
        *lock(&self.tip)
    }
    fn append_headers(&self, headers: &[BlockHeader]) -> Result<(), StoreError> {
        let mut log = lock(&self.headers);
        for h in headers {
            log.extend_from_slice(&header_record(h));
        }
        Ok(())
    }
    fn for_each_header(&self, f: &mut dyn FnMut(BlockHeader) -> bool) -> u64 {
        let mut log = lock(&self.headers);
        let mut cur = std::io::Cursor::new(log.as_slice());
        let (n, good) = visit_log(&mut cur, f);
        if let Some(good) = good.and_then(|g| usize::try_from(g).ok()) {
            log.truncate(good);
        }
        n
    }
    fn rewrite_headers(
        &self,
        headers: &mut dyn Iterator<Item = BlockHeader>,
    ) -> Result<(), StoreError> {
        let mut log = Vec::new();
        for h in headers {
            log.extend_from_slice(&header_record(&h));
        }
        *lock(&self.headers) = log;
        Ok(())
    }
    fn put_snapshot(
        &self,
        height: u64,
        id: &Hash32,
        write: SnapshotWriter<'_>,
    ) -> Result<(), StoreError> {
        let mut buf = Vec::new();
        write(&mut buf).map_err(io)?;
        lock(&self.snapshots).insert((height, *id), buf);
        Ok(())
    }
    fn snapshots(&self) -> Vec<(u64, Hash32)> {
        lock(&self.snapshots).keys().rev().copied().collect()
    }
    fn open_snapshot(&self, height: u64, id: &Hash32) -> Option<Box<dyn BufRead + Send>> {
        let b = lock(&self.snapshots).get(&(height, *id)).cloned()?;
        Some(Box::new(std::io::Cursor::new(b)))
    }
    fn remove_snapshot(&self, height: u64, id: &Hash32) -> Result<(), StoreError> {
        lock(&self.snapshots).remove(&(height, *id));
        Ok(())
    }
    fn put_events(&self, id: &Hash32, bytes: &[u8]) -> Result<(), StoreError> {
        lock(&self.events).insert(*id, bytes.to_vec());
        Ok(())
    }
    fn get_events(&self, id: &Hash32) -> Option<Vec<u8>> {
        lock(&self.events)
            .get(id)
            .filter(|b| b.len() <= crate::events::MAX_FILE_BYTES)
            .cloned()
    }
}

impl MemStore {
    /// Replace a block's stored events with arbitrary bytes (tests: tampering).
    pub fn set_raw_events(&self, id: &Hash32, bytes: Vec<u8>) {
        lock(&self.events).insert(*id, bytes);
    }
}

impl MemStore {
    /// Corrupt or truncate the in-memory header log / a snapshot (tests).
    pub fn with_raw(&self, f: impl FnOnce(&mut Vec<u8>, &mut BTreeMap<(u64, Hash32), Vec<u8>>)) {
        let mut h = lock(&self.headers);
        let mut s = lock(&self.snapshots);
        f(&mut h, &mut s);
    }
}

/// Visit header-log records; returns (records visited, `Some(valid prefix length)` if a
/// torn or corrupt tail was found and should be cut off).
fn visit_log(r: &mut dyn Read, f: &mut dyn FnMut(BlockHeader) -> bool) -> (u64, Option<u64>) {
    let mut n = 0u64;
    let mut good = 0u64;
    loop {
        match read_header_record(r) {
            Ok(None) => return (n, None),
            Ok(Some((h, len))) => {
                n = n.saturating_add(1);
                good = good.saturating_add(len);
                if !f(h) {
                    return (n, None);
                }
            }
            Err(()) => return (n, Some(good)),
        }
    }
}

/// On-disk header index magic (`headers.idx`).
const IDX_MAGIC: &[u8; 8] = b"BBCHIDX1";
/// Header-index format version.
const IDX_VERSION: u32 = 1;
/// Index file header: magic + version.
const IDX_HEAD: u64 = 12;
/// One index record: `u64 height | 32-byte id | u64 log offset`.
const IDX_REC: u64 = 48;
/// Recently decoded headers kept in RAM (the rest stay on disk).
const HEADER_LRU: usize = 256;
/// Fsync deferred IBD writes every this many unsynced blocks.
const BULK_FSYNC_EVERY: u32 = 64;

/// Compact on-disk header index plus a small decode cache.
struct HeaderIndex {
    by_id: HashMap<Hash32, (u64, u64)>,
    lru: HashMap<Hash32, BlockHeader>,
    order: VecDeque<Hash32>,
}

impl HeaderIndex {
    fn new() -> Self {
        HeaderIndex {
            by_id: HashMap::new(),
            lru: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn remember(&mut self, h: BlockHeader) {
        let id = h.id();
        if self.lru.insert(id, h).is_none() {
            self.order.push_back(id);
        }
        while self.order.len() > HEADER_LRU {
            if let Some(old) = self.order.pop_front() {
                self.lru.remove(&old);
            }
        }
    }
}

/// Simple on-disk store (loose block files, packfiles for finalized bodies, a `tip`
/// file, the header log, the header index and snapshot files).
pub struct FileStore {
    dir: PathBuf,
    /// Serialises writers of the same file.
    write: Mutex<()>,
    /// Serialises header-log appends / reads / rewrites.
    headers: Mutex<()>,
    /// Pack index (finalized bodies and events).
    packs: Mutex<crate::pack::PackState>,
    /// Offset index of `headers.log` (not a full header cache).
    header_index: Mutex<HeaderIndex>,
    /// IBD: skip per-file fsync until [`Self::flush`].
    bulk: AtomicBool,
    /// Unsynced block writes while [`Self::bulk`] is set.
    unsynced: AtomicU32,
}

/// Max snapshot file name length considered when listing.
const MAX_SNAPSHOT_NAME: usize = 128;

fn io(e: std::io::Error) -> StoreError {
    StoreError::Io(e.kind().to_string())
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    atomic_write_with(path, &mut |w| w.write_all(bytes), true)
}

fn atomic_write_unsynced(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    atomic_write_with(path, &mut |w| w.write_all(bytes), false)
}

/// Write `path` atomically: stream into `<path>.tmp`, fsync, rename over `path`, fsync the
/// directory. A crash at any point leaves either the old file or the new one (plus maybe
/// a stale `.tmp`, which readers never open and `FileStore::open` deletes).
fn atomic_write_with(
    path: &Path,
    write: &mut dyn FnMut(&mut dyn Write) -> std::io::Result<()>,
    sync: bool,
) -> Result<(), StoreError> {
    let tmp = path.with_extension("tmp");
    {
        let f = std::fs::File::create(&tmp).map_err(io)?;
        let mut w = std::io::BufWriter::new(f);
        if let Err(e) = write(&mut w) {
            drop(w);
            let _ = std::fs::remove_file(&tmp);
            return Err(io(e));
        }
        let f = w.into_inner().map_err(|e| io(e.into_error()))?;
        if sync {
            f.sync_all().map_err(io)?;
        }
    }
    std::fs::rename(&tmp, path).map_err(io)?;
    if sync
        && let Some(parent) = path.parent()
        && let Ok(d) = std::fs::File::open(parent)
    {
        let _ = d.sync_all();
    }
    Ok(())
}

fn read_capped(path: &Path, cap: usize) -> Option<Vec<u8>> {
    let f = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    let limit = u64::try_from(cap).ok()?.saturating_add(1);
    f.take(limit).read_to_end(&mut buf).ok()?;
    (buf.len() <= cap).then_some(buf)
}

impl FileStore {
    /// Open (creating) `dir`.
    pub fn open(dir: &Path) -> Result<FileStore, StoreError> {
        std::fs::create_dir_all(dir.join("blocks")).map_err(io)?;
        std::fs::create_dir_all(dir.join("snapshots")).map_err(io)?;
        std::fs::create_dir_all(dir.join("events")).map_err(io)?;
        // A crash mid-write leaves `<name>.tmp`; it was never renamed into place.
        if let Ok(rd) = std::fs::read_dir(dir.join("snapshots")) {
            for e in rd.flatten() {
                if e.path().extension().is_some_and(|x| x == "tmp") {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        let packs = crate::pack::open(dir)?;
        let fs = FileStore {
            dir: dir.to_path_buf(),
            write: Mutex::new(()),
            headers: Mutex::new(()),
            packs: Mutex::new(packs),
            header_index: Mutex::new(HeaderIndex::new()),
            bulk: AtomicBool::new(false),
            unsynced: AtomicU32::new(0),
        };
        fs.load_or_rebuild_index()?;
        Ok(fs)
    }

    fn idx_path(&self) -> PathBuf {
        self.dir.join("headers.idx")
    }

    fn load_or_rebuild_index(&self) -> Result<(), StoreError> {
        if self.try_load_index() {
            return Ok(());
        }
        self.rebuild_index()
    }

    fn try_load_index(&self) -> bool {
        let Ok(bytes) = std::fs::read(self.idx_path()) else {
            return false;
        };
        if bytes.len() < usize::try_from(IDX_HEAD).unwrap_or(12) {
            return false;
        }
        if bytes.get(..8) != Some(IDX_MAGIC.as_slice()) {
            return false;
        }
        let ver = bytes
            .get(8..12)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(u32::from_le_bytes);
        if ver != Some(IDX_VERSION) {
            return false;
        }
        let body = bytes.get(12..).unwrap_or(&[]);
        let rec = usize::try_from(IDX_REC).unwrap_or(48);
        if rec == 0 || !body.len().is_multiple_of(rec) {
            return false;
        }
        let log_len = std::fs::metadata(self.header_log())
            .map(|m| m.len())
            .unwrap_or(0);
        let mut idx = HeaderIndex::new();
        let mut off = 0usize;
        while off.saturating_add(48) <= body.len() {
            let rec = body.get(off..off.saturating_add(48)).unwrap_or(&[]);
            let height = rec
                .get(..8)
                .and_then(|b| <[u8; 8]>::try_from(b).ok())
                .map(u64::from_le_bytes)
                .unwrap_or(0);
            let id = rec
                .get(8..40)
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .map(Hash32)
                .unwrap_or(Hash32::ZERO);
            let log_off = rec
                .get(40..48)
                .and_then(|b| <[u8; 8]>::try_from(b).ok())
                .map(u64::from_le_bytes)
                .unwrap_or(u64::MAX);
            if log_off >= log_len {
                return false;
            }
            idx.by_id.insert(id, (height, log_off));
            off = off.saturating_add(48);
        }
        let loaded = u64::try_from(idx.by_id.len()).unwrap_or(0);
        *lock(&self.header_index) = idx;
        // A crash between the log append and the index append leaves the index short.
        let mut n = 0u64;
        if let Ok(file) = std::fs::File::open(self.header_log()) {
            let mut r = std::io::BufReader::new(file);
            loop {
                match read_header_record(&mut r) {
                    Ok(None) => break,
                    Ok(Some(_)) => n = n.saturating_add(1),
                    Err(()) => break,
                }
            }
        }
        loaded == n
    }

    fn rebuild_index(&self) -> Result<(), StoreError> {
        let _g = lock(&self.headers);
        let mut idx = HeaderIndex::new();
        let mut recs: Vec<u8> = Vec::new();
        recs.extend_from_slice(IDX_MAGIC);
        recs.extend_from_slice(&IDX_VERSION.to_le_bytes());
        if let Ok(file) = std::fs::File::open(self.header_log()) {
            let mut r = std::io::BufReader::with_capacity(1 << 20, file);
            let mut offset = 0u64;
            loop {
                match read_header_record(&mut r) {
                    Ok(None) => break,
                    Ok(Some((h, len))) => {
                        let id = h.id();
                        idx.by_id.insert(id, (h.height, offset));
                        recs.extend_from_slice(&h.height.to_le_bytes());
                        recs.extend_from_slice(id.as_bytes());
                        recs.extend_from_slice(&offset.to_le_bytes());
                        offset = offset.saturating_add(len);
                    }
                    Err(()) => break,
                }
            }
        }
        atomic_write(&self.idx_path(), &recs)?;
        *lock(&self.header_index) = idx;
        Ok(())
    }

    fn header_from_index(&self, id: &Hash32) -> Option<BlockHeader> {
        {
            let idx = lock(&self.header_index);
            if let Some(h) = idx.lru.get(id).cloned() {
                return Some(h);
            }
        }
        let offset = lock(&self.header_index).by_id.get(id).map(|(_, o)| *o)?;
        let _g = lock(&self.headers);
        let mut f = std::fs::File::open(self.header_log()).ok()?;
        f.seek(SeekFrom::Start(offset)).ok()?;
        let (h, _) = read_header_record(&mut f).ok()??;
        if h.id() != *id {
            return None;
        }
        lock(&self.header_index).remember(h.clone());
        Some(h)
    }

    fn append_index(&self, headers: &[BlockHeader], start_off: u64) -> Result<(), StoreError> {
        let path = self.idx_path();
        if !path.exists() {
            let mut head = Vec::from(IDX_MAGIC.as_slice());
            head.extend_from_slice(&IDX_VERSION.to_le_bytes());
            atomic_write(&path, &head)?;
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(io)?;
        let mut off = start_off;
        let mut idx = lock(&self.header_index);
        for h in headers {
            let rec = header_record(h);
            let id = h.id();
            idx.by_id.insert(id, (h.height, off));
            idx.remember(h.clone());
            f.write_all(&h.height.to_le_bytes()).map_err(io)?;
            f.write_all(id.as_bytes()).map_err(io)?;
            f.write_all(&off.to_le_bytes()).map_err(io)?;
            off = off.saturating_add(u64::try_from(rec.len()).unwrap_or(0));
        }
        Ok(())
    }

    fn maybe_bulk_flush(&self) -> Result<(), StoreError> {
        if !self.bulk.load(Ordering::Relaxed) {
            return Ok(());
        }
        let n = self
            .unsynced
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if n >= BULK_FSYNC_EVERY {
            self.flush_inner()?;
        }
        Ok(())
    }

    fn flush_inner(&self) -> Result<(), StoreError> {
        self.unsynced.store(0, Ordering::Relaxed);
        if let Ok(d) = std::fs::File::open(self.dir.join("blocks")) {
            let _ = d.sync_all();
        }
        if let Ok(f) = std::fs::File::open(self.dir.join("tip")) {
            let _ = f.sync_all();
        }
        if let Ok(f) = std::fs::File::open(self.header_log()) {
            let _ = f.sync_all();
        }
        if let Ok(f) = std::fs::File::open(self.idx_path()) {
            let _ = f.sync_all();
        }
        if let Some(parent) = self.dir.join("blocks").parent()
            && let Ok(d) = std::fs::File::open(parent)
        {
            let _ = d.sync_all();
        }
        Ok(())
    }

    fn packed_bytes(&self, id: &Hash32, kind: u8) -> Option<Vec<u8>> {
        let st = lock(&self.packs);
        let loc = match kind {
            crate::pack::KIND_EVENTS => *st.events.get(id)?,
            _ => *st.blocks.get(id)?,
        };
        drop(st);
        crate::pack::read_payload(&self.dir, loc, kind)
    }

    fn decode_block_bytes(id: &Hash32, bytes: &[u8]) -> Option<Block> {
        let b = Block::decode_untrusted(bytes).ok()?;
        (b.id() == *id && b.computed_tx_root() == b.header.tx_root).then_some(b)
    }

    fn header_from_block_bytes(id: &Hash32, bytes: &[u8]) -> Option<BlockHeader> {
        let mut r = bbc_types::encode::Reader::new(bytes);
        let h = BlockHeader::decode_from(&mut r).ok()?;
        (h.id() == *id).then_some(h)
    }

    fn block_path(&self, id: &Hash32) -> PathBuf {
        self.dir.join("blocks").join(format!("{}.blk", id.to_hex()))
    }

    /// Path of block `id`'s events file.
    pub fn events_path(&self, id: &Hash32) -> PathBuf {
        self.dir.join("events").join(format!("{}.evt", id.to_hex()))
    }

    fn header_log(&self) -> PathBuf {
        self.dir.join("headers.log")
    }

    /// Path of the snapshot after block `id` at `height` (tests corrupt it on purpose).
    pub fn snapshot_path(&self, height: u64, id: &Hash32) -> PathBuf {
        self.dir
            .join("snapshots")
            .join(format!("{height:020}-{}.snap", id.to_hex()))
    }
}

fn parse_snapshot_name(name: &str) -> Option<(u64, Hash32)> {
    if name.len() > MAX_SNAPSHOT_NAME {
        return None;
    }
    let stem = name.strip_suffix(".snap")?;
    let (h, id) = stem.split_once('-')?;
    let height: u64 = h.parse().ok()?;
    let b = hex::decode(id).ok()?;
    let id = <[u8; 32]>::try_from(b.as_slice()).ok()?;
    Some((height, Hash32(id)))
}

impl ChainStore for FileStore {
    fn put_block(&self, block: &Block) -> Result<(), StoreError> {
        let id = block.id();
        let path = self.block_path(&id);
        let _g = lock(&self.write);
        // Idempotent, but a damaged existing file (bad disk, manual edit) is replaced
        // rather than trusted forever. A packed body counts as present.
        if self.get_block(&id).is_some() {
            return Ok(());
        }
        if self.bulk.load(Ordering::Relaxed) {
            atomic_write_unsynced(&path, &block.to_canonical_bytes())?;
            self.maybe_bulk_flush()?;
            Ok(())
        } else {
            atomic_write(&path, &block.to_canonical_bytes())
        }
    }

    fn get_block(&self, id: &Hash32) -> Option<Block> {
        if let Some(bytes) = read_capped(&self.block_path(id), MAX_BLOCK_BYTES)
            && let Some(b) = Self::decode_block_bytes(id, &bytes)
        {
            return Some(b);
        }
        let bytes = self.packed_bytes(id, crate::pack::KIND_BLOCK)?;
        Self::decode_block_bytes(id, &bytes)
    }

    fn has_block(&self, id: &Hash32) -> bool {
        self.block_path(id).exists() || lock(&self.packs).has_block(id)
    }

    fn remove_block(&self, id: &Hash32) -> Result<(), StoreError> {
        let _g = lock(&self.write);
        let _ = std::fs::remove_file(self.events_path(id));
        match std::fs::remove_file(self.block_path(id)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io(e)),
        }
        let mut st = lock(&self.packs);
        crate::pack::forget(&self.dir, &mut st, id)
    }

    fn put_tip(&self, id: &Hash32) -> Result<(), StoreError> {
        let _g = lock(&self.write);
        if self.bulk.load(Ordering::Relaxed) {
            atomic_write_unsynced(&self.dir.join("tip"), id.as_bytes())
        } else {
            atomic_write(&self.dir.join("tip"), id.as_bytes())
        }
    }

    fn tip(&self) -> Option<Hash32> {
        let b = read_capped(&self.dir.join("tip"), 32)?;
        <[u8; 32]>::try_from(b.as_slice()).ok().map(Hash32)
    }

    fn get_header(&self, id: &Hash32) -> Option<BlockHeader> {
        // The header is the fixed-size prefix of the block encoding; its id authenticates it.
        if let Ok(f) = std::fs::File::open(self.block_path(id)) {
            let mut buf = Vec::new();
            if f.take(u64::try_from(MAX_HEADER_BYTES).ok()?)
                .read_to_end(&mut buf)
                .is_ok()
                && let Some(h) = Self::header_from_block_bytes(id, &buf)
            {
                return Some(h);
            }
        }
        if let Some(bytes) = self.packed_bytes(id, crate::pack::KIND_BLOCK)
            && let Some(h) = Self::header_from_block_bytes(id, &bytes)
        {
            return Some(h);
        }
        // Pruned body: the on-disk header index still yields the header.
        self.header_from_index(id).filter(|h| h.id() == *id)
    }

    fn append_headers(&self, headers: &[BlockHeader]) -> Result<(), StoreError> {
        let mut buf = Vec::new();
        for h in headers {
            buf.extend_from_slice(&header_record(h));
        }
        let _g = lock(&self.headers);
        let start_off = std::fs::metadata(self.header_log())
            .map(|m| m.len())
            .unwrap_or(0);
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.header_log())
            .map_err(io)?;
        // No fsync: the log is a cache. A lost or torn tail is cut off at the next start
        // and the missing headers are read back from the block files.
        f.write_all(&buf).map_err(io)?;
        drop(f);
        self.append_index(headers, start_off)
    }

    fn for_each_header(&self, f: &mut dyn FnMut(BlockHeader) -> bool) -> u64 {
        let _g = lock(&self.headers);
        let Ok(file) = std::fs::File::open(self.header_log()) else {
            return 0;
        };
        let mut r = std::io::BufReader::with_capacity(1 << 20, file);
        let (n, cut) = visit_log(&mut r, f);
        if let Some(good) = cut
            && let Ok(file) = std::fs::OpenOptions::new()
                .write(true)
                .open(self.header_log())
        {
            let _ = file.set_len(good);
            drop(_g);
            let _ = self.rebuild_index();
        }
        n
    }

    fn rewrite_headers(
        &self,
        headers: &mut dyn Iterator<Item = BlockHeader>,
    ) -> Result<(), StoreError> {
        let _g = lock(&self.headers);
        let mut collected = Vec::new();
        atomic_write_with(
            &self.header_log(),
            &mut |w| {
                for h in &mut *headers {
                    w.write_all(&header_record(&h))?;
                    collected.push(h);
                }
                Ok(())
            },
            true,
        )?;
        let mut recs: Vec<u8> = Vec::new();
        recs.extend_from_slice(IDX_MAGIC);
        recs.extend_from_slice(&IDX_VERSION.to_le_bytes());
        let mut idx = HeaderIndex::new();
        let mut offset = 0u64;
        for h in &collected {
            let rec = header_record(h);
            let id = h.id();
            idx.by_id.insert(id, (h.height, offset));
            recs.extend_from_slice(&h.height.to_le_bytes());
            recs.extend_from_slice(id.as_bytes());
            recs.extend_from_slice(&offset.to_le_bytes());
            offset = offset.saturating_add(u64::try_from(rec.len()).unwrap_or(0));
        }
        atomic_write(&self.idx_path(), &recs)?;
        *lock(&self.header_index) = idx;
        Ok(())
    }

    fn put_snapshot(
        &self,
        height: u64,
        id: &Hash32,
        write: SnapshotWriter<'_>,
    ) -> Result<(), StoreError> {
        let _g = lock(&self.write);
        atomic_write_with(&self.snapshot_path(height, id), write, true)
    }

    fn snapshots(&self) -> Vec<(u64, Hash32)> {
        let mut v: Vec<(u64, Hash32)> = std::fs::read_dir(self.dir.join("snapshots"))
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| e.file_name().to_str().and_then(parse_snapshot_name))
                    .collect()
            })
            .unwrap_or_default();
        v.sort_unstable_by(|a, b| b.cmp(a));
        v
    }

    fn open_snapshot(&self, height: u64, id: &Hash32) -> Option<Box<dyn BufRead + Send>> {
        let f = std::fs::File::open(self.snapshot_path(height, id)).ok()?;
        Some(Box::new(std::io::BufReader::with_capacity(1 << 20, f)))
    }

    fn remove_snapshot(&self, height: u64, id: &Hash32) -> Result<(), StoreError> {
        let _g = lock(&self.write);
        match std::fs::remove_file(self.snapshot_path(height, id)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io(e)),
        }
    }

    fn put_events(&self, id: &Hash32, bytes: &[u8]) -> Result<(), StoreError> {
        let path = self.events_path(id);
        let _g = lock(&self.write);
        // Deterministic per block: keep an existing file unless it is unreadable. A
        // damaged one is caught by the reader's receipts-root check and rewritten here
        // the next time the block is connected.
        if read_capped(&path, crate::events::MAX_FILE_BYTES).as_deref() == Some(bytes) {
            return Ok(());
        }
        atomic_write(&path, bytes)
    }

    fn get_events(&self, id: &Hash32) -> Option<Vec<u8>> {
        if let Some(b) = read_capped(&self.events_path(id), crate::events::MAX_FILE_BYTES) {
            return Some(b);
        }
        self.packed_bytes(id, crate::pack::KIND_EVENTS)
            .filter(|b| b.len() <= crate::events::MAX_FILE_BYTES)
    }

    fn pack_block(&self, id: &Hash32) -> Result<(), StoreError> {
        let blk_path = self.block_path(id);
        let evt_path = self.events_path(id);
        let has_loose_blk = blk_path.exists();
        let has_loose_evt = evt_path.exists();
        if !has_loose_blk && !has_loose_evt {
            return Ok(());
        }
        let _g = lock(&self.write);
        let Some(block) = self.get_block(id) else {
            return Ok(());
        };
        let bytes = block.to_canonical_bytes();
        let events = self.get_events(id);
        {
            let mut st = lock(&self.packs);
            crate::pack::pack_one(&self.dir, &mut st, id, &bytes, events.as_deref())?;
        }
        // Loose files are removed only after the packfile is fsynced.
        let _ = std::fs::remove_file(blk_path);
        let _ = std::fs::remove_file(evt_path);
        Ok(())
    }

    fn pack_blocks(&self, ids: &[Hash32]) -> Result<u64, StoreError> {
        const CHUNK_BLOCKS: usize = 1_000;
        let pending: Vec<Hash32> = ids
            .iter()
            .copied()
            .filter(|id| self.block_path(id).exists() || self.events_path(id).exists())
            .collect();
        let total = pending.len();
        if total == 0 {
            return Ok(0);
        }
        if total == 1
            && let Some(only) = pending.first()
        {
            self.pack_block(only)?;
            return Ok(1);
        }

        let started = std::time::Instant::now();
        tracing::info!(
            target: "bbc_node::store",
            total,
            "packing finalized loose blocks into packfiles"
        );
        let _g = lock(&self.write);
        let mut st = lock(&self.packs);
        let mut writer: Option<crate::pack::PackWriter> = None;
        let mut done = 0usize;

        for chunk in pending.chunks(CHUNK_BLOCKS) {
            let mut to_remove: Vec<Hash32> = Vec::with_capacity(chunk.len());
            let mut need_index_flush = false;
            for id in chunk {
                let blk_bytes = if st.has_block(id) {
                    None
                } else {
                    read_capped(&self.block_path(id), MAX_BLOCK_BYTES)
                        .and_then(|raw| Self::decode_block_bytes(id, &raw))
                        .map(|b| b.to_canonical_bytes())
                };
                let evt_bytes = if st.events.contains_key(id) {
                    None
                } else {
                    read_capped(&self.events_path(id), crate::events::MAX_FILE_BYTES)
                };
                if blk_bytes.is_none() && !st.has_block(id) && evt_bytes.is_none() {
                    continue;
                }
                let out = crate::pack::pack_one_unsynced(
                    &mut writer,
                    &self.dir,
                    &mut st,
                    id,
                    blk_bytes.as_deref(),
                    evt_bytes.as_deref(),
                )?;
                if out.unpruned {
                    need_index_flush = true;
                }
                to_remove.push(*id);
            }
            // Fsync the packfile once for the entire chunk before removing loose files.
            crate::pack::sync_writer(&mut writer)?;
            if need_index_flush {
                crate::pack::flush_index(&self.dir, &mut st)?;
            }
            for id in &to_remove {
                let _ = std::fs::remove_file(self.block_path(id));
                let _ = std::fs::remove_file(self.events_path(id));
            }
            done = done.saturating_add(chunk.len());
            let pct = done.saturating_mul(100).checked_div(total).unwrap_or(100);
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            tracing::info!(
                target: "bbc_node::store",
                packed = done,
                total,
                pct,
                elapsed_ms,
                "block packing progress"
            );
        }

        // Write the pack index once at the end of the migration.
        crate::pack::flush_index(&self.dir, &mut st)?;
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        tracing::info!(
            target: "bbc_node::store",
            packed = done,
            active_pack = st.active,
            active_len = st.active_len,
            elapsed_ms,
            "block packing complete"
        );
        Ok(u64::try_from(done).unwrap_or(u64::MAX))
    }

    fn prune_body(&self, id: &Hash32) -> Result<(), StoreError> {
        self.remove_block(id)
    }

    fn sync_headers(&self) -> Result<(), StoreError> {
        let _g = lock(&self.headers);
        match std::fs::OpenOptions::new()
            .write(true)
            .open(self.header_log())
        {
            Ok(f) => f.sync_all().map_err(io),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io(e)),
        }
    }

    fn compact_packs(&self) -> Result<(), StoreError> {
        let _g = lock(&self.write);
        let mut st = lock(&self.packs);
        crate::pack::compact(&self.dir, &mut st)
    }

    fn set_bulk(&self, on: bool) {
        if !on {
            let _ = self.flush_inner();
        }
        self.bulk.store(on, Ordering::Relaxed);
    }

    fn flush(&self) -> Result<(), StoreError> {
        self.flush_inner()
    }

    fn header_index_len(&self) -> u64 {
        u64::try_from(lock(&self.header_index).by_id.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bbc_types::BlockHeader;

    fn block(n: u8) -> Block {
        let header = BlockHeader {
            version: 1,
            chain_id: 3,
            height: u64::from(n),
            prev_id: Hash32([n; 32]),
            timestamp: 5,
            tx_root: Hash32::ZERO,
            state_root: Hash32::ZERO,
            receipts_root: Hash32::ZERO,
            target: bbc_types::U256::from(7u8),
            base_fee: 1,
            gas_used: 0,
            gas_limit: 9,
            nonce: 0,
            mix_hash: Hash32::ZERO,
        };
        let mut b = Block {
            header,
            coinbase: Vec::new(),
            txs: Vec::new(),
        };
        b.header.tx_root = b.computed_tx_root();
        b
    }

    fn exercise(s: &dyn ChainStore) {
        let b = block(1);
        assert!(!s.has_block(&b.id()));
        s.put_block(&b).unwrap();
        s.put_block(&b).unwrap();
        assert_eq!(s.get_block(&b.id()), Some(b.clone()));
        s.put_tip(&b.id()).unwrap();
        assert_eq!(s.tip(), Some(b.id()));
        s.remove_block(&b.id()).unwrap();
        s.remove_block(&b.id()).unwrap();
        assert_eq!(s.get_block(&b.id()), None);
    }

    #[test]
    fn mem_and_file_stores_behave_alike() {
        exercise(&MemStore::new());
        let dir = std::env::temp_dir().join(format!("bbc-store-test-{}", std::process::id()));
        let fs = FileStore::open(&dir).unwrap();
        exercise(&fs);
        // A corrupted file is not trusted.
        let b = block(2);
        fs.put_block(&b).unwrap();
        std::fs::write(fs.block_path(&b.id()), b"garbage").unwrap();
        assert_eq!(fs.get_block(&b.id()), None);
        // Storing it again repairs the damaged file.
        fs.put_block(&b).unwrap();
        assert_eq!(fs.get_block(&b.id()), Some(b.clone()));
        // A file renamed to another id is not trusted either.
        let c = block(3);
        std::fs::write(fs.block_path(&c.id()), block(4).to_canonical_bytes()).unwrap();
        assert_eq!(fs.get_block(&c.id()), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_store_reads_loose_blocks_and_packs_them() {
        let dir = std::env::temp_dir().join(format!("bbc-store-pack-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let fs = FileStore::open(&dir).unwrap();
        let b = block(5);
        fs.put_block(&b).unwrap();
        fs.put_events(&b.id(), b"evt-bytes").unwrap();
        fs.append_headers(std::slice::from_ref(&b.header)).unwrap();
        assert!(fs.block_path(&b.id()).exists());
        fs.pack_block(&b.id()).unwrap();
        assert!(
            !fs.block_path(&b.id()).exists(),
            "loose file removed after pack"
        );
        assert_eq!(fs.get_block(&b.id()), Some(b.clone()));
        assert_eq!(fs.get_events(&b.id()).as_deref(), Some(&b"evt-bytes"[..]));
        assert_eq!(fs.get_header(&b.id()).map(|h| h.height), Some(5));
        // Reopen: packed body still readable (backward compatible with a packed dir).
        drop(fs);
        let fs = FileStore::open(&dir).unwrap();
        assert_eq!(fs.get_block(&b.id()), Some(b.clone()));
        // Prune drops the body; the header log still serves the header.
        fs.prune_body(&b.id()).unwrap();
        assert_eq!(fs.get_block(&b.id()), None);
        assert!(!fs.has_block(&b.id()));
        assert_eq!(fs.get_header(&b.id()).map(|h| h.id()), Some(b.id()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn existing_loose_dir_opens_without_migration() {
        let dir = std::env::temp_dir().join(format!("bbc-store-loose-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("blocks")).unwrap();
        std::fs::create_dir_all(dir.join("snapshots")).unwrap();
        std::fs::create_dir_all(dir.join("events")).unwrap();
        let b = block(6);
        std::fs::write(
            dir.join("blocks").join(format!("{}.blk", b.id().to_hex())),
            b.to_canonical_bytes(),
        )
        .unwrap();
        let fs = FileStore::open(&dir).unwrap();
        assert_eq!(fs.get_block(&b.id()), Some(b));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_store_batch_pack_and_crash_recovery() {
        let dir = std::env::temp_dir().join(format!("bbc-store-batch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let fs = FileStore::open(&dir).unwrap();
        let blocks: Vec<Block> = (1u8..=25).map(block).collect();
        let ids: Vec<Hash32> = blocks.iter().map(Block::id).collect();
        for (i, b) in blocks.iter().enumerate() {
            fs.put_block(b).unwrap();
            fs.put_events(&b.id(), format!("ev-{i}").as_bytes())
                .unwrap();
        }
        // Pack first 10 via pack_blocks, then simulate a mid-migration crash: append
        // blocks 11..=15 without index flush + torn bytes, leaving loose files 11..=25.
        assert_eq!(fs.pack_blocks(&ids[..10]).unwrap(), 10);
        for b in &blocks[..10] {
            assert!(!fs.block_path(&b.id()).exists());
            assert!(!fs.events_path(&b.id()).exists());
        }
        {
            let mut st = lock(&fs.packs);
            let mut writer = None;
            for b in &blocks[10..15] {
                crate::pack::pack_one_unsynced(
                    &mut writer,
                    &fs.dir,
                    &mut st,
                    &b.id(),
                    Some(&b.to_canonical_bytes()),
                    None,
                )
                .unwrap();
            }
            crate::pack::sync_writer(&mut writer).unwrap();
            let active = st.active.unwrap();
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(fs.dir.join("packs").join(format!("pack-{active:06}.dat")))
                .unwrap();
            f.write_all(b"torn-tail-after-crash").unwrap();
            f.sync_all().unwrap();
        }
        drop(fs);

        // Reopen and finish migrating all 25 ids.
        let fs = FileStore::open(&dir).unwrap();
        let remaining = fs.pack_blocks(&ids).unwrap();
        assert_eq!(remaining, 15);
        for (i, b) in blocks.iter().enumerate() {
            assert!(!fs.block_path(&b.id()).exists());
            assert!(!fs.events_path(&b.id()).exists());
            assert_eq!(fs.get_block(&b.id()), Some(b.clone()));
            assert_eq!(
                fs.get_events(&b.id()).as_deref(),
                Some(format!("ev-{i}").as_bytes())
            );
        }
        // Second call is an instant no-op.
        assert_eq!(fs.pack_blocks(&ids).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn header_index_lookup_restart_and_rebuild() {
        let dir = std::env::temp_dir().join(format!("bbc-store-hidx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let fs = FileStore::open(&dir).unwrap();
        let a = block(7);
        let b = block(8);
        fs.append_headers(&[a.header.clone(), b.header.clone()])
            .unwrap();
        assert_eq!(fs.header_index_len(), 2);
        assert_eq!(fs.get_header(&a.id()).map(|h| h.height), Some(7));
        assert_eq!(fs.get_header(&b.id()).map(|h| h.id()), Some(b.id()));
        drop(fs);
        // Restart uses the on-disk index.
        let fs = FileStore::open(&dir).unwrap();
        assert_eq!(fs.header_index_len(), 2);
        assert_eq!(fs.get_header(&b.id()).map(|h| h.height), Some(8));
        drop(fs);
        // Missing / corrupt index is rebuilt from headers.log (beta.3.1 datadir).
        std::fs::remove_file(dir.join("headers.idx")).unwrap();
        let fs = FileStore::open(&dir).unwrap();
        assert_eq!(fs.header_index_len(), 2);
        assert_eq!(fs.get_header(&a.id()).map(|h| h.id()), Some(a.id()));
        std::fs::write(dir.join("headers.idx"), b"torn").unwrap();
        drop(fs);
        let fs = FileStore::open(&dir).unwrap();
        assert_eq!(fs.header_index_len(), 2);
        // Bulk writes stay readable after flush.
        fs.set_bulk(true);
        let c = block(9);
        fs.put_block(&c).unwrap();
        fs.put_tip(&c.id()).unwrap();
        fs.flush().unwrap();
        fs.set_bulk(false);
        assert_eq!(fs.get_block(&c.id()), Some(c.clone()));
        assert_eq!(fs.tip(), Some(c.id()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
