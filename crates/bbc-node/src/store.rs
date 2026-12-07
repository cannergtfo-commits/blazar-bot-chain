//! Block storage behind a trait (T3/T8 persistence).
//!
//! There is no state database yet (T4 brings the JMT). The node keeps **state in memory**
//! and rebuilds it by replaying stored blocks from genesis at start-up; reorgs restore a
//! bounded in-memory snapshot and replay forward. What is persisted is only what cannot
//! be recomputed: block bodies (header included) and the active-tip pointer. A JMT-backed
//! state store slots in behind [`ChainStore`] (plus a state trait) without touching the
//! chain manager's logic.
//!
//! [`FileStore`] writes each block to `<dir>/blocks/<id>.blk` (and the tip to `<dir>/tip`)
//! via write-to-temp, fsync, rename (atomic on POSIX), and re-verifies the id when reading, so a torn or edited
//! file is ignored instead of trusted. Reads are capped at `MAX_BLOCK_BYTES`.

use bbc_types::block::MAX_BLOCK_BYTES;
use bbc_types::encode::Canonical;
use bbc_types::{Block, Hash32};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Storage errors (never carry file contents).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// I/O failure.
    #[error("store i/o error: {0}")]
    Io(String),
}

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
}

/// In-memory store (tests, `data_dir = None`).
#[derive(Default)]
pub struct MemStore {
    blocks: Mutex<BTreeMap<Hash32, Block>>,
    tip: Mutex<Option<Hash32>>,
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
        Ok(())
    }
    fn put_tip(&self, id: &Hash32) -> Result<(), StoreError> {
        *lock(&self.tip) = Some(*id);
        Ok(())
    }
    fn tip(&self) -> Option<Hash32> {
        *lock(&self.tip)
    }
}

/// Simple on-disk store (one file per block plus a `tip` file).
pub struct FileStore {
    dir: PathBuf,
    /// Serialises writers of the same file.
    write: Mutex<()>,
}

fn io(e: std::io::Error) -> StoreError {
    StoreError::Io(e.kind().to_string())
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::File::create(&tmp).map_err(io)?;
        f.write_all(bytes).map_err(io)?;
        f.sync_all().map_err(io)?;
    }
    std::fs::rename(&tmp, path).map_err(io)?;
    if let Some(parent) = path.parent()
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
        Ok(FileStore {
            dir: dir.to_path_buf(),
            write: Mutex::new(()),
        })
    }

    fn block_path(&self, id: &Hash32) -> PathBuf {
        self.dir.join("blocks").join(format!("{}.blk", id.to_hex()))
    }
}

impl ChainStore for FileStore {
    fn put_block(&self, block: &Block) -> Result<(), StoreError> {
        let id = block.id();
        let path = self.block_path(&id);
        let _g = lock(&self.write);
        // Idempotent, but a damaged existing file (bad disk, manual edit) is replaced
        // rather than trusted forever.
        if path.exists() && self.get_block(&id).is_some() {
            return Ok(());
        }
        atomic_write(&path, &block.to_canonical_bytes())
    }

    fn get_block(&self, id: &Hash32) -> Option<Block> {
        let bytes = read_capped(&self.block_path(id), MAX_BLOCK_BYTES)?;
        let b = Block::decode_untrusted(&bytes).ok()?;
        (b.id() == *id && b.computed_tx_root() == b.header.tx_root).then_some(b)
    }

    fn has_block(&self, id: &Hash32) -> bool {
        self.block_path(id).exists()
    }

    fn remove_block(&self, id: &Hash32) -> Result<(), StoreError> {
        let _g = lock(&self.write);
        match std::fs::remove_file(self.block_path(id)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io(e)),
        }
    }

    fn put_tip(&self, id: &Hash32) -> Result<(), StoreError> {
        let _g = lock(&self.write);
        atomic_write(&self.dir.join("tip"), id.as_bytes())
    }

    fn tip(&self) -> Option<Hash32> {
        let b = read_capped(&self.dir.join("tip"), 32)?;
        <[u8; 32]>::try_from(b.as_slice()).ok().map(Hash32)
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
}
