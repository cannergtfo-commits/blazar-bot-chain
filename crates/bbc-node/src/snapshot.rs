//! Persistent state snapshots (start-up without a full replay; HoS T3 review L5).
//!
//! Every `limits.state_snapshot_interval` blocks the chain manager streams the state after
//! the active block at that height, plus the included-transaction index, through
//! [`crate::store::ChainStore::put_snapshot`] (atomic: temp file, fsync, rename). At
//! start-up the newest snapshot that passes **all** of these checks is loaded and only the
//! blocks above it are replayed; on any failure the next older snapshot is tried, and
//! finally the full replay from genesis:
//!
//! 1. integrity: the trailing SHA3-256 (domain tag [`SNAPSHOT_TAG`]) over every byte
//!    before it matches, the file ends right after it, and every section is canonical
//!    (strictly increasing keys, bounded field lengths);
//! 2. identity: network chain id and genesis id equal ours, and the height / block id in
//!    the file equal the ones the store listed it under;
//! 3. state: the state root recomputed from the loaded records equals the root in the
//!    file **and** the `state_root` of the canonical (active-chain) header at that height.
//!
//! Trust model: the state is authenticated by consensus data (3: a header on the active
//! chain commits to it). The transaction index (RPC-only data, not consensus) is covered
//! by the integrity hash only, i.e. local disk is trusted as long as its hashes match.
//!
//! Format v1 (little-endian, `bytes` = `u32` length + data), designed so a future JMT can
//! bulk-load or export the same sorted leaf stream:
//! `magic "BBCSNAP1" | u32 version | u32 chain_id | genesis_id | u64 height | block_id |
//! state_root | u64 n, n × account | u64 n, n × slot | u64 n, n × code | u64 n, n × tx |
//! SHA3-256 trailer`.

use bbc_runtime::{ExecFailure, Receipt, TxStatus};
use bbc_state::{Account, MemoryState, StateWrite};
use bbc_types::{Address, Amount, Hash32};
use sha3::{Digest, Sha3_256};
use std::collections::HashMap;
use std::io::{BufRead, Write};

/// File magic.
pub const MAGIC: &[u8; 8] = b"BBCSNAP1";
/// Format version.
pub const VERSION: u32 = 1;
/// Domain tag of the integrity hash.
pub const SNAPSHOT_TAG: &str = "BBC/node/state-snapshot/v1";
/// Max bytes of a storage key.
const MAX_KEY: usize = 64 * 1024;
/// Max bytes of a storage value or code blob.
const MAX_BLOB: usize = 16 * 1024 * 1024;
/// Max bytes of an authorization public key.
const MAX_PK: usize = 16 * 1024;
/// Max snapshot size read (bounds a corrupt length field's damage).
const MAX_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// Status of an included transaction (what the RPC reports).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptStatus {
    /// The action took effect.
    Success,
    /// Contract reverted.
    Reverted,
    /// Out of gas.
    OutOfGas,
    /// Other VM / execution failure.
    Failed,
    /// Storage deposit limit exceeded.
    StorageDepositLimit,
    /// Vault action failed.
    VaultFailed,
}

impl ReceiptStatus {
    fn from_status(s: &TxStatus) -> Self {
        match s {
            TxStatus::Success => Self::Success,
            TxStatus::Failed(ExecFailure::Revert(_)) => Self::Reverted,
            TxStatus::Failed(ExecFailure::OutOfGas) => Self::OutOfGas,
            TxStatus::Failed(ExecFailure::Failed(_)) => Self::Failed,
            TxStatus::Failed(ExecFailure::StorageDepositLimit) => Self::StorageDepositLimit,
            TxStatus::Failed(ExecFailure::Vault(_)) => Self::VaultFailed,
        }
    }
    fn tag(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::Reverted => 1,
            Self::OutOfGas => 2,
            Self::Failed => 3,
            Self::StorageDepositLimit => 4,
            Self::VaultFailed => 5,
        }
    }
    fn from_tag(t: u8) -> Option<Self> {
        Some(match t {
            0 => Self::Success,
            1 => Self::Reverted,
            2 => Self::OutOfGas,
            3 => Self::Failed,
            4 => Self::StorageDepositLimit,
            5 => Self::VaultFailed,
            _ => return None,
        })
    }
    /// RPC status string (same strings as `bbc_rpc::mock::receipt_status`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Reverted => "reverted",
            Self::OutOfGas => "out_of_gas",
            Self::Failed => "failed",
            Self::StorageDepositLimit => "storage_deposit_limit",
            Self::VaultFailed => "vault_failed",
        }
    }
}

/// The parts of a receipt the node keeps per included transaction (no events, no revert
/// data: the RPC does not serve them, and they would make the index unbounded per tx).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptSummary {
    /// Status.
    pub status: ReceiptStatus,
    /// Gas used.
    pub gas_used: u64,
    /// Base fee paid.
    pub base_fee: u128,
    /// Miner-pool half of the base fee.
    pub base_fee_to_miner_pool: u128,
    /// Vault half of the base fee.
    pub base_fee_to_vault: u128,
    /// Tip.
    pub tip: u128,
    /// Storage deposit charged.
    pub storage_deposit_charged: u128,
    /// Storage deposit refunded.
    pub storage_deposit_refunded: u128,
    /// Deployed contract.
    pub contract_address: Option<Address>,
}

impl ReceiptSummary {
    /// Summarise a receipt.
    pub fn from_receipt(r: &Receipt) -> Self {
        ReceiptSummary {
            status: ReceiptStatus::from_status(&r.status),
            gas_used: r.gas_used,
            base_fee: r.base_fee,
            base_fee_to_miner_pool: r.base_fee_to_miner_pool,
            base_fee_to_vault: r.base_fee_to_vault,
            tip: r.tip,
            storage_deposit_charged: r.storage_deposit_charged,
            storage_deposit_refunded: r.storage_deposit_refunded,
            contract_address: r.contract_address,
        }
    }

    /// A receipt with these amounts (status detail and events are not kept).
    pub fn to_receipt(&self, txid: Hash32) -> Receipt {
        let status = match self.status {
            ReceiptStatus::Success => TxStatus::Success,
            ReceiptStatus::Reverted => TxStatus::Failed(ExecFailure::Revert(Vec::new())),
            ReceiptStatus::OutOfGas => TxStatus::Failed(ExecFailure::OutOfGas),
            ReceiptStatus::StorageDepositLimit => {
                TxStatus::Failed(ExecFailure::StorageDepositLimit)
            }
            ReceiptStatus::Failed | ReceiptStatus::VaultFailed => {
                TxStatus::Failed(ExecFailure::Failed(String::new()))
            }
        };
        Receipt {
            txid,
            status,
            gas_used: self.gas_used,
            base_fee: self.base_fee,
            base_fee_to_miner_pool: self.base_fee_to_miner_pool,
            base_fee_to_vault: self.base_fee_to_vault,
            tip: self.tip,
            storage_deposit_charged: self.storage_deposit_charged,
            storage_deposit_refunded: self.storage_deposit_refunded,
            contract_address: self.contract_address,
            events: Vec::new(),
        }
    }
}

/// Where an included transaction lives (the raw bytes are read from the block on demand).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxLoc {
    /// Block id.
    pub block: Hash32,
    /// Height.
    pub height: u64,
    /// Position in the block's transaction list.
    pub index: u32,
    /// Receipt summary.
    pub receipt: ReceiptSummary,
}

/// Why a snapshot was not used (logged; never carries file contents).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotError {
    /// Missing file or read error.
    #[error("snapshot i/o error")]
    Io,
    /// Bad structure (truncated, bad magic/version, non-canonical order, oversize field).
    #[error("snapshot format error: {0}")]
    Format(&'static str),
    /// Integrity hash mismatch.
    #[error("snapshot integrity hash mismatch")]
    Integrity,
    /// Valid file, but not ours or not consistent with the chain.
    #[error("snapshot mismatch: {0}")]
    Mismatch(&'static str),
}

/// What identifies a snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotMeta {
    /// Chain id.
    pub chain_id: u32,
    /// Genesis id.
    pub genesis_id: Hash32,
    /// Height of the block the state is after.
    pub height: u64,
    /// That block's id.
    pub block_id: Hash32,
    /// State root after that block.
    pub state_root: Hash32,
}

/// A loaded, integrity-checked snapshot whose recomputed root equals `meta.state_root`.
pub struct Loaded {
    /// Identity.
    pub meta: SnapshotMeta,
    /// State.
    pub state: MemoryState,
    /// Included-transaction index up to `meta.height`.
    pub txs: HashMap<Hash32, TxLoc>,
}

fn start_hash() -> Sha3_256 {
    let mut h = Sha3_256::new();
    let tag = SNAPSHOT_TAG.as_bytes();
    h.update([u8::try_from(tag.len()).unwrap_or(u8::MAX)]);
    h.update(tag);
    h
}

struct HashWriter<'a> {
    inner: &'a mut dyn Write,
    h: Sha3_256,
    n: u64,
}

impl Write for HashWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let k = self.inner.write(buf)?;
        let done = buf.get(..k).unwrap_or(buf);
        self.h.update(done);
        self.n = self.n.saturating_add(u64::try_from(k).unwrap_or(u64::MAX));
        Ok(k)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn put_bytes(w: &mut dyn Write, b: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(b.len())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "field too long"))?;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(b)
}

fn put_opt32(w: &mut dyn Write, v: Option<&[u8; 32]>) -> std::io::Result<()> {
    match v {
        Some(b) => {
            w.write_all(&[1])?;
            w.write_all(b)
        }
        None => w.write_all(&[0]),
    }
}

fn count(n: usize) -> [u8; 8] {
    u64::try_from(n).unwrap_or(u64::MAX).to_le_bytes()
}

/// Stream a snapshot of `state` (after block `block_id` at `height`) and the tx index.
/// Returns the bytes written.
pub fn write(
    w: &mut dyn Write,
    chain_id: u32,
    genesis_id: &Hash32,
    height: u64,
    block_id: &Hash32,
    state: &MemoryState,
    txs: &HashMap<Hash32, TxLoc>,
) -> std::io::Result<u64> {
    let mut hw = HashWriter {
        inner: w,
        h: start_hash(),
        n: 0,
    };
    let w = &mut hw;
    w.write_all(MAGIC)?;
    w.write_all(&VERSION.to_le_bytes())?;
    w.write_all(&chain_id.to_le_bytes())?;
    w.write_all(genesis_id.as_bytes())?;
    w.write_all(&height.to_le_bytes())?;
    w.write_all(block_id.as_bytes())?;
    w.write_all(state.state_root().as_bytes())?;

    w.write_all(&count(state.accounts().count()))?;
    for (a, acct) in state.accounts() {
        w.write_all(&a.0)?;
        w.write_all(&acct.nonce.to_le_bytes())?;
        w.write_all(&acct.balance.0.to_le_bytes())?;
        w.write_all(&acct.storage_deposit.0.to_le_bytes())?;
        w.write_all(&acct.key_epoch.to_le_bytes())?;
        put_opt32(w, acct.code_hash.as_ref().map(|h| &h.0))?;
        match &acct.auth_key {
            Some((scheme, pk)) => {
                w.write_all(&[1, *scheme])?;
                put_bytes(w, pk)?;
            }
            None => w.write_all(&[0])?,
        }
    }
    w.write_all(&count(state.slots().count()))?;
    for (c, k, v) in state.slots() {
        w.write_all(&c.0)?;
        put_bytes(w, k)?;
        put_bytes(w, v)?;
    }
    w.write_all(&count(state.codes().count()))?;
    for (h, c) in state.codes() {
        w.write_all(&h.0)?;
        put_bytes(w, c)?;
    }
    let mut ids: Vec<&Hash32> = txs.keys().collect();
    ids.sort_unstable();
    w.write_all(&count(ids.len()))?;
    for id in ids {
        let Some(t) = txs.get(id) else { continue };
        let r = &t.receipt;
        w.write_all(&id.0)?;
        w.write_all(&t.block.0)?;
        w.write_all(&t.height.to_le_bytes())?;
        w.write_all(&t.index.to_le_bytes())?;
        w.write_all(&[r.status.tag()])?;
        w.write_all(&r.gas_used.to_le_bytes())?;
        for v in [
            r.base_fee,
            r.base_fee_to_miner_pool,
            r.base_fee_to_vault,
            r.tip,
            r.storage_deposit_charged,
            r.storage_deposit_refunded,
        ] {
            w.write_all(&v.to_le_bytes())?;
        }
        put_opt32(w, r.contract_address.as_ref().map(|a| &a.0))?;
    }
    let digest = hw.h.clone().finalize();
    let n = hw.n;
    hw.inner.write_all(digest.as_slice())?;
    hw.inner.flush()?;
    Ok(n.saturating_add(32))
}

struct HashReader<'a> {
    inner: &'a mut dyn BufRead,
    h: Sha3_256,
    n: u64,
}

type R<T> = Result<T, SnapshotError>;

impl HashReader<'_> {
    fn fill(&mut self, buf: &mut [u8]) -> R<()> {
        let len = u64::try_from(buf.len()).map_err(|_| SnapshotError::Format("length"))?;
        self.n = self.n.saturating_add(len);
        if self.n > MAX_SNAPSHOT_BYTES {
            return Err(SnapshotError::Format("too large"));
        }
        self.inner.read_exact(buf).map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof => SnapshotError::Format("truncated"),
            _ => SnapshotError::Io,
        })?;
        self.h.update(&*buf);
        Ok(())
    }
    fn arr<const N: usize>(&mut self) -> R<[u8; N]> {
        let mut b = [0u8; N];
        self.fill(&mut b)?;
        Ok(b)
    }
    fn u8(&mut self) -> R<u8> {
        Ok(self.arr::<1>()?.first().copied().unwrap_or(0))
    }
    fn u32(&mut self) -> R<u32> {
        Ok(u32::from_le_bytes(self.arr()?))
    }
    fn u64(&mut self) -> R<u64> {
        Ok(u64::from_le_bytes(self.arr()?))
    }
    fn u128(&mut self) -> R<u128> {
        Ok(u128::from_le_bytes(self.arr()?))
    }
    fn h32(&mut self) -> R<Hash32> {
        Ok(Hash32(self.arr()?))
    }
    fn bytes(&mut self, max: usize) -> R<Vec<u8>> {
        let n = usize::try_from(self.u32()?).map_err(|_| SnapshotError::Format("length"))?;
        if n > max {
            return Err(SnapshotError::Format("field too long"));
        }
        let mut v = vec![0u8; n];
        self.fill(&mut v)?;
        Ok(v)
    }
    fn opt32(&mut self) -> R<Option<[u8; 32]>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.arr()?)),
            _ => Err(SnapshotError::Format("bad option tag")),
        }
    }
}

/// Read and check a snapshot (checks 1 and 2 of the module doc, plus the recomputed root
/// against the root in the file; the caller checks the root against the canonical header).
pub fn read(
    r: &mut dyn BufRead,
    chain_id: u32,
    genesis_id: &Hash32,
    expect_height: u64,
    expect_id: &Hash32,
) -> Result<Loaded, SnapshotError> {
    let mut hr = HashReader {
        inner: r,
        h: start_hash(),
        n: 0,
    };
    if &hr.arr::<8>()? != MAGIC {
        return Err(SnapshotError::Format("bad magic"));
    }
    if hr.u32()? != VERSION {
        return Err(SnapshotError::Format("unknown version"));
    }
    let meta = SnapshotMeta {
        chain_id: hr.u32()?,
        genesis_id: hr.h32()?,
        height: hr.u64()?,
        block_id: hr.h32()?,
        state_root: hr.h32()?,
    };
    let mut state = MemoryState::default();
    let mut last: Option<Address> = None;
    for _ in 0..hr.u64()? {
        let a = Address(hr.arr()?);
        if last.is_some_and(|l| l >= a) {
            return Err(SnapshotError::Format("accounts not strictly ordered"));
        }
        last = Some(a);
        let nonce = hr.u64()?;
        let balance = Amount(hr.u128()?);
        let storage_deposit = Amount(hr.u128()?);
        let key_epoch = hr.u32()?;
        let code_hash = hr.opt32()?.map(Hash32);
        let auth_key = match hr.u8()? {
            0 => None,
            1 => {
                let scheme = hr.u8()?;
                Some((scheme, hr.bytes(MAX_PK)?))
            }
            _ => return Err(SnapshotError::Format("bad option tag")),
        };
        let acct = Account {
            nonce,
            balance,
            auth_key,
            storage_deposit,
            key_epoch,
            code_hash,
        };
        if acct == Account::default() {
            return Err(SnapshotError::Format("empty account record"));
        }
        state.set_account(a, acct);
    }
    let mut last: Option<(Address, Vec<u8>)> = None;
    for _ in 0..hr.u64()? {
        let c = Address(hr.arr()?);
        let k = hr.bytes(MAX_KEY)?;
        let v = hr.bytes(MAX_BLOB)?;
        let key = (c, k);
        if last.as_ref().is_some_and(|l| *l >= key) {
            return Err(SnapshotError::Format("slots not strictly ordered"));
        }
        state.set_storage(key.0, key.1.clone(), Some(v));
        last = Some(key);
    }
    let mut last: Option<Hash32> = None;
    for _ in 0..hr.u64()? {
        let h = hr.h32()?;
        if last.is_some_and(|l| l >= h) {
            return Err(SnapshotError::Format("code not strictly ordered"));
        }
        last = Some(h);
        let c = hr.bytes(MAX_BLOB)?;
        state.set_code(h, Some(c));
    }
    let mut txs = HashMap::new();
    let mut last: Option<Hash32> = None;
    for _ in 0..hr.u64()? {
        let id = hr.h32()?;
        if last.is_some_and(|l| l >= id) {
            return Err(SnapshotError::Format("txs not strictly ordered"));
        }
        last = Some(id);
        let block = hr.h32()?;
        let height = hr.u64()?;
        let index = hr.u32()?;
        let status =
            ReceiptStatus::from_tag(hr.u8()?).ok_or(SnapshotError::Format("bad receipt status"))?;
        let gas_used = hr.u64()?;
        let receipt = ReceiptSummary {
            status,
            gas_used,
            base_fee: hr.u128()?,
            base_fee_to_miner_pool: hr.u128()?,
            base_fee_to_vault: hr.u128()?,
            tip: hr.u128()?,
            storage_deposit_charged: hr.u128()?,
            storage_deposit_refunded: hr.u128()?,
            contract_address: hr.opt32()?.map(Address),
        };
        if height > meta.height {
            return Err(SnapshotError::Format("tx above snapshot height"));
        }
        txs.insert(
            id,
            TxLoc {
                block,
                height,
                index,
                receipt,
            },
        );
    }
    let digest = hr.h.clone().finalize();
    let mut trailer = [0u8; 32];
    hr.inner
        .read_exact(&mut trailer)
        .map_err(|_| SnapshotError::Format("truncated"))?;
    if digest.as_slice() != trailer.as_slice() {
        return Err(SnapshotError::Integrity);
    }
    let mut extra = [0u8; 1];
    if hr.inner.read(&mut extra).map_err(|_| SnapshotError::Io)? != 0 {
        return Err(SnapshotError::Format("trailing bytes"));
    }
    if meta.chain_id != chain_id || meta.genesis_id != *genesis_id {
        return Err(SnapshotError::Mismatch("other network"));
    }
    if meta.height != expect_height || meta.block_id != *expect_id {
        return Err(SnapshotError::Mismatch("listed under another block"));
    }
    if state.state_root() != meta.state_root {
        return Err(SnapshotError::Mismatch("recomputed state root"));
    }
    Ok(Loaded { meta, state, txs })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> (MemoryState, HashMap<Hash32, TxLoc>) {
        let mut s = MemoryState::default();
        for i in 1..=5u8 {
            s.set_account(
                Address([i; 32]),
                Account {
                    nonce: u64::from(i),
                    balance: Amount(u128::from(i) * 1_000),
                    auth_key: (i % 2 == 0).then(|| (1, vec![i; 40])),
                    storage_deposit: Amount(u128::from(i)),
                    key_epoch: u32::from(i),
                    code_hash: (i == 3).then_some(Hash32([9; 32])),
                },
            );
            s.set_storage(Address([i; 32]), vec![i, 1], Some(vec![7; 10]));
        }
        s.set_code(Hash32([9; 32]), Some(vec![0, 97, 115, 109]));
        let mut txs = HashMap::new();
        txs.insert(
            Hash32([4; 32]),
            TxLoc {
                block: Hash32([5; 32]),
                height: 3,
                index: 1,
                receipt: ReceiptSummary {
                    status: ReceiptStatus::Reverted,
                    gas_used: 21_000,
                    base_fee: 10,
                    base_fee_to_miner_pool: 5,
                    base_fee_to_vault: 5,
                    tip: 2,
                    storage_deposit_charged: 0,
                    storage_deposit_refunded: 1,
                    contract_address: Some(Address([8; 32])),
                },
            },
        );
        (s, txs)
    }

    fn encode(s: &MemoryState, txs: &HashMap<Hash32, TxLoc>) -> Vec<u8> {
        let mut out = Vec::new();
        let n = write(&mut out, 7, &Hash32([1; 32]), 10, &Hash32([2; 32]), s, txs).unwrap();
        assert_eq!(n, out.len() as u64);
        out
    }

    #[test]
    fn round_trip_preserves_state_and_index() {
        let (s, txs) = sample();
        let bytes = encode(&s, &txs);
        let l = read(
            &mut bytes.as_slice(),
            7,
            &Hash32([1; 32]),
            10,
            &Hash32([2; 32]),
        )
        .unwrap();
        assert_eq!(l.state.state_root(), s.state_root());
        assert_eq!(l.meta.state_root, s.state_root());
        assert_eq!(l.txs, txs);
        // Deterministic encoding.
        assert_eq!(encode(&l.state, &l.txs), bytes);
    }

    #[test]
    fn every_truncation_and_bit_flip_is_rejected() {
        let (s, txs) = sample();
        let bytes = encode(&s, &txs);
        let ok = |b: &[u8]| {
            let mut r = b;
            read(&mut r, 7, &Hash32([1; 32]), 10, &Hash32([2; 32])).is_ok()
        };
        for cut in 0..bytes.len() {
            assert!(!ok(&bytes[..cut]), "truncated at {cut}");
        }
        for i in 0..bytes.len() {
            let mut b = bytes.clone();
            b[i] ^= 0x10;
            assert!(!ok(&b), "flip at {i}");
        }
        let mut b = bytes.clone();
        b.push(0);
        assert!(!ok(&b), "trailing byte");
        assert!(ok(&bytes));
    }

    #[test]
    fn wrong_network_or_listing_is_a_mismatch() {
        let (s, txs) = sample();
        let bytes = encode(&s, &txs);
        let r = |c, g: [u8; 32], h, id: [u8; 32]| {
            read(&mut bytes.as_slice(), c, &Hash32(g), h, &Hash32(id)).err()
        };
        assert!(matches!(
            r(8, [1; 32], 10, [2; 32]),
            Some(SnapshotError::Mismatch(_))
        ));
        assert!(matches!(
            r(7, [3; 32], 10, [2; 32]),
            Some(SnapshotError::Mismatch(_))
        ));
        assert!(matches!(
            r(7, [1; 32], 11, [2; 32]),
            Some(SnapshotError::Mismatch(_))
        ));
        assert!(matches!(
            r(7, [1; 32], 10, [3; 32]),
            Some(SnapshotError::Mismatch(_))
        ));
    }

    #[test]
    fn status_strings_match_the_rpc_mapping() {
        for (st, s) in [
            (TxStatus::Success, "success"),
            (TxStatus::Failed(ExecFailure::Revert(vec![1])), "reverted"),
            (TxStatus::Failed(ExecFailure::OutOfGas), "out_of_gas"),
            (TxStatus::Failed(ExecFailure::Failed("x".into())), "failed"),
            (
                TxStatus::Failed(ExecFailure::StorageDepositLimit),
                "storage_deposit_limit",
            ),
        ] {
            assert_eq!(bbc_rpc::mock::receipt_status(&st), s);
            assert_eq!(ReceiptStatus::from_status(&st).as_str(), s);
            let tag = ReceiptStatus::from_status(&st).tag();
            assert_eq!(
                ReceiptStatus::from_tag(tag),
                Some(ReceiptStatus::from_status(&st))
            );
        }
        assert_eq!(ReceiptStatus::VaultFailed.as_str(), "vault_failed");
        assert_eq!(ReceiptStatus::from_tag(6), None);
    }
}
