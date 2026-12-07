//! Per-block contract event logs (wave 3, e2e C6).
//!
//! Events are not part of the state, and keeping them in the in-memory transaction index
//! would make that index grow with every byte ever emitted. Instead the node writes one
//! **events file per connected block** (`events/<block id>.evt`, atomic write) and reads
//! it on demand for `bbc_getReceipt` and `bbc_getLogs`.
//!
//! Trust model: a stored file is **never trusted on its own**. Since wave 3 every receipt
//! leaf commits its events (`bbc_runtime::block::events_root`), so the reader recomputes
//! every receipt leaf of the block from the transaction index plus the decoded events and
//! requires the Merkle root to equal the header's `receipts_root` (consensus data). A
//! missing, corrupt or tampered file therefore yields "events unavailable", never wrong
//! events.
//!
//! Format v1 (little-endian): `magic "BBCEVT01" | u32 n_tx | n_tx × (u32 n_events |
//! n_events × (contract [32] | topic [32] | u32 len | data))`. Decoding is strict: every
//! count and length is bounded before allocation, and trailing bytes are an error.

use bbc_runtime::Event;
use bbc_types::{Address, Hash32};

/// File magic.
pub const MAGIC: &[u8; 8] = b"BBCEVT01";
/// Max bytes of one event's data (mirror of the VM's `MAX_EVENT_DATA_BYTES`).
pub const MAX_EVENT_DATA: usize = 4 * 1024;
/// Max events of one transaction (all frames; mirror of `VmLimits::max_events`).
pub const MAX_EVENTS_PER_TX: usize = 256;
/// Max transactions of one block file (generous: far above what a 30 M gas block fits).
pub const MAX_TXS: usize = 1 << 16;
/// Max events file size read from disk.
pub const MAX_FILE_BYTES: usize = 64 * 1024 * 1024;

/// Encode the events of a block's transactions (in block order).
pub fn encode(per_tx: &[Vec<Event>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(
        &u32::try_from(per_tx.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for evs in per_tx {
        out.extend_from_slice(&u32::try_from(evs.len()).unwrap_or(u32::MAX).to_le_bytes());
        for e in evs {
            out.extend_from_slice(&e.contract.0);
            out.extend_from_slice(&e.topic.0);
            out.extend_from_slice(
                &u32::try_from(e.data.len())
                    .unwrap_or(u32::MAX)
                    .to_le_bytes(),
            );
            out.extend_from_slice(&e.data);
        }
    }
    out
}

struct Rd<'a>(&'a [u8]);

impl Rd<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    fn u32(&mut self) -> Option<usize> {
        let b: [u8; 4] = self.take(4)?.try_into().ok()?;
        usize::try_from(u32::from_le_bytes(b)).ok()
    }
    fn b32(&mut self) -> Option<[u8; 32]> {
        self.take(32)?.try_into().ok()
    }
}

/// Decode an events file (strict; `None` on any malformation).
pub fn decode(bytes: &[u8]) -> Option<Vec<Vec<Event>>> {
    if bytes.len() > MAX_FILE_BYTES {
        return None;
    }
    let mut r = Rd(bytes);
    if r.take(8)? != MAGIC {
        return None;
    }
    let n_tx = r.u32()?;
    if n_tx > MAX_TXS {
        return None;
    }
    let mut out = Vec::with_capacity(n_tx.min(1024));
    for _ in 0..n_tx {
        let n = r.u32()?;
        if n > MAX_EVENTS_PER_TX {
            return None;
        }
        let mut evs = Vec::with_capacity(n);
        for _ in 0..n {
            let contract = Address(r.b32()?);
            let topic = Hash32(r.b32()?);
            let len = r.u32()?;
            if len > MAX_EVENT_DATA {
                return None;
            }
            let data = r.take(len)?.to_vec();
            evs.push(Event {
                contract,
                topic,
                data,
            });
        }
        out.push(evs);
    }
    r.0.is_empty().then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(i: u8, n: usize) -> Event {
        Event {
            contract: Address([i; 32]),
            topic: Hash32([i.wrapping_add(1); 32]),
            data: vec![i; n],
        }
    }

    #[test]
    fn round_trip_and_strictness() {
        let v = vec![vec![ev(1, 0), ev(2, 4096)], vec![], vec![ev(3, 7)]];
        let b = encode(&v);
        assert_eq!(decode(&b).unwrap(), v);
        // trailing byte, truncation, bad magic
        let mut t = b.clone();
        t.push(0);
        assert!(decode(&t).is_none());
        assert!(decode(&b[..b.len() - 1]).is_none());
        let mut m = b.clone();
        m[0] ^= 1;
        assert!(decode(&m).is_none());
        // oversized data length is refused before allocating
        let mut o = encode(&[vec![ev(1, 1)]]);
        let at = 8 + 4 + 4 + 64;
        o[at..at + 4].copy_from_slice(&(MAX_EVENT_DATA as u32 + 1).to_le_bytes());
        assert!(decode(&o).is_none());
        // absurd counts
        let mut c = MAGIC.to_vec();
        c.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode(&c).is_none());
    }
}
