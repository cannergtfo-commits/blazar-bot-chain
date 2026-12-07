//! Headers presync for initial block download (T8, R-FE-M1 "side-branch low-work limits").
//!
//! The problem (Bitcoin's low-difficulty header-spam lesson): early chain history is
//! cheap to mine, so during IBD a peer can serve a long chain of valid-PoW but low-work
//! headers. Stored, they cost memory; worse, once they are the best header chain, the
//! honest chain's fork point is "deep" and the max-reorg-depth rule would refuse it.
//!
//! The fix: while the best header chain has less than the release-pinned
//! `min_chain_work` (IBD), headers from the single sync peer are first **presynced**:
//! every header is fully validated (cheap checks, then PoW on the bounded verifier) against
//! a constant-size rolling context (parent header, MTP window, cumulative work), and
//! **nothing is stored** except one id every [`COMMIT_EVERY`] headers. Only when that
//! peer's chain has proven `min_chain_work` are its headers downloaded again and stored
//! (the normal path, PoW verified again); every redownloaded header at a committed height
//! must have the committed id, so the peer cannot swap in a different chain. A peer whose
//! chain ends below `min_chain_work` is disconnected (not banned: it may just be behind)
//! and another peer is tried. Memory per presync: `O(chain length / COMMIT_EVERY)` ids.
//!
//! Only one peer presyncs at a time, so ProgPoW epoch builds during IBD follow one header
//! chain in order (TRACKS T8: "only one IBD peer's headers are verified at a time").

use bbc_types::{BlockHeader, Hash32, U256};
use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

/// One commitment (full header id) per this many presynced headers.
pub const COMMIT_EVERY: u64 = 500;
/// A sync peer that makes no progress for this long loses the slot.
pub const SYNC_STALL: Duration = Duration::from_secs(60);

/// Phase of the current IBD sync.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Validating headers without storing them.
    Presync,
    /// The chain proved `min_chain_work`; storing it again from the same peer.
    Redownload,
}

/// Rolling validation context of the presynced chain.
#[derive(Clone, Debug)]
struct Rolling {
    parent: BlockHeader,
    parent_id: Hash32,
    recent: VecDeque<u64>,
    work: U256,
    start_height: u64,
}

/// The IBD sync slot (at most one per node).
#[derive(Clone, Debug)]
pub struct Presync {
    /// Peer key holding the slot.
    pub peer: u64,
    /// Phase.
    pub phase: Phase,
    /// Last time the peer delivered a valid new header.
    pub last_progress: Instant,
    rolling: Option<Rolling>,
    commitments: BTreeMap<u64, Hash32>,
    mtp_window: usize,
}

/// What [`Presync::accept`] concluded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accepted {
    /// Keep going.
    Continue,
    /// The presynced chain reached `min_chain_work`: switch to redownload.
    Reached,
}

impl Presync {
    /// A fresh slot for `peer`.
    pub fn new(peer: u64, mtp_window: usize, now: Instant) -> Self {
        Presync {
            peer,
            phase: Phase::Presync,
            last_progress: now,
            rolling: None,
            commitments: BTreeMap::new(),
            mtp_window: mtp_window.max(1),
        }
    }

    /// Whether the rolling context starts (or continues) at `prev_id`.
    pub fn connects(&self, prev_id: &Hash32) -> bool {
        self.rolling
            .as_ref()
            .is_some_and(|r| r.parent_id == *prev_id)
    }

    /// Whether a rolling context exists.
    pub fn started(&self) -> bool {
        self.rolling.is_some()
    }

    /// (Re)start the rolling context at a header we have stored (`recent` oldest first,
    /// as `ChainIndex::recent_times`; `work` its cumulative work). Commitments restart.
    pub fn begin(&mut self, parent: BlockHeader, recent: Vec<u64>, work: U256) {
        let parent_id = parent.id();
        let start_height = parent.height;
        let mut r: VecDeque<u64> = recent.into_iter().collect();
        while r.len() > self.mtp_window {
            r.pop_front();
        }
        self.commitments.clear();
        self.rolling = Some(Rolling {
            parent,
            parent_id,
            recent: r,
            work,
            start_height,
        });
    }

    /// Parent header and MTP window for validating the next header.
    pub fn context(&self) -> Option<(BlockHeader, Vec<u64>)> {
        self.rolling
            .as_ref()
            .map(|r| (r.parent.clone(), r.recent.iter().copied().collect()))
    }

    /// Height and id of the last presynced header (the presync locator).
    pub fn tip(&self) -> Option<(u64, Hash32)> {
        self.rolling
            .as_ref()
            .map(|r| (r.parent.height, r.parent_id))
    }

    /// Cumulative work of the presynced chain.
    pub fn work(&self) -> U256 {
        self.rolling.as_ref().map(|r| r.work).unwrap_or(U256::ZERO)
    }

    /// Record a fully validated header (cheap checks and PoW passed against
    /// [`Self::context`]). `None` if it does not connect or work overflows (fail closed).
    pub fn accept(
        &mut self,
        h: BlockHeader,
        header_work: U256,
        min_chain_work: U256,
        now: Instant,
    ) -> Option<Accepted> {
        let r = self.rolling.as_mut()?;
        if h.prev_id != r.parent_id || h.height != r.parent.height.checked_add(1)? {
            return None;
        }
        let id = h.id();
        r.work = r.work.checked_add(header_work)?;
        r.recent.push_back(h.timestamp);
        while r.recent.len() > self.mtp_window {
            r.recent.pop_front();
        }
        let since = h.height.saturating_sub(r.start_height);
        if since.is_multiple_of(COMMIT_EVERY) {
            self.commitments.insert(h.height, id);
        }
        r.parent = h;
        r.parent_id = id;
        self.last_progress = now;
        if r.work >= min_chain_work {
            // The final header is committed too, so the whole proven chain is pinned.
            self.commitments.insert(r.parent.height, id);
            self.phase = Phase::Redownload;
            return Some(Accepted::Reached);
        }
        Some(Accepted::Continue)
    }

    /// Redownload rule: a header at a committed height must be the committed header.
    /// Together with the parent links this pins every redownloaded header up to the last
    /// commitment to the presynced chain.
    pub fn redownload_ok(&self, h: &BlockHeader) -> bool {
        self.commitments
            .get(&h.height)
            .is_none_or(|id| *id == h.id())
    }

    /// Commitments held (bounded by chain length / [`COMMIT_EVERY`] + 1).
    pub fn commitment_count(&self) -> usize {
        self.commitments.len()
    }

    /// Note progress during redownload.
    pub fn progressed(&mut self, now: Instant) {
        self.last_progress = now;
    }

    /// Whether the slot holder stalled.
    pub fn stalled(&self, now: Instant) -> bool {
        now.duration_since(self.last_progress) > SYNC_STALL
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdr(parent: &BlockHeader, ts: u64) -> BlockHeader {
        let mut h = parent.clone();
        h.prev_id = parent.id();
        h.height = parent.height + 1;
        h.timestamp = ts;
        h
    }

    fn genesis() -> BlockHeader {
        let p = bbc_types::params::ChainParams::regtest();
        let mut h = crate::chain::genesis_header(&p, 1_000, &Default::default());
        h.timestamp = 1_000;
        h
    }

    #[test]
    fn commits_sparsely_reaches_min_work_and_pins_redownload() {
        let g = genesis();
        let mut p = Presync::new(1, 11, Instant::now());
        assert!(!p.started());
        p.begin(g.clone(), vec![1_000], U256::from(1u8));
        let mut cur = g.clone();
        let mut chain = Vec::new();
        let n = 2 * COMMIT_EVERY + 7;
        for i in 0..n {
            let h = hdr(&cur, 1_000 + 30 * (i + 1));
            let a = p
                .accept(
                    h.clone(),
                    U256::from(1u8),
                    U256::from(n + 1),
                    Instant::now(),
                )
                .unwrap();
            chain.push(h.clone());
            cur = h;
            if i + 1 < n {
                assert_eq!(a, Accepted::Continue);
            } else {
                assert_eq!(a, Accepted::Reached);
            }
        }
        assert_eq!(p.phase, Phase::Redownload);
        // Heights 500, 1000 and the final one.
        assert_eq!(p.commitment_count(), 3);
        for h in &chain {
            assert!(p.redownload_ok(h));
        }
        // A different header at a committed height is refused.
        let mut fake = chain[(COMMIT_EVERY - 1) as usize].clone();
        fake.timestamp += 1;
        assert!(!p.redownload_ok(&fake));
        // Non-connecting input is refused.
        let mut q = Presync::new(1, 11, Instant::now());
        q.begin(g.clone(), vec![1_000], U256::ZERO);
        assert!(
            q.accept(
                hdr(&chain[3], 5),
                U256::from(1u8),
                U256::MAX,
                Instant::now()
            )
            .is_none()
        );
        // Work overflow fails closed.
        let mut r = Presync::new(1, 11, Instant::now());
        r.begin(g.clone(), vec![1_000], U256::MAX);
        assert!(
            r.accept(hdr(&g, 1_030), U256::from(1u8), U256::MAX, Instant::now())
                .is_none()
        );
    }

    #[test]
    fn rolling_context_is_constant_size() {
        let g = genesis();
        let mut p = Presync::new(1, 11, Instant::now());
        p.begin(g.clone(), vec![1_000], U256::ZERO);
        let mut cur = g;
        for i in 0..5_000u64 {
            let h = hdr(&cur, 1_000 + 30 * (i + 1));
            p.accept(h.clone(), U256::from(1u8), U256::MAX, Instant::now());
            cur = h;
        }
        let (_, recent) = p.context().unwrap();
        assert_eq!(recent.len(), 11);
        assert_eq!(p.commitment_count(), 10);
        assert_eq!(p.tip().unwrap().0, 5_000);
    }
}
