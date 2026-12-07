//! In-memory header tree with fork choice by cumulative work.
//!
//! Every inserted header is fully validated against its own parent ([`validate_header`]),
//! with the median-time-past window and ASERT anchor taken from the tree, so callers cannot
//! feed the wrong context. The best tip is the valid header with the most cumulative work
//! `Σ floor(2^256 / (target + 1))`; ties keep the current tip (first seen). Height is never
//! a tie-breaker, so a longer chain with less work loses.
//!
//! Scope: this is the consensus rule and reorg path computation. Persistence, orphan
//! pools, DoS limits on side chains and release checkpoints are T8 (node) work; a header is
//! only accepted here if its parent is already known.

use crate::difficulty::{AsertAnchor, work_from_target};
use crate::fork_choice::{TipInfo, should_reorg};
use crate::validate::{HeaderError, validate_header};
use bbc_crypto::Hash32;
use bbc_pow::PowAlgorithm;
use bbc_types::params::ChainParams;
use bbc_types::{BlockHeader, U256};
use std::collections::BTreeMap;

/// Why a header could not be inserted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    /// Parent not in the tree.
    #[error("unknown parent")]
    UnknownParent,
    /// Header is invalid.
    #[error("invalid header: {0}")]
    Invalid(#[from] HeaderError),
    /// Cumulative work overflowed 256 bits (unreachable in practice; fail closed).
    #[error("work overflow")]
    WorkOverflow,
    /// Genesis header is malformed.
    #[error("bad genesis")]
    BadGenesis,
}

/// What an insert did to the best chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InsertOutcome {
    /// Already known; nothing changed.
    Duplicate,
    /// Stored on a side branch; best tip unchanged.
    SideBranch,
    /// Extended the best chain by this header.
    Extended,
    /// Switched to a branch with more work.
    Reorg {
        /// Last common ancestor.
        fork_point: Hash32,
        /// Old-chain blocks to disconnect, tip first.
        disconnected: Vec<Hash32>,
        /// New-chain blocks to connect, oldest first.
        connected: Vec<Hash32>,
    },
}

#[derive(Clone, Debug)]
struct Entry {
    header: BlockHeader,
    work: U256,
}

/// Header tree.
#[derive(Debug)]
pub struct ChainIndex {
    params: ChainParams,
    anchor: AsertAnchor,
    genesis: Hash32,
    entries: BTreeMap<Hash32, Entry>,
    best: Hash32,
    /// Best chain by height (index = height), maintained on extend/reorg (T8).
    best_chain: Vec<Hash32>,
    /// Number of stored children per header (leaf = 0 or absent).
    children: BTreeMap<Hash32, u32>,
}

impl ChainIndex {
    /// New tree rooted at `genesis` (height 0, zero parent, target within `pow_limit`).
    /// The ASERT anchor is the genesis block, with parent time `genesis.timestamp - T`.
    pub fn new(params: ChainParams, genesis: BlockHeader) -> Result<ChainIndex, ChainError> {
        if genesis.height != 0
            || genesis.prev_id != Hash32::ZERO
            || genesis.chain_id != params.chain_id
            || genesis.target.is_zero()
            || genesis.target > params.pow_limit
        {
            return Err(ChainError::BadGenesis);
        }
        let anchor = AsertAnchor {
            height: 0,
            parent_time: genesis
                .timestamp
                .checked_sub(params.target_block_time_secs)
                .ok_or(ChainError::BadGenesis)?,
            target: genesis.target,
        };
        let id = genesis.id();
        let work = work_from_target(genesis.target);
        let mut entries = BTreeMap::new();
        entries.insert(
            id,
            Entry {
                header: genesis,
                work,
            },
        );
        Ok(ChainIndex {
            params,
            anchor,
            genesis: id,
            entries,
            best: id,
            best_chain: vec![id],
            children: BTreeMap::new(),
        })
    }

    /// The ASERT anchor (genesis).
    pub fn anchor(&self) -> &AsertAnchor {
        &self.anchor
    }

    /// Genesis id.
    pub fn genesis_id(&self) -> Hash32 {
        self.genesis
    }

    /// Best tip id.
    pub fn best(&self) -> Hash32 {
        self.best
    }

    /// Best tip summary.
    pub fn best_tip(&self) -> Option<TipInfo> {
        self.tip(&self.best)
    }

    /// Summary of any known header.
    pub fn tip(&self, id: &Hash32) -> Option<TipInfo> {
        self.entries.get(id).map(|e| TipInfo {
            cumulative_work: e.work,
            height: e.header.height,
        })
    }

    /// A known header.
    pub fn header(&self, id: &Hash32) -> Option<&BlockHeader> {
        self.entries.get(id).map(|e| &e.header)
    }

    /// Number of stored headers.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Always false (genesis is always present).
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Timestamps of the `min(mtp_window, height+1)` blocks ending at `id`, oldest first.
    pub fn recent_times(&self, id: &Hash32) -> Option<Vec<u64>> {
        let mut out = Vec::with_capacity(self.params.mtp_window);
        let mut cur = self.entries.get(id)?;
        loop {
            out.push(cur.header.timestamp);
            if out.len() >= self.params.mtp_window || cur.header.height == 0 {
                break;
            }
            cur = self.entries.get(&cur.header.prev_id)?;
        }
        out.reverse();
        Some(out)
    }

    /// Every check [`Self::insert`] runs (known parent, MTP, time, target, base fee, gas,
    /// then `pow`) without inserting. With a PoW stub that only runs the cheap checks, the
    /// node uses this to reject bad headers before any expensive PoW work (T8).
    pub fn check(
        &self,
        header: &BlockHeader,
        now: u64,
        pow: &dyn PowAlgorithm,
    ) -> Result<(), ChainError> {
        let parent = self
            .entries
            .get(&header.prev_id)
            .ok_or(ChainError::UnknownParent)?;
        let recent = self
            .recent_times(&header.prev_id)
            .ok_or(ChainError::UnknownParent)?;
        validate_header(
            &self.params,
            &self.anchor,
            &parent.header,
            header,
            &recent,
            now,
            pow,
        )?;
        Ok(())
    }

    /// Cumulative work of a stored header.
    pub fn work_of(&self, id: &Hash32) -> Option<U256> {
        self.entries.get(id).map(|e| e.work)
    }

    /// Whether `id` is stored.
    pub fn contains(&self, id: &Hash32) -> bool {
        self.entries.contains_key(id)
    }

    /// Validate and insert `header`. `now` is local adjusted time.
    pub fn insert(
        &mut self,
        header: BlockHeader,
        now: u64,
        pow: &dyn PowAlgorithm,
    ) -> Result<InsertOutcome, ChainError> {
        let id = header.id();
        if self.entries.contains_key(&id) {
            return Ok(InsertOutcome::Duplicate);
        }
        self.check(&header, now, pow)?;
        let parent = self
            .entries
            .get(&header.prev_id)
            .ok_or(ChainError::UnknownParent)?;
        let work = parent
            .work
            .checked_add(work_from_target(header.target))
            .ok_or(ChainError::WorkOverflow)?;
        let parent_id = header.prev_id;
        self.entries.insert(id, Entry { header, work });
        let c = self.children.entry(parent_id).or_insert(0);
        *c = c.saturating_add(1);

        let current = self.best_tip().ok_or(ChainError::UnknownParent)?;
        let candidate = TipInfo {
            cumulative_work: work,
            height: self.entries.get(&id).map(|e| e.header.height).unwrap_or(0),
        };
        if !should_reorg(&current, &candidate) {
            return Ok(InsertOutcome::SideBranch);
        }
        if parent_id == self.best {
            self.best = id;
            self.best_chain.push(id);
            return Ok(InsertOutcome::Extended);
        }
        let (fork_point, disconnected, connected) = self
            .reorg_path(&self.best, &id)
            .ok_or(ChainError::UnknownParent)?;
        self.best = id;
        self.rebuild_best_chain();
        Ok(InsertOutcome::Reorg {
            fork_point,
            disconnected,
            connected,
        })
    }

    /// Rebuild the height index of the best chain from `self.best` (walks back only to
    /// the first height where the old index already agrees).
    fn rebuild_best_chain(&mut self) {
        let Some(tip_h) = self.entries.get(&self.best).map(|e| e.header.height) else {
            return;
        };
        let tip_len = usize::try_from(tip_h)
            .unwrap_or(usize::MAX)
            .saturating_add(1);
        let mut fresh = Vec::new();
        let mut cur = self.best;
        while let Some(e) = self.entries.get(&cur) {
            let h = usize::try_from(e.header.height).unwrap_or(usize::MAX);
            if self.best_chain.get(h) == Some(&cur) {
                break;
            }
            fresh.push(cur);
            if e.header.height == 0 {
                break;
            }
            cur = e.header.prev_id;
        }
        let keep = tip_len.saturating_sub(fresh.len());
        self.best_chain.truncate(keep);
        fresh.reverse();
        self.best_chain.extend(fresh);
    }

    /// Best-chain header id at `height`.
    pub fn best_at(&self, height: u64) -> Option<Hash32> {
        self.best_chain.get(usize::try_from(height).ok()?).copied()
    }

    /// Whether `id` is on the best chain.
    pub fn on_best_chain(&self, id: &Hash32) -> bool {
        self.entries
            .get(id)
            .and_then(|e| self.best_at(e.header.height))
            .is_some_and(|b| b == *id)
    }

    /// Height of a known header.
    pub fn height_of(&self, id: &Hash32) -> Option<u64> {
        self.entries.get(id).map(|e| e.header.height)
    }

    /// Last best-chain ancestor of `id` (itself if on the best chain), walking back at
    /// most `max_steps` headers; `None` if unknown or deeper than that.
    pub fn fork_point(&self, id: &Hash32, max_steps: u64) -> Option<Hash32> {
        let mut cur = *id;
        let mut steps = 0u64;
        loop {
            if self.on_best_chain(&cur) {
                return Some(cur);
            }
            if steps >= max_steps {
                return None;
            }
            cur = self.entries.get(&cur)?.header.prev_id;
            steps = steps.saturating_add(1);
        }
    }

    /// Block locator of the best chain: the last 10 ids, then exponentially spaced ids,
    /// always ending with genesis. At most 64 entries.
    pub fn locator(&self) -> Vec<Hash32> {
        let mut out = Vec::new();
        let Some(mut h) = self.entries.get(&self.best).map(|e| e.header.height) else {
            return out;
        };
        let mut step = 1u64;
        while out.len() < 63 {
            if let Some(id) = self.best_at(h) {
                out.push(id);
            }
            if h == 0 {
                break;
            }
            if out.len() >= 10 {
                step = step.saturating_mul(2);
            }
            h = h.saturating_sub(step);
        }
        if out.last() != Some(&self.genesis) {
            out.push(self.genesis);
        }
        out
    }

    /// Best-chain headers after the first locator id found on the best chain (genesis if
    /// none matches), at most `max`.
    pub fn headers_after(&self, locator: &[Hash32], max: usize) -> Vec<BlockHeader> {
        let start = locator
            .iter()
            .find(|id| self.on_best_chain(id))
            .and_then(|id| self.height_of(id))
            .unwrap_or(0);
        let from = usize::try_from(start)
            .unwrap_or(usize::MAX)
            .saturating_add(1);
        self.best_chain
            .iter()
            .skip(from)
            .take(max)
            .filter_map(|id| self.header(id).cloned())
            .collect()
    }

    /// Remove `id` and all its stored descendants (an invalid block body, a pruned
    /// branch, or a branch the node refuses by policy; never genesis). If the best tip was
    /// removed, the best tip becomes the remaining header with the most work (lowest
    /// height, then lowest id on ties, so every node picks the same one). Returns the
    /// removed ids, `id` first, then by height.
    ///
    /// Cost: a leaf is O(log n); a subtree is one pass over the tree (O(n log n)), never
    /// one pass per removed header (a long branch would otherwise cost O(len × n) under
    /// the caller's chain lock).
    pub fn remove_subtree(&mut self, id: &Hash32) -> Vec<Hash32> {
        if *id == self.genesis {
            return Vec::new();
        }
        let Some(root_h) = self.entries.get(id).map(|e| e.header.height) else {
            return Vec::new();
        };
        let mut removed = vec![*id];
        if self.children.get(id).copied().unwrap_or(0) > 0 {
            // Heights grow by exactly one from parent to child (validated on insert), so
            // in height order every parent is decided before its children.
            let mut above: Vec<(u64, Hash32, Hash32)> = self
                .entries
                .iter()
                .filter(|(_, e)| e.header.height > root_h)
                .map(|(k, e)| (e.header.height, *k, e.header.prev_id))
                .collect();
            above.sort_unstable();
            let mut set = std::collections::BTreeSet::from([*id]);
            for (_, k, prev) in above {
                if set.contains(&prev) {
                    set.insert(k);
                    removed.push(k);
                }
            }
        }
        for cur in &removed {
            if let Some(e) = self.entries.remove(cur) {
                if let Some(c) = self.children.get_mut(&e.header.prev_id) {
                    *c = c.saturating_sub(1);
                }
                self.children.remove(cur);
            }
        }
        if !self.entries.contains_key(&self.best) {
            self.recompute_best();
        }
        removed
    }

    fn recompute_best(&mut self) {
        let best = self
            .entries
            .iter()
            .max_by(|(ia, a), (ib, b)| {
                a.work
                    .cmp(&b.work)
                    .then(b.header.height.cmp(&a.header.height))
                    .then(ib.cmp(ia))
            })
            .map(|(k, _)| *k)
            .unwrap_or(self.genesis);
        self.best = best;
        self.best_chain.clear();
        self.rebuild_best_chain();
    }

    /// Evict side-branch leaves (never on the best chain) with the least cumulative work
    /// until at most `max_entries` headers are stored (side-branch memory bound, T8).
    /// Returns how many headers were evicted.
    pub fn prune_side_leaves(&mut self, max_entries: usize) -> usize {
        let mut evicted = 0usize;
        while self.entries.len() > max_entries {
            let mut leaves: Vec<(U256, Hash32)> = self
                .entries
                .iter()
                .filter(|(k, _)| self.children.get(*k).copied().unwrap_or(0) == 0)
                .filter(|(k, _)| !self.on_best_chain(k))
                .map(|(k, e)| (e.work, *k))
                .collect();
            if leaves.is_empty() {
                break;
            }
            leaves.sort();
            let need = self.entries.len().saturating_sub(max_entries);
            for (_, k) in leaves.into_iter().take(need) {
                evicted = evicted.saturating_add(self.remove_subtree(&k).len());
            }
        }
        evicted
    }

    /// Path from `old` to `new`: (common ancestor, old blocks tip-first, new blocks
    /// oldest-first).
    fn reorg_path(&self, old: &Hash32, new: &Hash32) -> Option<(Hash32, Vec<Hash32>, Vec<Hash32>)> {
        let mut a = *old;
        let mut b = *new;
        let mut down = Vec::new();
        let mut up = Vec::new();
        let h = |x: &Hash32| self.entries.get(x).map(|e| e.header.height);
        while h(&a)? > h(&b)? {
            down.push(a);
            a = self.entries.get(&a)?.header.prev_id;
        }
        while h(&b)? > h(&a)? {
            up.push(b);
            b = self.entries.get(&b)?.header.prev_id;
        }
        while a != b {
            down.push(a);
            up.push(b);
            a = self.entries.get(&a)?.header.prev_id;
            b = self.entries.get(&b)?.header.prev_id;
        }
        up.reverse();
        Some((a, down, up))
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use crate::difficulty::next_target;
    use crate::fees::next_base_fee;
    use bbc_pow::{DevSha3, search};
    use bbc_types::header::HEADER_VERSION;

    fn params() -> ChainParams {
        ChainParams::regtest()
    }

    fn genesis(p: &ChainParams) -> BlockHeader {
        BlockHeader {
            version: HEADER_VERSION,
            chain_id: p.chain_id,
            height: 0,
            prev_id: Hash32::ZERO,
            timestamp: 1_000_000,
            tx_root: Hash32::ZERO,
            state_root: Hash32::ZERO,
            receipts_root: Hash32::ZERO,
            target: p.pow_limit >> 4,
            base_fee: p.min_base_fee,
            gas_used: 0,
            gas_limit: p.block_gas_limit,
            nonce: 0,
            mix_hash: Hash32::ZERO,
        }
    }

    /// Mine a child of `parent_id` with block time `dt` and a tag in `state_root`.
    fn mine(c: &ChainIndex, parent_id: &Hash32, dt: u64, tag: u8) -> BlockHeader {
        let p = &c.params;
        let parent = c.header(parent_id).unwrap().clone();
        let mut h = parent.clone();
        h.height = parent.height + 1;
        h.prev_id = *parent_id;
        h.timestamp = parent.timestamp + dt;
        h.state_root = Hash32([tag; 32]);
        h.target = next_target(
            c.anchor(),
            parent.height,
            parent.timestamp,
            p.target_block_time_secs,
            p.asert_half_life_secs,
            p.pow_limit,
        );
        h.base_fee = next_base_fee(p, parent.base_fee, parent.gas_used);
        let (n, out) = search(&DevSha3, &h, 0, u64::MAX).unwrap().unwrap();
        h.nonce = n;
        h.mix_hash = out.mix_hash;
        h
    }

    fn extend(c: &mut ChainIndex, from: Hash32, n: usize, dt: u64, tag: u8) -> Vec<Hash32> {
        let mut ids = vec![];
        let mut cur = from;
        for _ in 0..n {
            let h = mine(c, &cur, dt, tag);
            cur = h.id();
            c.insert(h, u64::MAX / 2, &DevSha3).unwrap();
            ids.push(cur);
        }
        ids
    }

    #[test]
    fn extends_and_rejects_unknown_parent_and_invalid() {
        let p = params();
        let mut c = ChainIndex::new(p.clone(), genesis(&p)).unwrap();
        let g = c.genesis_id();
        let h = mine(&c, &g, 30, 1);
        assert_eq!(
            c.insert(h.clone(), u64::MAX / 2, &DevSha3),
            Ok(InsertOutcome::Extended)
        );
        assert_eq!(
            c.insert(h.clone(), u64::MAX / 2, &DevSha3),
            Ok(InsertOutcome::Duplicate)
        );
        let mut orphan = h.clone();
        orphan.prev_id = Hash32([9; 32]);
        assert_eq!(
            c.insert(orphan, u64::MAX / 2, &DevSha3),
            Err(ChainError::UnknownParent)
        );
        let mut bad = mine(&c, &h.id(), 30, 2);
        bad.base_fee += 1;
        assert!(matches!(
            c.insert(bad, u64::MAX / 2, &DevSha3),
            Err(ChainError::Invalid(_))
        ));
    }

    #[test]
    fn equal_work_deeper_fork_does_not_switch() {
        // Branch A: 4 blocks at 30 s. Branch B: built so its cumulative work equals A's
        // while being longer is impossible to hit exactly with ASERT, so compare against
        // the work rule directly: B must have strictly more work to win.
        let p = params();
        let mut c = ChainIndex::new(p.clone(), genesis(&p)).unwrap();
        let g = c.genesis_id();
        let a = extend(&mut c, g, 4, 30, 1);
        let best_a = c.best_tip().unwrap();
        assert_eq!(c.best(), a[3]);
        // Same blocks again on a twin branch (different tag => different ids, same targets
        // => exactly equal work at equal height): first seen keeps the tip.
        let b = extend(&mut c, g, 4, 30, 2);
        assert_eq!(
            c.tip(&b[3]).unwrap().cumulative_work,
            best_a.cumulative_work
        );
        assert_eq!(c.best(), a[3]);
    }

    #[test]
    fn more_work_with_fewer_blocks_wins_and_longer_with_less_work_loses() {
        let p = params();
        let mut c = ChainIndex::new(p.clone(), genesis(&p)).unwrap();
        let g = c.genesis_id();
        // Slow branch: 6 blocks at 1 half-life spacing each => targets keep doubling
        // (easier), little work per block.
        let slow = extend(&mut c, g, 6, p.asert_half_life_secs, 1);
        assert_eq!(c.best(), slow[5]);
        // Fast branch from genesis: blocks at 1 s => targets shrink => more work each.
        let mut cur = g;
        let mut switched_at = None;
        for i in 0..6 {
            let h = mine(&c, &cur, 1, 2);
            cur = h.id();
            let out = c.insert(h, u64::MAX / 2, &DevSha3).unwrap();
            if let InsertOutcome::Reorg {
                fork_point,
                disconnected,
                connected,
            } = out
            {
                assert_eq!(fork_point, g);
                assert_eq!(disconnected.len(), 6);
                assert_eq!(disconnected[0], slow[5]);
                assert_eq!(connected.len(), i + 1);
                assert_eq!(*connected.last().unwrap(), cur);
                switched_at = Some(i + 1);
                break;
            }
        }
        let n = switched_at.expect("fast branch should win");
        assert!(
            n < 6,
            "won with fewer blocks ({n}) than the 6-block slow branch"
        );
        assert_eq!(c.best(), cur);
        assert!(c.tip(&cur).unwrap().height < c.tip(&slow[5]).unwrap().height);
    }

    #[test]
    fn mtp_window_comes_from_tree() {
        let p = params();
        let mut c = ChainIndex::new(p.clone(), genesis(&p)).unwrap();
        let g = c.genesis_id();
        let ids = extend(&mut c, g, 15, 30, 1);
        let rt = c.recent_times(&ids[14]).unwrap();
        assert_eq!(rt.len(), p.mtp_window);
        assert_eq!(*rt.last().unwrap(), c.header(&ids[14]).unwrap().timestamp);
        // A child timestamped at the MTP is rejected even though it is after genesis.
        let mut h = mine(&c, &ids[14], 30, 1);
        h.timestamp = crate::validate::median_time_past(&rt).unwrap();
        assert!(c.insert(h, u64::MAX / 2, &DevSha3).is_err());
    }

    #[test]
    fn best_chain_index_locator_and_subtree_removal() {
        let p = params();
        let g = genesis(&p);
        let gid = g.id();
        let mut c = ChainIndex::new(p, g).unwrap();
        let main = extend(&mut c, gid, 30, 30, 1);
        for (h, id) in main.iter().enumerate() {
            assert_eq!(c.best_at(h as u64 + 1), Some(*id));
            assert!(c.on_best_chain(id));
        }
        let loc = c.locator();
        assert_eq!(loc[0], *main.last().unwrap());
        assert_eq!(*loc.last().unwrap(), gid);
        assert!(loc.len() < 30);
        // headers_after a locator ending mid-chain returns the continuation.
        let hs = c.headers_after(&[main[9]], 5);
        assert_eq!(hs.len(), 5);
        assert_eq!(hs[0].id(), main[10]);
        // Side branch off main[19] with more work, then reorg and index rebuild.
        let side = extend(&mut c, main[19], 12, 20, 2);
        assert_eq!(c.best(), *side.last().unwrap());
        assert_eq!(c.best_at(20), Some(main[19]));
        assert_eq!(c.best_at(21), Some(side[0]));
        assert!(!c.on_best_chain(&main[25]));
        assert_eq!(c.fork_point(&main[29], 100), Some(main[19]));
        assert_eq!(c.fork_point(&main[29], 3), None);
        // Removing the side subtree (an invalid body) falls back to the old main tip.
        let removed = c.remove_subtree(&side[0]);
        assert_eq!(removed.len(), 12);
        assert_eq!(c.best(), *main.last().unwrap());
        assert_eq!(c.best_at(30), Some(main[29]));
        // Side leaves are pruned least-work first, never the best chain.
        let _side2 = extend(&mut c, main[5], 3, 30, 3);
        let before = c.len();
        assert_eq!(c.prune_side_leaves(before - 3), 3);
        for id in &main {
            assert!(c.on_best_chain(id));
        }
        assert_eq!(c.remove_subtree(&gid), Vec::<Hash32>::new());
    }

    #[test]
    fn remove_subtree_takes_every_descendant_and_nothing_else() {
        let p = params();
        let g = genesis(&p);
        let gid = g.id();
        let mut c = ChainIndex::new(p, g).unwrap();
        let main = extend(&mut c, gid, 10, 30, 1);
        // Branch B off main[3] (heavier: becomes best), with two side twigs off B.
        let b = extend(&mut c, main[3], 12, 20, 2);
        let twig1 = extend(&mut c, b[2], 2, 40, 3);
        let twig2 = extend(&mut c, b[8], 1, 40, 4);
        // An unrelated side branch off main[6] stays.
        let other = extend(&mut c, main[6], 2, 40, 5);
        assert_eq!(c.best(), *b.last().unwrap());
        let before = c.len();
        let removed = c.remove_subtree(&b[0]);
        assert_eq!(removed[0], b[0]);
        assert_eq!(removed.len(), 12 + 2 + 1);
        for id in b.iter().chain(&twig1).chain(&twig2) {
            assert!(removed.contains(id));
            assert!(c.header(id).is_none());
        }
        for id in main.iter().chain(&other) {
            assert!(c.header(id).is_some());
        }
        assert_eq!(c.len(), before - 15);
        assert_eq!(c.best(), *main.last().unwrap());
        // Children counts stay consistent: a leaf removal afterwards is exact.
        assert_eq!(c.remove_subtree(&other[1]), vec![other[1]]);
        assert_eq!(c.remove_subtree(&other[0]), vec![other[0]]);
    }
}
