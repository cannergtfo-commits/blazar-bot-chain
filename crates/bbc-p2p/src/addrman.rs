//! Address manager with network-group diversity (THREAT-MODEL P2P-2, eclipse basics).
//!
//! * Addresses are stored **per network group** (/16 IPv4, /32 IPv6), at most
//!   [`AddrManLimits::per_group`] per group, so an attacker with many addresses in a few
//!   ranges holds only a few groups.
//! * A single *source* group (the peer that gossiped them) may add at most
//!   [`AddrManLimits::per_source`] new addresses, so a few attacker peers cannot flood the
//!   table with gossip.
//! * Two tables: `new` (heard about) and `tried` (we completed a handshake). Outbound
//!   selection draws from `tried` or `new` with equal probability, picks a **network group
//!   uniformly at random** and then an address inside it, and the node dials at most one
//!   outbound peer per group. With 90 % attacker addresses concentrated in few groups the
//!   chance that every outbound slot is an attacker is small (eclipse test below).
//! * Anchors (the outbound peers of the last run) are persisted and dialled first.
//! * Feelers: [`AddrMan::feeler_candidate`] returns a `new` address to test-connect and
//!   promote to `tried`.
//! * ASN-based grouping needs an ASN map and is deferred.

use crate::codec::PeerAddr;
use crate::policy::{NetGroup, netgroup};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

/// Address-manager limits.
#[derive(Clone, Copy, Debug)]
pub struct AddrManLimits {
    /// Max addresses per network group (per table).
    pub per_group: usize,
    /// Max new addresses one source group may contribute.
    pub per_source: usize,
    /// Max addresses in the `new` table.
    pub max_new: usize,
    /// Max addresses in the `tried` table.
    pub max_tried: usize,
}

impl Default for AddrManLimits {
    fn default() -> Self {
        AddrManLimits {
            per_group: 32,
            per_source: 256,
            max_new: 16_384,
            max_tried: 4_096,
        }
    }
}

/// Small deterministic PRNG (SplitMix64); seeded by the node from the OS RNG.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    /// Seeded generator.
    pub fn new(seed: u64) -> Self {
        Rng(seed)
    }

    /// Next u64.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `0..n` (`0` when `n == 0`).
    pub fn below(&mut self, n: usize) -> usize {
        let n64 = u64::try_from(n).unwrap_or(u64::MAX);
        usize::try_from(self.next_u64().checked_rem(n64).unwrap_or(0)).unwrap_or(0)
    }
}

#[derive(Debug, Default)]
struct Table {
    groups: BTreeMap<NetGroup, BTreeSet<SocketAddr>>,
    len: usize,
}

impl Table {
    fn contains(&self, a: &SocketAddr) -> bool {
        self.groups
            .get(&netgroup(&a.ip()))
            .is_some_and(|s| s.contains(a))
    }

    /// Insert `a`. When the table is full, replace one address from the largest group
    /// (or a random group) so a first-come flood cannot freeze the table (T3R-M3).
    fn insert_or_evict(
        &mut self,
        a: SocketAddr,
        per_group: usize,
        max: usize,
        rng: Option<&mut Rng>,
    ) -> bool {
        if self.contains(&a) {
            return false;
        }
        let g = netgroup(&a.ip());
        if self.groups.get(&g).is_some_and(|s| s.len() >= per_group) {
            return false;
        }
        if self.len >= max {
            let Some(rng) = rng else {
                return false;
            };
            if !self.evict_one(rng) {
                return false;
            }
        }
        let set = self.groups.entry(g).or_default();
        if set.len() >= per_group || !set.insert(a) {
            return false;
        }
        self.len = self.len.saturating_add(1);
        true
    }

    fn evict_one(&mut self, rng: &mut Rng) -> bool {
        let Some((g, _)) = self
            .groups
            .iter()
            .max_by_key(|(_, s)| s.len())
            .map(|(g, s)| (*g, s.len()))
        else {
            return false;
        };
        let Some(set) = self.groups.get(&g) else {
            return false;
        };
        let Some(victim) = set.iter().nth(rng.below(set.len())).copied() else {
            return false;
        };
        self.remove(&victim)
    }

    fn remove(&mut self, a: &SocketAddr) -> bool {
        let g = netgroup(&a.ip());
        let Some(set) = self.groups.get_mut(&g) else {
            return false;
        };
        let removed = set.remove(a);
        if set.is_empty() {
            self.groups.remove(&g);
        }
        if removed {
            self.len = self.len.saturating_sub(1);
        }
        removed
    }

    fn pick(&self, rng: &mut Rng, exclude: &BTreeSet<NetGroup>) -> Option<SocketAddr> {
        let groups: Vec<(&NetGroup, &BTreeSet<SocketAddr>)> = self
            .groups
            .iter()
            .filter(|(g, _)| !exclude.contains(g))
            .collect();
        let (_, set) = groups.get(rng.below(groups.len()))?;
        set.iter().nth(rng.below(set.len())).copied()
    }
}

/// The address manager.
#[derive(Debug)]
pub struct AddrMan {
    limits: AddrManLimits,
    new: Table,
    tried: Table,
    per_source: BTreeMap<NetGroup, usize>,
    rng: Rng,
}

impl AddrMan {
    /// Empty manager.
    pub fn new(limits: AddrManLimits, seed: u64) -> Self {
        AddrMan {
            limits,
            new: Table::default(),
            tried: Table::default(),
            per_source: BTreeMap::new(),
            rng: Rng::new(seed),
        }
    }

    /// Addresses in `new`.
    pub fn new_len(&self) -> usize {
        self.new.len
    }

    /// Addresses in `tried`.
    pub fn tried_len(&self) -> usize {
        self.tried.len
    }

    /// Add gossiped addresses heard from a peer at `source`. Returns how many were added.
    pub fn add(&mut self, addrs: &[PeerAddr], source: &SocketAddr) -> usize {
        let sg = netgroup(&source.ip());
        let mut added = 0usize;
        for a in addrs {
            let used = self.per_source.get(&sg).copied().unwrap_or(0);
            if used >= self.limits.per_source {
                break;
            }
            if a.0.port() == 0 || a.0.ip().is_unspecified() || self.tried.contains(&a.0) {
                continue;
            }
            if self.new.insert_or_evict(
                a.0,
                self.limits.per_group,
                self.limits.max_new,
                Some(&mut self.rng),
            ) {
                self.per_source.insert(sg, used.saturating_add(1));
                added = added.saturating_add(1);
            }
        }
        added
    }

    /// Add a configured seed / bootstrap address directly to `new` (no source budget).
    pub fn add_seed(&mut self, a: SocketAddr) -> bool {
        !self.tried.contains(&a)
            && self.new.insert_or_evict(
                a,
                self.limits.per_group,
                self.limits.max_new,
                Some(&mut self.rng),
            )
    }

    /// We completed a handshake with `a`: move it to `tried`.
    pub fn mark_good(&mut self, a: &SocketAddr) {
        self.new.remove(a);
        if !self.tried.contains(a) {
            self.tried.insert_or_evict(
                *a,
                self.limits.per_group,
                self.limits.max_tried,
                Some(&mut self.rng),
            );
        }
    }

    /// Connection to `a` failed or the peer misbehaved: forget it.
    pub fn mark_bad(&mut self, a: &SocketAddr) {
        self.new.remove(a);
        self.tried.remove(a);
    }

    /// Pick an outbound candidate whose group is not in `exclude` (groups we already have
    /// an outbound peer in). Tried and new with equal probability.
    pub fn select(&mut self, exclude: &BTreeSet<NetGroup>) -> Option<SocketAddr> {
        let first_tried = self.rng.below(2) == 0;
        let (a, b) = if first_tried {
            (&self.tried, &self.new)
        } else {
            (&self.new, &self.tried)
        };
        a.pick(&mut self.rng, exclude)
            .or_else(|| b.pick(&mut self.rng, exclude))
    }

    /// A `new` address to feeler-test.
    pub fn feeler_candidate(&mut self) -> Option<SocketAddr> {
        self.new.pick(&mut self.rng, &BTreeSet::new())
    }

    /// Up to `n` addresses to gossip (tried first).
    pub fn sample(&mut self, n: usize) -> Vec<PeerAddr> {
        let mut out = BTreeSet::new();
        let mut tries = 0usize;
        while out.len() < n && tries < n.saturating_mul(4) {
            tries = tries.saturating_add(1);
            if let Some(a) = self.select(&BTreeSet::new()) {
                out.insert(PeerAddr(a));
            }
        }
        out.into_iter().collect()
    }
}

/// Serialize anchors (one `ip:port` per line).
pub fn encode_anchors(a: &[SocketAddr]) -> String {
    a.iter().map(|x| format!("{x}\n")).collect()
}

/// Parse anchors, ignoring malformed lines; at most `max`.
pub fn decode_anchors(s: &str, max: usize) -> Vec<SocketAddr> {
    s.lines()
        .filter_map(|l| l.trim().parse().ok())
        .take(max)
        .collect()
}

#[cfg(test)]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::doc_lazy_continuation
)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn addr(a: u8, b: u8, c: u8, d: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), 8646)
    }

    #[test]
    fn per_group_and_per_source_caps() {
        let mut m = AddrMan::new(
            AddrManLimits {
                per_group: 4,
                per_source: 10,
                max_new: 1000,
                max_tried: 100,
            },
            1,
        );
        let src = addr(66, 6, 6, 6);
        let flood: Vec<PeerAddr> = (0..50u8).map(|i| PeerAddr(addr(66, 6, i, 1))).collect();
        assert_eq!(m.add(&flood, &src), 4); // one group, 4 per group
        let spread: Vec<PeerAddr> = (0..50u8).map(|i| PeerAddr(addr(i, 1, 1, 1))).collect();
        assert_eq!(m.add(&spread, &src), 6); // source budget 10 in total
        m.mark_good(&addr(1, 1, 1, 1));
        assert_eq!(m.tried_len(), 1);
        assert_eq!(m.new_len(), 9);
    }

    #[test]
    fn anchors_roundtrip() {
        let a = vec![addr(1, 2, 3, 4), "[::1]:9".parse().unwrap()];
        assert_eq!(decode_anchors(&encode_anchors(&a), 8), a);
        assert_eq!(decode_anchors("junk\n1.2.3.4:5\n", 8).len(), 1);
    }

    /// TRACKS T3 acceptance: with 90 % attacker addresses, >= 1 honest outbound peer in
    /// >= 99 % of runs. Attacker: 90 % of all addresses, concentrated in 64 /16 ranges and
    /// gossiped from 64 attacker source ranges (rented infrastructure); honest nodes spread
    /// over many ranges. 10 outbound slots, one per network group.
    #[test]
    fn eclipse_simulation_keeps_an_honest_outbound_peer() {
        let runs = 1_000;
        let mut eclipsed = 0;
        let mut seed_rng = Rng::new(42);
        for run in 0..runs {
            let mut m = AddrMan::new(AddrManLimits::default(), seed_rng.next_u64());
            let mut honest = BTreeSet::new();
            // 2,000 honest addresses over ~1,500 groups, gossiped by honest peers.
            let mut r = Rng::new(run as u64 * 7 + 1);
            let mut hon = vec![];
            for _ in 0..2_000 {
                let a = addr(
                    (r.below(200) + 11) as u8,
                    r.below(256) as u8,
                    r.below(256) as u8,
                    1,
                );
                honest.insert(a);
                hon.push(PeerAddr(a));
            }
            // 18,000 attacker addresses (90 %) in 64 groups 230-233.x.
            let mut att = vec![];
            for i in 0..18_000u32 {
                let g = (i % 64) as u8;
                att.push(PeerAddr(addr(
                    230 + g / 16,
                    g % 16,
                    (i / 64 % 256) as u8,
                    (i / 16384) as u8 + 2,
                )));
            }
            // Interleave gossip: attacker sources and honest sources.
            for (k, chunk) in att.chunks(100).enumerate() {
                let src = addr(230 + (k % 4) as u8, (k % 16) as u8, 0, 99);
                m.add(chunk, &src);
            }
            for (k, chunk) in hon.chunks(10).enumerate() {
                let src = addr(11 + (k % 200) as u8, (k / 200) as u8, 7, 7);
                m.add(chunk, &src);
            }
            let mut groups = BTreeSet::new();
            let mut any_honest = false;
            for _ in 0..10 {
                if let Some(a) = m.select(&groups) {
                    groups.insert(netgroup(&a.ip()));
                    any_honest |= honest.contains(&a);
                }
            }
            if !any_honest {
                eclipsed += 1;
            }
        }
        assert!(eclipsed * 100 <= runs, "eclipsed in {eclipsed}/{runs} runs");
    }
}
