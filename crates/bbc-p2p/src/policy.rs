//! Peer policy: misbehaviour scores, bans, token buckets, connection limits and inbound
//! eviction (THREAT-MODEL P2P-2/P2P-3). Pure data structures; time is passed in so tests
//! are deterministic.

use crate::handshake::NodeId;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Misbehavior scoring: a peer reaching [`BAN_THRESHOLD`] is disconnected and banned.
pub const BAN_THRESHOLD: u32 = 100;

/// Classes of peer misbehavior.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
    /// Header with bad PoW (including a bad mix after a passing pre-check).
    InvalidPow,
    /// Block or header failed validation (provably invalid data).
    InvalidBlock,
    /// Different genesis / chain.
    WrongGenesis,
    /// Message over size cap or undecodable.
    OversizeMessage,
    /// Malformed or non-canonical message.
    Malformed,
    /// Sent data we did not ask for.
    Unrequested,
    /// Headers that do not connect / non-consecutive batch.
    NonConnecting,
    /// Invalid transaction (could be an honest race, so a low score). Witness failures are
    /// **not** scored by the node unless provable (R27-M2).
    InvalidTx,
    /// Exceeded a rate limit (messages, bytes, tx relay, cache misses). Penalty 0.
    RateLimited,
}

/// Penalty for a protocol violation.
pub fn penalty(violation: Violation) -> u32 {
    match violation {
        Violation::InvalidPow | Violation::InvalidBlock | Violation::WrongGenesis => BAN_THRESHOLD,
        Violation::OversizeMessage | Violation::Malformed => 50,
        Violation::NonConnecting => 20,
        Violation::Unrequested => 10,
        Violation::InvalidTx => 5,
        // Never scored: an honest peer relaying a burst of blocks exceeds a rate budget.
        // The node throttles reads instead and disconnects (no ban) after a sustained
        // overrun (bbc-node `net::OVERRUN_LIMIT`). Bans are for provably invalid data.
        Violation::RateLimited => 0,
    }
}

/// Token bucket.
#[derive(Clone, Copy, Debug)]
pub struct TokenBucket {
    capacity: f64,
    per_sec: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    /// Full bucket of `capacity` tokens refilling at `per_sec`.
    pub fn new(capacity: f64, per_sec: f64, now: Instant) -> Self {
        TokenBucket {
            capacity: capacity.max(0.0),
            per_sec: per_sec.max(0.0),
            tokens: capacity.max(0.0),
            last: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + dt * self.per_sec).min(self.capacity);
        self.last = now;
    }

    /// Take `n` tokens if available.
    pub fn try_take(&mut self, n: f64, now: Instant) -> bool {
        self.refill(now);
        if self.tokens >= n {
            self.tokens -= n;
            true
        } else {
            false
        }
    }

    /// Tokens currently available.
    pub fn available(&mut self, now: Instant) -> f64 {
        self.refill(now);
        self.tokens
    }
}

/// Bans by IP and by node id, with expiry. Bounded: the oldest entries are dropped past
/// `cap`.
#[derive(Debug)]
pub struct BanList {
    cap: usize,
    ips: BTreeMap<IpAddr, Instant>,
    ids: BTreeMap<NodeId, Instant>,
}

impl BanList {
    /// Empty list holding at most `cap` entries of each kind.
    pub fn new(cap: usize) -> Self {
        BanList {
            cap: cap.max(1),
            ips: BTreeMap::new(),
            ids: BTreeMap::new(),
        }
    }

    /// Ban `ip` (and `id` if known) until `now + dur`. An IPv4-mapped IPv6 address is
    /// the same host as its IPv4 address (a dual-stack socket reports IPv4 peers mapped).
    pub fn ban(&mut self, ip: IpAddr, id: Option<NodeId>, now: Instant, dur: Duration) {
        let until = now.checked_add(dur).unwrap_or(now);
        self.ips.insert(ip.to_canonical(), until);
        if let Some(id) = id {
            self.ids.insert(id, until);
        }
        Self::trim(&mut self.ips, self.cap);
        Self::trim(&mut self.ids, self.cap);
    }

    /// Ban only a node id (used for loopback / local peers, where an IP ban would also
    /// block every other local process).
    pub fn ban_id(&mut self, id: NodeId, now: Instant, dur: Duration) {
        let until = now.checked_add(dur).unwrap_or(now);
        self.ids.insert(id, until);
        Self::trim(&mut self.ids, self.cap);
    }

    fn trim<K: Ord + Copy>(m: &mut BTreeMap<K, Instant>, cap: usize) {
        while m.len() > cap {
            let oldest = m.iter().min_by_key(|(_, t)| **t).map(|(k, _)| *k);
            match oldest {
                Some(k) => {
                    m.remove(&k);
                }
                None => break,
            }
        }
    }

    /// Lift a node-id ban (admin; in-process devnets use it to heal a partition).
    pub fn unban_id(&mut self, id: &NodeId) -> bool {
        self.ids.remove(id).is_some()
    }

    /// Is `ip` banned at `now`?
    pub fn ip_banned(&self, ip: &IpAddr, now: Instant) -> bool {
        self.ips.get(&ip.to_canonical()).is_some_and(|t| *t > now)
    }

    /// Is `id` banned at `now`?
    pub fn id_banned(&self, id: &NodeId, now: Instant) -> bool {
        self.ids.get(id).is_some_and(|t| *t > now)
    }

    /// Drop expired bans.
    pub fn expire(&mut self, now: Instant) {
        self.ips.retain(|_, t| *t > now);
        self.ids.retain(|_, t| *t > now);
    }

    /// Banned IPs (admin view).
    pub fn banned_ips(&self, now: Instant) -> Vec<IpAddr> {
        self.ips
            .iter()
            .filter(|(_, t)| **t > now)
            .map(|(k, _)| *k)
            .collect()
    }
}

/// Network group used for diversity: /16 for IPv4, /32 for IPv6 (THREAT-MODEL P2P-2).
/// ASN grouping needs an ASN map and is deferred (documented in docs/NODE.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NetGroup(pub [u8; 5]);

/// Network group of an address.
pub fn netgroup(ip: &IpAddr) -> NetGroup {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            NetGroup([4, o[0], o[1], 0, 0])
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => netgroup(&IpAddr::V4(v4)),
            None => {
                let o = v6.octets();
                NetGroup([6, o[0], o[1], o[2], o[3]])
            }
        },
    }
}

/// An inbound peer as seen by the eviction policy.
#[derive(Clone, Copy, Debug)]
pub struct InboundCandidate {
    /// Opaque peer handle.
    pub key: u64,
    /// Peer IP.
    pub ip: IpAddr,
    /// When it connected.
    pub connected: Instant,
    /// Last time it gave us a new valid block or tx.
    pub last_useful: Option<Instant>,
}

/// Pick an inbound peer to evict when the inbound slots are full (Bitcoin-style,
/// simplified). Protected: per network group the longest-connected peer, and the
/// `protect_useful` peers that most recently delivered new valid data. Of the rest, evict
/// the youngest peer from the network group with the most inbound peers. `None` if all are
/// protected (then the new connection is refused instead).
pub fn select_inbound_eviction(peers: &[InboundCandidate], protect_useful: usize) -> Option<u64> {
    let mut oldest_per_group: BTreeMap<NetGroup, (Instant, u64)> = BTreeMap::new();
    for p in peers {
        let g = netgroup(&p.ip);
        let e = oldest_per_group.entry(g).or_insert((p.connected, p.key));
        if p.connected < e.0 {
            *e = (p.connected, p.key);
        }
    }
    let mut useful: Vec<&InboundCandidate> =
        peers.iter().filter(|p| p.last_useful.is_some()).collect();
    useful.sort_by_key(|p| std::cmp::Reverse(p.last_useful));
    let protected: Vec<u64> = oldest_per_group
        .values()
        .map(|(_, k)| *k)
        .chain(useful.iter().take(protect_useful).map(|p| p.key))
        .collect();
    let candidates: Vec<&InboundCandidate> = peers
        .iter()
        .filter(|p| !protected.contains(&p.key))
        .collect();
    let mut per_group: BTreeMap<NetGroup, usize> = BTreeMap::new();
    for p in &candidates {
        let c = per_group.entry(netgroup(&p.ip)).or_insert(0);
        *c = c.saturating_add(1);
    }
    let (worst, _) = per_group.iter().max_by_key(|(g, c)| (**c, **g))?;
    candidates
        .iter()
        .filter(|p| netgroup(&p.ip) == *worst)
        .max_by_key(|p| p.connected)
        .map(|p| p.key)
}

#[cfg(test)]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::doc_lazy_continuation
)]
mod tests {
    use super::*;

    #[test]
    fn invalid_pow_bans_immediately() {
        assert!(penalty(Violation::InvalidPow) >= BAN_THRESHOLD);
        assert!(penalty(Violation::InvalidTx) < BAN_THRESHOLD);
        assert!(penalty(Violation::Malformed) * 2 >= BAN_THRESHOLD);
    }

    #[test]
    fn token_bucket_refills() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(2.0, 1.0, t0);
        assert!(b.try_take(1.0, t0));
        assert!(b.try_take(1.0, t0));
        assert!(!b.try_take(1.0, t0));
        assert!(b.try_take(1.0, t0 + Duration::from_millis(1100)));
        assert!(b.available(t0 + Duration::from_secs(100)) <= 2.0);
    }

    #[test]
    fn bans_expire_and_are_bounded() {
        let t0 = Instant::now();
        let mut b = BanList::new(2);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        b.ban(ip, Some(NodeId::ZERO), t0, Duration::from_secs(10));
        assert!(b.ip_banned(&ip, t0) && b.id_banned(&NodeId::ZERO, t0));
        assert!(!b.ip_banned(&ip, t0 + Duration::from_secs(11)));
        for i in 0..5u8 {
            b.ban(
                IpAddr::from([9, 9, 9, i]),
                None,
                t0,
                Duration::from_secs(10),
            );
        }
        assert!(b.banned_ips(t0).len() <= 2);
    }

    #[test]
    fn netgroups() {
        let a = netgroup(&"10.1.2.3".parse().unwrap());
        let b = netgroup(&"10.1.200.3".parse().unwrap());
        let c = netgroup(&"10.2.2.3".parse().unwrap());
        assert_eq!(a, b);
        assert_ne!(a, c);
        let m = netgroup(&"::ffff:10.1.9.9".parse().unwrap());
        assert_eq!(m, a);
        let v6a = netgroup(&"2001:db8:1::1".parse().unwrap());
        let v6b = netgroup(&"2001:db8:2::1".parse().unwrap());
        assert_eq!(v6a, v6b);
        assert_ne!(v6a, netgroup(&"2001:db9::1".parse().unwrap()));
    }

    #[test]
    fn inbound_eviction_targets_crowded_group_youngest_and_protects_diverse() {
        let t0 = Instant::now();
        let mut peers = vec![];
        // 5 peers from one /16 (attacker), 3 from distinct /16s.
        for i in 0..5u8 {
            peers.push(InboundCandidate {
                key: u64::from(i),
                ip: IpAddr::from([66, 6, i, 1]),
                connected: t0 + Duration::from_secs(u64::from(i)),
                last_useful: None,
            });
        }
        for i in 0..3u8 {
            peers.push(InboundCandidate {
                key: 100 + u64::from(i),
                ip: IpAddr::from([20 + i, 1, 1, 1]),
                connected: t0 + Duration::from_secs(50),
                last_useful: None,
            });
        }
        // Youngest of the crowded group (key 4), never a diverse peer.
        assert_eq!(select_inbound_eviction(&peers, 2), Some(4));
        // Only protected peers left: nothing to evict.
        assert_eq!(select_inbound_eviction(&peers[5..], 0), None);
    }

    #[test]
    fn mapped_and_native_ipv4_are_one_ban_key() {
        let mut b = BanList::new(8);
        let t0 = Instant::now();
        let mapped: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
        let native: IpAddr = "198.51.100.7".parse().unwrap();
        b.ban(mapped, None, t0, Duration::from_secs(10));
        assert!(b.ip_banned(&native, t0) && b.ip_banned(&mapped, t0));
        assert!(!b.ip_banned(&"::ffff:198.51.100.8".parse().unwrap(), t0));
        assert_eq!(b.banned_ips(t0), vec![native]);
    }
}
