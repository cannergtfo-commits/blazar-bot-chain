//! Peer-to-peer networking: QUIC endpoint, inbound/outbound slots, per-peer protocol
//! loop, relay, scoring and bans (T3).
//!
//! Every per-peer resource is bounded: one bidi stream, a bounded send queue (relay
//! messages are dropped, never queued without limit, when it is full), message / byte /
//! tx token buckets, blocks and txs in flight, and the known-tx filter.

use crate::chain::HeaderReject;
use crate::config::NodeConfig;
use crate::node::{Event, HeaderOutcome, Node, PresyncOutcome, lock, unix_now};
use crate::presync::Phase;
use bbc_p2p::addrman::{AddrMan, AddrManLimits};
use bbc_p2p::codec::{
    InvKind, MAX_BLOCKS_PER_REQUEST, MAX_HEADERS_PER_MSG, MAX_INV_PER_MSG, Message, PeerAddr,
};
use bbc_p2p::handshake::{NodeId, Role};
use bbc_p2p::policy::{
    BAN_THRESHOLD, BanList, InboundCandidate, NetGroup, TokenBucket, Violation, canonical_ip,
    ip_key, netgroup, penalty, select_inbound_eviction,
};
use bbc_p2p::transport::{self, Established, FramedRecv, FramedSend, SERVER_NAME};
use bbc_types::{BlockHeader, Hash32};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Notify, mpsc};
use tracing::{debug, info, warn};

/// QUIC idle timeout.
pub const IDLE: Duration = Duration::from_secs(60);
/// Handshake deadline.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Minimum interval between our `GetHeaders` to one peer outside IBD.
pub const GETHEADERS_MIN: Duration = Duration::from_secs(1);
/// After a peer serves a parked branch, do not keep asking it for headers (RG-5).
pub const PARKED_MEMO: Duration = Duration::from_secs(10 * 60);
/// Protocol tick (sync, stall detection, dialing).
pub const TICK: Duration = Duration::from_millis(500);
/// A requested block not delivered in this time is re-requested elsewhere.
pub const BLOCK_STALL: Duration = Duration::from_secs(20);
/// PB3-01: slowest link the stall timeout still tolerates, in bytes/s. A request's timeout is
/// [`BLOCK_STALL`] plus the time to receive every block queued to that peer up to and
/// including it, each assumed to be `MAX_BLOCK_BYTES`, at this rate.
pub const STALL_MIN_RATE: u64 = 1_600_000;
/// FS-1: max silence between bytes once a frame has started; exceeding it disconnects
/// cleanly without a ban so a peer cannot park a partial 4 MiB frame indefinitely.
pub const FRAME_IDLE: Duration = Duration::from_secs(20);
/// FS-1: base per-frame receive deadline (overall limit is this plus `n / STALL_MIN_RATE`).
pub const FRAME_DEADLINE_BASE: Duration = Duration::from_secs(20);
/// PB4-01: a body request whose peer has made no delivery progress for this long is also
/// sent to other peers (hedged).
pub const HEDGE_AFTER: Duration = Duration::from_secs(3);
/// PB4-01: new hedge peers per header per [`HEDGE_AFTER`] window.
const HEDGE_FANOUT: u32 = 2;
/// PB4-01: hedged headers examined per tick.
const HEDGE_PER_TICK: usize = 4;
/// PB4-01: a peer whose body requests expire this many times with nothing delivered since
/// they were sent is disconnected (never banned; it cools down).
pub const STALL_DISCONNECT: u32 = 3;
/// PB4-02: a header with at least [`BODY_MISS_DROP`] misses is dropped after this long even
/// if some connected peer has not missed it (churning silent peers cannot park it forever).
pub const PARK_MAX: Duration = Duration::from_secs(300);
/// PB2-01: a header whose body request missed this many times (stall timeout or NotFound),
/// with every connected peer having missed it at least once (PB3-02), is dropped from the
/// header tree.
pub const BODY_MISS_DROP: u32 = 3;
/// Bound on the PB2-01 bookkeeping maps (cleared when exceeded; they only speed up drops).
const MAX_BODY_TRACK: usize = 8_192;
/// How long a block-request credit stays valid for a late reply.
const ASKED_BLOCK_GRACE: Duration = Duration::from_secs(2 * 60 * 60);
/// Memory bound on per-peer block-request credits.
const ASKED_BLOCK_HARD_CAP: usize = 100_000;
/// A peer over its message / byte budget is read more slowly (QUIC flow control pushes
/// back on the sender); after this long continuously over budget it is disconnected,
/// without a ban.
pub const OVERRUN_LIMIT: Duration = Duration::from_secs(10);
/// Reconnect cool-down after an overrun disconnect (per node id; per IP unless loopback).
pub const OVERRUN_COOLDOWN: Duration = Duration::from_secs(60);
/// Outstanding `GetHeaders` requests remembered per peer (their replies are solicited).
const MAX_HEADERS_ASKED: usize = 8;
/// A `GetHeaders` reservation expires after this long.
const HEADERS_ASK_TTL: Duration = Duration::from_secs(60);
/// Manual-peer redial backoff: first delay, cap, and the uptime that resets it.
pub const MANUAL_BACKOFF_MIN: Duration = Duration::from_secs(1);
/// Cap of the manual-peer backoff.
pub const MANUAL_BACKOFF_MAX: Duration = Duration::from_secs(120);
/// A manual connection that stayed up this long resets the backoff.
pub const MANUAL_STABLE: Duration = Duration::from_secs(30);
/// Max cool-down entries (oldest dropped).
const MAX_COOLDOWNS: usize = 4_096;
/// While the inbound slots are full, a newcomer that was barred may not evict anyone for
/// this long: it is refused instead. Barred are the node id of a peer we just evicted or
/// whose inbound connection lasted less than [`SHORT_INBOUND`] (authenticated, so CGNAT
/// neighbours do not bar each other), and the IP of a newcomer whose handshake failed or
/// was refused (duplicate, banned, cooling or self node id) or that made
/// [`SHORT_INBOUND_IP_LIMIT`] short connections inside this window. Without this an evicted
/// node redials at once and evicts the youngest peer, which is the one that replaced it
/// (eviction ping-pong), and a peer that connects and leaves every second evicts an
/// established peer each time. Eviction itself is decided only after a successful
/// handshake, on a QUIC-validated source address.
pub const EVICT_REJOIN: Duration = Duration::from_secs(60);
/// Short authenticated inbound connections from one IP inside [`EVICT_REJOIN`] after which
/// that IP (not only those node ids) is barred from evicting: fresh node ids are cheap.
pub const SHORT_INBOUND_IP_LIMIT: u32 = 2;
/// Node-wide cap on inbound evictions per [`EVICT_WINDOW`] (FR2-2): a newcomer that
/// completes the handshake and holds its slot is never barred, so without a cap an
/// attacker with many addresses evicts an honest peer every round.
pub const MAX_EVICTIONS_PER_WINDOW: u32 = 10;
/// Sliding window of [`MAX_EVICTIONS_PER_WINDOW`].
pub const EVICT_WINDOW: Duration = Duration::from_secs(60);
/// Evictions one network group (the newcomer's /16 or IPv6 /32) may cause per
/// [`EVICT_WINDOW`] (FR3-1): an attacker's own group cannot spend the whole node-wide
/// budget, so honest newcomers from other groups can still evict.
pub const MAX_EVICTIONS_PER_GROUP: u32 = 2;
/// Of the node-wide budget, this many evictions are kept for newcomers from a network group
/// that is new: no inbound peer now and no eviction caused in the window (FR4-1, FR5-1), so a
/// group cannot become new again by disconnecting its peer. Groups already hosted (or already
/// seen this window) can spend at most [`MAX_EVICTIONS_PER_WINDOW`] minus this.
pub const RESERVED_FOR_NEW_GROUPS: u32 = 4;
/// With no outbound peer for this long, a due seed is dialled directly (not left to a
/// random address-manager pick).
pub const ISOLATED_SEED_DIAL: Duration = Duration::from_secs(30);
/// Address-manager picks tried per tick when a pick is not dialable (backing off, banned).
const PICKS_PER_TICK: usize = 8;
/// An inbound connection shorter than this counts as churn (see [`EVICT_REJOIN`]).
pub const SHORT_INBOUND: Duration = Duration::from_secs(10);
/// QUIC application close code: normal close (diagnostic only; older nodes send 0 always).
pub const CLOSE_BYE: u32 = 0;
/// QUIC application close code: the BBC handshake failed.
pub const CLOSE_HANDSHAKE: u32 = 1;
/// QUIC application close code: refused after the handshake (duplicate, banned, cooling
/// down, or our own node id).
pub const CLOSE_REFUSED: u32 = 2;
/// QUIC application close code: refused after the handshake because the inbound slots are
/// full and this newcomer may not evict (or nobody is evictable).
pub const CLOSE_FULL: u32 = 5;
/// QUIC application close code: we evicted the peer for a newcomer.
pub const CLOSE_EVICTED: u32 = 3;
/// QUIC application close code: the peer violated the protocol.
pub const CLOSE_VIOLATION: u32 = 4;

/// One connected peer as seen by the registry.
pub struct PeerInfo {
    /// Remote address.
    pub addr: SocketAddr,
    /// Node id.
    pub node_id: NodeId,
    /// Inbound?
    pub inbound: bool,
    /// Manual (`connect`) peer?
    pub manual: bool,
    /// Connected at.
    pub since: Instant,
    /// Last time it gave us something new and valid.
    pub last_useful: Option<Instant>,
    /// Misbehavior score.
    pub score: u32,
    /// Outgoing queue.
    pub tx: mpsc::Sender<Message>,
    /// Close signal.
    pub close: Arc<Notify>,
    /// Peer's best height at handshake.
    pub best_height: u64,
    /// Dialable listen address when Hello advertised a port (inbound source ports are ephemeral).
    pub listen: Option<SocketAddr>,
    /// Tx wtxids this peer already announced or delivered (bounded gossip dedup).
    pub known_txs: HashSet<Hash32>,
}

/// Shared network state.
pub struct NetState {
    /// Connected peers by key.
    pub peers: HashMap<u64, PeerInfo>,
    next_key: u64,
    /// Ban list.
    pub bans: BanList,
    /// Address manager.
    pub addrman: AddrMan,
    /// Blocks in flight: id -> (peer, since).
    pub blocks_in_flight: HashMap<Hash32, (u64, Instant, Instant)>,
    /// Txs in flight: wtxid -> (peer, since). Expire after `tx_request_secs`, so a peer
    /// that announces a tx and never serves it cannot block its relay (withholding).
    pub txs_in_flight: HashMap<Hash32, (u64, Instant)>,
    /// Inbound connections still in the handshake, by IP (bounded; see `PendingGuard`).
    pub pending_inbound: HashMap<IpAddr, usize>,
    /// Total inbound connections still in the handshake.
    pub pending_total: usize,
    /// Addresses being dialed.
    pub dialing: HashSet<SocketAddr>,
    /// Peers banned so far (metrics/tests).
    pub bans_issued: u64,
    /// Handshakes refused (metrics/tests).
    pub handshakes_refused: u64,
    /// Tip announcements (`Headers([tip])`) this node sent to peers (metrics/tests).
    pub tip_announcements: u64,
    /// PB2-01: the peer that first sent us each new header (bounded).
    pub announcer: HashMap<Hash32, u64>,
    /// PB2-01: body requests per header that stalled or that its announcer answered with
    /// NotFound. At [`BODY_MISS_DROP`] the header (and its subtree) is forgotten.
    pub body_misses: HashMap<Hash32, u32>,
    /// PB3-02: the peers that missed a body request for each header. A peer in this set is
    /// not asked for that body again while a connected peer outside it exists, and a header
    /// is dropped only once every connected peer is in it.
    pub body_miss_peers: HashMap<Hash32, HashSet<u64>>,
    /// PB4-02: when each header first missed a body request (bounds how long it is parked).
    pub miss_since: HashMap<Hash32, Instant>,
    /// PB4-01: hedged body requests: header -> (window start, hedges this window, peers asked).
    pub hedged: HashMap<Hash32, (Instant, u32, HashSet<u64>)>,
    /// PB4-01: last time each peer delivered a requested body.
    pub last_delivery: HashMap<u64, Instant>,
    /// PB4-01: per peer, body requests that expired with nothing delivered since they were
    /// sent (reset by any delivery).
    pub stall_streak: HashMap<u64, (u32, Instant)>,
    /// Hedged requests sent (metrics/tests).
    pub hedges_sent: u64,
    /// Peers disconnected (no ban) for repeated zero-delivery stalls (metrics/tests).
    pub stall_disconnects: u64,
    /// PB3-01: headers whose announcer was already scored for a NotFound (score once per
    /// header). A plain stall timeout is never scored.
    pub blamed: HashSet<Hash32>,
    /// Headers dropped because nobody served their body (metrics/tests).
    pub withheld_dropped: u64,
    /// Peers disconnected for a sustained rate overrun (metrics/tests; never a ban).
    pub overrun_disconnects: u64,
    /// Reconnect cool-downs after an overrun disconnect: node ids and (non-loopback) IPs.
    cooldown_ids: HashMap<NodeId, Instant>,
    cooldown_ips: HashMap<IpAddr, Instant>,
    /// Manual (`connect`) peers: redial backoff and the node id last seen there.
    manual: HashMap<SocketAddr, ManualState>,
    /// Addrman (automatic) dial targets: redial backoff after a failed dial or a short
    /// connection (same schedule as manual peers). A stable connection clears the entry.
    redial: HashMap<SocketAddr, ManualState>,
    /// Configured seeds: never forgotten on a failed dial, and re-added to the address
    /// manager when a node with no outbound peer has nothing left to dial.
    seeds: Vec<SocketAddr>,
    /// IPs (by [`ip_key`]) that may not evict an inbound peer before the given instant
    /// (unauthenticated churn: failed or refused handshakes, repeated short connections).
    no_evict: HashMap<IpAddr, Instant>,
    /// Node ids that may not evict an inbound peer before the given instant (evicted, or
    /// a short authenticated inbound connection).
    no_evict_ids: HashMap<NodeId, Instant>,
    /// Short authenticated inbound connections per IP: (count, window end).
    short_inbound: HashMap<IpAddr, (u32, Instant)>,
    /// Recent evictions (time, newcomer network group), oldest first. Entries older than
    /// [`EVICT_WINDOW`] are dropped on each spend; at most [`MAX_EVICTIONS_PER_WINDOW`] live.
    evict_log: VecDeque<(Instant, NetGroup)>,
    /// Since when we have had no outbound peer (`None` while we have one).
    isolated_since: Option<Instant>,
    /// Inbound peers evicted for a newcomer (metrics/tests).
    pub evictions: u64,
    /// Peak outstanding body requests (metrics/tests).
    pub max_blocks_in_flight: usize,
    /// Tx invs skipped because the peer already knew the wtxid (metrics/tests).
    pub gossip_deduped: u64,
    /// Outbound gossip frames delayed by [`Limits::peer_serve_bytes_per_sec`].
    pub serve_throttled: u64,
    /// Jitter source (xorshift; not security relevant).
    jitter: u64,
    /// Per-peer outbound gossip byte buckets (`peer_serve_bytes_per_sec`).
    serve: HashMap<u64, TokenBucket>,
}

/// Redial state of one manual peer.
#[derive(Clone, Copy, Debug)]
pub struct ManualState {
    /// Not dialled again before this.
    pub next: Instant,
    /// Current backoff delay.
    pub delay: Duration,
    /// Node id seen at that address (skip dialling while it is banned or cooling down).
    pub id: Option<NodeId>,
    /// Consecutive failures (dial, handshake, refused, or a connection shorter than
    /// [`MANUAL_STABLE`]).
    pub failures: u32,
}

impl NetState {
    /// Empty state.
    pub fn new(cfg: &NodeConfig, seed: u64) -> Self {
        let mut addrman = AddrMan::new(AddrManLimits::default(), seed);
        let seeds = cfg.effective_seeds();
        for s in &seeds {
            addrman.add_seed(*s);
        }
        NetState {
            peers: HashMap::new(),
            next_key: 1,
            bans: BanList::new(cfg.limits.max_bans),
            addrman,
            blocks_in_flight: HashMap::new(),
            txs_in_flight: HashMap::new(),
            pending_inbound: HashMap::new(),
            pending_total: 0,
            dialing: HashSet::new(),
            bans_issued: 0,
            handshakes_refused: 0,
            tip_announcements: 0,
            announcer: HashMap::new(),
            body_misses: HashMap::new(),
            body_miss_peers: HashMap::new(),
            miss_since: HashMap::new(),
            hedged: HashMap::new(),
            last_delivery: HashMap::new(),
            stall_streak: HashMap::new(),
            hedges_sent: 0,
            stall_disconnects: 0,
            blamed: HashSet::new(),
            withheld_dropped: 0,
            overrun_disconnects: 0,
            cooldown_ids: HashMap::new(),
            cooldown_ips: HashMap::new(),
            manual: HashMap::new(),
            redial: HashMap::new(),
            seeds,
            no_evict: HashMap::new(),
            no_evict_ids: HashMap::new(),
            short_inbound: HashMap::new(),
            isolated_since: None,
            evict_log: VecDeque::new(),
            evictions: 0,
            max_blocks_in_flight: 0,
            gossip_deduped: 0,
            serve_throttled: 0,
            jitter: seed | 1,
            serve: HashMap::new(),
        }
    }

    fn next_jitter(&mut self) -> u64 {
        let mut x = self.jitter;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.jitter = x;
        x
    }

    /// May the dial loop pick `a` from addrman? Manual (`connect`) addresses never go
    /// through this path: they use the manual backoff, ban and cool-down checks (R5).
    pub fn auto_dial_ok(&self, a: &SocketAddr, connect: &[SocketAddr], now: Instant) -> bool {
        !connect.contains(a) && !self.bans.ip_banned(&a.ip(), now) && !self.ip_cooling(&a.ip(), now)
    }

    /// Start a cool-down for a peer disconnected for overrunning its budget.
    pub fn cool_down(&mut self, ip: IpAddr, id: NodeId, now: Instant) {
        let until = now.checked_add(OVERRUN_COOLDOWN).unwrap_or(now);
        self.cooldown_ids.retain(|_, t| *t > now);
        self.cooldown_ips.retain(|_, t| *t > now);
        if self.cooldown_ids.len() < MAX_COOLDOWNS {
            self.cooldown_ids.insert(id, until);
        }
        if !canonical_ip(ip).is_loopback() && self.cooldown_ips.len() < MAX_COOLDOWNS {
            self.cooldown_ips.insert(ip_key(ip), until);
        }
    }

    /// Node id cooling down?
    pub fn id_cooling(&self, id: &NodeId, now: Instant) -> bool {
        self.cooldown_ids.get(id).is_some_and(|t| *t > now)
    }

    /// IP cooling down (never true for loopback)?
    pub fn ip_cooling(&self, ip: &IpAddr, now: Instant) -> bool {
        !canonical_ip(*ip).is_loopback()
            && self
                .cooldown_ips
                .get(&ip_key(*ip))
                .is_some_and(|t| *t > now)
    }

    /// Manual peer redial state (tests / metrics).
    pub fn manual_state(&self, addr: &SocketAddr) -> Option<ManualState> {
        self.manual.get(addr).copied()
    }

    /// May the manual peer at `addr` be dialled now?
    fn manual_due(&self, addr: &SocketAddr, now: Instant) -> bool {
        match self.manual.get(addr) {
            None => true,
            Some(m) => {
                now >= m.next
                    && !m.id.is_some_and(|id| {
                        self.bans.id_banned(&id, now) || self.id_cooling(&id, now)
                    })
            }
        }
    }

    /// Record the outcome of a manual dial: `uptime` of the connection (`None`: dial or
    /// handshake failed, or the connection was refused right after the handshake).
    fn manual_done(
        &mut self,
        addr: SocketAddr,
        id: Option<NodeId>,
        uptime: Option<Duration>,
        soft_refuse: bool,
    ) {
        let r = self.next_jitter();
        backoff_record(&mut self.manual, addr, id, uptime, r, soft_refuse);
    }

    /// May the dial loop pick the addrman address `a` now (its redial backoff elapsed)?
    pub fn redial_due(&self, a: &SocketAddr, now: Instant) -> bool {
        self.redial.get(a).is_none_or(|m| now >= m.next)
    }

    /// Redial backoff of an addrman address (tests / metrics).
    pub fn redial_state(&self, a: &SocketAddr) -> Option<ManualState> {
        self.redial.get(a).copied()
    }

    /// Whether `a` is a configured seed.
    pub fn is_seed(&self, a: &SocketAddr) -> bool {
        self.seeds.contains(a)
    }

    /// Record how an automatic (addrman) dial ended; same arguments as `manual_done`.
    fn redial_done(
        &mut self,
        addr: SocketAddr,
        id: Option<NodeId>,
        uptime: Option<Duration>,
        soft_refuse: bool,
    ) {
        if uptime.is_some_and(|u| u >= MANUAL_STABLE) {
            self.redial.remove(&addr);
            return;
        }
        if !self.redial.contains_key(&addr) && self.redial.len() >= MAX_COOLDOWNS {
            let now = Instant::now();
            self.redial.retain(|_, m| m.next > now);
            if self.redial.len() >= MAX_COOLDOWNS && !self.is_seed(&addr) {
                return;
            }
        }
        let r = self.next_jitter();
        backoff_record(&mut self.redial, addr, id, uptime, r, soft_refuse);
    }

    /// Bar `ip` from evicting an inbound peer for [`EVICT_REJOIN`].
    fn bar_eviction(&mut self, ip: IpAddr, now: Instant) {
        let until = now.checked_add(EVICT_REJOIN).unwrap_or(now);
        insert_bounded(&mut self.no_evict, ip_key(ip), until, now);
    }

    /// Bar node `id` from evicting an inbound peer for [`EVICT_REJOIN`].
    fn bar_eviction_id(&mut self, id: NodeId, now: Instant) {
        let until = now.checked_add(EVICT_REJOIN).unwrap_or(now);
        insert_bounded(&mut self.no_evict_ids, id, until, now);
    }

    /// A short authenticated inbound connection from `ip` (node `id`) ended: bar the id,
    /// and count a strike against the IP.
    fn note_short_inbound(&mut self, ip: IpAddr, id: NodeId, now: Instant) {
        self.bar_eviction_id(id, now);
        self.strike_ip(ip, now);
    }

    /// True when this IP has opened several short inbound sessions inside the window.
    fn reconnect_throttled(&self, ip: &IpAddr, now: Instant) -> bool {
        self.short_inbound
            .get(&ip_key(*ip))
            .is_some_and(|(c, end)| *end > now && *c >= 4)
    }

    /// Count one strike (a short connection, a failed or refused handshake) against a
    /// source address whose ownership is proven (QUIC handshake or Retry done): the IP is
    /// barred from evicting once it reaches [`SHORT_INBOUND_IP_LIMIT`] inside the window.
    /// Never call this for an unvalidated address (FR2-1): it may be spoofed.
    fn strike_ip(&mut self, ip: IpAddr, now: Instant) {
        let k = ip_key(ip);
        let until = now.checked_add(EVICT_REJOIN).unwrap_or(now);
        let (count, end) = match self.short_inbound.get(&k) {
            Some((c, end)) if *end > now => (c.saturating_add(1), *end),
            _ => (1, until),
        };
        insert_bounded(&mut self.short_inbound, k, (count, end), now);
        if count >= SHORT_INBOUND_IP_LIMIT {
            self.bar_eviction(ip, now);
        }
    }

    /// Evictions inside the sliding window ending at `now`.
    fn recent_evictions(&self, now: Instant) -> impl Iterator<Item = &NetGroup> {
        self.evict_log
            .iter()
            .filter(move |(t, _)| now.duration_since(*t) < EVICT_WINDOW)
            .map(|(_, g)| g)
    }

    /// Whether the node-wide eviction budget has room (FR2-2).
    pub fn eviction_budget_left(&self, now: Instant) -> bool {
        self.recent_evictions(now).count() < MAX_EVICTIONS_PER_WINDOW as usize
    }

    /// Evictions caused by newcomers of `ip`'s network group inside the window.
    pub fn group_evictions(&self, ip: &IpAddr, now: Instant) -> usize {
        let g = netgroup(ip);
        self.recent_evictions(now).filter(|x| **x == g).count()
    }

    /// Does no inbound peer live in `ip`'s network group yet?
    pub fn is_new_group(&self, ip: &IpAddr) -> bool {
        let g = netgroup(ip);
        !self
            .peers
            .values()
            .any(|p| p.inbound && netgroup(&p.addr.ip()) == g)
    }

    /// May a newcomer from `ip` evict now (FR3-1, FR4-1)? The node-wide budget has room;
    /// its network group has not used its share ([`MAX_EVICTIONS_PER_GROUP`]); and, unless
    /// its group has no inbound peer yet, the reserve ([`RESERVED_FOR_NEW_GROUPS`]) is left.
    pub fn eviction_budget_for(&self, ip: &IpAddr, now: Instant) -> bool {
        let used = self.recent_evictions(now).count();
        // New = no inbound peer now AND no eviction caused in this window (FR5-1): a group
        // that leaves and returns is not new again, so it draws on the reserve at most once.
        let limit = if self.is_new_group(ip) && self.group_evictions(ip, now) == 0 {
            MAX_EVICTIONS_PER_WINDOW
        } else {
            MAX_EVICTIONS_PER_WINDOW.saturating_sub(RESERVED_FOR_NEW_GROUPS)
        };
        used < limit as usize && self.group_evictions(ip, now) < MAX_EVICTIONS_PER_GROUP as usize
    }

    fn spend_eviction(&mut self, ip: &IpAddr, now: Instant) {
        while self
            .evict_log
            .front()
            .is_some_and(|(t, _)| now.duration_since(*t) >= EVICT_WINDOW)
        {
            self.evict_log.pop_front();
        }
        self.evict_log.push_back((now, netgroup(ip)));
        while self.evict_log.len() > MAX_EVICTIONS_PER_WINDOW as usize {
            self.evict_log.pop_front();
        }
    }

    /// May a newcomer from `ip` evict an inbound peer now (IP bar only)?
    pub fn may_evict(&self, ip: &IpAddr, now: Instant) -> bool {
        self.no_evict.get(&ip_key(*ip)).is_none_or(|t| *t <= now)
    }

    /// May the authenticated newcomer `id` at `ip` evict an inbound peer now?
    pub fn may_evict_peer(&self, ip: &IpAddr, id: &NodeId, now: Instant) -> bool {
        self.may_evict(ip, now) && self.no_evict_ids.get(id).is_none_or(|t| *t <= now)
    }

    fn outbound_groups(&self) -> BTreeSet<NetGroup> {
        self.peers
            .values()
            .filter(|p| !p.inbound)
            .map(|p| netgroup(&p.addr.ip()))
            .collect()
    }
}

/// Count a strike against a validated `ip` (takes the net lock).
fn n_strike(node: &Node, ip: IpAddr) {
    lock(&node.net).strike_ip(ip, Instant::now());
}

/// Expiry of a bounded bar-list value.
trait Expiry {
    fn expiry(&self) -> Instant;
}
impl Expiry for Instant {
    fn expiry(&self) -> Instant {
        *self
    }
}
impl Expiry for (u32, Instant) {
    fn expiry(&self) -> Instant {
        self.1
    }
}

/// Insert into a bar list of at most [`MAX_COOLDOWNS`] entries. When full, expired entries
/// are pruned first and then the soonest-expiring entry is replaced, so a flood of keys
/// cannot make new bars fail open (FR-3).
fn insert_bounded<K: std::hash::Hash + Eq + Copy, V: Expiry>(
    map: &mut HashMap<K, V>,
    k: K,
    v: V,
    now: Instant,
) {
    if !map.contains_key(&k) && map.len() >= MAX_COOLDOWNS {
        map.retain(|_, x| x.expiry() > now);
        if map.len() >= MAX_COOLDOWNS
            && let Some(old) = map.iter().min_by_key(|(_, x)| x.expiry()).map(|(k, _)| *k)
        {
            map.remove(&old);
        }
    }
    map.insert(k, v);
}

/// Exponential redial backoff with equal jitter (`r`), shared by manual and addrman peers:
/// a connection that stayed up [`MANUAL_STABLE`] resets it; anything shorter (or a failed
/// dial or handshake, `uptime == None`) doubles the delay up to [`MANUAL_BACKOFF_MAX`].
fn backoff_record(
    map: &mut HashMap<SocketAddr, ManualState>,
    addr: SocketAddr,
    id: Option<NodeId>,
    uptime: Option<Duration>,
    r: u64,
    soft_refuse: bool,
) {
    let now = Instant::now();
    let m = map.entry(addr).or_insert(ManualState {
        next: now,
        delay: MANUAL_BACKOFF_MIN,
        id: None,
        failures: 0,
    });
    if id.is_some() {
        m.id = id;
    }
    if uptime.is_some_and(|u| u >= MANUAL_STABLE) {
        m.delay = MANUAL_BACKOFF_MIN;
        m.failures = 0;
        m.next = now.checked_add(MANUAL_BACKOFF_MIN).unwrap_or(now);
        return;
    }
    if soft_refuse {
        // Duplicate / refused: retry at the minimum delay. Doubling here stretched a
        // restart lockout from ~60 s to minutes (NYC seed, 2026-12-27).
        m.delay = MANUAL_BACKOFF_MIN;
        m.next = now.checked_add(MANUAL_BACKOFF_MIN).unwrap_or(now);
        return;
    }
    m.failures = m.failures.saturating_add(1);
    let d = if m.failures <= 1 {
        MANUAL_BACKOFF_MIN
    } else {
        m.delay.saturating_mul(2).min(MANUAL_BACKOFF_MAX)
    };
    m.delay = d;
    // Equal jitter: wait between d/2 and d.
    let ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(2);
    let half = ms / 2;
    let wait = half.saturating_add(r.checked_rem(half.max(1)).unwrap_or(0));
    m.next = now.checked_add(Duration::from_millis(wait)).unwrap_or(now);
}

/// Why the remote side ended a connection, from the QUIC close state (diagnostics).
fn remote_close_reason(conn: &quinn::Connection) -> &'static str {
    use quinn::ConnectionError as E;
    match conn.close_reason() {
        Some(E::ApplicationClosed(c)) => match c.error_code.into_inner() {
            x if x == u64::from(CLOSE_EVICTED) => {
                "closed by peer: it evicted us (its inbound slots are full)"
            }
            x if x == u64::from(CLOSE_VIOLATION) => "closed by peer: it saw a protocol violation",
            x if x == u64::from(CLOSE_FULL) => "closed by peer: its inbound slots are full",
            x if x == u64::from(CLOSE_REFUSED) => "closed by peer: refused after handshake",
            x if x == u64::from(CLOSE_HANDSHAKE) => "closed by peer: handshake failed",
            _ => "closed by peer",
        },
        Some(E::TimedOut) => "idle timeout (no packets from the peer)",
        Some(E::Reset) => "connection reset by peer",
        Some(E::ConnectionClosed(_)) => "closed by peer (QUIC transport error)",
        Some(E::LocallyClosed) => "closed locally",
        Some(E::VersionMismatch | E::TransportError(_) | E::CidsExhausted) => "QUIC error",
        None => "stream closed by peer",
    }
}

/// First 16 hex chars of a node id (enough to correlate log lines).
fn short_id(id: &NodeId) -> String {
    let h = id.to_hex();
    h.get(..16).unwrap_or(&h).to_string()
}

fn dir(inbound: bool) -> &'static str {
    if inbound { "in" } else { "out" }
}

/// Peer-facing handle (connected peer list for RPC `admin_peers`).
pub fn peer_list(node: &Node) -> Vec<String> {
    let n = lock(&node.net);
    let mut v: Vec<String> = n
        .peers
        .values()
        .map(|p| {
            format!(
                "{} {} {}",
                p.addr,
                if p.inbound { "in" } else { "out" },
                p.node_id.to_hex()
            )
        })
        .collect();
    v.sort();
    v
}

/// Score a peer; bans and disconnects at the threshold. Loopback peers are banned by
/// node id only (an IP ban would block every local process).
pub fn misbehave(node: &Node, key: u64, v: Violation) {
    let mut n = lock(&node.net);
    let Some(p) = n.peers.get_mut(&key) else {
        return;
    };
    if p.score >= BAN_THRESHOLD {
        return; // already banned; the connection is closing
    }
    p.score = p.score.saturating_add(penalty(v));
    if p.score < BAN_THRESHOLD {
        debug!(peer = key, addr = %p.addr, violation = ?v, score = p.score, "peer misbehaved");
        return;
    }
    let (addr, score, ip, id, close) = (p.addr, p.score, p.addr.ip(), p.node_id, p.close.clone());
    let now = Instant::now();
    let dur = Duration::from_secs(node.cfg.limits.ban_secs);
    let by = if canonical_ip(ip).is_loopback() {
        n.bans.ban_id(id, now, dur);
        "node_id"
    } else {
        n.bans.ban(ip, Some(id), now, dur);
        "ip+node_id"
    };
    warn!(
        peer = key,
        %addr,
        node_id = %short_id(&id),
        reason = ?v,
        score,
        ban_secs = dur.as_secs(),
        by,
        "peer banned"
    );
    n.bans_issued = n.bans_issued.saturating_add(1);
    close.notify_one();
}

/// Does a received message cost no bytes? Only replies we asked for, and then only a block
/// (the window is ours and the body must match its header) or, during IBD, headers. Tx
/// replies are always charged (R1-b), as are headers outside IBD (R1-a).
pub fn bytes_are_free(m: &Message, solicited: bool, in_ibd: bool) -> bool {
    solicited
        && match m {
            Message::Block(_) => true,
            Message::Headers(_) => in_ibd,
            _ => false,
        }
}

/// Byte-bucket burst: at least a full window of in-flight blocks (and one max message),
/// so a request-driven sync never trips it.
fn byte_burst(l: &crate::config::Limits) -> f64 {
    #[allow(clippy::cast_precision_loss)]
    let window =
        (l.blocks_in_flight_per_peer.max(1) as f64) * (bbc_types::block::MAX_BLOCK_BYTES as f64);
    #[allow(clippy::cast_precision_loss)]
    let frame = bbc_p2p::codec::MAX_MESSAGE_BYTES as f64;
    (l.peer_bytes_per_sec * 4.0).max(window).max(frame)
}

/// PB2-01 / PB3-01 / PB3-02: a body request for `id` sent to `peer` was not served.
/// `refused` is an explicit `NotFound` from the peer; a plain stall timeout only reassigns
/// the request (and is never scored: the peer may just be slow). Only the announcer's
/// explicit refusal is scored, and at most once per header. A header is dropped (with its
/// subtree) after [`BODY_MISS_DROP`] misses once every connected peer has missed it.
fn body_missed(node: &Node, id: &Hash32, peer: u64, refused: bool) {
    let (blame, drop_it) = {
        let mut guard = lock(&node.net);
        let n = &mut *guard;
        let now = Instant::now();
        if n.body_misses.len() >= MAX_BODY_TRACK || n.body_miss_peers.len() >= MAX_BODY_TRACK {
            n.body_misses.clear();
            n.body_miss_peers.clear();
            n.miss_since.clear();
        }
        if n.blamed.len() >= MAX_BODY_TRACK {
            n.blamed.clear();
        }
        let m = n.body_misses.entry(*id).or_insert(0);
        *m = m.saturating_add(1);
        let total = *m;
        let since = *n.miss_since.entry(*id).or_insert(now);
        let missed = n.body_miss_peers.entry(*id).or_default();
        // PB4-02: peers that left no longer count.
        missed.retain(|k| n.peers.contains_key(k));
        missed.insert(peer);
        // A peer that was hedged for this header has had its chance too.
        let hedged = n.hedged.get(id).map(|h| &h.2);
        let all_missed = n
            .peers
            .keys()
            .all(|k| missed.contains(k) || hedged.is_some_and(|h| h.contains(k)));
        let aged = now.duration_since(since) >= PARK_MAX;
        let drop_it = total >= BODY_MISS_DROP && (all_missed || aged);
        let blame = refused && n.announcer.get(id) == Some(&peer) && n.blamed.insert(*id);
        if drop_it {
            n.body_misses.remove(id);
            n.body_miss_peers.remove(id);
            n.miss_since.remove(id);
            n.hedged.remove(id);
            n.announcer.remove(id);
            n.blamed.remove(id);
        }
        (blame, drop_it)
    };
    if blame {
        misbehave(node, peer, Violation::WithheldBody);
    }
    if drop_it && !node.drop_unavailable(id).is_empty() {
        let mut n = lock(&node.net);
        n.withheld_dropped = n.withheld_dropped.saturating_add(1);
    }
}

/// PB3-02: should `peer` be skipped when choosing who to ask for the body of `id`? Yes when
/// it already missed that request and another connected peer has not.
fn skip_for_peer(n: &NetState, id: &Hash32, peer: u64) -> bool {
    let missed = n.body_miss_peers.get(id);
    let asked = n.hedged.get(id).map(|h| &h.2);
    let has =
        |k: &u64| missed.is_some_and(|m| m.contains(k)) || asked.is_some_and(|m| m.contains(k));
    has(&peer) && n.peers.keys().any(|k| *k != peer && !has(k))
}

/// PB3-01 / PB4-03: stall timeout of a request with `queued` bodies queued to the peer up
/// to and including it: [`BLOCK_STALL`] plus the time to receive them at [`STALL_MIN_RATE`].
/// Computed once when the request is sent (the deadline never shrinks as batch-mates
/// arrive, so the tolerance really is [`STALL_MIN_RATE`]).
fn stall_timeout(queued: usize) -> Duration {
    let queued = u64::try_from(queued).unwrap_or(u64::MAX).max(1);
    let bytes = queued.saturating_mul(bbc_types::block::MAX_BLOCK_BYTES as u64);
    BLOCK_STALL.saturating_add(Duration::from_millis(
        bytes.saturating_mul(1_000) / STALL_MIN_RATE,
    ))
}

fn send(tx: &mpsc::Sender<Message>, m: Message) -> bool {
    tx.try_send(m).is_ok()
}

#[allow(clippy::cast_precision_loss)]
fn gossip_bytes(n: u64) -> f64 {
    n as f64
}

/// Start the endpoint, the accept loop and the dial loop. Returns the bound address.
pub fn start(node: Arc<Node>) -> Result<(SocketAddr, quinn::Endpoint), String> {
    let ep = transport::endpoint(node.cfg.p2p_bind, IDLE).map_err(|e| e.to_string())?;
    let addr = ep.local_addr().map_err(|e| e.to_string())?;
    if node.cfg.listen {
        let (n, e) = (node.clone(), ep.clone());
        tokio::spawn(async move { accept_loop(n, e).await });
    }
    let (n, e) = (node.clone(), ep.clone());
    tokio::spawn(async move { dial_loop(n, e).await });
    Ok((addr, ep))
}

/// One inbound connection still in its handshake. Counted in `NetState::pending_*`
/// from accept until the handshake ends (either way); dropping it releases the slot.
pub struct PendingGuard {
    node: Arc<Node>,
    ip: IpAddr,
}

impl PendingGuard {
    /// Take a pending-handshake slot for `ip`, or `None` when the total or per-IP cap is
    /// reached (the connection is then refused before any crypto work). The per-IP cap is
    /// keyed by `ip_key` (R5N-c), so an IPv6 /64 cannot take a slot per address.
    fn take(node: &Arc<Node>, n: &mut NetState, ip: IpAddr) -> Option<PendingGuard> {
        let l = &node.cfg.limits;
        let ip = ip_key(ip);
        let per_ip = n.pending_inbound.get(&ip).copied().unwrap_or(0);
        if n.pending_total >= l.max_pending_handshakes || per_ip >= l.max_pending_handshakes_per_ip
        {
            return None;
        }
        n.pending_total = n.pending_total.saturating_add(1);
        n.pending_inbound.insert(ip, per_ip.saturating_add(1));
        Some(PendingGuard {
            node: node.clone(),
            ip,
        })
    }
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        let mut n = lock(&self.node.net);
        n.pending_total = n.pending_total.saturating_sub(1);
        let left = n
            .pending_inbound
            .get(&self.ip)
            .copied()
            .unwrap_or(0)
            .saturating_sub(1);
        if left == 0 {
            n.pending_inbound.remove(&self.ip);
        } else {
            n.pending_inbound.insert(self.ip, left);
        }
    }
}

async fn accept_loop(node: Arc<Node>, ep: quinn::Endpoint) {
    let mut stop = node.shutdown_signal();
    loop {
        let inc = tokio::select! {
            i = ep.accept() => match i { Some(i) => i, None => return },
            _ = stop.wait_for(|v| *v) => return,
        };
        let remote = inc.remote_address();
        let ip = canonical_ip(remote.ip());
        let now = Instant::now();
        let validated = inc.remote_address_validated();
        let (admit, retry, guard) = {
            let mut n = lock(&node.net);
            let admit = if n.bans.ip_banned(&ip, now)
                || n.ip_cooling(&ip, now)
                || n.reconnect_throttled(&ip, now)
            {
                Admit::No
            } else {
                admit_inbound(&node, &n, &ip)
            };
            // A QUIC Retry proves the source address before any state is kept for it: always
            // when slots are full (eviction candidates), and (FR2-3) once pending handshakes
            // pass half the cap, so spoofed Initials cannot fill it while slots are free.
            let busy = n.pending_total.saturating_mul(2) > node.cfg.limits.max_pending_handshakes;
            // FR3-2: also when this IP already has a pending handshake. Unvalidated Initials
            // may be spoofed, so they never fill the per-IP cap: the first takes a slot,
            // the rest are Retried and only a validated client takes more.
            let ip_pending = n.pending_inbound.contains_key(&ip_key(ip));
            let retry = !validated
                && match admit {
                    Admit::No => false,
                    Admit::IfEvicting => true,
                    Admit::Yes => busy || ip_pending,
                };
            let guard = if admit == Admit::No || retry {
                None
            } else {
                PendingGuard::take(&node, &mut n, ip)
            };
            (admit, retry, guard)
        };
        if retry && admit != Admit::No && inc.may_retry() {
            if inc.retry().is_err() {
                debug!(addr = %remote, "inbound retry failed");
            }
            continue;
        }
        let Some(guard) = guard else {
            if let Some(suppressed) = crate::logging::CONN_BUDGET.allow() {
                debug!(addr = %remote, suppressed, "inbound connection refused (ban or slot limits)");
            }
            inc.refuse();
            continue;
        };
        let node = node.clone();
        tokio::spawn(async move {
            let conn = match tokio::time::timeout(HANDSHAKE_TIMEOUT, inc).await {
                Ok(Ok(c)) => c,
                Ok(Err(_)) | Err(_) => {
                    if let Some(suppressed) = crate::logging::CONN_BUDGET.allow() {
                        debug!(addr = %remote, suppressed, "inbound QUIC/TLS setup failed");
                    }
                    // A strike only for a validated source: an unvalidated one may be
                    // spoofed (FR2-1), and one failure alone never bars.
                    if validated {
                        n_strike(&node, remote.ip());
                    }
                    return;
                }
            };
            run_connection(node, conn, Role::Listener, remote, false, Some(guard)).await;
        });
    }
}

/// Pre-handshake inbound admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Admit {
    /// Refuse now.
    No,
    /// A free slot: admit.
    Yes,
    /// Slots full: admit to a (capped) pending handshake only; whether someone is evicted
    /// is decided after the handshake ([`evict_for_newcomer`]).
    IfEvicting,
}

/// Inbound candidates for eviction (all inbound peers).
fn inbound_candidates(n: &NetState) -> Vec<InboundCandidate> {
    n.peers
        .iter()
        .filter(|(_, p)| p.inbound)
        .map(|(k, p)| InboundCandidate {
            key: *k,
            ip: p.addr.ip(),
            connected: p.since,
            last_useful: p.last_useful,
        })
        .collect()
}

/// Inbound slot policy before the handshake: per-netgroup cap, then the total cap. Nobody is
/// evicted here (FR-1): a full node only admits a newcomer that is not barred and for which
/// a victim exists, and decides after the handshake.
fn admit_inbound(node: &Node, n: &NetState, ip: &IpAddr) -> Admit {
    let l = &node.cfg.limits;
    let g = netgroup(ip);
    let cands = inbound_candidates(n);
    let same_group = cands.iter().filter(|p| netgroup(&p.ip) == g).count();
    if same_group >= l.max_inbound_per_netgroup {
        return Admit::No;
    }
    if cands.len() < l.max_inbound {
        return Admit::Yes;
    }
    let now = Instant::now();
    if !n.may_evict(ip, now)
        || !n.eviction_budget_for(ip, now)
        || select_inbound_eviction(&cands, 4).is_none()
    {
        return Admit::No;
    }
    Admit::IfEvicting
}

/// After a successful handshake: make room for the authenticated newcomer `id` at `ip` if
/// the inbound slots are full. `false`: refuse it (barred, or nobody is evictable).
fn evict_for_newcomer(node: &Node, n: &mut NetState, ip: &IpAddr, id: &NodeId) -> bool {
    let cands = inbound_candidates(n);
    if cands.len() < node.cfg.limits.max_inbound {
        return true;
    }
    let now = Instant::now();
    if !n.may_evict_peer(ip, id, now) || !n.eviction_budget_for(ip, now) {
        return false;
    }
    let Some(k) = select_inbound_eviction(&cands, 4) else {
        return false;
    };
    let mut evicted = None;
    if let Some(p) = n.peers.get(&k) {
        if let Some(suppressed) = crate::logging::EVICT_BUDGET.allow() {
            info!(peer = k, addr = %p.addr, suppressed, "evicting an inbound peer for a newcomer");
        }
        p.close.notify_one();
        evicted = Some(p.node_id);
    }
    if let Some(vid) = evicted {
        // It will redial at once: it may not evict anyone in turn for a while (by node id,
        // so other nodes behind the same address are not barred).
        n.bar_eviction_id(vid, now);
        n.spend_eviction(ip, now);
        n.evictions = n.evictions.saturating_add(1);
    }
    true
}

async fn dial_loop(node: Arc<Node>, ep: quinn::Endpoint) {
    let mut tick = tokio::time::interval(TICK);
    let mut stop = node.shutdown_signal();
    let mut ticks: u64 = 0;
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = stop.wait_for(|v| *v) => return,
        }
        ticks = ticks.wrapping_add(1);
        let targets: Vec<(SocketAddr, bool)> = {
            let mut n = lock(&node.net);
            if ticks.is_multiple_of(120) {
                n.bans.expire(Instant::now());
            }
            let connected: HashSet<SocketAddr> = n
                .peers
                .values()
                .flat_map(|p| std::iter::once(p.addr).chain(p.listen))
                .collect();
            let now = Instant::now();
            let mut t: Vec<(SocketAddr, bool)> = node
                .cfg
                .connect
                .iter()
                .filter(|a| {
                    !connected.contains(a) && !n.dialing.contains(a) && n.manual_due(a, now)
                })
                .map(|a| (*a, true))
                .collect();
            let outbound = n.peers.values().filter(|p| !p.inbound && !p.manual).count();
            if outbound == 0 {
                n.isolated_since.get_or_insert(now);
            } else {
                n.isolated_since = None;
            }
            let isolated = n
                .isolated_since
                .is_some_and(|t| now.duration_since(t) >= ISOLATED_SEED_DIAL);
            let self_port = node.cfg.p2p_bind.port();
            let dialable = |n: &NetState, a: &SocketAddr| {
                !(a.ip().is_loopback() && self_port != 0 && a.port() == self_port)
                    && !connected.contains(a)
                    && !n.dialing.contains(a)
                    && n.auto_dial_ok(a, &node.cfg.connect, now)
                    && n.redial_due(a, now)
            };
            if outbound < node.cfg.limits.max_outbound {
                // Isolated for a while: dial a due seed directly (FR-4), instead of waiting
                // for a random address-manager pick among dead or gossiped addresses.
                let seed = if isolated {
                    n.seeds.iter().copied().find(|a| dialable(&n, a))
                } else {
                    None
                };
                if let Some(a) = seed {
                    t.push((a, false));
                } else {
                    let groups = n.outbound_groups();
                    if outbound == 0 && n.addrman.select(&groups).is_none() {
                        // Nothing left to dial (each address failed once and was
                        // forgotten): fall back to the configured seeds.
                        let seeds = n.seeds.clone();
                        for s in seeds {
                            n.addrman.add_seed(s);
                        }
                    }
                    // A pick that is backing off (or banned, or busy) does not waste the
                    // tick: try a few more.
                    for _ in 0..PICKS_PER_TICK {
                        match n.addrman.select(&groups) {
                            Some(a) if dialable(&n, &a) => {
                                t.push((a, false));
                                break;
                            }
                            Some(_) => {}
                            None => break,
                        }
                    }
                }
            }
            for (a, _) in &t {
                n.dialing.insert(*a);
            }
            t
        };
        for (addr, manual) in targets {
            let (node, ep) = (node.clone(), ep.clone());
            tokio::spawn(async move {
                let conn = match ep.connect(addr, SERVER_NAME) {
                    Ok(c) => tokio::time::timeout(HANDSHAKE_TIMEOUT, c).await,
                    Err(_) => {
                        let mut n = lock(&node.net);
                        n.dialing.remove(&addr);
                        if manual {
                            n.manual_done(addr, None, None, false);
                        }
                        return;
                    }
                };
                let (outcome, dial_failed) = match conn {
                    Ok(Ok(conn)) => (
                        run_connection(node.clone(), conn, Role::Dialer, addr, manual, None).await,
                        false,
                    ),
                    _ => {
                        debug!(%addr, manual, "dial failed");
                        (Outcome::default(), true)
                    }
                };
                let mut n = lock(&node.net);
                n.dialing.remove(&addr);
                if dial_failed {
                    if !manual && n.is_seed(&addr) {
                        // One failed dial (a network blip, a full seed) must not make the
                        // node forget its seed for good: keep it and back off instead.
                        n.redial_done(addr, None, None, false);
                    } else {
                        n.addrman.mark_bad(&addr);
                    }
                } else if !manual {
                    // A connection that ended quickly (evicted, refused, dropped) is
                    // redialled with backoff, not every tick.
                    n.redial_done(addr, outcome.node_id, outcome.uptime, outcome.soft_refuse);
                }
                if manual {
                    n.manual_done(addr, outcome.node_id, outcome.uptime, outcome.soft_refuse);
                    if let Some(m) = n.manual_state(&addr)
                        && m.failures > 1
                    {
                        debug!(%addr, failures = m.failures, delay_ms = u64::try_from(m.delay.as_millis()).unwrap_or(u64::MAX), "manual peer backoff");
                    }
                }
            });
        }
    }
}

/// Dial `addr` once (tests / admin).
pub async fn dial(node: Arc<Node>, ep: &quinn::Endpoint, addr: SocketAddr) -> bool {
    let Ok(c) = ep.connect(addr, SERVER_NAME) else {
        return false;
    };
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, c).await {
        Ok(Ok(conn)) => {
            tokio::spawn(async move {
                run_connection(node, conn, Role::Dialer, addr, true, None).await
            });
            true
        }
        _ => false,
    }
}

/// How a connection ended (manual-peer backoff).
#[derive(Clone, Copy, Debug, Default)]
pub struct Outcome {
    /// Remote node id, once the handshake proved it.
    pub node_id: Option<NodeId>,
    /// How long it was an admitted peer (`None`: handshake failed or refused).
    pub uptime: Option<Duration>,
    /// Refused after handshake (`duplicate` / banned / cooling). Retry soon, do not
    /// double the backoff: a restart used to look like this until the stale session died.
    pub soft_refuse: bool,
}

async fn run_connection(
    node: Arc<Node>,
    conn: quinn::Connection,
    role: Role,
    addr: SocketAddr,
    manual: bool,
    pending: Option<PendingGuard>,
) -> Outcome {
    let hello = node.hello();
    let hs = transport::handshake(&conn, role, &node.identity, &hello, HANDSHAKE_TIMEOUT).await;
    drop(pending); // the handshake slot is free either way
    let est = match hs {
        Ok(e) => e,
        Err(e) => {
            let mut n = lock(&node.net);
            n.handshakes_refused = n.handshakes_refused.saturating_add(1);
            drop(n);
            // `e` is our own enum with static messages (never peer-supplied text).
            if let Some(suppressed) = crate::logging::CONN_BUDGET.allow() {
                info!(%addr, dir = dir(role == Role::Listener), error = %e, suppressed, "handshake failed");
            }
            if role == Role::Listener {
                // The QUIC handshake completed, so the address is real: one strike (two
                // inside the window bar the IP from evicting; FR-1, FR2-1).
                n_strike(&node, addr.ip());
            }
            conn.close(CLOSE_HANDSHAKE.into(), b"handshake");
            return Outcome::default();
        }
    };
    let Established {
        node_id,
        hello: remote,
        send: fsend,
        recv: frecv,
    } = est;
    let (tx, rx) = mpsc::channel(node.cfg.limits.peer_send_queue);
    let close = Arc::new(Notify::new());
    let key = {
        let mut n = lock(&node.net);
        let now = Instant::now();
        let dup_key = n
            .peers
            .iter()
            .find(|(_, p)| p.node_id == node_id)
            .map(|(k, _)| *k);
        let banned = n.bans.id_banned(&node_id, now);
        let cooling = n.id_cooling(&node_id, now);
        // A restart re-handshakes with the same node id while the old QUIC session is
        // still in the table (idle timeout 60 s). The new proof is the same key, so
        // replace the stale session instead of refusing the reconnect as duplicate.
        if let Some(old) = dup_key
            && !banned
            && !cooling
            && node_id != node.identity.id()
        {
            if let Some(p) = n.peers.get(&old) {
                p.close.notify_one();
            }
            n.peers.remove(&old);
        }
        let dup = n.peers.values().any(|p| p.node_id == node_id);
        if dup || banned || cooling || node_id == node.identity.id() {
            n.handshakes_refused = n.handshakes_refused.saturating_add(1);
            if role == Role::Listener {
                // Refused newcomers never evict. The address is real (QUIC handshake done):
                // one strike, and the authenticated id is barred (a duplicate is the
                // connected peer itself, so only the others) (FR-1, FR2-1).
                n.strike_ip(addr.ip(), now);
                if !dup {
                    n.bar_eviction_id(node_id, now);
                }
            }
            drop(n);
            let reason = if banned {
                "banned"
            } else if cooling {
                "cooling down after a rate overrun"
            } else if dup {
                "duplicate"
            } else {
                "self"
            };
            if let Some(suppressed) = crate::logging::CONN_BUDGET.allow() {
                info!(%addr, node_id = %short_id(&node_id), reason, suppressed, "peer refused after handshake");
            }
            conn.close(CLOSE_REFUSED.into(), b"refused");
            return Outcome {
                node_id: Some(node_id),
                uptime: None,
                soft_refuse: true,
            };
        }
        if role == Role::Listener && !evict_for_newcomer(&node, &mut n, &addr.ip(), &node_id) {
            n.handshakes_refused = n.handshakes_refused.saturating_add(1);
            drop(n);
            if let Some(suppressed) = crate::logging::CONN_BUDGET.allow() {
                debug!(%addr, node_id = %short_id(&node_id), suppressed, "inbound refused: slots full");
            }
            conn.close(CLOSE_FULL.into(), b"full");
            return Outcome {
                node_id: Some(node_id),
                uptime: None,
                soft_refuse: true,
            };
        }
        let key = n.next_key;
        n.next_key = n.next_key.saturating_add(1);
        n.peers.insert(
            key,
            PeerInfo {
                addr,
                node_id,
                inbound: role == Role::Listener,
                manual,
                since: now,
                last_useful: None,
                score: 0,
                tx: tx.clone(),
                close: close.clone(),
                best_height: remote.best_height,
                listen: (remote.listen_port != 0)
                    .then(|| SocketAddr::new(addr.ip(), remote.listen_port)),
                known_txs: HashSet::new(),
            },
        );
        n.serve.insert(
            key,
            TokenBucket::new(
                node.cfg.limits.peer_serve_bytes_per_sec * 4.0,
                node.cfg.limits.peer_serve_bytes_per_sec,
                Instant::now(),
            ),
        );
        if role == Role::Dialer {
            n.addrman.mark_good(&addr);
        } else if remote.listen_port != 0 {
            // The inbound source port is ephemeral. Hello.listen_port is the port the
            // peer actually accepts on, so the node becomes a dialable gossip address.
            let listen = SocketAddr::new(addr.ip(), remote.listen_port);
            let self_port = node.cfg.p2p_bind.port();
            if !(listen.ip().is_loopback() && self_port != 0 && listen.port() == self_port) {
                n.addrman.add_seed(listen);
                n.addrman.mark_good(&listen);
            }
        }
        if let Some(suppressed) = crate::logging::PEER_BUDGET.allow() {
            info!(
                peer = key,
                %addr,
                dir = dir(role == Role::Listener),
                manual,
                suppressed,
                node_id = %short_id(&node_id),
                best_height = remote.best_height,
                peers = n.peers.len(),
                "peer connected"
            );
        }
        key
    };
    let since = Instant::now();
    let writer = tokio::spawn(writer_task(fsend, rx));
    let relay = tokio::spawn(relay_task(node.clone(), key, tx.clone()));
    // Outbound also asks for addresses; header sync starts below (IBD-aware).
    if role == Role::Dialer {
        send(&tx, Message::GetAddr);
    }
    let mut peer = PeerLoop::new(&node, key, addr, tx, node_id, role == Role::Dialer);
    peer.start_sync();
    let mut stop = node.shutdown_signal();
    let (mut reason, code, msg): (String, u32, &[u8]) = tokio::select! {
        _ = peer.run(frecv) => match peer.fatal {
            Some(v) => (format!("protocol violation ({v:?})"), CLOSE_VIOLATION, b"violation"),
            None => match peer.end {
                Some(r) => (r.to_string(), CLOSE_BYE, b"bye"),
                None => (remote_close_reason(&conn).to_string(), CLOSE_BYE, b"bye"),
            },
        },
        _ = close.notified() => (
            "closed locally (evicted for a newcomer)".to_string(),
            CLOSE_EVICTED,
            b"evicted",
        ),
        _ = stop.wait_for(|v| *v) => ("shutdown".to_string(), CLOSE_BYE, b"bye"),
    };
    let (code, msg): (u32, &[u8]) =
        if code == CLOSE_EVICTED && lock(&node.net).bans.id_banned(&node_id, Instant::now()) {
            // `close` is also notified by a ban: that is not an eviction.
            (CLOSE_VIOLATION, b"violation")
        } else {
            (code, msg)
        };
    let overrun = peer.overrun;
    let stalled_out = peer.stalled_out;
    writer.abort();
    relay.abort();
    conn.close(code.into(), msg);
    let mut n = lock(&node.net);
    if n.bans.id_banned(&node_id, Instant::now()) {
        reason = "banned".to_string();
    } else if overrun {
        reason = "sustained rate overrun (no ban; cool-down)".to_string();
        n.overrun_disconnects = n.overrun_disconnects.saturating_add(1);
        n.cool_down(addr.ip(), node_id, Instant::now());
    } else if stalled_out {
        reason = "repeated body stalls with nothing delivered (no ban; cool-down)".to_string();
        n.stall_disconnects = n.stall_disconnects.saturating_add(1);
        n.cool_down(addr.ip(), node_id, Instant::now());
    }
    // PB4-01: a peer disconnected for stalling takes its unserved announcements with it
    // (re-learned from other peers if they are real).
    let orphaned: Vec<Hash32> = if stalled_out {
        n.announcer
            .iter()
            .filter(|(id, p)| **p == key && n.body_misses.contains_key(*id))
            .map(|(id, _)| *id)
            .collect()
    } else {
        Vec::new()
    };
    n.peers.remove(&key);
    n.serve.remove(&key);
    n.blocks_in_flight.retain(|_, (p, _, _)| *p != key);
    // PB4-02: forget the departed peer in the per-header sets.
    n.body_miss_peers.values_mut().for_each(|s| {
        s.remove(&key);
    });
    n.hedged.values_mut().for_each(|h| {
        h.2.remove(&key);
    });
    n.last_delivery.remove(&key);
    n.stall_streak.remove(&key);
    n.txs_in_flight.retain(|_, (p, _)| *p != key);
    let peers = n.peers.len();
    if role == Role::Listener && since.elapsed() < SHORT_INBOUND && code != CLOSE_EVICTED {
        // Churn: this node id (and the IP after repeats) may not evict an established peer
        // for a while (EVICT_REJOIN). A peer we evicted is already barred by node id.
        n.note_short_inbound(addr.ip(), node_id, Instant::now());
    }
    drop(n);
    for id in orphaned {
        let mut n = lock(&node.net);
        n.body_misses.remove(&id);
        n.body_miss_peers.remove(&id);
        n.miss_since.remove(&id);
        n.hedged.remove(&id);
        n.announcer.remove(&id);
        n.blamed.remove(&id);
        drop(n);
        if !node.drop_unavailable(&id).is_empty() {
            let mut n = lock(&node.net);
            n.withheld_dropped = n.withheld_dropped.saturating_add(1);
        }
    }
    if let Some(suppressed) = crate::logging::PEER_BUDGET.allow() {
        info!(
            peer = key,
            %addr,
            dir = dir(role == Role::Listener),
            suppressed,
            secs = since.elapsed().as_secs(),
            reason = reason.as_str(),
            peers,
            "peer disconnected"
        );
    }
    node.release_sync_peer(key, None);
    Outcome {
        node_id: Some(node_id),
        uptime: Some(since.elapsed()),
        soft_refuse: false,
    }
}

async fn writer_task(mut s: FramedSend, mut rx: mpsc::Receiver<Message>) {
    while let Some(m) = rx.recv().await {
        if !s.send(&m).await {
            break;
        }
    }
    let _ = s.0.finish();
}

async fn relay_task(node: Arc<Node>, key: u64, tx: mpsc::Sender<Message>) {
    let mut sub = node.events.subscribe();
    loop {
        match sub.recv().await {
            Ok(Event::Tip(h, from)) => {
                // PB-02: never echo a header to the peer that delivered it, and stay quiet
                // while catching up (an initial sync would otherwise cost the serving peer
                // two message tokens per block: our GetBlocks and this echo).
                if from == Some(key) || node.catching_up() {
                    continue;
                }
                if send(&tx, Message::Headers(vec![*h])) {
                    let mut n = lock(&node.net);
                    n.tip_announcements = n.tip_announcements.saturating_add(1);
                }
            }
            Ok(Event::Tx { wtxid, from }) if from != Some(key) => {
                let mut ids = vec![wtxid];
                let mut pending_tip = None;
                loop {
                    match sub.try_recv() {
                        Ok(Event::Tx {
                            wtxid: more,
                            from: f2,
                        }) if f2 != Some(key) => {
                            ids.push(more);
                            if ids.len() >= 64 {
                                break;
                            }
                        }
                        Ok(Event::Tx { .. }) => {}
                        Ok(Event::Tip(h, tip_from)) => {
                            pending_tip = Some((h, tip_from));
                            break;
                        }
                        Err(_) => break,
                    }
                }
                let ids: Vec<Hash32> = {
                    let mut n = lock(&node.net);
                    let cap = node.cfg.limits.peer_known_txs;
                    let mut skipped = 0u64;
                    let mut out = Vec::new();
                    if let Some(p) = n.peers.get_mut(&key) {
                        for id in ids {
                            if p.known_txs.contains(&id) {
                                skipped = skipped.saturating_add(1);
                                continue;
                            }
                            if p.known_txs.len() < cap {
                                p.known_txs.insert(id);
                            }
                            out.push(id);
                        }
                    }
                    n.gossip_deduped = n.gossip_deduped.saturating_add(skipped);
                    out
                };
                if !ids.is_empty() {
                    let bytes = 16u64
                        .saturating_add(u64::try_from(ids.len()).unwrap_or(0).saturating_mul(32));
                    let allowed = {
                        let mut n = lock(&node.net);
                        let took = n
                            .serve
                            .get_mut(&key)
                            .is_none_or(|b| b.try_take(gossip_bytes(bytes), Instant::now()));
                        if !took {
                            n.serve_throttled = n.serve_throttled.saturating_add(1);
                        }
                        took
                    };
                    if allowed {
                        send(
                            &tx,
                            Message::Inv {
                                kind: InvKind::Tx,
                                ids,
                            },
                        );
                    }
                }
                if let Some((h, tip_from)) = pending_tip
                    && tip_from != Some(key)
                    && !node.catching_up()
                    && send(&tx, Message::Headers(vec![*h]))
                {
                    let mut n = lock(&node.net);
                    n.tip_announcements = n.tip_announcements.saturating_add(1);
                }
            }
            Ok(_) => {}
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
            Err(_) => break,
        }
    }
}

/// Per-peer protocol state.
struct PeerLoop {
    node: Arc<Node>,
    key: u64,
    addr: SocketAddr,
    tx: mpsc::Sender<Message>,
    msgs: TokenBucket,
    bytes: TokenBucket,
    txs: TokenBucket,
    addr_bucket: TokenBucket,
    known_txs: VecDeque<Hash32>,
    known_set: HashSet<Hash32>,
    /// Bodies this peer was asked for recently (bounded). A body that arrives after its
    /// request timed out and moved elsewhere is still solicited, so it is not scored.
    asked_blocks: VecDeque<(Hash32, Instant)>,
    /// Txs this peer was asked for recently (bounded). A reply after `tx_request_secs`
    /// is still solicited, so a slow honest peer is not scored `Unrequested`.
    asked_txs: VecDeque<Hash32>,
    node_id: NodeId,
    /// We dialled this peer (preferred for the IBD sync slot: an attacker cannot get it
    /// just by connecting to us while we have outbound peers).
    outbound: bool,
    got_addr: bool,
    last_getheaders: Instant,
    /// A `get_headers` call was too early (outside IBD); the next tick sends it.
    headers_deferred: bool,
    /// Outstanding `GetHeaders` (send times): a `Headers` reply consumes one and is not
    /// charged to the message bucket.
    headers_asked: VecDeque<Instant>,
    /// The `Headers` message currently being handled consumed a `GetHeaders` credit.
    headers_reply: bool,
    /// Continuously over the message / byte budget since.
    overrun_since: Option<Instant>,
    /// Disconnected for a sustained overrun (cool-down, no ban).
    overrun: bool,
    /// Disconnected for repeated zero-delivery body stalls (cool-down, no ban).
    stalled_out: bool,
    /// This peer recently served a parked (refused) branch: skip further GetHeaders
    /// until this instant (cleared if it later gives us a useful header).
    parked_until: Option<Instant>,
    /// Last violation scored against this peer while handling the current message.
    last_violation: Option<Violation>,
    /// The violation that made us close the connection (logged as the reason).
    fatal: Option<Violation>,
    /// Why we closed the connection when it was not a violation (logged as the reason).
    end: Option<&'static str>,
}

impl PeerLoop {
    fn new(
        node: &Arc<Node>,
        key: u64,
        addr: SocketAddr,
        tx: mpsc::Sender<Message>,
        node_id: NodeId,
        outbound: bool,
    ) -> Self {
        let l = &node.cfg.limits;
        let now = Instant::now();
        PeerLoop {
            node: node.clone(),
            key,
            addr,
            tx,
            msgs: TokenBucket::new(l.peer_msgs_per_sec * 4.0, l.peer_msgs_per_sec, now),
            bytes: TokenBucket::new(byte_burst(l), l.peer_bytes_per_sec, now),
            txs: TokenBucket::new(l.peer_txs_per_sec * 4.0, l.peer_txs_per_sec, now),
            addr_bucket: TokenBucket::new(2.0, 1.0 / 60.0, now),
            known_txs: VecDeque::new(),
            known_set: HashSet::new(),
            asked_blocks: VecDeque::new(),
            asked_txs: VecDeque::new(),
            node_id,
            outbound,
            got_addr: false,
            last_getheaders: now.checked_sub(GETHEADERS_MIN).unwrap_or(now),
            headers_deferred: false,
            headers_asked: VecDeque::new(),
            headers_reply: false,
            overrun_since: None,
            overrun: false,
            stalled_out: false,
            parked_until: None,
            last_violation: None,
            fatal: None,
            end: None,
        }
    }

    /// Is `m` a reply we asked for (credited to the request ledger, not the message
    /// bucket)? A `Headers` reply consumes one outstanding `GetHeaders`.
    fn solicited(&mut self, m: &Message, now: Instant) -> bool {
        self.headers_reply = false;
        match m {
            Message::Block(b) => {
                let id = b.id();
                lock(&self.node.net)
                    .blocks_in_flight
                    .get(&id)
                    .is_some_and(|(p, _, _)| *p == self.key)
                    || self.asked_blocks.iter().any(|(asked, _)| asked == &id)
            }
            Message::Tx(t) => {
                let w = t.wtxid();
                lock(&self.node.net)
                    .txs_in_flight
                    .get(&w)
                    .is_some_and(|(p, _)| *p == self.key)
                    || self.asked_txs.contains(&w)
            }
            Message::Headers(_) => {
                while self
                    .headers_asked
                    .front()
                    .is_some_and(|t| now.duration_since(*t) > HEADERS_ASK_TTL)
                {
                    self.headers_asked.pop_front();
                }
                self.headers_reply = self.headers_asked.pop_front().is_some();
                self.headers_reply
            }
            _ => false,
        }
    }

    /// Charge a received message: `false` when the budget is short now.
    fn charge(&mut self, msg: f64, bytes: f64, now: Instant) -> bool {
        let need_bytes = bytes.min(byte_burst(&self.node.cfg.limits));
        if self.msgs.available(now) < msg || self.bytes.available(now) < need_bytes {
            return false;
        }
        self.msgs.try_take(msg, now) && self.bytes.try_take(need_bytes, now)
    }

    /// How long until `msg` / `bytes` tokens are available (capped at 1 s).
    fn refill_wait(&mut self, msg: f64, bytes: f64, now: Instant) -> Duration {
        let l = &self.node.cfg.limits;
        let need_bytes = bytes.min(byte_burst(l));
        let m = (msg - self.msgs.available(now)).max(0.0) / l.peer_msgs_per_sec.max(1e-3);
        let b = (need_bytes - self.bytes.available(now)).max(0.0) / l.peer_bytes_per_sec.max(1.0);
        Duration::from_secs_f64(m.max(b).clamp(0.005, 1.0))
    }

    fn bad(&mut self, v: Violation) {
        self.last_violation = Some(v);
        misbehave(&self.node, self.key, v);
    }

    fn useful(&self) {
        if let Some(p) = lock(&self.node.net).peers.get_mut(&self.key) {
            p.last_useful = Some(Instant::now());
        }
    }

    fn remember_tx(&mut self, w: Hash32) {
        if self.known_set.insert(w) {
            self.known_txs.push_back(w);
            if self.known_txs.len() > self.node.cfg.limits.peer_known_txs
                && let Some(old) = self.known_txs.pop_front()
            {
                self.known_set.remove(&old);
            }
        }
        if let Some(p) = lock(&self.node.net).peers.get_mut(&self.key)
            && p.known_txs.len() < self.node.cfg.limits.peer_known_txs
        {
            p.known_txs.insert(w);
        }
    }

    /// Start header sync: outside IBD ask every peer; in IBD only the sync-slot holder.
    fn start_sync(&mut self) {
        if self.node.in_ibd() {
            self.maybe_claim();
        } else {
            self.get_headers();
        }
    }

    /// In IBD, try to take the sync slot and start presync. Outbound peers are chosen;
    /// an inbound peer only while we have no outbound peer at all (else a node that only
    /// receives connections could never sync). A bad holder costs at most a stall timeout
    /// or one exhausted chain, then it is skipped.
    fn maybe_claim(&mut self) {
        if !self.outbound {
            let outbound_ids: Vec<NodeId> = lock(&self.node.net)
                .peers
                .values()
                .filter(|p| !p.inbound)
                .map(|p| p.node_id)
                .collect();
            if outbound_ids.iter().any(|id| !self.node.presync_skipped(id)) {
                return;
            }
        }
        let had = self.node.sync_peer().is_some_and(|(p, _)| p == self.key);
        if self.node.claim_sync_peer(self.key, &self.node_id) && !had {
            info!(peer = self.key, addr = %self.addr, ibd = self.node.in_ibd(), "header sync peer selected");
            self.get_headers();
        }
    }

    fn get_headers(&mut self) {
        let now = Instant::now();
        if self.parked_until.is_some_and(|t| now < t) {
            return;
        }
        self.parked_until = None;
        // Outside IBD a peer cannot make us ask for headers faster than once per
        // GETHEADERS_MIN (R1-a: one cheap `Inv` must not buy one `Headers` frame); a call
        // that is too early is deferred to the next tick.
        if !self.node.in_ibd() && now.duration_since(self.last_getheaders) < GETHEADERS_MIN {
            self.headers_deferred = true;
            return;
        }
        // IBD: one outstanding GetHeaders at a time. Presync stores nothing, so a cheap
        // `Inv` or a 10 s tick used to send a second ask; the duplicate `Headers` reply
        // then failed to connect to the advanced presync tip and skipped the peer.
        if self.node.in_ibd() {
            while self
                .headers_asked
                .front()
                .is_some_and(|t| now.duration_since(*t) > HEADERS_ASK_TTL)
            {
                self.headers_asked.pop_front();
            }
            if !self.headers_asked.is_empty() {
                return;
            }
        }
        self.headers_deferred = false;
        self.last_getheaders = now;
        let locator = if self.node.in_ibd() {
            match self.node.sync_peer() {
                Some((p, Phase::Presync)) if p == self.key => {
                    match self.node.presync_locator(self.key) {
                        Some(l) => l,
                        None => return,
                    }
                }
                Some((p, Phase::Redownload)) if p == self.key => {
                    lock(&self.node.chain).index().locator()
                }
                _ => return, // not our turn: one IBD peer at a time
            }
        } else {
            lock(&self.node.chain).index().locator()
        };
        if send(
            &self.tx,
            Message::GetHeaders {
                locator,
                max: u32::try_from(MAX_HEADERS_PER_MSG).unwrap_or(u32::MAX),
            },
        ) {
            self.headers_asked.push_back(now);
            while self.headers_asked.len() > MAX_HEADERS_ASKED {
                self.headers_asked.pop_front();
            }
        }
    }

    /// Drop block-request credits only after ASKED_BLOCK_GRACE, never because a later
    /// hedge or pipelined request filled a small count cap. A late honest reply keeps
    /// its credit. A hard cap bounds memory if a peer is asked for a huge number of
    /// bodies and never answers.
    fn trim_asked_blocks(&mut self, now: Instant) {
        while self
            .asked_blocks
            .front()
            .is_some_and(|(_, asked_at)| now.duration_since(*asked_at) > ASKED_BLOCK_GRACE)
        {
            self.asked_blocks.pop_front();
        }
        while self.asked_blocks.len() > ASKED_BLOCK_HARD_CAP {
            self.asked_blocks.pop_front();
        }
    }

    /// Use one credit for a delivered body (PB4-03). `false` when there was none.
    fn take_credit(&mut self, id: &Hash32) -> bool {
        match self.asked_blocks.iter().position(|(asked, _)| asked == id) {
            Some(i) => {
                self.asked_blocks.remove(i);
                true
            }
            None => false,
        }
    }

    /// Use one credit for a delivered tx we asked this peer for. `false` when none.
    fn take_tx_credit(&mut self, id: &Hash32) -> bool {
        match self.asked_txs.iter().position(|x| x == id) {
            Some(i) => {
                self.asked_txs.remove(i);
                true
            }
            None => false,
        }
    }

    fn remember_asked_tx(&mut self, id: Hash32) {
        self.asked_txs.push_back(id);
        let keep = self.node.cfg.limits.peer_known_txs.clamp(16, 4_096);
        while self.asked_txs.len() > keep {
            self.asked_txs.pop_front();
        }
    }

    /// Live vs IBD in-flight window. IBD pipelines several `GetBlocks` of 16.
    fn inflight_cap(&self) -> usize {
        let l = &self.node.cfg.limits;
        if self.node.catching_up() || self.node.in_ibd() {
            l.ibd_blocks_in_flight_per_peer
                .max(l.blocks_in_flight_per_peer)
        } else {
            l.blocks_in_flight_per_peer
        }
    }

    /// Request missing bodies from this peer (bounded in flight).
    fn request_blocks(&mut self) {
        let cap = self.inflight_cap();
        let global = if self.node.catching_up() || self.node.in_ibd() {
            self.node.cfg.limits.ibd_inflight_global
        } else {
            usize::MAX
        };
        let want = {
            let n = lock(&self.node.net);
            let mine = n
                .blocks_in_flight
                .values()
                .filter(|(p, _, _)| *p == self.key)
                .count();
            let room_global = global.saturating_sub(n.blocks_in_flight.len());
            cap.saturating_sub(mine)
                .min(MAX_BLOCKS_PER_REQUEST)
                .min(room_global)
        };
        if want == 0 {
            return;
        }
        let skip: HashSet<Hash32> = {
            let n = lock(&self.node.net);
            let mut s: HashSet<Hash32> = n.blocks_in_flight.keys().copied().collect();
            for id in n.body_miss_peers.keys().chain(n.hedged.keys()) {
                if skip_for_peer(&n, id, self.key) {
                    s.insert(*id);
                }
            }
            s
        };
        let ids = {
            let c = lock(&self.node.chain);
            c.missing_bodies(want, &|id| skip.contains(id))
        };
        if ids.is_empty() {
            return;
        }
        {
            let mut n = lock(&self.node.net);
            let now = Instant::now();
            let mine = n
                .blocks_in_flight
                .values()
                .filter(|(p, _, _)| *p == self.key)
                .count();
            // PB4-03: the deadline is fixed when the request is sent: it covers every body
            // queued to this peer up to and including this one.
            for (i, id) in ids.iter().enumerate() {
                let limit = stall_timeout(mine.saturating_add(i).saturating_add(1));
                let deadline = now.checked_add(limit).unwrap_or(now);
                n.blocks_in_flight.insert(*id, (self.key, now, deadline));
            }
            let inflight = n.blocks_in_flight.len();
            if inflight > n.max_blocks_in_flight {
                n.max_blocks_in_flight = inflight;
            }
        }
        let now = Instant::now();
        for id in &ids {
            self.asked_blocks.push_back((*id, now));
        }
        self.trim_asked_blocks(now);
        send(&self.tx, Message::GetBlocks(ids));
        // Pipeline: fill the rest of the IBD window without waiting for the next tick.
        if (self.node.catching_up() || self.node.in_ibd()) && want >= MAX_BLOCKS_PER_REQUEST {
            self.request_blocks();
        }
    }

    /// PB4-01: ask this peer too for bodies whose requested peer has made no delivery
    /// progress for [`HEDGE_AFTER`], so a silent peer costs about 3 s instead of a full
    /// stall. Peers that already stalled with nothing delivered are not used as hedges.
    fn hedge_blocks(&mut self, now: Instant) {
        let ids: Vec<Hash32> = {
            let mut guard = lock(&self.node.net);
            let n = &mut *guard;
            if n.stall_streak.contains_key(&self.key) {
                return;
            }
            if n.hedged.len() >= MAX_BODY_TRACK {
                n.hedged.clear();
            }
            let mut cands: Vec<(Hash32, Instant)> = Vec::new();
            for (id, (p, sent, _)) in &n.blocks_in_flight {
                if *p == self.key || skip_for_peer(n, id, self.key) {
                    continue;
                }
                let progress = n.last_delivery.get(p).map_or(*sent, |t| (*t).max(*sent));
                let hedgeable = match n.hedged.get(id) {
                    None => now.duration_since(progress) >= HEDGE_AFTER,
                    Some((start, count, asked)) => {
                        !asked.contains(&self.key)
                            && (now.duration_since(*start) >= HEDGE_AFTER || *count < HEDGE_FANOUT)
                    }
                };
                if hedgeable {
                    cands.push((*id, *sent));
                }
            }
            cands.sort_by_key(|(_, sent)| *sent);
            let mut out = Vec::new();
            for (id, _) in cands.into_iter().take(HEDGE_PER_TICK) {
                let h = n
                    .hedged
                    .entry(id)
                    .or_insert_with(|| (now, 0, HashSet::new()));
                if now.duration_since(h.0) >= HEDGE_AFTER {
                    h.0 = now;
                    h.1 = 0;
                }
                h.1 = h.1.saturating_add(1);
                h.2.insert(self.key);
                out.push(id);
            }
            n.hedges_sent = n
                .hedges_sent
                .saturating_add(u64::try_from(out.len()).unwrap_or(0));
            out
        };
        if ids.is_empty() {
            return;
        }
        let now = Instant::now();
        for id in &ids {
            self.asked_blocks.push_back((*id, now));
        }
        self.trim_asked_blocks(now);
        send(&self.tx, Message::GetBlocks(ids));
    }

    fn tick(&mut self) {
        // Stalled body requests go back to the pool.
        let now = Instant::now();
        let mut expired = Vec::new();
        lock(&self.node.net)
            .blocks_in_flight
            .retain(|id, (p, sent, deadline)| {
                let keep = now < *deadline;
                if !keep {
                    expired.push((*id, *p, *sent));
                }
                keep
            });
        // A timeout reassigns the request (and counts toward parking the header); it is
        // never scored. A peer that delivered nothing since the request was sent is
        // "silent": repeated silence disconnects it (PB4-01), counted once per batch.
        for (id, p, sent) in expired {
            {
                let mut n = lock(&self.node.net);
                let silent = n.last_delivery.get(&p).is_none_or(|t| *t < sent);
                if silent {
                    let e = n.stall_streak.entry(p).or_insert((0, sent));
                    if e.1 != sent || e.0 == 0 {
                        *e = (e.0.saturating_add(1), sent);
                    }
                }
            }
            body_missed(&self.node, &id, p, false);
        }
        if lock(&self.node.net)
            .stall_streak
            .get(&self.key)
            .is_some_and(|c| c.0 >= STALL_DISCONNECT)
        {
            self.stalled_out = true;
            return;
        }
        let tx_ttl = Duration::from_secs(self.node.cfg.limits.tx_request_secs);
        lock(&self.node.net)
            .txs_in_flight
            .retain(|_, (_, t)| now.duration_since(*t) < tx_ttl);
        self.request_blocks();
        self.hedge_blocks(now);
        if self.node.in_ibd() {
            self.maybe_claim();
        } else if self.node.sync_peer().is_some() {
            // IBD is over: free the slot (claim clears it when not in IBD).
            self.node.claim_sync_peer(self.key, &self.node_id);
        }
        let idle = Duration::from_secs(self.node.cfg.limits.getheaders_idle_secs);
        let (tip_h, catching) = self.node.sync_progress();
        let peer_h = lock(&self.node.net)
            .peers
            .get(&self.key)
            .map(|p| p.best_height)
            .unwrap_or(0);
        let behind = tip_h < peer_h || catching || self.node.in_ibd();
        let wait = if behind {
            Duration::from_secs(10)
        } else {
            idle
        };
        if self.headers_deferred || now.duration_since(self.last_getheaders) > wait {
            self.get_headers();
        }
    }

    /// IBD: headers from the sync peer. `false` closes the connection.
    async fn ibd_headers(&mut self, mut hs: Vec<BlockHeader>) -> bool {
        let node = self.node.clone();
        let full = hs.len() >= MAX_HEADERS_PER_MSG;
        match node.sync_peer() {
            Some((p, Phase::Presync)) if p == self.key => {}
            Some((p, Phase::Redownload)) if p == self.key => {
                // Redownload: the normal (storing) path, pinned to the presync commitments.
                if hs.iter().any(|h| !node.redownload_ok(self.key, h)) {
                    node.release_sync_peer(self.key, None);
                    self.bad(Violation::InvalidBlock);
                    return false;
                }
                return self.store_headers(hs).await;
            }
            _ => return true, // one IBD peer at a time: others are ignored, not scored
        }
        // Duplicate / stale reply: we already accepted these heights. A second copy
        // used to look non-connecting (presync stores nothing) and skipped the peer.
        if let Some((tip_h, _)) = node.presync_tip(self.key) {
            hs.retain(|h| h.height > tip_h);
            if hs.is_empty() {
                return true;
            }
        }
        // A live peer announces each new tip as `Headers([tip])`. During presync that
        // header does not connect (nothing is stored) and is not a locator reply.
        if let Some(first) = hs.first()
            && !node.presync_connects(self.key, &first.prev_id)
            && (!self.headers_reply || hs.len() == 1)
        {
            return true;
        }
        let mut prev: Option<Hash32> = None;
        let mut progressed = false;
        for (i, h) in hs.into_iter().enumerate() {
            if let Some(p) = prev
                && h.prev_id != p
            {
                self.bad(Violation::NonConnecting);
                node.release_sync_peer(self.key, None);
                return true;
            }
            prev = Some(h.id());
            match node.presync_header(self.key, h).await {
                PresyncOutcome::Continue => progressed = true,
                PresyncOutcome::Reached => {
                    info!(
                        peer = self.key,
                        "IBD presync reached min_chain_work; downloading for real"
                    );
                    // Proven: download the same chain again, this time storing it.
                    self.useful();
                    self.get_headers();
                    return true;
                }
                PresyncOutcome::PowInvalid => {
                    node.release_sync_peer(self.key, None);
                    self.bad(Violation::InvalidPow);
                    return false;
                }
                PresyncOutcome::Rejected(r) if r.provable() => {
                    node.release_sync_peer(self.key, None);
                    self.bad(Violation::InvalidBlock);
                    return false;
                }
                PresyncOutcome::NonConnecting => {
                    if i > 0 {
                        self.bad(Violation::NonConnecting);
                    }
                    // Its chain moved away from what it showed us: end its turn and skip
                    // it for a while (it may have reorged honestly, so no ban).
                    node.release_sync_peer(self.key, Some(self.node_id));
                    return true;
                }
                PresyncOutcome::Rejected(_) | PresyncOutcome::Busy => return true,
                PresyncOutcome::NotSyncPeer => return true,
            }
        }
        if progressed {
            self.useful();
        }
        if full {
            self.get_headers();
            return true;
        }
        // The peer's chain ended below min_chain_work: useless for IBD (maybe just behind,
        // so not banned). Free the slot, skip this peer for a while, and disconnect.
        node.release_sync_peer(self.key, Some(self.node_id));
        self.end = Some("peer's chain is below min_chain_work (IBD; no ban)");
        false
    }

    /// Normal header path: store headers (after PoW), score provable misbehaviour.
    async fn store_headers(&mut self, hs: Vec<BlockHeader>) -> bool {
        let node = self.node.clone();
        let full = hs.len() >= MAX_HEADERS_PER_MSG;
        let mut prev: Option<Hash32> = None;
        let mut new = false;
        for (i, h) in hs.into_iter().enumerate() {
            if let Some(p) = prev
                && h.prev_id != p
            {
                self.bad(Violation::NonConnecting);
                break;
            }
            prev = Some(h.id());
            match node.process_header(self.key, h).await {
                HeaderOutcome::Known => {}
                HeaderOutcome::Added(_) => {
                    self.parked_until = None;
                    new = true;
                    if let Some(id) = prev {
                        let mut n = lock(&node.net);
                        if n.announcer.len() >= MAX_BODY_TRACK {
                            n.announcer.clear();
                        }
                        n.announcer.entry(id).or_insert(self.key);
                    }
                }
                HeaderOutcome::PowInvalid => {
                    self.bad(Violation::InvalidPow);
                    return false;
                }
                HeaderOutcome::Rejected(HeaderReject::UnknownParent) => {
                    if i > 0 {
                        self.bad(Violation::NonConnecting);
                    }
                    self.get_headers();
                    break;
                }
                HeaderOutcome::Rejected(r) if r.provable() => {
                    self.bad(Violation::InvalidBlock);
                    return false;
                }
                HeaderOutcome::Rejected(HeaderReject::Parked) => {
                    self.parked_until = Instant::now().checked_add(PARKED_MEMO);
                    break;
                }
                HeaderOutcome::Rejected(_) | HeaderOutcome::Busy => break,
            }
        }
        if new {
            self.useful();
        }
        if full {
            self.get_headers();
        }
        self.request_blocks();
        true
    }

    async fn run(&mut self, mut recv: FramedRecv) {
        recv.set_limits(transport::FrameLimits {
            idle: FRAME_IDLE,
            base: FRAME_DEADLINE_BASE,
            min_rate: STALL_MIN_RATE,
        });
        let mut tick = tokio::time::interval(TICK);
        loop {
            tokio::select! {
                r = recv.recv_sized() => {
                    match r {
                        Ok((m, n)) => {
                            let now = Instant::now();
                            // Replies we asked for cost no message token: they are bounded
                            // by our own request window (each credit is single-use). Bytes:
                            // a requested block is free (the window is ours and the body
                            // must match its header); headers are free only in IBD (a
                            // peer can inflate the outside-IBD window with cheap `Inv`s,
                            // R1-a), and tx replies are always charged (R1-b), so honest
                            // sync is never timed out but relay traffic stays metered.
                            let solicited = self.solicited(&m, now);
                            let msg = if solicited { 0.0 } else { 1.0 };
                            let free_bytes = bytes_are_free(&m, solicited, self.node.in_ibd());
                            #[allow(clippy::cast_precision_loss)]
                            let bytes = if free_bytes { 0.0 } else { n as f64 };
                            if self.charge(msg, bytes, now) {
                                self.overrun_since = None;
                            } else {
                                // Over budget: stop reading until it refills (QUIC flow
                                // control pushes back on the sender). Never scored; a peer
                                // that stays over for OVERRUN_LIMIT is disconnected
                                // without a ban and cools down.
                                let since = *self.overrun_since.get_or_insert(now);
                                loop {
                                    let t = Instant::now();
                                    if t.duration_since(since) > OVERRUN_LIMIT {
                                        if let Some(suppressed) = crate::logging::CONN_BUDGET.allow() {
                                            info!(peer = self.key, addr = %self.addr, secs = OVERRUN_LIMIT.as_secs(), suppressed, "peer over its rate budget too long; disconnecting (no ban)");
                                        }
                                        self.overrun = true;
                                        return;
                                    }
                                    let w = self.refill_wait(msg, bytes, t);
                                    tokio::time::sleep(w).await;
                                    if self.charge(msg, bytes, Instant::now()) {
                                        break;
                                    }
                                }
                            }
                            self.last_violation = None;
                            if !self.handle(m).await {
                                self.fatal = self.last_violation;
                                return;
                            }
                        }
                        Err(transport::RecvError::Closed) => return,
                        Err(transport::RecvError::Oversize) => {
                            self.bad(Violation::OversizeMessage);
                            self.fatal = Some(Violation::OversizeMessage);
                            return;
                        }
                        Err(transport::RecvError::Decode) => {
                            self.bad(Violation::Malformed);
                            self.fatal = Some(Violation::Malformed);
                            return;
                        }
                        Err(transport::RecvError::Stalled) => {
                            if let Some(suppressed) = crate::logging::CONN_BUDGET.allow() {
                                info!(
                                    peer = self.key,
                                    addr = %self.addr,
                                    idle_secs = FRAME_IDLE.as_secs(),
                                    suppressed,
                                    "peer stalled mid-frame; disconnecting (no ban)"
                                );
                            }
                            self.end = Some("stalled mid-frame (no ban)");
                            return;
                        }
                    }
                }
                _ = tick.tick() => {
                    self.tick();
                    if self.stalled_out {
                        if let Some(suppressed) = crate::logging::CONN_BUDGET.allow() {
                            info!(peer = self.key, addr = %self.addr, suppressed, "peer keeps stalling body requests without delivering; disconnecting (no ban)");
                        }
                        return;
                    }
                }
            }
        }
    }

    /// Handle one message. `false` closes the connection.
    async fn handle(&mut self, m: Message) -> bool {
        let node = self.node.clone();
        match m {
            Message::Hello(_) | Message::IdentityProof { .. } => {
                self.bad(Violation::Malformed);
                return false;
            }
            Message::GetHeaders { locator, max } => {
                let max = usize::try_from(max)
                    .unwrap_or(MAX_HEADERS_PER_MSG)
                    .min(MAX_HEADERS_PER_MSG);
                let hs = {
                    let c = lock(&node.chain);
                    let mut hs = c.index().headers_after(&locator, max);
                    // PB2-01: serve only headers whose bodies we can also serve, so a
                    // withheld header does not spread beyond the peers it was sent to (and
                    // an honest node is never blamed for a body it never had).
                    let store = c.store();
                    if let Some(cut) = hs.iter().position(|h| !store.has_block(&h.id())) {
                        hs.truncate(cut);
                    }
                    hs
                };
                send(&self.tx, Message::Headers(hs));
            }
            Message::Headers(hs) => {
                if node.in_ibd() {
                    return self.ibd_headers(hs).await;
                }
                return self.store_headers(hs).await;
            }
            Message::Inv { kind, ids } => match kind {
                InvKind::Block => {
                    let offered = ids.len();
                    // During IBD the sync slot drives GetHeaders, and presync stores
                    // nothing, so every announced id looks unknown. Asking again
                    // duplicates the Headers reply and resets presync.
                    if node.in_ibd() {
                        debug!(
                            peer = self.key,
                            addr = %self.addr,
                            offered,
                            "block inv ignored during IBD"
                        );
                    } else {
                        let unknown = {
                            let c = lock(&node.chain);
                            ids.iter().any(|id| !c.index().contains(id))
                        };
                        if unknown {
                            self.get_headers();
                        } else {
                            debug!(
                                peer = self.key,
                                addr = %self.addr,
                                offered,
                                "block inv ignored: all ids already known"
                            );
                        }
                    }
                }
                InvKind::Tx => {
                    for id in &ids {
                        self.remember_tx(*id);
                    }
                    let now = Instant::now();
                    let offered = ids.len();
                    let mut want = Vec::new();
                    let mut known_mempool = 0usize;
                    let mut known_reject = 0usize;
                    let mut in_flight = 0usize;
                    let mut rate_limited = false;
                    {
                        let mut n = lock(&node.net);
                        let c = lock(&node.chain);
                        for id in ids {
                            if want.len() >= MAX_INV_PER_MSG {
                                break;
                            }
                            if c.mempool.contains_wtxid(&id) {
                                known_mempool = known_mempool.saturating_add(1);
                                continue;
                            }
                            if c.rejects.contains(&id) {
                                known_reject = known_reject.saturating_add(1);
                                continue;
                            }
                            if n.txs_in_flight.contains_key(&id) {
                                in_flight = in_flight.saturating_add(1);
                                continue;
                            }
                            if !self.txs.try_take(1.0, now) {
                                rate_limited = true;
                                break;
                            }
                            n.txs_in_flight.insert(id, (self.key, now));
                            want.push(id);
                        }
                    }
                    for w in &want {
                        self.remember_tx(*w);
                        self.remember_asked_tx(*w);
                    }
                    if !want.is_empty() {
                        send(&self.tx, Message::GetTxs(want));
                    } else {
                        debug!(
                            peer = self.key,
                            addr = %self.addr,
                            offered,
                            known_mempool,
                            known_reject,
                            in_flight,
                            rate_limited,
                            "tx inv ignored: no GetTxs sent"
                        );
                    }
                }
            },
            Message::GetBlocks(ids) => {
                let store = lock(&node.chain).store().clone();
                let mut missing = Vec::new();
                for id in ids.into_iter().take(MAX_BLOCKS_PER_REQUEST) {
                    match store.get_block(&id) {
                        Some(b) => {
                            if !send(&self.tx, Message::Block(Box::new(b))) {
                                break;
                            }
                        }
                        None => missing.push(id),
                    }
                }
                if !missing.is_empty() {
                    send(
                        &self.tx,
                        Message::NotFound {
                            kind: InvKind::Block,
                            ids: missing,
                        },
                    );
                }
            }
            Message::Block(b) => {
                let id = b.id();
                let requested = {
                    let mut n = lock(&node.net);
                    match n.blocks_in_flight.get(&id) {
                        Some((p, _, _)) if *p == self.key => {
                            n.blocks_in_flight.remove(&id);
                            true
                        }
                        _ => false,
                    }
                };
                // PB4-03: one credit per outstanding request. Re-requests (after a stall)
                // and hedges each add a credit, and each delivered copy uses exactly one,
                // so a slow honest peer's second copy is not `Unrequested`.
                let credited = self.take_credit(&id);
                if !requested && !credited {
                    self.bad(Violation::Unrequested);
                    return true;
                }
                {
                    // Solicited delivery: progress for this peer; the body is no longer
                    // outstanding anywhere (a hedge may have beaten the primary).
                    let mut n = lock(&node.net);
                    n.last_delivery.insert(self.key, Instant::now());
                    n.stall_streak.remove(&self.key);
                    n.blocks_in_flight.remove(&id);
                    n.hedged.remove(&id);
                }
                match node.process_block_from(*b, Some(self.key)) {
                    Ok(_) => self.useful(),
                    Err(crate::chain::BlockReject::Mismatch)
                    | Err(crate::chain::BlockReject::Invalid(_)) => {
                        self.bad(Violation::InvalidBlock);
                        return false;
                    }
                    Err(_) => {}
                }
                self.request_blocks();
            }
            Message::GetTxs(ids) => {
                let found: Vec<Message> = {
                    let c = lock(&node.chain);
                    ids.iter()
                        .take(MAX_INV_PER_MSG)
                        .filter_map(|w| c.mempool.get_by_wtxid(w).cloned())
                        .map(|t| Message::Tx(Box::new(t)))
                        .collect()
                };
                for m in found {
                    if !send(&self.tx, m) {
                        break;
                    }
                }
            }
            Message::Tx(t) => {
                let w = t.wtxid();
                let requested = {
                    let mut n = lock(&node.net);
                    match n.txs_in_flight.get(&w) {
                        Some((p, _)) if *p == self.key => {
                            n.txs_in_flight.remove(&w);
                            true
                        }
                        _ => false,
                    }
                };
                // Same credit idea as PB4-03 for blocks: a reply after `tx_request_secs`
                // is still an answer to our GetTxs. Unsolicited spam has no credit.
                let credited = self.take_tx_credit(&w);
                if !requested && !credited {
                    self.bad(Violation::Unrequested);
                    return true;
                }
                self.remember_tx(w);
                match node.submit_tx(*t, Some(self.key)) {
                    Ok(_) => self.useful(),
                    Err(crate::chain::AdmitError::Invalid(e))
                        if crate::chain::tx_error_is_provable(&e) =>
                    {
                        self.bad(Violation::InvalidTx)
                    }
                    Err(_) => {}
                }
            }
            Message::NotFound { kind, ids } => {
                let mut missed = Vec::new();
                let mut n = lock(&node.net);
                for id in ids {
                    match kind {
                        InvKind::Block => {
                            if n.blocks_in_flight
                                .get(&id)
                                .is_some_and(|(p, _, _)| *p == self.key)
                            {
                                n.blocks_in_flight.remove(&id);
                                missed.push(id);
                            }
                        }
                        InvKind::Tx => {
                            if n.txs_in_flight
                                .get(&id)
                                .is_some_and(|(p, _)| *p == self.key)
                            {
                                n.txs_in_flight.remove(&id);
                            }
                        }
                    }
                }
                drop(n);
                for id in missed {
                    body_missed(&node, &id, self.key, true);
                }
            }
            Message::Ping(x) => {
                send(&self.tx, Message::Pong(x));
            }
            Message::Pong(_) => {}
            Message::GetAddr => {
                if self.got_addr {
                    return true; // once per connection
                }
                self.got_addr = true;
                let a = lock(&node.net).addrman.sample(1_000);
                send(&self.tx, Message::Addr(a));
            }
            Message::Addr(list) => {
                if !self.addr_bucket.try_take(1.0, Instant::now()) {
                    // Dropped, not scored (an honest peer may re-announce).
                    return true;
                }
                let list: Vec<PeerAddr> = list
                    .into_iter()
                    .filter(|a| a.0.port() != 0 && !a.0.ip().is_unspecified())
                    .collect();
                lock(&node.net).addrman.add(&list, &self.addr);
            }
        }
        let _ = unix_now;
        true
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod bar_list_tests {
    use super::*;

    /// FR-3: a full bar list replaces its soonest-expiring entry instead of dropping the
    /// new bar.
    #[test]
    fn full_bar_list_replaces_the_soonest_expiring_entry() {
        let now = Instant::now();
        let mut m: HashMap<u32, Instant> = HashMap::new();
        for i in 0..MAX_COOLDOWNS {
            let k = u32::try_from(i).unwrap();
            m.insert(k, now + Duration::from_secs(10 + u64::from(k)));
        }
        let new_key = u32::MAX;
        insert_bounded(&mut m, new_key, now + Duration::from_secs(60), now);
        assert_eq!(m.len(), MAX_COOLDOWNS);
        assert!(m.contains_key(&new_key), "the new bar is kept");
        assert!(!m.contains_key(&0), "the soonest-expiring bar was replaced");
        // Expired entries are pruned first.
        let later = now + Duration::from_secs(20);
        insert_bounded(&mut m, new_key - 1, later + Duration::from_secs(60), later);
        assert!(m.len() < MAX_COOLDOWNS);
        assert!(m.contains_key(&(new_key - 1)));
    }

    fn net_state() -> NetState {
        NetState::new(&NodeConfig::default(), 7)
    }

    /// FR2-1: one strike never bars an IP; the second inside the window does.
    #[test]
    fn two_strikes_bar_an_ip_not_one() {
        let now = Instant::now();
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let mut n = net_state();
        n.strike_ip(ip, now);
        assert!(n.may_evict(&ip, now), "one strike must not bar");
        n.strike_ip(ip, now + Duration::from_secs(1));
        assert!(!n.may_evict(&ip, now + Duration::from_secs(2)));
        // The window restarts after it expires.
        let later = now + EVICT_REJOIN + Duration::from_secs(5);
        assert!(n.may_evict(&ip, later));
        n.strike_ip(ip, later);
        assert!(n.may_evict(&ip, later), "a stale strike does not count");
    }

    /// FR2-2: at most MAX_EVICTIONS_PER_WINDOW evictions per window, node-wide.
    #[test]
    fn eviction_budget_is_per_window() {
        let mut n = net_state();
        let now = Instant::now();
        for _ in 0..MAX_EVICTIONS_PER_WINDOW {
            assert!(n.eviction_budget_left(now));
            n.spend_eviction(&"198.51.100.1".parse().unwrap(), now);
        }
        assert!(!n.eviction_budget_left(now));
        assert!(n.eviction_budget_left(now + EVICT_WINDOW));
    }

    fn peer(n: &mut NetState, key: u64, ip: &str) {
        let (tx, _rx) = mpsc::channel(1);
        n.peers.insert(
            key,
            PeerInfo {
                addr: SocketAddr::new(ip.parse().unwrap(), 1000),
                node_id: NodeId::ZERO,
                inbound: true,
                manual: false,
                since: Instant::now(),
                last_useful: None,
                score: 0,
                tx,
                close: Arc::new(Notify::new()),
                best_height: 0,
                listen: None,
                known_txs: HashSet::new(),
            },
        );
    }

    /// FR3-1: one network group cannot spend more than its share; others are unaffected.
    #[test]
    fn eviction_budget_is_limited_per_group() {
        let mut n = net_state();
        let now = Instant::now();
        let atk: IpAddr = "203.0.113.5".parse().unwrap();
        let atk2: IpAddr = "203.0.200.9".parse().unwrap(); // same /16
        let honest: IpAddr = "198.51.100.7".parse().unwrap();
        for _ in 0..MAX_EVICTIONS_PER_GROUP {
            assert!(n.eviction_budget_for(&atk, now));
            n.spend_eviction(&atk, now);
        }
        assert!(!n.eviction_budget_for(&atk, now));
        assert!(!n.eviction_budget_for(&atk2, now), "same /16");
        assert!(
            n.eviction_budget_for(&honest, now),
            "other groups keep theirs"
        );
        assert_eq!(n.group_evictions(&atk, now), 2);
        assert_eq!(n.group_evictions(&honest, now), 0);
        assert!(
            n.eviction_budget_for(&atk, now + EVICT_WINDOW),
            "window slid"
        );
    }

    /// FR4-1: groups we already host cannot spend the reserve; a new group can.
    #[test]
    fn reserve_is_kept_for_new_groups() {
        let mut n = net_state();
        let now = Instant::now();
        // Hosted groups: five /16s with an inbound peer each.
        for i in 0..5u8 {
            peer(&mut n, u64::from(i), &format!("10.{i}.0.1"));
        }
        for i in 0..5u8 {
            let ip: IpAddr = format!("10.{i}.0.2").parse().unwrap();
            for _ in 0..MAX_EVICTIONS_PER_GROUP {
                if n.eviction_budget_for(&ip, now) {
                    n.spend_eviction(&ip, now);
                }
            }
        }
        let spent = n.recent_evictions(now).count();
        assert_eq!(
            spent,
            (MAX_EVICTIONS_PER_WINDOW - RESERVED_FOR_NEW_GROUPS) as usize
        );
        let fresh: IpAddr = "198.51.100.7".parse().unwrap();
        assert!(n.is_new_group(&fresh));
        assert!(
            n.eviction_budget_for(&fresh, now),
            "reserve usable by a new group"
        );
        let hosted: IpAddr = "10.4.0.3".parse().unwrap();
        assert!(!n.eviction_budget_for(&hosted, now));
    }

    /// FR5-1: a group that leaves (no inbound peer) after causing an eviction is not new again.
    #[test]
    fn flipping_a_group_does_not_renew_the_reserve() {
        let mut n = net_state();
        let now = Instant::now();
        // Fill the non-reserved share (6) with hosted groups.
        for i in 0..5u8 {
            peer(&mut n, u64::from(i), &format!("10.{i}.0.1"));
        }
        for i in 0..3u8 {
            let ip: IpAddr = format!("10.{i}.0.2").parse().unwrap();
            n.spend_eviction(&ip, now);
            n.spend_eviction(&ip, now);
        }
        // Attacker group 203.0/16 has no peer: its first eviction may use the reserve ...
        let atk: IpAddr = "203.0.113.5".parse().unwrap();
        assert!(n.is_new_group(&atk));
        assert!(n.eviction_budget_for(&atk, now));
        n.spend_eviction(&atk, now);
        // ... but after leaving it is "new" by presence only: no second reserve draw.
        assert!(n.is_new_group(&atk));
        assert!(!n.eviction_budget_for(&atk, now), "no second reserve draw");
        // A truly fresh group still can.
        let fresh: IpAddr = "198.51.100.7".parse().unwrap();
        assert!(n.eviction_budget_for(&fresh, now));
        // Once the window has slid past it, the group is new again.
        assert!(n.eviction_budget_for(&atk, now + EVICT_WINDOW));
    }

    /// FR4-1: the window slides, with no boundary burst.
    #[test]
    fn eviction_window_slides() {
        let mut n = net_state();
        let t0 = Instant::now();
        let fresh = |i: u8| -> IpAddr { format!("172.{}.0.1", 16 + i).parse().unwrap() };
        for i in 0..MAX_EVICTIONS_PER_WINDOW as u8 {
            n.spend_eviction(&fresh(i), t0 + Duration::from_secs(u64::from(i) * 5));
        }
        // 50 s in: still full; at 60 s only the first has expired, so exactly one slot.
        assert!(!n.eviction_budget_left(t0 + Duration::from_secs(55)));
        let t = t0 + EVICT_WINDOW;
        assert!(n.eviction_budget_left(t));
        n.spend_eviction(&fresh(99), t);
        assert!(
            !n.eviction_budget_left(t),
            "no burst across the old boundary"
        );
    }

    /// Regression: during IBD, `hedge_blocks` must truncate `asked_blocks` using
    /// `inflight_cap() * 8` (same as `request_blocks`), not `blocks_in_flight_per_peer * 8`
    /// (128). Otherwise hedging evicts credits for earlier pipelined requests and causes
    /// honest peers' replies to trigger `Violation::Unrequested` bans.
    #[test]
    fn ibd_hedge_blocks_preserves_pipelined_credits() {
        let mut cfg = crate::config::NodeConfig {
            min_chain_work: Some("100000".to_string()),
            ..Default::default()
        };
        cfg.limits.blocks_in_flight_per_peer = 16;
        cfg.limits.ibd_blocks_in_flight_per_peer = 64;
        let node = crate::node::Node::new(cfg).unwrap();
        assert!(node.in_ibd(), "node must be in IBD for this test");

        let (tx, _rx) = mpsc::channel(16);
        let addr: SocketAddr = "127.0.0.1:18645".parse().unwrap();
        let mut peer = PeerLoop::new(&node, 1, addr, tx, Hash32([1u8; 32]), true);

        // Simulate 200 pipelined IBD requests (> 16 * 8 = 128, < 64 * 8 = 512).
        let ids: Vec<Hash32> = (0u32..200)
            .map(|i| {
                let mut h = [0u8; 32];
                h[..4].copy_from_slice(&i.to_le_bytes());
                Hash32(h)
            })
            .collect();
        for id in &ids {
            peer.asked_blocks.push_back((*id, Instant::now()));
        }

        // Put one stalled body in flight on another peer so `hedge_blocks` actually runs.
        let now = Instant::now();
        let stalled_at = now
            .checked_sub(HEDGE_AFTER + Duration::from_secs(1))
            .unwrap();
        let hedge_id = Hash32([0xFFu8; 32]);
        lock(&node.net)
            .blocks_in_flight
            .insert(hedge_id, (2, stalled_at, now + Duration::from_secs(30)));

        peer.hedge_blocks(now);

        assert!(
            peer.take_credit(&ids[0]),
            "earliest pipelined IBD block credit was evicted by hedge_blocks (would trigger Unrequested ban)"
        );
    }

    /// More than the old 512-credit cap of recent pipelined requests must survive a
    /// hedge. Before the grace-period trim, the oldest credit was evicted and a late
    /// honest reply was scored Unrequested.
    #[test]
    fn ibd_late_reply_credit_survives_beyond_old_cap() {
        let cfg = crate::config::NodeConfig {
            min_chain_work: Some("100000".to_string()),
            ..Default::default()
        };
        let node = crate::node::Node::new(cfg).unwrap();
        assert!(node.in_ibd(), "node must be in IBD for this test");

        let (tx, _rx) = mpsc::channel(16);
        let addr: SocketAddr = "127.0.0.1:18645".parse().unwrap();
        let mut peer = PeerLoop::new(&node, 1, addr, tx, Hash32([1u8; 32]), true);

        let now = Instant::now();
        let ids: Vec<Hash32> = (0u32..700)
            .map(|i| {
                let mut h = [0u8; 32];
                h[..4].copy_from_slice(&i.to_le_bytes());
                Hash32(h)
            })
            .collect();
        for id in &ids {
            peer.asked_blocks.push_back((*id, now));
        }

        let stalled_at = now
            .checked_sub(HEDGE_AFTER + Duration::from_secs(1))
            .unwrap();
        let hedge_id = Hash32([0xFFu8; 32]);
        lock(&node.net)
            .blocks_in_flight
            .insert(hedge_id, (2, stalled_at, now + Duration::from_secs(30)));

        peer.hedge_blocks(now);

        assert!(
            peer.take_credit(&ids[0]),
            "late honest reply credit was evicted by the count cap"
        );
    }

    /// A block this peer was never asked for is still not credited.
    #[test]
    fn unsolicited_block_has_no_request_credit() {
        let node = crate::node::Node::new(crate::config::NodeConfig::default()).unwrap();
        let (tx, _rx) = mpsc::channel(16);
        let addr: SocketAddr = "127.0.0.1:18645".parse().unwrap();
        let mut peer = PeerLoop::new(&node, 1, addr, tx, Hash32([1u8; 32]), true);
        let id = Hash32([0xABu8; 32]);
        assert!(!peer.take_credit(&id));
    }
}
