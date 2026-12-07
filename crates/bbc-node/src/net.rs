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
    BAN_THRESHOLD, BanList, InboundCandidate, NetGroup, TokenBucket, Violation, netgroup, penalty,
    select_inbound_eviction,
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
/// Protocol tick (sync, stall detection, dialing).
pub const TICK: Duration = Duration::from_millis(500);
/// A requested block not delivered in this time is re-requested elsewhere.
pub const BLOCK_STALL: Duration = Duration::from_secs(20);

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
    pub blocks_in_flight: HashMap<Hash32, (u64, Instant)>,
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
}

impl NetState {
    /// Empty state.
    pub fn new(cfg: &NodeConfig, seed: u64) -> Self {
        let mut addrman = AddrMan::new(AddrManLimits::default(), seed);
        for s in &cfg.seeds {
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
        }
    }

    fn outbound_groups(&self) -> BTreeSet<NetGroup> {
        self.peers
            .values()
            .filter(|p| !p.inbound)
            .map(|p| netgroup(&p.addr.ip()))
            .collect()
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
    let by = if ip.is_loopback() {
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

fn send(tx: &mpsc::Sender<Message>, m: Message) -> bool {
    tx.try_send(m).is_ok()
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
    /// reached (the connection is then refused before any crypto work).
    fn take(node: &Arc<Node>, n: &mut NetState, ip: IpAddr) -> Option<PendingGuard> {
        let l = &node.cfg.limits;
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
        let ip = remote.ip();
        let now = Instant::now();
        let guard = {
            let mut n = lock(&node.net);
            if n.bans.ip_banned(&ip, now) || !admit_inbound(&node, &mut n, &ip) {
                None
            } else {
                PendingGuard::take(&node, &mut n, ip)
            }
        };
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
                    return;
                }
            };
            run_connection(node, conn, Role::Listener, remote, false, Some(guard)).await;
        });
    }
}

/// Inbound slot policy: per-netgroup cap, total cap with eviction of a non-protected peer.
fn admit_inbound(node: &Node, n: &mut NetState, ip: &IpAddr) -> bool {
    let l = &node.cfg.limits;
    let g = netgroup(ip);
    let inbound: Vec<(u64, &PeerInfo)> = n
        .peers
        .iter()
        .filter(|(_, p)| p.inbound)
        .map(|(k, p)| (*k, p))
        .collect();
    let same_group = inbound
        .iter()
        .filter(|(_, p)| netgroup(&p.addr.ip()) == g)
        .count();
    if same_group >= l.max_inbound_per_netgroup {
        return false;
    }
    if inbound.len() < l.max_inbound {
        return true;
    }
    let cands: Vec<InboundCandidate> = inbound
        .iter()
        .map(|(k, p)| InboundCandidate {
            key: *k,
            ip: p.addr.ip(),
            connected: p.since,
            last_useful: p.last_useful,
        })
        .collect();
    match select_inbound_eviction(&cands, 4) {
        Some(k) => {
            if let Some(p) = n.peers.get(&k) {
                if let Some(suppressed) = crate::logging::EVICT_BUDGET.allow() {
                    info!(peer = k, addr = %p.addr, suppressed, "evicting an inbound peer for a newcomer");
                }
                p.close.notify_one();
            }
            true
        }
        None => false,
    }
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
            let connected: HashSet<SocketAddr> = n.peers.values().map(|p| p.addr).collect();
            let mut t: Vec<(SocketAddr, bool)> = node
                .cfg
                .connect
                .iter()
                .filter(|a| !connected.contains(a) && !n.dialing.contains(a))
                .map(|a| (*a, true))
                .collect();
            let outbound = n.peers.values().filter(|p| !p.inbound && !p.manual).count();
            if outbound < node.cfg.limits.max_outbound {
                let groups = n.outbound_groups();
                if let Some(a) = n.addrman.select(&groups)
                    && !connected.contains(&a)
                    && !n.dialing.contains(&a)
                    && !n.bans.ip_banned(&a.ip(), Instant::now())
                {
                    t.push((a, false));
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
                        lock(&node.net).dialing.remove(&addr);
                        return;
                    }
                };
                match conn {
                    Ok(Ok(conn)) => {
                        run_connection(node.clone(), conn, Role::Dialer, addr, manual, None).await;
                    }
                    _ => {
                        debug!(%addr, manual, "dial failed");
                        lock(&node.net).addrman.mark_bad(&addr);
                    }
                }
                lock(&node.net).dialing.remove(&addr);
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

async fn run_connection(
    node: Arc<Node>,
    conn: quinn::Connection,
    role: Role,
    addr: SocketAddr,
    manual: bool,
    pending: Option<PendingGuard>,
) {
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
            conn.close(1u32.into(), b"handshake");
            return;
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
        let dup = n.peers.values().any(|p| p.node_id == node_id);
        let banned = n.bans.id_banned(&node_id, now);
        if dup || banned || node_id == node.identity.id() {
            n.handshakes_refused = n.handshakes_refused.saturating_add(1);
            drop(n);
            let reason = if banned {
                "banned"
            } else if dup {
                "duplicate"
            } else {
                "self"
            };
            if let Some(suppressed) = crate::logging::CONN_BUDGET.allow() {
                info!(%addr, node_id = %short_id(&node_id), reason, suppressed, "peer refused after handshake");
            }
            conn.close(2u32.into(), b"refused");
            return;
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
            },
        );
        if role == Role::Dialer {
            n.addrman.mark_good(&addr);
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
    let mut reason = tokio::select! {
        _ = peer.run(frecv) => "connection closed or protocol violation",
        _ = close.notified() => "closed locally (eviction)",
        _ = stop.wait_for(|v| *v) => "shutdown",
    };
    writer.abort();
    relay.abort();
    conn.close(0u32.into(), b"bye");
    let mut n = lock(&node.net);
    if n.bans.id_banned(&node_id, Instant::now()) {
        reason = "banned";
    }
    n.peers.remove(&key);
    n.blocks_in_flight.retain(|_, (p, _)| *p != key);
    n.txs_in_flight.retain(|_, (p, _)| *p != key);
    let peers = n.peers.len();
    drop(n);
    if let Some(suppressed) = crate::logging::PEER_BUDGET.allow() {
        info!(
            peer = key,
            %addr,
            dir = dir(role == Role::Listener),
            suppressed,
            secs = since.elapsed().as_secs(),
            reason,
            peers,
            "peer disconnected"
        );
    }
    node.release_sync_peer(key, None);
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
            Ok(Event::Tip(h)) => {
                send(&tx, Message::Headers(vec![*h]));
            }
            Ok(Event::Tx { wtxid, from }) if from != Some(key) => {
                send(
                    &tx,
                    Message::Inv {
                        kind: InvKind::Tx,
                        ids: vec![wtxid],
                    },
                );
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
    asked_blocks: VecDeque<Hash32>,
    node_id: NodeId,
    /// We dialled this peer (preferred for the IBD sync slot: an attacker cannot get it
    /// just by connecting to us while we have outbound peers).
    outbound: bool,
    got_addr: bool,
    last_getheaders: Instant,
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
            bytes: TokenBucket::new(l.peer_bytes_per_sec * 4.0, l.peer_bytes_per_sec, now),
            txs: TokenBucket::new(l.peer_txs_per_sec * 4.0, l.peer_txs_per_sec, now),
            addr_bucket: TokenBucket::new(2.0, 1.0 / 60.0, now),
            known_txs: VecDeque::new(),
            known_set: HashSet::new(),
            asked_blocks: VecDeque::new(),
            node_id,
            outbound,
            got_addr: false,
            last_getheaders: now,
        }
    }

    fn bad(&self, v: Violation) {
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
        self.last_getheaders = Instant::now();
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
        send(
            &self.tx,
            Message::GetHeaders {
                locator,
                max: u32::try_from(MAX_HEADERS_PER_MSG).unwrap_or(u32::MAX),
            },
        );
    }

    /// Request missing bodies from this peer (bounded in flight).
    fn request_blocks(&mut self) {
        let cap = self.node.cfg.limits.blocks_in_flight_per_peer;
        let want = {
            let n = lock(&self.node.net);
            let mine = n
                .blocks_in_flight
                .values()
                .filter(|(p, _)| *p == self.key)
                .count();
            cap.saturating_sub(mine).min(MAX_BLOCKS_PER_REQUEST)
        };
        if want == 0 {
            return;
        }
        let ids = {
            let n = lock(&self.node.net);
            let c = lock(&self.node.chain);
            c.missing_bodies(want, &|id| n.blocks_in_flight.contains_key(id))
        };
        if ids.is_empty() {
            return;
        }
        {
            let mut n = lock(&self.node.net);
            let now = Instant::now();
            for id in &ids {
                n.blocks_in_flight.insert(*id, (self.key, now));
            }
        }
        for id in &ids {
            self.asked_blocks.push_back(*id);
        }
        let keep = self
            .node
            .cfg
            .limits
            .blocks_in_flight_per_peer
            .saturating_mul(8);
        while self.asked_blocks.len() > keep {
            self.asked_blocks.pop_front();
        }
        send(&self.tx, Message::GetBlocks(ids));
    }

    fn tick(&mut self) {
        // Stalled body requests go back to the pool.
        let now = Instant::now();
        lock(&self.node.net)
            .blocks_in_flight
            .retain(|_, (_, t)| now.duration_since(*t) < BLOCK_STALL);
        let tx_ttl = Duration::from_secs(self.node.cfg.limits.tx_request_secs);
        lock(&self.node.net)
            .txs_in_flight
            .retain(|_, (_, t)| now.duration_since(*t) < tx_ttl);
        self.request_blocks();
        if self.node.in_ibd() {
            self.maybe_claim();
        } else if self.node.sync_peer().is_some() {
            // IBD is over: free the slot (claim clears it when not in IBD).
            self.node.claim_sync_peer(self.key, &self.node_id);
        }
        if now.duration_since(self.last_getheaders) > Duration::from_secs(10) {
            self.get_headers();
        }
    }

    /// IBD: headers from the sync peer. `false` closes the connection.
    async fn ibd_headers(&mut self, hs: Vec<BlockHeader>) -> bool {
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
                HeaderOutcome::Added(_) => new = true,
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
        let mut tick = tokio::time::interval(TICK);
        loop {
            tokio::select! {
                r = recv.recv_sized() => {
                    match r {
                        Ok((m, n)) => {
                            let now = Instant::now();
                            if !self.msgs.try_take(1.0, now) || !self.bytes.try_take(n as f64, now) {
                                self.bad(Violation::RateLimited);
                                continue;
                            }
                            if !self.handle(m).await {
                                return;
                            }
                        }
                        Err(transport::RecvError::Closed) => return,
                        Err(transport::RecvError::Oversize) => {
                            self.bad(Violation::OversizeMessage);
                            return;
                        }
                        Err(transport::RecvError::Decode) => {
                            self.bad(Violation::Malformed);
                            return;
                        }
                    }
                }
                _ = tick.tick() => self.tick(),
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
                let hs = lock(&node.chain).index().headers_after(&locator, max);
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
                    let unknown = {
                        let c = lock(&node.chain);
                        ids.iter().any(|id| !c.index().contains(id))
                    };
                    if unknown {
                        self.get_headers();
                    }
                }
                InvKind::Tx => {
                    let now = Instant::now();
                    let mut want = Vec::new();
                    {
                        let mut n = lock(&node.net);
                        let c = lock(&node.chain);
                        for id in ids {
                            if want.len() >= MAX_INV_PER_MSG {
                                break;
                            }
                            if c.mempool.contains_wtxid(&id)
                                || c.rejects.contains(&id)
                                || n.txs_in_flight.contains_key(&id)
                            {
                                continue;
                            }
                            if !self.txs.try_take(1.0, now) {
                                break;
                            }
                            n.txs_in_flight.insert(id, (self.key, now));
                            want.push(id);
                        }
                    }
                    for w in &want {
                        self.remember_tx(*w);
                    }
                    if !want.is_empty() {
                        send(&self.tx, Message::GetTxs(want));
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
                        Some((p, _)) if *p == self.key => {
                            n.blocks_in_flight.remove(&id);
                            true
                        }
                        _ => false,
                    }
                };
                // Late delivery of a request that timed out (and may have moved to
                // another peer): solicited, so processed and not scored.
                let late = !requested && self.asked_blocks.contains(&id);
                if late {
                    self.asked_blocks.retain(|x| *x != id);
                }
                if !requested && !late {
                    self.bad(Violation::Unrequested);
                    return true;
                }
                match node.process_block(*b) {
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
                if !requested {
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
                let mut n = lock(&node.net);
                for id in ids {
                    match kind {
                        InvKind::Block => {
                            if n.blocks_in_flight
                                .get(&id)
                                .is_some_and(|(p, _)| *p == self.key)
                            {
                                n.blocks_in_flight.remove(&id);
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
                    self.bad(Violation::RateLimited);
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
