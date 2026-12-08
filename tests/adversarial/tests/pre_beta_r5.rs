//! Round-5 recheck of the PB4 fixes at 337131a (security/pre-beta-audit-r5): hedged body
//! requests, no-ban stall disconnects, per-request credits, the 300 s parked-header bound.
//!
//! The PB3-01 fix makes a body stall timeout unscored, so "a silent withholder costs nothing
//! to the attacker" and "an honest slow peer is never banned" are two sides of one change.
//! These tests measure the other side: how long a silent withholder or a set of silent
//! Sybils can delay the victim, whether churning connections keep a withheld header alive,
//! and whether the honest-NotFound path can still ban. Tests named `finding_*` assert the
//! current (documented) behaviour of a finding and print the measured numbers (--nocapture).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use bbc_node::NodeConfig;
use bbc_node::net;
use bbc_node::node::{Node, unix_now};
use bbc_p2p::codec::{InvKind, Message};
use bbc_p2p::handshake::{NodeIdentity, Role};
use bbc_p2p::transport::{SERVER_NAME, endpoint, handshake};
use bbc_types::{Address, Block, BlockHeader, Hash32};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const SP: u64 = 30;
const BLOCK: f64 = 2.0 * 1024.0 * 1024.0;

fn cfg(seed: u8, g: u64, dir: Option<PathBuf>) -> NodeConfig {
    NodeConfig {
        p2p_bind: "127.0.0.1:0".parse().unwrap(),
        rpc: false,
        node_key_seed: Some(hex::encode([seed; 32])), // public test constant
        genesis_timestamp: g,
        data_dir: dir,
        ..NodeConfig::default()
    }
}

fn solve(n: &Node, h: &mut BlockHeader) {
    let pow = n.verifier.pow().clone();
    let (nonce, o) = bbc_pow::search(pow.as_ref(), h, 0, 1 << 24)
        .unwrap()
        .unwrap();
    h.nonce = nonce;
    h.mix_hash = o.mix_hash;
}

fn feed_block(n: &Node, b: &Block) {
    let mut c = n.chain.lock().unwrap();
    let _ = c.insert_verified(b.header.clone(), b.header.timestamp, &n.gate);
    c.accept_block(b.clone()).unwrap();
}

fn feed_header(n: &Node, h: &BlockHeader) {
    let mut c = n.chain.lock().unwrap();
    let _ = c.insert_verified(h.clone(), h.timestamp, &n.gate).unwrap();
}

fn mine_on(n: &Node, payout: u8, ts: u64) -> Block {
    let mut b = {
        let mut c = n.chain.lock().unwrap();
        c.template(Address([payout; 32]), ts).unwrap().block
    };
    solve(n, &mut b.header);
    feed_block(n, &b);
    b
}

fn in_index(n: &Node, id: &Hash32) -> bool {
    n.chain.lock().unwrap().index().contains(id)
}

fn misses(n: &Node, id: &Hash32) -> u32 {
    n.net
        .lock()
        .unwrap()
        .body_misses
        .get(id)
        .copied()
        .unwrap_or(0)
}

#[allow(dead_code)]
fn max_score(n: &Node) -> u32 {
    n.net
        .lock()
        .unwrap()
        .peers
        .values()
        .map(|p| p.score)
        .max()
        .unwrap_or(0)
}

/// Peer behaviour for a raw test peer.
#[derive(Clone)]
enum Mode {
    /// Answers pings only; never serves or refuses a body.
    Silent,
    /// Refuses every body request explicitly.
    #[allow(dead_code)]
    NotFound,
    /// Serves the given blocks over a modelled link: block `i` of the requests completes
    /// when its `size` bytes have drained at `rate` bytes/s (blocks share the link).
    Paced {
        blocks: Vec<Block>,
        rate: f64,
        size: f64,
        /// Serve every request again, as a real node does (each copy occupies the link).
        resend: bool,
        /// First-byte latency added to every request, in seconds.
        latency: f64,
    },
}

struct Raw {
    cmd: mpsc::UnboundedSender<Message>,
    asked: Arc<AtomicU32>,
    /// Body copies scheduled by a `Paced` peer (duplicates included).
    served: Arc<AtomicU32>,
    /// `GetHeaders` received.
    ghdr: Arc<AtomicU32>,
    task: tokio::task::JoinHandle<()>,
}

impl Raw {
    fn send(&self, m: Message) {
        let _ = self.cmd.send(m);
    }
}

async fn raw_peer(target: &Node, addr: SocketAddr, seed: u8, mode: Mode) -> Raw {
    let id = NodeIdentity::from_seed(&[seed; 32]);
    let mut hello = target.hello();
    hello.nonce ^= 0xFFFF_0000 + u64::from(seed);
    let ep = endpoint("127.0.0.1:0".parse().unwrap(), Duration::from_secs(120)).unwrap();
    let conn = ep.connect(addr, SERVER_NAME).unwrap().await.unwrap();
    let est = handshake(&conn, Role::Dialer, &id, &hello, Duration::from_secs(10))
        .await
        .unwrap();
    let tx = Arc::new(tokio::sync::Mutex::new(est.send));
    let mut rx = est.recv;
    let (cmd, mut cmd_rx) = mpsc::unbounded_channel::<Message>();
    let asked = Arc::new(AtomicU32::new(0));
    let asked2 = asked.clone();
    let served = Arc::new(AtomicU32::new(0));
    let served2 = served.clone();
    let ghdr = Arc::new(AtomicU32::new(0));
    let ghdr2 = ghdr.clone();
    let task = tokio::spawn(async move {
        let _keep = (ep, conn);
        let mut link_free = tokio::time::Instant::now();
        let mut sent: Vec<Hash32> = Vec::new();
        loop {
            tokio::select! {
                m = rx.recv() => {
                    let Ok(m) = m else { break };
                    match m {
                        Message::GetBlocks(ids) => {
                            asked2.fetch_add(1, Ordering::SeqCst);
                            match &mode {
                                Mode::Silent => {}
                                Mode::NotFound => {
                                    let _ = tx.lock().await.send(&Message::NotFound {
                                        kind: InvKind::Block,
                                        ids,
                                    }).await;
                                }
                                Mode::Paced {
                                    blocks,
                                    rate,
                                    size,
                                    resend,
                                    latency,
                                } => {
                                    for bid in ids {
                                        let Some(b) = blocks.iter().find(|b| b.id() == bid) else {
                                            continue;
                                        };
                                        if !*resend && sent.contains(&bid) {
                                            continue;
                                        }
                                        sent.push(bid);
                                        served2.fetch_add(1, Ordering::SeqCst);
                                        let now = tokio::time::Instant::now();
                                        let start = link_free.max(now + Duration::from_secs_f64(*latency));
                                        let done = start + Duration::from_secs_f64(size / rate);
                                        link_free = done;
                                        let (b, tx) = (b.clone(), tx.clone());
                                        tokio::spawn(async move {
                                            tokio::time::sleep_until(done).await;
                                            let _ = tx.lock().await.send(&Message::Block(Box::new(b))).await;
                                        });
                                    }
                                }
                            }
                        }
                        Message::Ping(x) => {
                            let _ = tx.lock().await.send(&Message::Pong(x)).await;
                        }
                        Message::GetHeaders { .. } => {
                            ghdr2.fetch_add(1, Ordering::SeqCst);
                            // A real node answers with the headers that follow the locator;
                            // the Paced model answers with its whole branch.
                            if let Mode::Paced { blocks, .. } = &mode {
                                let hs = blocks.iter().map(|b| b.header.clone()).collect();
                                let _ = tx.lock().await.send(&Message::Headers(hs)).await;
                            }
                        }
                        _ => {}
                    }
                }
                c = cmd_rx.recv() => {
                    let Some(c) = c else { break };
                    let _ = tx.lock().await.send(&c).await;
                }
            }
        }
    });
    Raw {
        cmd,
        asked,
        served,
        ghdr,
        task,
    }
}

/// Victim `v` with 10 honest blocks and a withholder branch of `k` blocks (mined on a
/// scratch node `x`, never given to `v`). Genesis is recent so the nodes are not in IBD.
struct Fx {
    v: Arc<Node>,
    #[allow(dead_code)]
    g: u64,
    w: Vec<Block>,
}

fn fx(seed: u8, k: usize) -> Fx {
    let g = unix_now() - SP * (k as u64 + 14);
    let v = Node::new(cfg(seed, g, None)).unwrap();
    let x = Node::new(cfg(seed.wrapping_add(1), g, None)).unwrap();
    for h in 1..=10u64 {
        let b = mine_on(&v, 3, g + SP * h);
        feed_block(&x, &b);
    }
    let w = (0..k)
        .map(|j| mine_on(&x, 9, g + SP * (11 + j as u64) + 1))
        .collect();
    Fx { v, g, w }
}

async fn wait_for(what: &str, secs: u64, mut f: impl FnMut() -> bool) -> Duration {
    let t0 = Instant::now();
    while !f() {
        assert!(t0.elapsed() < Duration::from_secs(secs), "timeout: {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    t0.elapsed()
}

fn stats(n: &Node) -> (u64, u64, u64, u64, u32) {
    let s = n.net.lock().unwrap();
    (
        s.hedges_sent,
        s.stall_disconnects,
        s.bans_issued,
        s.withheld_dropped,
        s.peers.values().map(|p| p.score).max().unwrap_or(0),
    )
}

/// An honest block's lag at the victim when `s` silent Sybils and `h` honest real nodes are
/// connected and Sybil 0 front-runs the header (the PB4 setup, now against hedging).
/// Returns (lag seconds, hedges sent, stall disconnects, bans, max score).
async fn sybil_lag(s: usize, h: usize, seed: u8) -> (f64, u64, u64, u64, u32) {
    let g = unix_now() - SP * 14;
    let mut cv = cfg(seed, g, None);
    cv.limits.max_inbound_per_netgroup = 200;
    let v = Node::new(cv).unwrap();
    let m = Node::new(cfg(seed.wrapping_add(2), g, None)).unwrap();
    let honest: Vec<Arc<Node>> = (0..h)
        .map(|i| Node::new(cfg(seed.wrapping_add(3 + i as u8), g, None)).unwrap())
        .collect();
    for hh in 1..=10u64 {
        let b = mine_on(&v, 3, g + SP * hh);
        feed_block(&m, &b);
        for a in &honest {
            feed_block(a, &b);
        }
    }
    let b11 = mine_on(&m, 5, g + SP * 11);
    let (v_addr, ev) = net::start(v.clone()).unwrap();
    for a in &honest {
        let (a_addr, _ea) = net::start(a.clone()).unwrap();
        assert!(net::dial(v.clone(), &ev, a_addr).await);
    }
    let mut sy = Vec::new();
    for i in 0..s {
        sy.push(raw_peer(&v, v_addr, 0x80 + i as u8, Mode::Silent).await);
        tokio::time::sleep(Duration::from_millis(137)).await;
    }
    if let Some(first) = sy.first() {
        first.send(Message::Headers(vec![b11.header.clone()]));
        let id = b11.id();
        let v2 = v.clone();
        wait_for("sybil header", 10, || in_index(&v2, &id)).await;
        let a0 = first.asked.clone();
        wait_for("first request goes to the sybil", 10, || {
            a0.load(Ordering::SeqCst) >= 1
        })
        .await;
    }
    let t0 = Instant::now();
    for a in &honest {
        feed_header(a, &b11.header);
        a.process_block(b11.clone()).unwrap();
    }
    let v3 = v.clone();
    wait_for("honest block", 400, || v3.tip().1 == b11.id()).await;
    let d = t0.elapsed().as_secs_f64();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (hedges, sd, bans, _dropped, sc) = stats(&v);
    eprintln!(
        "{s} silent Sybils + {h} honest: lag {d:.1}s, hedges_sent={hedges}, stall_disconnects={sd}, bans={bans}, max_score={sc}"
    );
    for r in &sy {
        r.task.abort();
    }
    (d, hedges, sd, bans, sc)
}

/// PB4-01 fixed, re-measured. 7 silent Sybils + 1 honest: lag measured 2.9, 12.5, 12.5, 21.5 s
/// over four runs (the 20 s bound of the fixer's test is flaky at this S; the lag depends on
/// which peers the 2-per-3 s hedge picks first). Guard: 30 s, never scored, bounded hedges.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pb5_sybil_lag_7_is_hedged_below_30s() {
    let (d, hedges, _sd, bans, sc) = sybil_lag(7, 1, 0x35).await;
    assert!(d < 30.0, "lag {d}");
    assert_eq!((bans, sc), (0, 0));
    assert!(
        hedges <= 8,
        "one hedge per peer per header at most: {hedges}"
    );
}

/// Residual: hedging is 2 peers per 3 s window, so the lag still grows linearly with the
/// number of silent peers (about 1.5 s each). 12 and 40 Sybils measured; `BBC_SYBILS`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finding_sybil_lag_scales_linearly_with_peer_count() {
    let s: usize = std::env::var("BBC_SYBILS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(40);
    let (d, hedges, sd, bans, sc) = sybil_lag(s, 1, 0x45).await;
    assert_eq!((bans, sc), (0, 0), "never scored");
    assert!(
        d >= 1.0,
        "lag {d} (s={s}, hedges={hedges}, stall_disconnects={sd})"
    );
}

/// Hedging amplification: 3 honest peers + 7 silent Sybils, one front-run header. Each peer
/// is hedged at most once per header (the `asked` set), so the request count is bounded by
/// the peer count; honest peers each serve the block at most once or twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pb5_hedging_is_bounded_by_peer_count_per_header() {
    let (d, hedges, _sd, bans, sc) = sybil_lag(7, 3, 0x55).await;
    assert!(hedges <= 10, "hedges {hedges}");
    assert_eq!((bans, sc), (0, 0));
    assert!(d < 30.0, "lag {d}");
}

/// A front-runner never gets disconnected while hedging beats its stall deadline: a Sybil that
/// front-runs each of 6 honest blocks in turn costs ~3-4 s of lag per block, forever, with
/// no stall streak (the request is delivered before it expires).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finding_front_runner_is_never_penalised_while_hedging_wins() {
    let g = unix_now() - SP * 20;
    let v = Node::new(cfg(0x65, g, None)).unwrap();
    let a = Node::new(cfg(0x66, g, None)).unwrap();
    let m = Node::new(cfg(0x67, g, None)).unwrap();
    for h in 1..=10u64 {
        let b = mine_on(&v, 3, g + SP * h);
        feed_block(&a, &b);
        feed_block(&m, &b);
    }
    let blocks: Vec<Block> = (0..6).map(|j| mine_on(&m, 5, g + SP * (11 + j))).collect();
    let (v_addr, ev) = net::start(v.clone()).unwrap();
    let (a_addr, _ea) = net::start(a.clone()).unwrap();
    assert!(net::dial(v.clone(), &ev, a_addr).await);
    let sy = raw_peer(&v, v_addr, 0x91, Mode::Silent).await;
    let mut lags = Vec::new();
    for (j, b) in blocks.iter().enumerate() {
        sy.send(Message::Headers(vec![b.header.clone()]));
        let (v2, id) = (v.clone(), b.id());
        wait_for("header", 10, || in_index(&v2, &id)).await;
        let a0 = sy.asked.clone();
        wait_for("sybil asked", 10, || a0.load(Ordering::SeqCst) as usize > j).await;
        let t0 = Instant::now();
        feed_header(&a, &b.header);
        a.process_block(b.clone()).unwrap();
        let v3 = v.clone();
        wait_for("honest block", 60, || v3.tip().1 == b.id()).await;
        lags.push(t0.elapsed().as_secs_f64());
    }
    let (hedges, sd, bans, dropped, sc) = stats(&v);
    eprintln!(
        "front-runner over 6 blocks: lags {lags:.1?}, hedges={hedges}, stall_disconnects={sd}, bans={bans}, dropped={dropped}, score={sc}, peers={}",
        v.net.lock().unwrap().peers.len()
    );
    assert_eq!(
        (sd, bans, sc),
        (0, 0, 0),
        "never disconnected, banned or scored"
    );
    assert!(lags.iter().all(|l| *l < 15.0), "{lags:?}");
    sy.task.abort();
}

/// PB4-02 against an adaptive attacker: a fresh silent peer connects every 20 s, just before
/// the previous primary's stall ends, so that at every miss some connected peer has neither
/// missed nor been hedged. The header should be dropped by PARK_MAX (300 s) at the latest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pb5_parked_header_is_dropped_by_300s_under_adaptive_churn() {
    let g = unix_now() - SP * 15;
    let mut cv = cfg(0x71, g, None);
    cv.limits.max_inbound_per_netgroup = 200;
    let v = Node::new(cv).unwrap();
    let a = Node::new(cfg(0x72, g, None)).unwrap();
    let x = Node::new(cfg(0x73, g, None)).unwrap();
    for h in 1..=10u64 {
        let b = mine_on(&v, 3, g + SP * h);
        feed_block(&a, &b);
        feed_block(&x, &b);
    }
    let w = mine_on(&x, 9, g + SP * 11 + 1);
    let (v_addr, ev) = net::start(v.clone()).unwrap();
    let (a_addr, _ea) = net::start(a.clone()).unwrap();
    assert!(net::dial(v.clone(), &ev, a_addr).await);
    let t0 = Instant::now();
    let mut sy = vec![raw_peer(&v, v_addr, 0xB0, Mode::Silent).await];
    sy[0].send(Message::Headers(vec![w.header.clone()]));
    let wid = w.id();
    let mut n = 1u8;
    let mut next = 20u64;
    let dropped_at = loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let el = t0.elapsed().as_secs();
        let dropped = v.net.lock().unwrap().withheld_dropped >= 1 || !in_index(&v, &wid);
        if dropped {
            break el;
        }
        assert!(el < 420, "header still parked after 420 s");
        if el >= next {
            sy.push(raw_peer(&v, v_addr, 0xB0 + n, Mode::Silent).await);
            n += 1;
            next += 20;
        }
    };
    let (hedges, sd, bans, _d, sc) = stats(&v);
    eprintln!(
        "adaptive churn (new silent peer every 20 s): header dropped after {dropped_at}s; sybils connected={n}, hedges={hedges}, stall_disconnects={sd}, bans={bans}, score={sc}, misses_left={}",
        misses(&v, &wid)
    );
    let h11 = mine_on(&v, 4, g + SP * 11 + 7);
    assert_eq!(v.tip(), (11, h11.id()), "honest chain unaffected");
    assert!(dropped_at <= 330, "parked beyond PARK_MAX: {dropped_at}s");
    assert_eq!((bans, sc), (0, 0));
    for r in &sy {
        r.task.abort();
    }
}

/// Honest slow peers against the PB4-01 disconnect and PB3-02 drop: a SOLE peer on a
/// 0.4 MB/s link serving 32 x 2 MiB bodies (resends every request, as a real node does).
/// Measured at 337131a (32 x 2 MiB, resend): 1.6 MB/s ideal (42 s, 32 copies); 0.8 MB/s 87 s
/// (84 ideal), 49 copies, no drop; 0.4 MB/s 273 s (168 ideal), 95 copies, 6 headers dropped
/// and re-fetched via 27 GetHeaders. Guard: syncs, no ban / stall disconnect / score, and the
/// duplicate copies stay bounded (<= 4x). The drops are the finding (PB5-03).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finding_sole_peer_below_stall_rate_resends_and_drops_headers_but_syncs() {
    let n: usize = std::env::var("BBC_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(32);
    let rate: f64 = std::env::var("BBC_RATE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(400_000.0);
    let f = fx(0x75, n);
    let (v_addr, _ep) = net::start(f.v.clone()).unwrap();
    let p = raw_peer(
        &f.v,
        v_addr,
        0xC5,
        Mode::Paced {
            blocks: f.w.clone(),
            rate,
            size: BLOCK,
            resend: true,
            latency: 0.0,
        },
    )
    .await;
    p.send(Message::Headers(
        f.w.iter().map(|b| b.header.clone()).collect(),
    ));
    let v = f.v.clone();
    let last = f.w[n - 1].id();
    let t0 = Instant::now();
    while v.tip().1 != last && t0.elapsed() < Duration::from_secs(500) {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let took = t0.elapsed().as_secs_f64();
    let (hedges, sd, bans, dropped, sc) = stats(&v);
    let peers = v.net.lock().unwrap().peers.len();
    eprintln!(
        "sole honest peer, {n} x 2 MiB at {:.2} MB/s: tip={} in {took:.0}s (ideal {:.0}s), requests={}, body copies served={} (ideal {n}), getheaders={}, dropped_headers={dropped}, stall_disconnects={sd}, bans={bans}, score={sc}, hedges={hedges}, peers={peers}",
        rate / 1e6,
        v.tip().0,
        n as f64 * BLOCK / rate,
        p.asked.load(Ordering::SeqCst),
        p.served.load(Ordering::SeqCst),
        p.ghdr.load(Ordering::SeqCst)
    );
    p.task.abort();
    assert_eq!(v.tip().1, last, "sync completed");
    assert_eq!((sd, bans, sc), (0, 0, 0));
    assert!(
        p.served.load(Ordering::SeqCst) as usize <= 4 * n,
        "duplicate copies bounded"
    );
    let _ = dropped;
}

/// An honest peer with a long first-byte latency (loaded node, high RTT): disconnected (no
/// ban) only when three request batches expire before its first delivery. Boundary measured
/// at 30 s (kept) and 70 s (disconnected).
async fn latency_run(lat: f64, seed: u8) -> (u64, u64, usize) {
    let f = fx(seed, 3);
    let (v_addr, _ep) = net::start(f.v.clone()).unwrap();
    let p = raw_peer(
        &f.v,
        v_addr,
        seed.wrapping_add(0x40),
        Mode::Paced {
            blocks: f.w.clone(),
            rate: 1.0e9,
            size: BLOCK,
            resend: true,
            latency: lat,
        },
    )
    .await;
    p.send(Message::Headers(
        f.w.iter().map(|b| b.header.clone()).collect(),
    ));
    let v = f.v.clone();
    let last = f.w[2].id();
    let t0 = Instant::now();
    while v.tip().1 != last && t0.elapsed() < Duration::from_secs(lat as u64 + 60) {
        if v.net.lock().unwrap().stall_disconnects >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let (_h, sd, bans, _d, _sc) = stats(&v);
    let peers = v.net.lock().unwrap().peers.len();
    eprintln!(
        "honest peer with {lat:.0}s first-byte latency: tip={} after {:.0}s, stall_disconnects={sd}, bans={bans}, peers={peers}",
        v.tip().0,
        t0.elapsed().as_secs_f64()
    );
    p.task.abort();
    (sd, bans, peers)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pb5_honest_peer_with_30s_first_byte_latency_is_kept() {
    let (sd, bans, peers) = latency_run(30.0, 0x11).await;
    assert_eq!((sd, bans, peers), (0, 0, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finding_honest_peer_with_70s_first_byte_latency_is_disconnected_not_banned() {
    let (sd, bans, _peers) = latency_run(70.0, 0x15).await;
    assert_eq!(bans, 0, "never banned");
    assert!(
        sd >= 1,
        "boundary: 3 batches expire before the first delivery"
    );
}

/// PB4-02 against the strongest churn: a fresh silent peer every 1 s (older ones closed after
/// 40 s), faster than the 2-per-3 s hedge rate, so some connected peer has neither missed nor
/// been hedged at every miss. Only PARK_MAX (300 s) can drop the header.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pb5_parked_header_is_dropped_by_park_max_under_fast_churn() {
    let g = unix_now() - SP * 15;
    let mut cv = cfg(0x81, g, None);
    cv.limits.max_inbound_per_netgroup = 200;
    let v = Node::new(cv).unwrap();
    let a = Node::new(cfg(0x82, g, None)).unwrap();
    let x = Node::new(cfg(0x83, g, None)).unwrap();
    for h in 1..=10u64 {
        let b = mine_on(&v, 3, g + SP * h);
        feed_block(&a, &b);
        feed_block(&x, &b);
    }
    let w = mine_on(&x, 9, g + SP * 11 + 1);
    let (v_addr, ev) = net::start(v.clone()).unwrap();
    let (a_addr, _ea) = net::start(a.clone()).unwrap();
    assert!(net::dial(v.clone(), &ev, a_addr).await);
    let t0 = Instant::now();
    let mut sy: Vec<(u64, Raw)> = vec![(0, raw_peer(&v, v_addr, 0x90, Mode::Silent).await)];
    sy[0].1.send(Message::Headers(vec![w.header.clone()]));
    let wid = w.id();
    let mut n: u8 = 1;
    let mut peak_peers = 0usize;
    let dropped_at = loop {
        tokio::time::sleep(Duration::from_millis(1000)).await;
        let el = t0.elapsed().as_secs();
        if !in_index(&v, &wid) {
            break el;
        }
        assert!(el < 480, "header still parked after 480 s");
        sy.push((
            el,
            raw_peer(&v, v_addr, 0x90 + (n % 64), Mode::Silent).await,
        ));
        n = n.wrapping_add(1);
        sy.retain(|(t, r)| {
            let keep = el.saturating_sub(*t) < 40;
            if !keep {
                r.task.abort();
            }
            keep
        });
        peak_peers = peak_peers.max(v.net.lock().unwrap().peers.len());
    };
    let (hedges, sd, bans, _d, sc) = stats(&v);
    eprintln!(
        "fast churn (1 silent peer/s, 40 s lifetime, peak {peak_peers} peers): header dropped after {dropped_at}s (PARK_MAX 300 s); hedges={hedges}, stall_disconnects={sd}, bans={bans}, score={sc}"
    );
    let h11 = mine_on(&v, 4, g + SP * 11 + 7);
    assert_eq!(v.tip(), (11, h11.id()), "honest chain unaffected");
    assert!(dropped_at <= 360, "{dropped_at}");
    assert_eq!((bans, sc), (0, 0));
    for (_, r) in &sy {
        r.task.abort();
    }
}
