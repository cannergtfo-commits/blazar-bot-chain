//! Round-4 recheck of the PB3 fixes at ff6feb9 (security/pre-beta-audit-r4).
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
use std::path::{Path, PathBuf};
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
    NotFound,
    /// Serves the given blocks over a modelled link: block `i` of the requests completes
    /// when its `size` bytes have drained at `rate` bytes/s (blocks share the link).
    Paced {
        blocks: Vec<Block>,
        rate: f64,
        size: f64,
        /// Serve every request again, as a real node does (each copy occupies the link).
        resend: bool,
    },
}

struct Raw {
    cmd: mpsc::UnboundedSender<Message>,
    asked: Arc<AtomicU32>,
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
                                } => {
                                    for bid in ids {
                                        let Some(b) = blocks.iter().find(|b| b.id() == bid) else {
                                            continue;
                                        };
                                        if !*resend && sent.contains(&bid) {
                                            continue;
                                        }
                                        sent.push(bid);
                                        let now = tokio::time::Instant::now();
                                        let start = link_free.max(now);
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
    Raw { cmd, asked, task }
}

/// Victim `v` with 10 honest blocks and a withholder branch of `k` blocks (mined on a
/// scratch node `x`, never given to `v`). Genesis is recent so the nodes are not in IBD.
struct Fx {
    v: Arc<Node>,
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

/// PB4-01 quantification. A silent peer announces a 3-deep branch (valid PoW) and never
/// answers. Measures: (a) how long mining/relay stays paused (PB-02 gate, PB3-06) and
/// (b) how long until the branch is dropped, with the peer never scored or banned.
/// Model: timeout = 20 s + queued x 2 MiB / 1.6 MB/s = 23.9 s for a 3-deep batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finding_silent_withholder_timeline_and_zero_penalty() {
    let f = fx(0x11, 3);
    let (v_addr, _ep) = net::start(f.v.clone()).unwrap();
    let p = raw_peer(&f.v, v_addr, 0x71, Mode::Silent).await;
    p.send(Message::Headers(
        f.w.iter().map(|b| b.header.clone()).collect(),
    ));
    let v = f.v.clone();
    wait_for("headers stored", 10, || in_index(&v, &f.w[2].id())).await;
    assert!(
        f.v.catching_up(),
        "3 bodiless headers ahead pause mining/relay until the first miss"
    );
    let t_gate = wait_for("gate release", 120, || !v.catching_up()).await;
    // The honest chain keeps connecting while the branch is parked.
    let h11 = mine_on(&f.v, 4, f.g + SP * 11 + 7);
    assert_eq!(f.v.tip(), (11, h11.id()));
    let t_drop =
        wait_for("drop", 300, || v.net.lock().unwrap().withheld_dropped >= 1).await + t_gate;
    let (score, bans, peers) = {
        let n = f.v.net.lock().unwrap();
        (
            n.peers.values().map(|p| p.score).max().unwrap_or(0),
            n.bans_issued,
            n.peers.len(),
        )
    };
    eprintln!(
        "silent withholder, 3-deep: mining/relay paused {:.1}s; branch dropped after {:.1}s; \
         score={score} bans={bans} peers={peers} requests_seen={}",
        t_gate.as_secs_f64(),
        t_drop.as_secs_f64(),
        p.asked.load(Ordering::SeqCst)
    );
    assert!(
        (20.0..=30.0).contains(&t_gate.as_secs_f64()),
        "first-miss pause should be about 20 s + 3 x 1.31 s: {t_gate:?}"
    );
    assert!(t_drop.as_secs_f64() < 150.0, "{t_drop:?}");
    // PB4-01: the third zero-delivery stall round also disconnects the silent peer (no ban).
    assert_eq!((score, bans), (0, 0), "never scored, never banned");
    assert!(peers <= 1, "peers={peers}");
    assert!(!in_index(&f.v, &f.w[0].id()));
    p.task.abort();
}

/// PB3-01 guard, beyond the timeout: an honest peer that delivers 35 s after the first request
/// (past the 21.3 s timeout for a single queued block) is not scored or banned and its late
/// body is accepted (solicited, no `Unrequested`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pb3_01_delivery_past_the_timeout_is_accepted_and_unscored() {
    let f = fx(0x15, 1);
    let blk = f.w[0].clone();
    let (v_addr, _ep) = net::start(f.v.clone()).unwrap();
    // size/rate = 35 s for the one block.
    let p = raw_peer(
        &f.v,
        v_addr,
        0x72,
        Mode::Paced {
            blocks: vec![blk.clone()],
            rate: 1.0,
            size: 35.0,
            resend: false,
        },
    )
    .await;
    p.send(Message::Headers(vec![blk.header.clone()]));
    let v = f.v.clone();
    let t = wait_for("late body connected", 90, || v.tip().1 == blk.id()).await;
    let (bans, score, peers) = {
        let n = f.v.net.lock().unwrap();
        (
            n.bans_issued,
            n.peers.values().map(|p| p.score).max().unwrap_or(0),
            n.peers.len(),
        )
    };
    eprintln!(
        "delivery at {:.1}s (timeout 21.3 s): connected, score={score} bans={bans} requests={}",
        t.as_secs_f64(),
        p.asked.load(Ordering::SeqCst)
    );
    assert!(t.as_secs_f64() >= 34.0);
    assert_eq!((bans, score, peers), (0, 0, 1));
    p.task.abort();
}

/// Item 2: 16 x 2 MiB bodies over a modelled bandwidth-limited link (each body occupies the
/// link for 2 MiB / rate; real tiny blocks are used, the byte time is modelled, see
/// review). At the 1.6 MB/s the timeout assumes, nothing stalls; at half that, the tail of
/// the batch stalls and is re-requested, but nobody is scored and every block connects.
async fn shaped(rate: f64, seed: u8) -> (usize, u32, u32, u64) {
    let f = fx(seed, 16);
    let (v_addr, _ep) = net::start(f.v.clone()).unwrap();
    let p = raw_peer(
        &f.v,
        v_addr,
        seed.wrapping_add(0x40),
        Mode::Paced {
            blocks: f.w.clone(),
            rate,
            size: BLOCK,
            resend: false,
        },
    )
    .await;
    p.send(Message::Headers(
        f.w.iter().map(|b| b.header.clone()).collect(),
    ));
    let v = f.v.clone();
    let last = f.w[15].id();
    let mut max_miss_headers = 0usize;
    let t0 = Instant::now();
    while v.tip().1 != last {
        assert!(t0.elapsed() < Duration::from_secs(150), "sync stuck");
        max_miss_headers = max_miss_headers.max(v.net.lock().unwrap().body_misses.len());
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let took = t0.elapsed();
    let (bans, dropped) = {
        let n = f.v.net.lock().unwrap();
        (n.bans_issued, n.withheld_dropped)
    };
    let score = max_score(&f.v);
    eprintln!(
        "16 x 2 MiB at {:.2} MB/s: all connected in {:.1}s, headers with a stall={max_miss_headers} \
         requests={} score={score} bans={bans} dropped={dropped}",
        rate / 1e6,
        took.as_secs_f64(),
        p.asked.load(Ordering::SeqCst)
    );
    p.task.abort();
    (max_miss_headers, score, bans as u32, dropped)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pb3_01_shaped_16x2mib_at_the_assumed_rate_never_stalls() {
    let (stalled, score, bans, dropped) = shaped(1_600_000.0, 0x21).await;
    assert_eq!((score, bans, dropped), (0, 0, 0));
    assert_eq!(stalled, 0, "timeout covers the assumed rate");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pb3_01_shaped_16x2mib_at_half_the_assumed_rate_stalls_but_is_not_punished() {
    let (stalled, score, bans, dropped) = shaped(800_000.0, 0x25).await;
    assert_eq!((score, bans, dropped), (0, 0, 0), "slow is not a crime");
    assert!(
        stalled >= 1,
        "the 16th body (41.9 s) outlasts its 40.96 s deadline"
    );
}

/// An honest block and its delay when `s` silent Sybils connect before the honest relay.
/// Sybil 0 announces the block's header first (as any well-connected relay can), then
/// never serves the body. Returns the seconds until the victim's tip is the block.
async fn sybil_delay(s: usize, seed: u8) -> f64 {
    let g = unix_now() - SP * 14;
    let v = Node::new(cfg(seed, g, None)).unwrap();
    let a = Node::new(cfg(seed.wrapping_add(1), g, None)).unwrap();
    let m = Node::new(cfg(seed.wrapping_add(2), g, None)).unwrap();
    for h in 1..=10u64 {
        let b = mine_on(&v, 3, g + SP * h);
        feed_block(&a, &b);
        feed_block(&m, &b);
    }
    let b11 = mine_on(&m, 5, g + SP * 11);
    let (v_addr, ev) = net::start(v.clone()).unwrap();
    let (a_addr, _ea) = net::start(a.clone()).unwrap();
    assert!(net::dial(v.clone(), &ev, a_addr).await);
    let mut sy = Vec::new();
    for i in 0..s {
        sy.push(raw_peer(&v, v_addr, 0x80 + i as u8, Mode::Silent).await);
        // Real Sybils are not clock-aligned: spread their 500 ms tick phases.
        tokio::time::sleep(Duration::from_millis(137)).await;
    }
    if let Some(first) = sy.first() {
        first.send(Message::Headers(vec![b11.header.clone()]));
        let v2 = v.clone();
        let id = b11.id();
        wait_for("sybil header", 10, || in_index(&v2, &id)).await;
        let a0 = first.asked.clone();
        wait_for("first request goes to the sybil", 10, || {
            a0.load(Ordering::SeqCst) >= 1
        })
        .await;
    }
    let t0 = Instant::now();
    feed_header(&a, &b11.header);
    a.process_block(b11.clone()).unwrap(); // honest peer connects it and relays the header
    let v3 = v.clone();
    wait_for("honest block", 400, || v3.tip().1 == b11.id()).await;
    let d = t0.elapsed().as_secs_f64();
    let bans = v.net.lock().unwrap().bans_issued;
    let sc = max_score(&v);
    eprintln!(
        "{s} silent Sybils: honest block delayed {d:.1}s (block time 30 s) bans={bans} score={sc}"
    );
    assert_eq!((bans, sc), (0, 0), "Sybils are never scored either");
    for r in &sy {
        r.task.abort();
    }
    d
}

/// PB4-01: with no Sybil the honest block connects at once. Each silent Sybil that gets
/// to ask first costs one full stall (>= 21.3 s) and nothing ever scores it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finding_silent_sybils_delay_every_honest_block_control() {
    let d = sybil_delay(0, 0x31).await;
    assert!(d < 8.0, "control: {d}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pb4_01_silent_sybils_are_hedged_around() {
    let s: usize = std::env::var("BBC_SYBILS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5);
    let d = sybil_delay(s, 0x35).await;
    // PB4-01 mitigation: hedged requests (3 s windows, 2 new peers each) instead of one full
    // 21 s stall per Sybil. Was 106.7 s (5 Sybils) and 149.4 s (7) before.
    assert!(d < 20.0, "hedging bounds the Sybil lag: {d}");
}

/// PB4-02: header kept alive by connection churn. Honest A is connected throughout (it does
/// not have the header: explicit NotFound, not the announcer, so not scored). Silent
/// Sybils join every 15 s, each before the previous one's stall ends, so at every miss
/// some connected peer has not missed yet and the header is never dropped. Without churn
/// it would be gone at about 64 s. After the churn stops, it is dropped once every
/// remaining Sybil has stalled in turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pb4_02_connection_churn_cannot_park_a_withheld_header() {
    let g = unix_now() - SP * 15;
    let v = Node::new(cfg(0x41, g, None)).unwrap();
    let a = Node::new(cfg(0x42, g, None)).unwrap();
    let x = Node::new(cfg(0x43, g, None)).unwrap();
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
    let mut sy = vec![raw_peer(&v, v_addr, 0x90, Mode::Silent).await];
    sy[0].send(Message::Headers(vec![w.header.clone()]));
    let wid = w.id();
    let mut at_100 = None;
    let mut next = 15u64;
    let mut n = 1u8;
    while sy.len() < 7 || t0.elapsed() < Duration::from_secs(100) {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let el = t0.elapsed().as_secs();
        if el >= next && sy.len() < 7 {
            sy.push(raw_peer(&v, v_addr, 0x90 + n, Mode::Silent).await);
            n += 1;
            next += 15;
        }
        if el >= 100 && at_100.is_none() {
            let dropped = v.net.lock().unwrap().withheld_dropped;
            let alive = in_index(&v, &wid);
            at_100 = Some((dropped, alive, misses(&v, &wid)));
        }
    }
    let (dropped, alive, m) = at_100.unwrap();
    let npeers = v.net.lock().unwrap().peers.len();
    eprintln!(
        "t=100s with churn: dropped={dropped} header_alive={alive} misses={m} peers={npeers} (no churn: dropped at ~64 s)"
    );
    // PB4-02 (fixed): hedged peers count as having had their chance, and a stalling peer
    // is disconnected with its announcements, so churn no longer parks the header.
    assert!(
        dropped >= 1 && !alive,
        "dropped={dropped} alive={alive} misses={m}"
    );
    // The honest chain is unaffected throughout.
    let h11 = mine_on(&v, 4, g + SP * 11 + 7);
    assert_eq!(v.tip(), (11, h11.id()));
    let t_end = wait_for("drop after churn stops", 220, || {
        v.net.lock().unwrap().withheld_dropped >= 1
    })
    .await;
    let bans = v.net.lock().unwrap().bans_issued;
    eprintln!(
        "churn stopped; dropped {:.0}s after t=100s; bans={bans} max_score={}",
        t_end.as_secs_f64(),
        max_score(&v)
    );
    let a_score = v
        .net
        .lock()
        .unwrap()
        .peers
        .values()
        .filter(|p| !p.inbound)
        .map(|p| p.score)
        .max();
    assert_eq!(
        a_score,
        Some(0),
        "honest peer's NotFound as a non-announcer is not blamed"
    );
    assert_eq!(v.net.lock().unwrap().bans_issued, 0);
    for r in &sy {
        r.task.abort();
    }
}

/// An announcer whose own NotFound is the evidence: 5 headers => 5 x 20 = BAN_THRESHOLD.
/// Intended (a peer that announces 5 headers and refuses them all), but it is the only way
/// the announcer can still be banned after PB3-01; the next test shows an honest node's
/// reorged-away blocks are still served, so an honest peer does not hit it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pb4_explicit_notfound_for_five_announced_headers_bans_the_announcer() {
    let f = fx(0x51, 5);
    let (v_addr, _ep) = net::start(f.v.clone()).unwrap();
    let p = raw_peer(&f.v, v_addr, 0x75, Mode::NotFound).await;
    p.send(Message::Headers(
        f.w.iter().map(|b| b.header.clone()).collect(),
    ));
    let v = f.v.clone();
    let t = wait_for("ban", 60, || v.net.lock().unwrap().bans_issued >= 1).await;
    eprintln!(
        "announcer of 5 refused headers banned after {:.1}s",
        t.as_secs_f64()
    );
    p.task.abort();
}

/// Honest-NotFound check: a node that announced blocks and then reorged away from them still
/// serves their bodies (side bodies are kept; only `drop_unavailable` or the 4096-entry
/// side-body cap removes them), so an honest announcer does not answer NotFound for what it
/// announced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pb4_reorged_away_block_is_still_served_by_an_honest_node() {
    let g = unix_now() - SP * 20;
    let a = Node::new(cfg(0x61, g, None)).unwrap();
    let z = Node::new(cfg(0x62, g, None)).unwrap();
    for h in 1..=10u64 {
        let b = mine_on(&a, 3, g + SP * h);
        feed_block(&z, &b);
    }
    let xs: Vec<Block> = (0..3)
        .map(|j| mine_on(&a, 4, g + SP * (11 + j) + 2))
        .collect();
    let ys: Vec<Block> = (0..4)
        .map(|j| mine_on(&z, 5, g + SP * (11 + j) + 3))
        .collect();
    for b in &ys {
        feed_block(&a, b);
    }
    assert_eq!(a.tip(), (14, ys[3].id()), "A reorged away from X");
    let (a_addr, _ea) = net::start(a.clone()).unwrap();
    let id = NodeIdentity::from_seed(&[0x7A; 32]);
    let mut hello = a.hello();
    hello.nonce ^= 0xFFFF;
    let ep = endpoint("127.0.0.1:0".parse().unwrap(), Duration::from_secs(30)).unwrap();
    let conn = ep.connect(a_addr, SERVER_NAME).unwrap().await.unwrap();
    let est = handshake(&conn, Role::Dialer, &id, &hello, Duration::from_secs(10))
        .await
        .unwrap();
    let (mut tx, mut rx) = (est.send, est.recv);
    assert!(
        tx.send(&Message::GetBlocks(xs.iter().map(Block::id).collect()))
            .await
    );
    let mut got = 0;
    let end = Instant::now() + Duration::from_secs(10);
    while got < 3 && Instant::now() < end {
        match tokio::time::timeout(Duration::from_secs(5), rx.recv()).await {
            Ok(Ok(Message::Block(_))) => got += 1,
            Ok(Ok(Message::NotFound { .. })) => panic!("honest node answered NotFound"),
            Ok(Ok(_)) => {}
            _ => break,
        }
    }
    assert_eq!(got, 3, "all three reorged-away bodies served");
}

async fn headers_reply(
    tx: &mut bbc_p2p::transport::FramedSend,
    rx: &mut bbc_p2p::transport::FramedRecv,
    locator: Vec<Hash32>,
) -> usize {
    assert!(tx.send(&Message::GetHeaders { locator, max: 100 }).await);
    loop {
        match tokio::time::timeout(Duration::from_secs(5), rx.recv()).await {
            Ok(Ok(Message::Headers(h))) => return h.len(),
            Ok(Ok(_)) => {}
            _ => panic!("no Headers reply"),
        }
    }
}

/// PB4-03 (INFO): GetHeaders replies follow our best *header* chain and stop at the first
/// header without a body. While a withheld branch out-works the honest chain, a peer
/// syncing from us gets nothing beyond the fork (the honest headers are not served either);
/// once the honest chain out-works it, service resumes. PB3-02 keeps such a header alive
/// longer than before, but it can only be best while it has more work than the honest chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finding_getheaders_stalls_while_a_withheld_branch_is_best() {
    let f = fx(0x71, 3);
    for b in &f.w {
        feed_header(&f.v, &b.header);
    }
    mine_on(&f.v, 4, f.g + SP * 11 + 7);
    mine_on(&f.v, 4, f.g + SP * 12 + 7);
    let (v_addr, _ep) = net::start(f.v.clone()).unwrap();
    let id = NodeIdentity::from_seed(&[0x7B; 32]);
    let mut hello = f.v.hello();
    hello.nonce ^= 0xFFFF;
    let ep = endpoint("127.0.0.1:0".parse().unwrap(), Duration::from_secs(30)).unwrap();
    let conn = ep.connect(v_addr, SERVER_NAME).unwrap().await.unwrap();
    let est = handshake(&conn, Role::Dialer, &id, &hello, Duration::from_secs(10))
        .await
        .unwrap();
    let (mut tx, mut rx) = (est.send, est.recv);
    // A peer that has only the 10 shared blocks asks for what comes next.
    let peer_loc: Vec<Hash32> = {
        let c = f.v.chain.lock().unwrap();
        (0..=10u64).rev().map(|h| c.active_at(h).unwrap()).collect()
    };
    let n1 = headers_reply(&mut tx, &mut rx, peer_loc.clone()).await;
    eprintln!("withheld branch best (13 vs 12): GetHeaders from the fork returns {n1} headers");
    assert_eq!(
        n1, 0,
        "honest headers 11-12 are not served while W is the best header chain"
    );
    // Honest chain out-works the branch: service resumes.
    mine_on(&f.v, 4, f.g + SP * 13 + 7);
    mine_on(&f.v, 4, f.g + SP * 14 + 7);
    let n2 = headers_reply(&mut tx, &mut rx, peer_loc).await;
    eprintln!("honest chain 14 vs 13: GetHeaders from the fork returns {n2} headers");
    assert_eq!(n2, 4);
}

fn marker_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bbc-r4-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn rewrite(dir: &Path, f: impl Fn(&str) -> String) {
    let p = dir.join("CHAIN");
    let s = std::fs::read_to_string(&p).unwrap();
    std::fs::write(&p, f(&s)).unwrap();
}

/// PB3-04: a damaged marker of this chain says "unrecognised"; a marker of another genesis
/// still says "another chain" (the regenesis advice); the dir is never modified.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pb3_04_marker_messages_are_distinguished_and_the_dir_is_untouched() {
    let dir = marker_dir("marker");
    let g = unix_now() - SP * 210;
    let a = Node::new(cfg(0x81, g, Some(dir.clone()))).unwrap();
    mine_on(&a, 3, g + SP);
    a.shutdown();
    drop(a);
    let orig = std::fs::read_to_string(dir.join("CHAIN")).unwrap();
    let genesis_line = orig
        .lines()
        .find(|l| l.starts_with("genesis="))
        .unwrap()
        .to_string();
    type Edit = Box<dyn Fn(&str) -> String>;
    let cases: Vec<(&str, Edit, &str)> = vec![
        (
            "crlf",
            Box::new(|s| s.replace('\n', "\r\n")),
            "unrecognised CHAIN marker",
        ),
        (
            "rules=02",
            Box::new(|s| s.replace("rules=2", "rules=02")),
            "unrecognised CHAIN marker",
        ),
        (
            "rules=",
            Box::new(|s| s.replace("rules=2", "rules=")),
            "unrecognised CHAIN marker",
        ),
        (
            "rules=+2",
            Box::new(|s| s.replace("rules=2", "rules=+2")),
            "unrecognised CHAIN marker",
        ),
        (
            "trailing",
            Box::new(|s| format!("{s}extra=1\n")),
            "unrecognised CHAIN marker",
        ),
        (
            "overflow",
            Box::new(|s| s.replace("rules=2", "rules=99999999999")),
            "unrecognised CHAIN marker",
        ),
        (
            "other genesis",
            Box::new(move |s| s.replace(&genesis_line, &format!("genesis={}", "ab".repeat(32)))),
            "belongs to another chain",
        ),
    ];
    for (name, edit, want) in cases {
        std::fs::write(dir.join("CHAIN"), &orig).unwrap();
        rewrite(&dir, edit);
        let before = std::fs::read(dir.join("CHAIN")).unwrap();
        let e = Node::new(cfg(0x81, g, Some(dir.clone())))
            .err()
            .unwrap_or_else(|| panic!("{name}: accepted"))
            .to_string();
        assert!(e.contains(want), "{name}: {e}");
        assert_eq!(
            std::fs::read(dir.join("CHAIN")).unwrap(),
            before,
            "{name}: modified"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// PB4-03 (fixed): a slow link plus our own re-requests. At 0.4 MB/s, 16 x 2 MiB bodies
/// stall (the timeout shrinks as batch-mates complete), the stalled bodies are re-requested
/// from the same peer, and a real node serves every request again: the second copy of a
/// body that already arrived is `Unrequested` (10 points). The honest slow peer is scored
/// for traffic we asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pb4_03_slow_link_rerequest_duplicates_are_not_scored() {
    let f = fx(0x5B, 16);
    let (v_addr, _ep) = net::start(f.v.clone()).unwrap();
    let rate: f64 = std::env::var("BBC_RATE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(400_000.0);
    let p = raw_peer(
        &f.v,
        v_addr,
        0x9B,
        Mode::Paced {
            blocks: f.w.clone(),
            rate,
            size: BLOCK,
            resend: true,
        },
    )
    .await;
    p.send(Message::Headers(
        f.w.iter().map(|b| b.header.clone()).collect(),
    ));
    let v = f.v.clone();
    let last = f.w[15].id();
    let t0 = Instant::now();
    let mut peak = 0;
    while v.tip().1 != last && t0.elapsed() < Duration::from_secs(200) {
        peak = peak.max(max_score(&v));
        if v.net.lock().unwrap().bans_issued >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    // The duplicate copies drain behind the originals: keep watching.
    let end = Instant::now() + Duration::from_secs(45);
    while Instant::now() < end {
        peak = peak.max(max_score(&v));
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let bans = v.net.lock().unwrap().bans_issued;
    eprintln!(
        "slow link {:.2} MB/s, honest server resends every request: tip={} requests={} peak_score={peak} bans={bans} after {:.0}s",
        rate / 1e6,
        v.tip().0,
        p.asked.load(Ordering::SeqCst),
        t0.elapsed().as_secs_f64()
    );
    p.task.abort();
    assert_eq!(
        (peak, bans),
        (0, 0),
        "PB4-03: duplicate copies of requested bodies are credited, not scored (peak {peak})"
    );
    assert_eq!(v.tip().1, last, "sync completed");
}

/// PB4-01: a peer whose body requests keep expiring with nothing delivered is disconnected
/// (never banned) after `STALL_DISCONNECT` such stalls, and cools down.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pb4_01_repeated_silent_stalls_disconnect_without_ban() {
    let f = fx(0x6B, 3);
    let (v_addr, _ep) = net::start(f.v.clone()).unwrap();
    let p = raw_peer(&f.v, v_addr, 0xA1, Mode::Silent).await;
    let t0 = Instant::now();
    // One new header per stall round, so each request batch is separate.
    let mut next = 0usize;
    let mut next_at = 0u64;
    loop {
        let el = t0.elapsed().as_secs();
        if el >= next_at && next < 3 {
            p.send(Message::Headers(vec![f.w[next].header.clone()]));
            next += 1;
            next_at = el + 23;
        }
        {
            let n = f.v.net.lock().unwrap();
            if n.stall_disconnects >= 1 {
                break;
            }
        }
        assert!(
            t0.elapsed() < Duration::from_secs(150),
            "never disconnected"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let n = f.v.net.lock().unwrap();
    assert_eq!(n.bans_issued, 0, "stall disconnect is not a ban");
    drop(n);
    eprintln!(
        "silent peer disconnected after {:.0}s",
        t0.elapsed().as_secs_f64()
    );
    p.task.abort();
}
