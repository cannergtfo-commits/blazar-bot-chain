//! PB2-01: a peer that sends valid-PoW headers and never serves their bodies must not halt
//! the chain. `activate()` falls back to the most-work chain whose bodies are all present;
//! a header nobody serves is dropped after `BODY_MISS_DROP` missed requests (announcer
//! scored); the header log never brings a bodiless header back after a restart.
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
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const SP: u64 = 30;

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

fn genesis_time() -> u64 {
    unix_now() - SP * 300
}

fn solve(n: &Node, h: &mut BlockHeader) {
    let pow = n.verifier.pow().clone();
    let (nonce, o) = bbc_pow::search(pow.as_ref(), h, 0, 1 << 24)
        .unwrap()
        .unwrap();
    h.nonce = nonce;
    h.mix_hash = o.mix_hash;
}

/// Mine one full block on `n`'s active tip at `ts` and connect it there.
fn mine_on(n: &Node, payout: u8, ts: u64) -> Block {
    let mut b = {
        let mut c = n.chain.lock().unwrap();
        c.template(Address([payout; 32]), ts).unwrap().block
    };
    solve(n, &mut b.header);
    feed_block(n, &b);
    b
}

fn feed_header(n: &Node, h: &BlockHeader) {
    let mut c = n.chain.lock().unwrap();
    let _ = c.insert_verified(h.clone(), h.timestamp, &n.gate).unwrap();
}

fn feed_block(n: &Node, b: &Block) {
    let mut c = n.chain.lock().unwrap();
    let _ = c.insert_verified(b.header.clone(), b.header.timestamp, &n.gate);
    c.accept_block(b.clone()).unwrap();
}

fn header_tip(n: &Node) -> (u64, Hash32) {
    let c = n.chain.lock().unwrap();
    let t = c.index().best_tip().unwrap();
    (t.height, c.index().best())
}

/// Victim `v` and attacker `x` on the same genesis with the same 10 honest blocks; `x`
/// then mines `k` blocks of its own (their bodies are what it withholds from `v`).
struct Fx {
    v: Arc<Node>,
    x: Arc<Node>,
    g: u64,
    withheld: Vec<Block>,
}

fn fx(seed: u8, k: usize, dir: Option<PathBuf>) -> Fx {
    let g = genesis_time();
    let v = Node::new(cfg(seed, g, dir)).unwrap();
    let x = Node::new(cfg(seed.wrapping_add(1), g, None)).unwrap();
    for h in 1..=10u64 {
        let b = mine_on(&v, 3, g + SP * h);
        feed_block(&x, &b);
    }
    assert_eq!((v.tip().0, x.tip().0), (10, 10));
    let withheld = (0..k)
        .map(|i| mine_on(&x, 9, g + SP * (11 + i as u64)))
        .collect();
    Fx { v, x, g, withheld }
}

impl Fx {
    fn give_headers(&self) {
        for b in &self.withheld {
            feed_header(&self.v, &b.header);
        }
    }
    /// An honest block mined by the victim at height `tip + 1`.
    fn honest(&self, payout: u8) -> Block {
        let h = self.v.tip().0 + 1;
        mine_on(&self.v, payout, self.g + SP * h + 7)
    }
}

/// A withheld body at the tip: the honest sibling connects at once, the next one extends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn withheld_body_at_the_tip_does_not_halt() {
    let f = fx(0xB0, 1, None);
    f.give_headers();
    assert_eq!(
        header_tip(&f.v).1,
        f.withheld[0].id(),
        "withheld header is best"
    );
    let h1 = f.honest(4);
    assert_eq!(f.v.tip(), (11, h1.id()), "honest sibling connected");
    let h2 = f.honest(5);
    assert_eq!(f.v.tip(), (12, h2.id()));
    assert_eq!(
        header_tip(&f.v),
        (12, h2.id()),
        "honest chain is the best header again"
    );
    drop(f.x);
}

/// Withheld bodies two deep (more work than one honest block): honest blocks still connect
/// one by one, and the honest chain becomes the best header chain once it out-works it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn withheld_bodies_two_deep_do_not_halt() {
    let f = fx(0xB2, 2, None);
    f.give_headers();
    assert_eq!(header_tip(&f.v), (12, f.withheld[1].id()));
    let h1 = f.honest(4);
    assert_eq!(
        f.v.tip(),
        (11, h1.id()),
        "connected below the withheld best header"
    );
    assert_eq!(header_tip(&f.v).1, f.withheld[1].id());
    let h2 = f.honest(5);
    assert_eq!(
        f.v.tip(),
        (12, h2.id()),
        "equal work to the withheld tip, but available"
    );
    let h3 = f.honest(6);
    assert_eq!(f.v.tip(), (13, h3.id()));
    assert_eq!(header_tip(&f.v), (13, h3.id()));
}

/// The bodies arrive later: with more work than the honest chain the node switches to
/// them (normal reorg); with less work it stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_bodies_switch_only_with_more_work() {
    let f = fx(0xB4, 2, None);
    f.give_headers();
    let h1 = f.honest(4);
    assert_eq!(f.v.tip(), (11, h1.id()));
    for b in &f.withheld {
        feed_block(&f.v, b);
    }
    assert_eq!(
        f.v.tip(),
        (12, f.withheld[1].id()),
        "more work arrived: switched"
    );

    let f = fx(0xB6, 2, None);
    f.give_headers();
    for p in 4..=6 {
        f.honest(p);
    }
    let honest_tip = f.v.tip();
    assert_eq!(honest_tip.0, 13);
    for b in &f.withheld {
        feed_block(&f.v, b);
    }
    assert_eq!(f.v.tip(), honest_tip, "less work arrived: stayed");
}

/// Forgetting a header nobody serves restores the honest best header (and never touches an
/// active or stored block).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unavailable_header_is_dropped_with_its_subtree() {
    let f = fx(0xB8, 2, None);
    f.give_headers();
    let tip = f.v.tip();
    assert!(f.v.drop_unavailable(&tip.1).is_empty(), "active block kept");
    let removed = f.v.drop_unavailable(&f.withheld[0].id());
    assert_eq!(removed.len(), 2);
    assert_eq!(header_tip(&f.v), tip);
    // Announced again later (not marked invalid), it is accepted as a header again.
    feed_header(&f.v, &f.withheld[0].header);
    assert_eq!(header_tip(&f.v).1, f.withheld[0].id());
}

/// A restart whose headers.log holds the bodiless headers does not bring them back: they
/// are ignored near the tip and compacted away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_ignores_bodiless_headers_in_the_header_log() {
    let d = std::env::temp_dir().join(format!("bbc-withheld-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let f = fx(0xBA, 2, Some(d.clone()));
    let g = f.g;
    f.give_headers();
    {
        let c = f.v.chain.lock().unwrap();
        let hs: Vec<_> = f.withheld.iter().map(|b| b.header.clone()).collect();
        c.store().append_headers(&hs).unwrap();
    }
    let ids: Vec<_> = f.withheld.iter().map(Block::id).collect();
    let tip = f.v.tip();
    drop(f);
    let v = Node::new(cfg(0xBA, g, Some(d.clone()))).unwrap();
    assert_eq!(v.recovery().unwrap().0.headers_ignored, 2);
    assert_eq!(v.tip(), tip);
    assert_eq!(
        header_tip(&v),
        tip,
        "withheld headers came back from headers.log"
    );
    assert!(
        ids.iter()
            .all(|i| !v.chain.lock().unwrap().index().contains(i))
    );
    let b = mine_on(&v, 4, g + SP * 11 + 7);
    assert_eq!(v.tip(), (11, b.id()));
    drop(v);
    // Compacted: the next start finds nothing to ignore.
    let v = Node::new(cfg(0xBA, g, Some(d.clone()))).unwrap();
    assert_eq!(v.recovery().unwrap().0.headers_ignored, 0);
    assert_eq!(v.tip().0, 11);
    drop(v);
    std::fs::remove_dir_all(&d).unwrap();
}

/// Over the network: a peer announces a valid header and answers every request for its
/// body with NotFound. The victim keeps mining on the honest chain, drops the header after
/// `BODY_MISS_DROP` misses and scores the peer once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn networked_withholding_peer_is_dropped_and_scored() {
    let f = fx(0xBC, 1, None);
    let (v_addr, _ep) = net::start(f.v.clone()).unwrap();
    let attacker = NodeIdentity::from_seed(&[0x7C; 32]);
    let mut hello = f.v.hello();
    hello.nonce ^= 0xFFFF;
    let ep = endpoint("127.0.0.1:0".parse().unwrap(), Duration::from_secs(10)).unwrap();
    let conn = ep.connect(v_addr, SERVER_NAME).unwrap().await.unwrap();
    let est = handshake(
        &conn,
        Role::Dialer,
        &attacker,
        &hello,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    let (mut tx, mut rx) = (est.send, est.recv);
    let w = f.withheld[0].header.clone();
    assert!(tx.send(&Message::Headers(vec![w.clone()])).await);
    let server = tokio::spawn(async move {
        let mut asked = 0u32;
        while let Ok(m) = rx.recv().await {
            match m {
                Message::GetBlocks(ids) => {
                    asked += 1;
                    if !tx
                        .send(&Message::NotFound {
                            kind: InvKind::Block,
                            ids,
                        })
                        .await
                    {
                        break;
                    }
                }
                Message::Ping(x) => {
                    let _ = tx.send(&Message::Pong(x)).await;
                }
                _ => {}
            }
        }
        asked
    });
    let v = f.v.clone();
    let end = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let dropped = v.net.lock().unwrap().withheld_dropped;
        if dropped >= 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < end,
            "withheld header never dropped"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!v.chain.lock().unwrap().index().contains(&w.id()));
    let score = v
        .net
        .lock()
        .unwrap()
        .peers
        .values()
        .map(|p| p.score)
        .max()
        .unwrap_or(0);
    // PB3-01: scored once per header for its explicit refusal, not once per request.
    assert_eq!(score, 20, "announcer scored once for the withheld header");
    // The honest chain moves on.
    let b = mine_on(&v, 4, f.g + SP * 11 + 7);
    assert_eq!(v.tip(), (11, b.id()));
    server.abort();
}

/// Connect a raw peer to `v`; returns its send/recv halves (the endpoint is kept alive by
/// the returned tuple).
async fn raw_peer(
    v: &Arc<Node>,
    v_addr: std::net::SocketAddr,
    seed: u8,
) -> (
    bbc_p2p::transport::FramedSend,
    bbc_p2p::transport::FramedRecv,
    quinn::Endpoint,
) {
    let id = NodeIdentity::from_seed(&[seed; 32]);
    let mut hello = v.hello();
    hello.nonce ^= 0xFFFF ^ u64::from(seed);
    let ep = endpoint("127.0.0.1:0".parse().unwrap(), Duration::from_secs(60)).unwrap();
    let conn = ep.connect(v_addr, SERVER_NAME).unwrap().await.unwrap();
    let est = handshake(&conn, Role::Dialer, &id, &hello, Duration::from_secs(10))
        .await
        .unwrap();
    (est.send, est.recv, ep)
}

fn max_score(v: &Node) -> u32 {
    let n = v.net.lock().unwrap();
    n.peers.values().map(|p| p.score).max().unwrap_or(0)
}

/// PB3-01: a peer that announces a header and stays silent (no reply, no NotFound) has its
/// request reassigned after the stall timeout, but is never scored by a plain timeout. The
/// chain keeps going on the honest branch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_announcer_is_reassigned_not_scored() {
    let f = fx(0xC0, 1, None);
    let (v_addr, _ep) = net::start(f.v.clone()).unwrap();
    let (mut tx, mut rx, _e) = raw_peer(&f.v, v_addr, 0x71).await;
    assert!(
        tx.send(&Message::Headers(vec![f.withheld[0].header.clone()]))
            .await
    );
    let server = tokio::spawn(async move {
        let mut asked = 0u32;
        while let Ok(m) = rx.recv().await {
            match m {
                Message::GetBlocks(_) => asked += 1, // silence
                Message::Ping(x) => {
                    let _ = tx.send(&Message::Pong(x)).await;
                }
                _ => {}
            }
        }
        asked
    });
    // Past one stall timeout (20 s + the queueing allowance), so the request was reissued.
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(max_score(&f.v), 0, "a plain timeout must not score");
    let h = f.honest(4);
    assert_eq!(f.v.tip(), (11, h.id()), "honest chain not halted");
    server.abort();
}

/// PB3-02: a peer that wins the race for a body request and then stalls does not get the
/// header dropped while another peer can serve it: the stalled peer is skipped on the
/// re-request, the other peer delivers, and the header connects.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn staller_cannot_drop_a_header_another_peer_serves() {
    let f = fx(0xC4, 1, None);
    let blk = f.withheld[0].clone();
    let (v_addr, _ep) = net::start(f.v.clone()).unwrap();
    // S: announces the header first, then stays silent.
    let (mut stx, mut srx, _e1) = raw_peer(&f.v, v_addr, 0x72).await;
    assert!(stx.send(&Message::Headers(vec![blk.header.clone()])).await);
    let s_task = tokio::spawn(async move {
        while let Ok(m) = srx.recv().await {
            if let Message::Ping(x) = m {
                let _ = stx.send(&Message::Pong(x)).await;
            }
        }
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    // H: connects later and serves the body when asked.
    let (mut htx, mut hrx, _e2) = raw_peer(&f.v, v_addr, 0x73).await;
    let b2 = blk.clone();
    let h_task = tokio::spawn(async move {
        while let Ok(m) = hrx.recv().await {
            match m {
                Message::GetBlocks(ids) if ids.contains(&b2.id()) => {
                    if !htx.send(&Message::Block(Box::new(b2.clone()))).await {
                        break;
                    }
                }
                Message::Ping(x) => {
                    let _ = htx.send(&Message::Pong(x)).await;
                }
                _ => {}
            }
        }
    });
    let end = tokio::time::Instant::now() + Duration::from_secs(60);
    while f.v.tip().1 != blk.id() {
        assert!(
            tokio::time::Instant::now() < end,
            "body from the second peer never connected"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let n = f.v.net.lock().unwrap();
    assert_eq!(n.withheld_dropped, 0, "header must not be dropped");
    drop(n);
    assert_eq!(max_score(&f.v), 0);
    s_task.abort();
    h_task.abort();
}
