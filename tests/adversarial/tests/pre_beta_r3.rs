//! Round-3 recheck of the PB2 fixes at 20510c0 (security/pre-beta-audit-r3).
//!
//! PB2-01 (withheld bodies), from angles the fix's own tests do not cover: a dropped header
//! coming back, partial late bodies (no flapping), several withholders at once and the
//! PB-02 mining gate, and a slow honest announcer's score. PB2-03 (rules marker) replay
//! and refusal edges. Plus the PoW-skip coverage the 20510c0 test change gave up.
//! Tests named `finding_*` assert the current (documented) behaviour of a finding.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use bbc_node::NodeConfig;
use bbc_node::net;
use bbc_node::node::{ChainMark, Node, adoption_replays, unix_now};
use bbc_node::store::{ChainStore, FileStore};
use bbc_p2p::codec::Message;
use bbc_p2p::handshake::{NodeIdentity, Role};
use bbc_p2p::transport::{SERVER_NAME, endpoint, handshake};
use bbc_types::{Address, Block, BlockHeader, Hash32};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const SP: u64 = 30;

fn cfg(seed: u8, g: u64, dir: Option<PathBuf>) -> NodeConfig {
    let mut c = NodeConfig {
        p2p_bind: "127.0.0.1:0".parse().unwrap(),
        rpc: false,
        node_key_seed: Some(hex::encode([seed; 32])), // public test constant
        genesis_timestamp: g,
        data_dir: dir,
        ..NodeConfig::default()
    };
    c.limits.state_snapshot_interval = 16;
    c.limits.state_snapshots_kept = 2;
    c
}

fn test_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bbc-r3-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn solve(n: &Node, h: &mut BlockHeader) {
    let pow = n.verifier.pow().clone();
    let (nonce, o) = bbc_pow::search(pow.as_ref(), h, 0, 1 << 24)
        .unwrap()
        .unwrap();
    h.nonce = nonce;
    h.mix_hash = o.mix_hash;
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

fn in_index(n: &Node, id: &Hash32) -> bool {
    n.chain.lock().unwrap().index().contains(id)
}

/// Victim `v` with 10 honest blocks and attackers, each sharing those 10 blocks and then
/// mining `k[i]` blocks of its own (payout `9 - i`), whose bodies it withholds.
struct Fx {
    v: Arc<Node>,
    g: u64,
    w: Vec<Vec<Block>>,
}

fn fx(seed: u8, ks: &[usize], dir: Option<PathBuf>) -> Fx {
    let g = unix_now() - SP * 300;
    let v = Node::new(cfg(seed, g, dir)).unwrap();
    let xs: Vec<Arc<Node>> = (0..ks.len())
        .map(|i| Node::new(cfg(seed.wrapping_add(1 + i as u8), g, None)).unwrap())
        .collect();
    for h in 1..=10u64 {
        let b = mine_on(&v, 3, g + SP * h);
        for x in &xs {
            feed_block(x, &b);
        }
    }
    let w = xs
        .iter()
        .zip(ks)
        .enumerate()
        .map(|(i, (x, &k))| {
            (0..k)
                .map(|j| mine_on(x, 9 - i as u8, g + SP * (11 + j as u64) + i as u64))
                .collect()
        })
        .collect();
    Fx { v, g, w }
}

impl Fx {
    fn honest(&self, payout: u8) -> Block {
        let h = self.v.tip().0 + 1;
        mine_on(&self.v, payout, self.g + SP * h + 7)
    }
}

/// A header dropped as unavailable (after BODY_MISS_DROP misses) is not blacklisted: when
/// its chain later turns up with bodies and more work, the node reorgs onto it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_dropped_header_can_come_back_and_win() {
    let f = fx(0x31, &[3], None);
    for b in &f.w[0] {
        feed_header(&f.v, &b.header);
    }
    let h11 = f.honest(4);
    assert_eq!(
        f.v.tip(),
        (11, h11.id()),
        "fallback connects the honest block"
    );
    let gone = f.v.drop_unavailable(&f.w[0][0].id());
    assert_eq!(gone.len(), 3, "the whole withheld subtree goes: {gone:?}");
    assert!(!in_index(&f.v, &f.w[0][2].id()));
    assert_eq!(
        header_tip(&f.v),
        (11, h11.id()),
        "honest is the best header again"
    );
    // The withholder (or anyone) serves the chain later: headers + bodies.
    for b in &f.w[0] {
        feed_block(&f.v, b);
    }
    assert_eq!(
        f.v.tip(),
        (13, f.w[0][2].id()),
        "heavier chain adopted after re-learning"
    );
}

/// Bodies trickling in one by one: the node moves only when the bodied branch has strictly
/// more work (ties keep the current tip), so a withholder cannot make it flap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_partial_late_bodies_do_not_flap() {
    let f = fx(0x35, &[3], None);
    for b in &f.w[0] {
        feed_header(&f.v, &b.header);
    }
    let _h11 = f.honest(4);
    let h12 = f.honest(4);
    assert_eq!(f.v.tip(), (12, h12.id()));
    feed_block(&f.v, &f.w[0][0]);
    assert_eq!(f.v.tip(), (12, h12.id()), "W11 alone has less work");
    feed_block(&f.v, &f.w[0][1]);
    assert_eq!(f.v.tip(), (12, h12.id()), "W12 ties: first seen stays");
    feed_block(&f.v, &f.w[0][2]);
    assert_eq!(f.v.tip(), (13, f.w[0][2].id()), "W13 out-works: reorg");
    // Honest blocks extend the new tip; no way back to h12 without more work.
    let n14 = f.honest(4);
    assert_eq!(f.v.tip(), (14, n14.id()));
    assert_eq!(header_tip(&f.v), (14, n14.id()));
}

/// Two withholders at once (2 and 4 headers deep): every honest block still connects, and
/// the honest chain becomes the best header chain once it out-works the deeper one.
/// PB-02 gate: with the deeper withheld branch more than CATCH_UP_SLACK ahead,
/// `catching_up()` is true (mining paused) until one body miss is recorded for that branch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_multiple_withholders_do_not_halt() {
    let f = fx(0x39, &[2, 4], None);
    for w in &f.w {
        for b in w {
            feed_header(&f.v, &b.header);
        }
    }
    assert_eq!(header_tip(&f.v), (14, f.w[1][3].id()));
    assert!(
        f.v.catching_up(),
        "4 bodiless headers ahead: treated as catching up until a miss"
    );
    f.v.net
        .lock()
        .unwrap()
        .body_misses
        .insert(f.w[1][0].id(), 1);
    assert!(
        !f.v.catching_up(),
        "one miss on the best branch releases the gate"
    );
    for h in 11..=15u64 {
        let b = f.honest(4);
        assert_eq!(f.v.tip(), (h, b.id()), "honest block {h} connects");
    }
    assert_eq!(
        header_tip(&f.v).0,
        15,
        "honest chain is the best header chain"
    );
    assert!(!f.v.catching_up());
}

/// PB3-01 (fixed): an honest announcer that serves the body just later than BLOCK_STALL
/// (20 s; e.g. a 2 MiB block queued on a slow link) is not scored: the stall timeout scales
/// with the bytes queued to the peer, and a timeout never scores anyway.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pb3_01_slow_honest_announcer_is_not_scored() {
    let f = fx(0x3D, &[1], None);
    let blk = f.w[0][0].clone();
    let (v_addr, _ep) = net::start(f.v.clone()).unwrap();
    let id = NodeIdentity::from_seed(&[0x7D; 32]);
    let mut hello = f.v.hello();
    hello.nonce ^= 0xFFFF;
    let ep = endpoint("127.0.0.1:0".parse().unwrap(), Duration::from_secs(60)).unwrap();
    let conn = ep.connect(v_addr, SERVER_NAME).unwrap().await.unwrap();
    let est = handshake(&conn, Role::Dialer, &id, &hello, Duration::from_secs(10))
        .await
        .unwrap();
    let (mut tx, mut rx) = (est.send, est.recv);
    assert!(tx.send(&Message::Headers(vec![blk.header.clone()])).await);
    let b2 = blk.clone();
    let server = tokio::spawn(async move {
        let mut asked = 0u32;
        let mut first: Option<tokio::time::Instant> = None;
        while let Ok(m) = rx.recv().await {
            match m {
                Message::GetBlocks(ids) if ids.contains(&b2.id()) => {
                    asked += 1;
                    let t0 = *first.get_or_insert_with(tokio::time::Instant::now);
                    // Serve the body 21 s after the first request: honest, only slow.
                    tokio::time::sleep_until(t0 + Duration::from_secs(21)).await;
                    if !tx.send(&Message::Block(Box::new(b2.clone()))).await {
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
    let end = tokio::time::Instant::now() + Duration::from_secs(45);
    while f.v.tip().1 != blk.id() {
        assert!(
            tokio::time::Instant::now() < end,
            "late body never connected"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let (score, peers) = {
        let n = f.v.net.lock().unwrap();
        (
            n.peers.values().map(|p| p.score).max().unwrap_or(0),
            n.peers.len(),
        )
    };
    eprintln!("slow honest announcer: block connected, score={score} peers={peers}");
    assert_eq!(
        f.v.tip(),
        (11, blk.id()),
        "the honest block was delivered and used"
    );
    assert_eq!(score, 0, "late but delivered body must not be scored");
    server.abort();
}

fn rewrite_marker(dir: &Path, f: impl Fn(&str) -> String) {
    let p = dir.join("CHAIN");
    let s = std::fs::read_to_string(&p).unwrap();
    std::fs::write(&p, f(&s)).unwrap();
}

/// PB2-03: a regtest dir written under rules 1 (unversioned marker) is adopted only by
/// replaying every block from genesis (no snapshot used) and is then re-marked rules=2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_pb2_03_testnet_replay_really_revalidates() {
    let dir = test_dir("replay");
    let g = unix_now() - SP * 210;
    let a = Node::new(cfg(0x41, g, Some(dir.clone()))).unwrap();
    for h in 1..=40u64 {
        mine_on(&a, 3, g + SP * h);
    }
    let tip = a.tip();
    a.shutdown();
    drop(a);
    assert!(!FileStore::open(&dir).unwrap().snapshots().is_empty());
    let cur = std::fs::read_to_string(dir.join("CHAIN")).unwrap();
    assert!(cur.ends_with("rules=2\n"), "{cur:?}");
    rewrite_marker(&dir, |s| s.replace("rules=2\n", ""));

    // Old-rules marker: the restart must not use a snapshot.
    let b = Node::new(cfg(0x41, g, Some(dir.clone()))).unwrap();
    {
        let rep = &b.recovery().unwrap().0;
        assert_eq!(
            rep.snapshot, None,
            "old-rules dir: snapshots not trusted: {rep:?}"
        );
        assert_eq!(rep.replayed, 40, "every block re-executed: {rep:?}");
        assert_eq!(b.tip(), tip);
    }
    b.shutdown();
    drop(b);
    let cur = std::fs::read_to_string(dir.join("CHAIN")).unwrap();
    assert!(cur.ends_with("rules=2\n"), "re-marked: {cur:?}");
    let c = Node::new(cfg(0x41, g, Some(dir.clone()))).unwrap();
    {
        let rep = &c.recovery().unwrap().0;
        assert!(
            rep.snapshot.is_some(),
            "current marker: snapshot used: {rep:?}"
        );
    }
    c.shutdown();
    drop(c);

    // A newer-rules marker is refused with a clear message, dir untouched.
    rewrite_marker(&dir, |s| s.replace("rules=2\n", "rules=3\n"));
    let before = std::fs::read(dir.join("CHAIN")).unwrap();
    let e = Node::new(cfg(0x41, g, Some(dir.clone())))
        .err()
        .unwrap()
        .to_string();
    assert!(e.contains("newer release") && e.contains("rules 3"), "{e}");
    assert_eq!(std::fs::read(dir.join("CHAIN")).unwrap(), before);
    let _ = std::fs::remove_dir_all(&dir);
}

/// PB2-03 mainnet policy: an older-rules or unmarked dir with blocks is refused (never
/// silently adopted); the operator message is built from this reason.
#[test]
fn r3_pb2_03_mainnet_refuses_older_rules_with_reason() {
    let e = adoption_replays("mainnet", ChainMark::OlderRules(1), true).unwrap_err();
    assert!(
        e.contains("consensus rules 1") && e.contains("this release has 2"),
        "{e}"
    );
    let e = adoption_replays("mainnet", ChainMark::Missing, true).unwrap_err();
    assert!(e.contains("no CHAIN marker"), "{e}");
    assert_eq!(
        adoption_replays("mainnet", ChainMark::Missing, false),
        Ok(false)
    );
    assert_eq!(
        adoption_replays("mainnet", ChainMark::Current, true),
        Ok(false)
    );
    assert_eq!(
        adoption_replays("testnet", ChainMark::OlderRules(1), true),
        Ok(true)
    );
}

/// INFO (PB3-04): a hand-edited marker with CRLF line endings or a non-canonical rules
/// value is reported as "belongs to another chain" (regenesis advice), not as a damaged
/// marker. Fail-closed, but misleading.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pb3_04_damaged_marker_is_reported_as_unrecognised() {
    let dir = test_dir("crlf");
    let g = unix_now() - SP * 210;
    let a = Node::new(cfg(0x45, g, Some(dir.clone()))).unwrap();
    mine_on(&a, 3, g + SP);
    a.shutdown();
    drop(a);
    for edit in [
        |s: &str| s.replace('\n', "\r\n"),
        |s: &str| s.replace("rules=2", "rules=02"),
    ] {
        let orig = std::fs::read_to_string(dir.join("CHAIN")).unwrap();
        rewrite_marker(&dir, edit);
        let e = Node::new(cfg(0x45, g, Some(dir.clone())))
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("unrecognised CHAIN marker"), "{e}");
        assert!(!e.contains("another chain"), "{e}");
        std::fs::write(dir.join("CHAIN"), orig).unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Coverage the 20510c0 test change gave up: the restart PoW skip is still scoped by
/// height. A bad-PoW side header at or below the snapshot height whose body file IS on
/// disk is not "bodiless", so it is not ignored and enters the header tree unverified
/// (local-disk trust, LOW as before; `recovery_full_pow` refuses it).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_pow_skip_still_height_scoped_for_bodied_side_records() {
    let dir = test_dir("skip");
    let g = unix_now() - SP * 210;
    let a = Node::new(cfg(0x49, g, Some(dir.clone()))).unwrap();
    for h in 1..=70u64 {
        mine_on(&a, 3, g + SP * h);
    }
    let (low, body) = {
        let c = a.chain.lock().unwrap();
        let id = c.active_at(10).unwrap();
        let mut x = c.index().header(&id).unwrap().clone();
        x.timestamp += 1;
        x.mix_hash = Hash32([0xEE; 32]);
        assert!(a.verifier.pow().verify(&x).is_err());
        let b = c.store().get_block(&id).unwrap();
        (x.clone(), Block { header: x, ..b })
    };
    a.shutdown();
    drop(a);
    let s = FileStore::open(&dir).unwrap();
    s.put_block(&body).unwrap();
    s.append_headers(std::slice::from_ref(&low)).unwrap();
    drop(s);
    let b = Node::new(cfg(0x49, g, Some(dir.clone()))).unwrap();
    let skipped = {
        let rep = &b.recovery().unwrap().0;
        assert_eq!(rep.snapshot, Some(64), "{rep:?}");
        in_index(&b, &low.id())
    };
    b.shutdown();
    drop(b);
    let mut fc = cfg(0x49, g, Some(dir.clone()));
    fc.recovery_full_pow = true;
    let c = Node::new(fc).unwrap();
    assert!(!in_index(&c, &low.id()), "full-PoW recovery refuses it");
    c.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        skipped,
        "FINDING (unchanged): bodied bad-PoW side record below the snapshot enters the index"
    );
}

/// PB3-01 (fixed), the batch case: an honest peer announces 5 blocks it really has and
/// answers the single GetBlocks for them 21 s later (one slow batch, as in IBD over a slow
/// link). It must not be banned or scored and all 5 blocks must connect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pb3_01_one_slow_batch_does_not_ban_an_honest_peer() {
    let f = fx(0x51, &[5], None);
    let blocks = f.w[0].clone();
    let (v_addr, _ep) = net::start(f.v.clone()).unwrap();
    let id = NodeIdentity::from_seed(&[0x7E; 32]);
    let mut hello = f.v.hello();
    hello.nonce ^= 0xFFFF;
    let ep = endpoint("127.0.0.1:0".parse().unwrap(), Duration::from_secs(60)).unwrap();
    let conn = ep.connect(v_addr, SERVER_NAME).unwrap().await.unwrap();
    let est = handshake(&conn, Role::Dialer, &id, &hello, Duration::from_secs(10))
        .await
        .unwrap();
    let (mut tx, mut rx) = (est.send, est.recv);
    let hs: Vec<BlockHeader> = blocks.iter().map(|b| b.header.clone()).collect();
    assert!(tx.send(&Message::Headers(hs)).await);
    let bs = blocks.clone();
    let server = tokio::spawn(async move {
        while let Ok(m) = rx.recv().await {
            match m {
                Message::GetBlocks(ids) => {
                    tokio::time::sleep(Duration::from_secs(21)).await;
                    for b in bs.iter().filter(|b| ids.contains(&b.id())) {
                        if !tx.send(&Message::Block(Box::new(b.clone()))).await {
                            return;
                        }
                    }
                }
                Message::Ping(x) => {
                    let _ = tx.send(&Message::Pong(x)).await;
                }
                _ => {}
            }
        }
    });
    let end = tokio::time::Instant::now() + Duration::from_secs(40);
    let bans = loop {
        let bans = f.v.net.lock().unwrap().bans_issued;
        if bans >= 1 || f.v.tip().0 >= 15 || tokio::time::Instant::now() > end {
            break bans;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    tokio::time::sleep(Duration::from_secs(2)).await;
    eprintln!(
        "one slow batch: bans_issued={bans} victim tip={:?}",
        f.v.tip().0
    );
    assert_eq!(bans, 0, "honest slow peer banned");
    assert_eq!(f.v.tip().0, 15, "all 5 slow bodies connected");
    let score =
        f.v.net
            .lock()
            .unwrap()
            .peers
            .values()
            .map(|p| p.score)
            .max()
            .unwrap_or(0);
    assert_eq!(score, 0, "honest slow peer scored");
    server.abort();
}

/// Probe (run explicitly): the 12k bandwidth-bound sync of `pre_beta_flake_probe` with one
/// withholding peer. Mid-sync a raw peer announces a valid header on top of A's tip and
/// answers every body request with NotFound. B must finish the sync, drop the header, and
/// never ban A.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow probe; run explicitly"]
async fn probe_12k_sync_with_one_withholding_peer() {
    let n: u64 = std::env::var("BBC_PROBE_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(12_000);
    let g = unix_now() - SP * (n + 50);
    let a = Node::new(cfg(0x61, g, None)).unwrap();
    for h in 1..=n {
        let ts = g + SP * h;
        let mut b = {
            let mut c = a.chain.lock().unwrap();
            c.template(Address([3; 32]), ts).unwrap().block
        };
        solve(&a, &mut b.header);
        feed_block(&a, &b);
    }
    // The withheld block: valid PoW on A's tip, never given to A or B.
    let mut w = {
        let mut c = a.chain.lock().unwrap();
        c.template(Address([9; 32]), g + SP * (n + 1))
            .unwrap()
            .block
    };
    solve(&a, &mut w.header);
    let mut cb = cfg(0x62, g, None);
    cb.limits.peer_bytes_per_sec = 1e4;
    cb.limits.blocks_in_flight_per_peer = 1;
    let b = Node::new(cb).unwrap();
    let (a_addr, _ea) = net::start(a.clone()).unwrap();
    let (b_addr, eb) = net::start(b.clone()).unwrap();
    assert!(net::dial(b.clone(), &eb, a_addr).await);
    let t0 = std::time::Instant::now();
    // Wait until B has A's header chain, then announce the withheld header.
    while header_tip(&b).0 < n {
        assert!(
            t0.elapsed() < Duration::from_secs(300),
            "headers never arrived"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let id = NodeIdentity::from_seed(&[0x7F; 32]);
    let mut hello = b.hello();
    hello.nonce ^= 0xFFFF;
    let ep = endpoint("127.0.0.1:0".parse().unwrap(), Duration::from_secs(60)).unwrap();
    let conn = ep.connect(b_addr, SERVER_NAME).unwrap().await.unwrap();
    let est = handshake(&conn, Role::Dialer, &id, &hello, Duration::from_secs(10))
        .await
        .unwrap();
    let (mut tx, mut rx) = (est.send, est.recv);
    assert!(tx.send(&Message::Headers(vec![w.header.clone()])).await);
    let server = tokio::spawn(async move {
        while let Ok(m) = rx.recv().await {
            match m {
                Message::GetBlocks(ids) => {
                    let _ = tx
                        .send(&Message::NotFound {
                            kind: bbc_p2p::codec::InvKind::Block,
                            ids,
                        })
                        .await;
                }
                Message::Ping(x) => {
                    let _ = tx.send(&Message::Pong(x)).await;
                }
                _ => {}
            }
        }
    });
    while b.tip().0 < n {
        assert!(
            t0.elapsed() < Duration::from_secs(600),
            "sync did not finish"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let took = t0.elapsed();
    // Give the withheld header time to be dropped.
    let end = std::time::Instant::now() + Duration::from_secs(90);
    while b.net.lock().unwrap().withheld_dropped == 0 && std::time::Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let s = b.net.lock().unwrap();
    let a_key_score = s
        .peers
        .values()
        .filter(|p| p.addr == a_addr)
        .map(|p| p.score)
        .max();
    eprintln!(
        "RESULT synced={}/{n} took={took:?} rate={:.1} blk/s withheld_dropped={} bans={} overrun={} peers={} a_score={a_key_score:?} w_in_index={}",
        b.tip().0,
        b.tip().0 as f64 / took.as_secs_f64(),
        s.withheld_dropped,
        s.bans_issued,
        s.overrun_disconnects,
        s.peers.len(),
        in_index(&b, &w.id())
    );
    assert!(b.tip().0 >= n);
    assert_eq!(a_key_score, Some(0), "honest A never scored");
    assert!(s.withheld_dropped >= 1 && !in_index(&b, &w.id()));
    drop(s);
    server.abort();
}
