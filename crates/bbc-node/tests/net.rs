//! Multi-node in-process integration over real PQ-hybrid QUIC on loopback: sync, relay,
//! reorg, misbehaving-peer ban, handshake mismatch.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

mod common;

use bbc_node::node::Node;
use bbc_node::{NodeConfig, net};
use bbc_p2p::codec::Message;
use bbc_p2p::handshake::{NodeIdentity, Role};
use bbc_p2p::transport::{SERVER_NAME, endpoint, handshake};
use bbc_types::Hash32;
use common::*;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

struct Running {
    node: Arc<Node>,
    addr: SocketAddr,
    ep: quinn::Endpoint,
}

fn run(node: Arc<Node>) -> Running {
    let (addr, ep) = net::start(node.clone()).unwrap();
    Running { node, addr, ep }
}

async fn wait_for(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let end = tokio::time::Instant::now() + Duration::from_secs(secs);
    while tokio::time::Instant::now() < end {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

fn peers(n: &Node) -> usize {
    n.net.lock().unwrap().peers.len()
}

async fn connect(a: &Running, b: &Running) {
    assert!(net::dial(a.node.clone(), &a.ep, b.addr).await);
    let (x, y) = (a.node.clone(), b.node.clone());
    wait_for("peering", 15, || peers(&x) == 1 && peers(&y) == 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fresh_node_syncs_headers_first() {
    let a = run(node(30));
    mine(&a.node, 25, 1).await;
    let b = run(node(31));
    connect(&b, &a).await;
    let (x, y) = (a.node.clone(), b.node.clone());
    wait_for("sync", 30, || x.tip() == y.tip()).await;
    assert_eq!(b.node.tip().0, 25);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tx_and_block_relay() {
    let a = run(node(32));
    let b = run(node(33));
    connect(&a, &b).await;
    let alice = user(1);
    let tx = transfer(&a.node, &alice, 0, payout(9), 1_234);
    let w = a.node.submit_tx(tx.clone(), None).unwrap();
    let y = b.node.clone();
    wait_for("tx relay", 15, || {
        y.chain.lock().unwrap().mempool.contains_wtxid(&w)
    })
    .await;
    // B mines it; A follows and sees it included.
    mine(&b.node, 1, 2).await;
    let x = a.node.clone();
    let txid = tx.body.txid();
    wait_for("block relay", 15, || {
        x.chain.lock().unwrap().tx(&txid).is_some()
    })
    .await;
    assert_eq!(a.node.tip(), b.node.tip());
    assert_eq!(a.node.chain.lock().unwrap().mempool.len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partitioned_nodes_converge_on_most_work() {
    let a = run(node(34));
    let b = run(node(35));
    mine(&a.node, 3, 1).await;
    mine(&b.node, 6, 2).await;
    let heavier = b.node.tip();
    connect(&a, &b).await;
    let (x, y) = (a.node.clone(), b.node.clone());
    wait_for("reorg", 30, || x.tip() == heavier && y.tip() == heavier).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_pow_peer_is_banned_and_cannot_return() {
    let a = run(node(36));
    mine(&a.node, 1, 1).await;
    let (_, t) = a.node.work(payout(1)).unwrap();
    let mut bad = t.block.header.clone();
    solve(&a.node, &mut bad);
    bad.mix_hash = Hash32([0xEE; 32]);

    let attacker = NodeIdentity::from_seed(&[0x77; 32]);
    let mut hello = a.node.hello();
    hello.nonce ^= 0xFFFF;
    hello.best_height = 0;
    let ep = endpoint("127.0.0.1:0".parse().unwrap(), Duration::from_secs(10)).unwrap();
    let conn = ep.connect(a.addr, SERVER_NAME).unwrap().await.unwrap();
    let mut est = handshake(
        &conn,
        Role::Dialer,
        &attacker,
        &hello,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    let x = a.node.clone();
    wait_for("attacker admitted", 10, || peers(&x) == 1).await;
    assert!(est.send.send(&Message::Headers(vec![bad])).await);
    wait_for("ban", 10, || {
        let n = x.net.lock().unwrap();
        n.bans_issued == 1 && n.peers.is_empty()
    })
    .await;
    // The same identity is refused after the handshake.
    let refused_before = a.node.net.lock().unwrap().handshakes_refused;
    let conn = ep.connect(a.addr, SERVER_NAME).unwrap().await.unwrap();
    let _ = handshake(
        &conn,
        Role::Dialer,
        &attacker,
        &hello,
        Duration::from_secs(10),
    )
    .await;
    wait_for("refusal", 10, || {
        x.net.lock().unwrap().handshakes_refused > refused_before
    })
    .await;
    assert_eq!(peers(&a.node), 0);
    // An honest peer is still welcome, and the tip is unchanged.
    let b = run(node(37));
    connect(&b, &a).await;
    assert_eq!(a.node.tip().0, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handshake_mismatch_is_rejected() {
    let a = run(node(38));
    // Same network and chain id, different genesis (timestamp).
    let other = Node::new(NodeConfig {
        genesis_timestamp: 1_767_225_601,
        ..cfg(39)
    })
    .unwrap();
    let c = run(other);
    let _ = net::dial(c.node.clone(), &c.ep, a.addr).await;
    let (x, z) = (a.node.clone(), c.node.clone());
    wait_for("refusal on both sides", 15, || {
        x.net.lock().unwrap().handshakes_refused >= 1
            && z.net.lock().unwrap().handshakes_refused >= 1
    })
    .await;
    assert_eq!(peers(&a.node), 0);
    assert_eq!(peers(&c.node), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_handshakes_are_bounded_per_ip() {
    let mut c = cfg(50);
    c.limits.max_pending_handshakes_per_ip = 2;
    let a = run(Node::new(c).unwrap());
    let ep = endpoint("127.0.0.1:0".parse().unwrap(), Duration::from_secs(30)).unwrap();
    // Two QUIC connections that never send a hello hold both slots.
    let c1 = ep.connect(a.addr, SERVER_NAME).unwrap().await.unwrap();
    let c2 = ep.connect(a.addr, SERVER_NAME).unwrap().await.unwrap();
    let x = a.node.clone();
    wait_for("two pending", 10, || {
        x.net.lock().unwrap().pending_total == 2
    })
    .await;
    // The third is refused before any TLS or identity work.
    let third = ep.connect(a.addr, SERVER_NAME).unwrap().await;
    assert!(third.is_err(), "third pending handshake was admitted");
    assert_eq!(a.node.net.lock().unwrap().pending_total, 2);
    // The handshake deadline frees the slots; an honest node then connects.
    wait_for("slots freed", 20, || {
        x.net.lock().unwrap().pending_total == 0
    })
    .await;
    drop((c1, c2));
    let b = run(node(51));
    connect(&b, &a).await;
}

/// N1 regression (soak run2): an honest peer relaying ~40 blocks/s with DEFAULT limits
/// (`peer_msgs_per_sec = 200`) is never banned or disconnected, and both nodes converge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fast_block_relay_with_default_limits_bans_nobody() {
    let a = run(node(52));
    let b = run(node(53));
    let c = run(node(54));
    connect(&a, &b).await;
    assert!(net::dial(c.node.clone(), &c.ep, a.addr).await);
    assert!(net::dial(c.node.clone(), &c.ep, b.addr).await);
    let (x, y, z) = (a.node.clone(), b.node.clone(), c.node.clone());
    wait_for("mesh", 15, || {
        peers(&x) == 2 && peers(&y) == 2 && peers(&z) == 2
    })
    .await;
    // ~40 blocks/s for 10 s on A.
    let start = tokio::time::Instant::now();
    for i in 0..400u32 {
        mine(&a.node, 1, 1).await;
        tokio::time::sleep_until(start + Duration::from_millis(25 * u64::from(i + 1))).await;
    }
    let rate = 400.0 / start.elapsed().as_secs_f64();
    assert!(rate > 30.0, "only {rate:.1} blocks/s");
    wait_for("convergence", 60, || {
        x.tip() == y.tip() && x.tip() == z.tip()
    })
    .await;
    for n in [&a.node, &b.node, &c.node] {
        let s = n.net.lock().unwrap();
        assert_eq!(s.bans_issued, 0, "honest relay was banned");
        assert_eq!(s.overrun_disconnects, 0);
        assert_eq!(s.peers.len(), 2);
    }
}

/// N1 regression (soak run2 start): an honest peer relaying a ~1000 blocks/s burst with DEFAULT limits
/// (`peer_msgs_per_sec = 200`) is never banned or disconnected, and both nodes converge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn block_burst_with_default_limits_bans_nobody() {
    let a = run(node(60));
    let b = run(node(61));
    let c = run(node(62));
    connect(&a, &b).await;
    assert!(net::dial(c.node.clone(), &c.ep, a.addr).await);
    assert!(net::dial(c.node.clone(), &c.ep, b.addr).await);
    let (x, y, z) = (a.node.clone(), b.node.clone(), c.node.clone());
    wait_for("mesh", 15, || {
        peers(&x) == 2 && peers(&y) == 2 && peers(&z) == 2
    })
    .await;
    // A GPU-on-regtest start: 500 blocks as fast as A can mine them (~1000/s). Before N1
    // both peers banned A (RateLimited) within half a second and the chain split.
    let start = tokio::time::Instant::now();
    mine(&a.node, 500, 1).await;
    let rate = 500.0 / start.elapsed().as_secs_f64();
    assert!(rate > 100.0, "burst only {rate:.1} blocks/s");
    wait_for("convergence", 60, || {
        x.tip() == y.tip() && x.tip() == z.tip()
    })
    .await;
    for n in [&a.node, &b.node, &c.node] {
        let s = n.net.lock().unwrap();
        assert_eq!(s.bans_issued, 0, "honest relay was banned");
        assert_eq!(s.overrun_disconnects, 0);
        assert_eq!(s.peers.len(), 2);
    }
}

/// N1: a peer flooding unsolicited messages is throttled (reads paused), then
/// disconnected after OVERRUN_LIMIT without a ban, and refused while it cools down.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sustained_flood_disconnects_without_ban_and_cools_down() {
    let mut cfg_a = cfg(55);
    cfg_a.limits.peer_msgs_per_sec = 20.0;
    let a = run(Node::new(cfg_a).unwrap());
    let flooder = NodeIdentity::from_seed(&[0x79; 32]);
    let mut hello = a.node.hello();
    hello.nonce ^= 0xABCD;
    hello.best_height = 0;
    let ep = endpoint("127.0.0.1:0".parse().unwrap(), Duration::from_secs(30)).unwrap();
    let conn = ep.connect(a.addr, SERVER_NAME).unwrap().await.unwrap();
    let mut est = handshake(
        &conn,
        Role::Dialer,
        &flooder,
        &hello,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    let x = a.node.clone();
    wait_for("admitted", 10, || peers(&x) == 1).await;
    // 80 pings/s against a 20/s budget, until the node hangs up.
    let t0 = std::time::Instant::now();
    let mut i = 0u64;
    while t0.elapsed() < Duration::from_secs(25) && peers(&x) == 1 {
        let _ =
            tokio::time::timeout(Duration::from_millis(50), est.send.send(&Message::Ping(i))).await;
        i += 1;
        tokio::time::sleep(Duration::from_millis(12)).await;
    }
    let took = t0.elapsed();
    wait_for("overrun disconnect", 10, || {
        x.net.lock().unwrap().overrun_disconnects == 1
    })
    .await;
    assert!(
        took >= Duration::from_secs(10),
        "disconnected too early: {took:?}"
    );
    assert_eq!(a.node.net.lock().unwrap().bans_issued, 0);
    // Cooling down: the same identity is refused right after the handshake.
    let before = a.node.net.lock().unwrap().handshakes_refused;
    let conn = ep.connect(a.addr, SERVER_NAME).unwrap().await.unwrap();
    let _ = handshake(
        &conn,
        Role::Dialer,
        &flooder,
        &hello,
        Duration::from_secs(10),
    )
    .await;
    wait_for("cool-down refusal", 10, || {
        x.net.lock().unwrap().handshakes_refused > before
    })
    .await;
    // Not banned: another honest node is fine, and the ban list is empty for it.
    let b = run(node(56));
    connect(&b, &a).await;
}

/// N9: a manual peer that cannot be reached is redialled with exponential backoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_peer_redial_backs_off() {
    // A UDP port with nobody listening (bound and dropped).
    let dead = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut c = cfg(57);
    c.connect = vec![dead];
    let a = run(Node::new(c).unwrap());
    tokio::time::sleep(Duration::from_secs(14)).await;
    let m = a
        .node
        .net
        .lock()
        .unwrap()
        .manual_state(&dead)
        .expect("tracked");
    // 1 s, 2 s, 4 s, 8 s (each with jitter, plus the 10 s handshake timeout per dial):
    // a handful of attempts, not one per 0.5 s tick (~28).
    assert!(m.failures >= 1 && m.failures <= 6, "{m:?}");
    assert!(m.delay >= Duration::from_secs(1), "{m:?}");
}

/// R1 regression: an honest peer serving a long sync is never throttled, timed out or
/// cooled down because of bytes, even when `peer_bytes_per_sec` is at its minimum
/// (10 kB/s) and the chain is far above the byte burst (12,000 blocks, > 4 MiB). Solicited
/// replies are free: they are bounded by our own request window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bandwidth_bound_sync_is_never_throttled() {
    use bbc_node::node::unix_now;
    const SPACING: u64 = 30;
    let n: u64 = 12_000;
    let g = unix_now() - SPACING * (n + 50);
    let mk = |seed: u8| {
        let mut c = cfg(seed);
        c.genesis_timestamp = g;
        c
    };
    let a = Node::new(mk(70)).unwrap();
    {
        let pow = a.verifier.pow().clone();
        for h in 1..=n {
            let ts = g + SPACING * h;
            let mut c = a.chain.lock().unwrap();
            let mut b = c.template(payout(3), ts).unwrap().block;
            let (nonce, o) = bbc_pow::search(pow.as_ref(), &b.header, 0, 1 << 24)
                .unwrap()
                .unwrap();
            b.header.nonce = nonce;
            b.header.mix_hash = o.mix_hash;
            c.insert_verified(b.header.clone(), ts, &a.gate).unwrap();
            c.accept_block(b).unwrap();
        }
    }
    let mut cb = mk(71);
    cb.limits.peer_bytes_per_sec = 1e4;
    cb.limits.blocks_in_flight_per_peer = 1;
    let b = Node::new(cb).unwrap();
    let (a_addr, _ea) = net::start(a.clone()).unwrap();
    let (_b_addr, eb) = net::start(b.clone()).unwrap();
    assert!(net::dial(b.clone(), &eb, a_addr).await);
    let y = b.clone();
    wait_for("sync of 12k blocks", 180, || y.tip().0 >= n).await;
    let s = b.net.lock().unwrap();
    assert_eq!((s.bans_issued, s.overrun_disconnects), (0, 0));
    assert_eq!(s.peers.len(), 1);
    // PB-02: the sync paced by the server's message budget must not also pay for echoed
    // tip announcements (200 msg/s: GetBlocks + echo capped it near 100 blocks/s).
    assert_eq!(s.tip_announcements, 0, "sync echoed tip headers");
}

/// PB-02: a syncing node does not echo each connected block's header back to the peer that
/// served it (that cost the server a message token per block on top of our `GetBlocks`,
/// halving the budget-bound sync rate), and stays quiet while catching up. A block the
/// server mines afterwards is not echoed either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sync_does_not_echo_tip_headers_to_the_serving_peer() {
    let a = run(node(74));
    mine(&a.node, 60, 1).await;
    let mut cb = cfg(75);
    cb.limits.blocks_in_flight_per_peer = 1;
    let b = run(Node::new(cb).unwrap());
    assert!(net::dial(b.node.clone(), &b.ep, a.addr).await);
    let y = b.node.clone();
    wait_for("sync of 60 blocks", 60, || y.tip().0 >= 60).await;
    assert_eq!(
        b.node.net.lock().unwrap().tip_announcements,
        0,
        "synced blocks were announced back to the serving peer"
    );
    // The serving node mines on: B follows, and still does not echo to A.
    mine(&a.node, 3, 1).await;
    let y = b.node.clone();
    wait_for("3 more blocks", 30, || y.tip().0 >= 63).await;
    assert_eq!(b.node.net.lock().unwrap().tip_announcements, 0);
    // A's own announcements still work (that is how B heard about them).
    assert!(a.node.net.lock().unwrap().tip_announcements >= 1);
    let s = b.node.net.lock().unwrap();
    assert_eq!((s.bans_issued, s.overrun_disconnects), (0, 0));
}

/// PB-02: the quieter sync path does not stop relaying: a node still announces a new tip to
/// its OTHER peers (but not to the one that delivered it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_tip_is_still_relayed_to_other_peers_but_not_the_source() {
    let a = run(node(76));
    let b = run(node(77));
    let c = run(node(78));
    assert!(net::dial(b.node.clone(), &b.ep, a.addr).await);
    assert!(net::dial(c.node.clone(), &c.ep, b.addr).await);
    let y = b.node.clone();
    wait_for("B has two peers", 15, || peers(&y) == 2).await;
    mine(&a.node, 4, 1).await;
    let y = c.node.clone();
    wait_for("C hears of A's blocks via B", 30, || y.tip().0 >= 4).await;
    let sent = b.node.net.lock().unwrap().tip_announcements;
    assert!(
        (1..=4).contains(&sent),
        "B announces to C only (once per tip it connected): {sent}"
    );
}

/// R5: an address from `connect` is never picked from addrman as an ordinary outbound
/// target (that path skips the manual backoff); bans and cool-downs still apply to others.
#[test]
fn manual_addresses_never_use_the_addrman_dial_path() {
    use bbc_node::net::NetState;
    let c = cfg(72);
    let mut n = NetState::new(&c, 5);
    let now = std::time::Instant::now();
    let manual: SocketAddr = "198.51.100.7:8333".parse().unwrap();
    let other: SocketAddr = "198.51.100.8:8333".parse().unwrap();
    let connect = [manual];
    assert!(!n.auto_dial_ok(&manual, &connect, now));
    assert!(n.auto_dial_ok(&other, &connect, now));
    let id = NodeIdentity::from_seed(&[9; 32]).id();
    n.cool_down(other.ip(), id, now);
    assert!(
        !n.auto_dial_ok(&other, &connect, now),
        "cooling IP is skipped"
    );
}

/// R1-a / R1-b: which replies are byte-free.
#[test]
fn only_requested_blocks_and_ibd_headers_are_byte_free() {
    use bbc_node::net::bytes_are_free;
    let blk = {
        let n = node(73);
        let (_, t) = n.work(payout(1)).unwrap();
        Message::Block(Box::new(t.block))
    };
    let hdrs = Message::Headers(Vec::new());
    assert!(bytes_are_free(&blk, true, false) && bytes_are_free(&blk, true, true));
    assert!(!bytes_are_free(&blk, false, true), "unsolicited is charged");
    assert!(bytes_are_free(&hdrs, true, true));
    assert!(
        !bytes_are_free(&hdrs, true, false),
        "headers outside IBD are charged"
    );
    assert!(!bytes_are_free(&hdrs, false, true));
    assert!(!bytes_are_free(&Message::Ping(1), true, true));
}

/// R2-a / R5-a: an IPv4-mapped IPv6 address is the IPv4 host: one cool-down key, never
/// the /64 bucket, and mapped loopback is loopback.
#[test]
fn ipv4_mapped_addresses_key_as_ipv4() {
    use bbc_node::net::NetState;
    let mut n = NetState::new(&cfg(74), 3);
    let now = std::time::Instant::now();
    let id = NodeIdentity::from_seed(&[5; 32]).id();
    let mapped: std::net::IpAddr = "::ffff:198.51.100.7".parse().unwrap();
    n.cool_down(mapped, id, now);
    assert!(n.ip_cooling(&mapped, now));
    assert!(
        n.ip_cooling(&"198.51.100.7".parse().unwrap(), now),
        "same host as native"
    );
    assert!(!n.ip_cooling(&"::ffff:203.0.113.99".parse().unwrap(), now));
    assert!(!n.ip_cooling(&"::1".parse().unwrap(), now));
    let lo: std::net::IpAddr = "::ffff:127.0.0.1".parse().unwrap();
    n.cool_down(lo, NodeIdentity::from_seed(&[6; 32]).id(), now);
    assert!(!n.ip_cooling(&lo, now) && !n.ip_cooling(&"127.0.0.1".parse().unwrap(), now));
}
