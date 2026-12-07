//! Security review of node-ops-r4 @ 079c3a6 (R2-a/R5-a canonical IP keys, R1-a GetHeaders
//! 1/s + charged headers outside IBD, R1-b charged tx replies).
//! Defense-in-depth checks only. `finding_*` tests PASS while the documented gap exists;
//! flip them when it is fixed.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use bbc_node::NodeConfig;
use bbc_node::net::{self, NetState};
use bbc_node::node::{Node, unix_now};
use bbc_p2p::codec::{InvKind, Message};
use bbc_p2p::handshake::{NodeIdentity, Role};
use bbc_p2p::transport::{Established, SERVER_NAME, endpoint, handshake};
use bbc_types::{Address, Block, BlockHeader, Hash32};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SPACING: u64 = 30;

fn base_cfg(seed: u8, genesis: u64) -> NodeConfig {
    NodeConfig {
        p2p_bind: "127.0.0.1:0".parse().unwrap(),
        rpc: false,
        node_key_seed: Some(hex::encode([seed; 32])), // public test constant
        genesis_timestamp: genesis,
        ..NodeConfig::default()
    }
}

fn grow(a: &Node, genesis: u64, to: u64) {
    let pow = a.verifier.pow().clone();
    for h in (a.tip().0 + 1)..=to {
        let ts = genesis + SPACING * h;
        let mut c = a.chain.lock().unwrap();
        let mut b = c.template(Address([3; 32]), ts).unwrap().block;
        let (nonce, o) = bbc_pow::search(pow.as_ref(), &b.header, 0, 1 << 24)
            .unwrap()
            .unwrap();
        b.header.nonce = nonce;
        b.header.mix_hash = o.mix_hash;
        c.insert_verified(b.header.clone(), ts, &a.gate).unwrap();
        c.accept_block(b).unwrap();
    }
}

async fn wait_for(secs: u64, mut f: impl FnMut() -> bool) -> bool {
    let end = tokio::time::Instant::now() + Duration::from_secs(secs);
    while tokio::time::Instant::now() < end {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

fn blocks_of(n: &Node, upto: u64) -> Vec<Block> {
    let c = n.chain.lock().unwrap();
    (1..=upto)
        .map(|h| c.store().get_block(&c.active_at(h).unwrap()).unwrap())
        .collect()
}

/// A raw protocol peer connected to `a`, announcing `hello_from`'s chain.
async fn raw_peer(
    a: &Arc<Node>,
    hello_from: &Node,
    addr: SocketAddr,
    seed: u8,
    bind: &str,
) -> (Established, impl Sized) {
    let me = NodeIdentity::from_seed(&[seed; 32]);
    let mut hello = hello_from.hello();
    hello.nonce ^= 0x5A5A + u64::from(seed);
    let ep = endpoint(bind.parse().unwrap(), Duration::from_secs(60)).unwrap();
    let conn = ep.connect(addr, SERVER_NAME).unwrap().await.unwrap();
    let est = handshake(&conn, Role::Dialer, &me, &hello, Duration::from_secs(10))
        .await
        .unwrap();
    let x = a.clone();
    assert!(
        wait_for(10, || !x.net.lock().unwrap().peers.is_empty()).await,
        "raw peer admitted"
    );
    (est, (ep, conn))
}

#[allow(dead_code)]
async fn try_handshake(bind: &str, target: SocketAddr, hello_from: &Node, seed: u8) -> bool {
    let me = NodeIdentity::from_seed(&[seed; 32]);
    let Ok(ep) = endpoint(bind.parse().unwrap(), Duration::from_secs(10)) else {
        return false;
    };
    let Ok(c) = ep.connect(target, SERVER_NAME) else {
        return false;
    };
    let Ok(Ok(conn)) = tokio::time::timeout(Duration::from_secs(5), c).await else {
        return false;
    };
    let mut hello = hello_from.hello();
    hello.nonce ^= 0x4321 + u64::from(seed);
    handshake(&conn, Role::Dialer, &me, &hello, Duration::from_secs(5))
        .await
        .is_ok()
}

async fn recv(est: &mut Established, ms: u64) -> Option<Message> {
    tokio::time::timeout(Duration::from_millis(ms), est.recv.recv())
        .await
        .ok()
        .and_then(Result::ok)
}

fn peer_score(a: &Node) -> u32 {
    let n = a.net.lock().unwrap();
    n.peers.values().map(|p| p.score).max().unwrap_or(999)
}

fn id(n: u8) -> bbc_p2p::handshake::NodeId {
    NodeIdentity::from_seed(&[n; 32]).id()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

// ---------------------------------------------------------------------------------------
// R2-a / R5-a: canonical keys
// ---------------------------------------------------------------------------------------

/// Mapped and native forms are one key for cool-downs AND bans, in both directions, and a
/// mapped loopback is treated as loopback (never IP-cooled).
#[test]
fn mapped_native_cooldown_and_ban_matrix() {
    let now = Instant::now();
    let cfg = NodeConfig::default();
    for (cool, probe) in [
        ("::ffff:198.51.100.7", "198.51.100.7"),
        ("198.51.100.7", "::ffff:198.51.100.7"),
    ] {
        let mut n = NetState::new(&cfg, 1);
        n.cool_down(ip(cool), id(1), now);
        assert!(n.ip_cooling(&ip(probe), now), "{cool} -> {probe}");
        assert!(!n.ip_cooling(&ip("::ffff:198.51.100.8"), now));
        assert!(!n.ip_cooling(&ip("198.51.100.8"), now));
        assert!(!n.ip_cooling(&ip("::"), now), "no collapse into ::/64");
        n.bans.ban(ip(cool), None, now, Duration::from_secs(60));
        assert!(n.bans.ip_banned(&ip(probe), now));
        assert!(n.bans.ip_banned(&ip(cool), now));
        assert!(!n.bans.ip_banned(&ip("198.51.100.8"), now));
        let a = SocketAddr::new(ip(probe), 9000);
        assert!(!n.auto_dial_ok(&a, &[], now));
    }
    let mut n = NetState::new(&cfg, 1);
    n.cool_down(ip("::ffff:127.0.0.1"), id(2), now);
    assert!(n.id_cooling(&id(2), now));
    assert!(
        !n.ip_cooling(&ip("127.0.0.1"), now),
        "mapped loopback is loopback"
    );
    assert!(!n.ip_cooling(&ip("::ffff:127.0.0.1"), now));
    assert!(!n.ip_cooling(&ip("127.0.0.2"), now));
}

/// FIXED (node-ops-r5, R4N-a): IPv4-compatible `::a.b.c.d` and NAT64 `64:ff9b::a.b.c.d`
/// are canonicalized to the IPv4 host (`bbc_p2p::policy::canonical_ip`), so each source is
/// keyed exactly like its IPv4 address and no longer shares a /64 or a netgroup with
/// others. `::` and `::1` stay IPv6.
#[test]
fn finding_compat_and_nat64_forms_share_one_cooldown_key() {
    let now = Instant::now();
    let mut n = NetState::new(&NodeConfig::default(), 1);
    n.cool_down(ip("::198.51.100.7"), id(1), now);
    assert!(
        !n.ip_cooling(&ip("::203.0.113.9"), now),
        "another compat host is not cooling"
    );
    assert!(
        n.ip_cooling(&ip("198.51.100.7"), now),
        "compat form is the IPv4 host"
    );
    n.cool_down(ip("64:ff9b::198.51.100.8"), id(2), now);
    assert!(!n.ip_cooling(&ip("64:ff9b::203.0.113.9"), now));
    assert!(n.ip_cooling(&ip("198.51.100.8"), now));
    assert!(!n.ip_cooling(&ip("203.0.113.9"), now));
    assert_ne!(
        bbc_p2p::policy::netgroup(&ip("64:ff9b::198.51.100.7")),
        bbc_p2p::policy::netgroup(&ip("64:ff9b::203.0.113.9"))
    );
    assert_eq!(
        bbc_p2p::policy::netgroup(&ip("64:ff9b::198.51.100.7")),
        bbc_p2p::policy::netgroup(&ip("198.51.100.200"))
    );
    assert_eq!(
        bbc_p2p::policy::netgroup(&ip("::ffff:198.51.100.7")),
        bbc_p2p::policy::netgroup(&ip("198.51.100.200"))
    );
}

/// FIXED (node-ops-r5, R4N-b): `ip_cooling` short-circuits on loopback. Was: `ip_cooling` is documented "never true for loopback", but it does
/// not check loopback itself: cooling any non-loopback address in `::/64` (e.g. `::2`, or a
/// compat form above) makes `::1` cool too, refusing IPv6-loopback inbound peers for
/// OVERRUN_COOLDOWN. Only a local process can source such an address. Flip when
/// `ip_cooling` short-circuits on loopback.
#[test]
fn finding_ipv6_loopback_cooled_by_a_sibling_in_its_64() {
    let now = Instant::now();
    let mut n = NetState::new(&NodeConfig::default(), 1);
    n.cool_down(ip("::1"), id(1), now);
    assert!(
        !n.ip_cooling(&ip("::1"), now),
        "loopback itself never inserts a key"
    );
    n.cool_down(ip("::2"), id(2), now);
    assert!(
        !n.ip_cooling(&ip("::1"), now),
        "R4N-b fixed: ::1 is never cooling"
    );
    n.cool_down(ip("::2"), id(3), now);
    n.cool_down(ip("::198.51.100.7"), id(4), now);
    assert!(!n.ip_cooling(&ip("::1"), now));
    assert!(!n.ip_cooling(&ip("::ffff:127.0.0.1"), now));
}

/// FIXED (node-ops-r5, R4N-c): bans and cool-downs share `ip_key` (/64 for IPv6). Was: bans key the exact IPv6 address while
/// cool-downs key the /64. A banned IPv6 host reconnects from the next address in its
/// /64 (and a fresh node id is free), so a ban is a speed bump for IPv6 peers; the
/// cool-down / netgroup caps remain the real bound. Flip if bans move to /64.
#[test]
fn finding_ipv6_bans_are_exact_while_cooldowns_are_per_64() {
    let now = Instant::now();
    let mut n = NetState::new(&NodeConfig::default(), 1);
    n.bans.ban(
        ip("2001:db8:1:2::1"),
        Some(id(1)),
        now,
        Duration::from_secs(600),
    );
    assert!(n.bans.ip_banned(&ip("2001:db8:1:2::1"), now));
    assert!(
        n.bans.ip_banned(&ip("2001:db8:1:2::2"), now),
        "R4N-c fixed: the ban covers the /64"
    );
    assert!(!n.bans.ip_banned(&ip("2001:db8:1:3::1"), now), "another /64 is free");
    n.cool_down(ip("2001:db8:1:2::1"), id(1), now);
    assert!(n.ip_cooling(&ip("2001:db8:1:2::2"), now));
    assert!(!n.ip_cooling(&ip("2001:db8:1:3::1"), now));
}

// ---------------------------------------------------------------------------------------
// R1-a / R1-b: what is byte-free
// ---------------------------------------------------------------------------------------

#[test]
fn bytes_are_free_full_matrix() {
    use bbc_adversarial::{body, sign, transfer, user};
    let g = unix_now() - SPACING * 10;
    let a = Node::new(base_cfg(120, g)).unwrap();
    grow(&a, g, 1);
    let blk = blocks_of(&a, 1).remove(0);
    let u = user(1);
    let tx = sign(&u, &body(u.addr, 0, transfer(Address([9; 32]), 1)), true);
    let cases: Vec<(Message, [bool; 4])> = vec![
        // [solicited&ibd, solicited&!ibd, unsolicited&ibd, unsolicited&!ibd]
        (
            Message::Block(Box::new(blk.clone())),
            [true, true, false, false],
        ),
        (
            Message::Headers(vec![blk.header.clone()]),
            [true, false, false, false],
        ),
        (Message::Tx(Box::new(tx)), [false, false, false, false]),
        (Message::Ping(1), [false, false, false, false]),
        (
            Message::Inv {
                kind: InvKind::Block,
                ids: vec![Hash32([1; 32])],
            },
            [false, false, false, false],
        ),
        (
            Message::GetHeaders {
                locator: vec![],
                max: 1,
            },
            [false, false, false, false],
        ),
    ];
    for (m, want) in cases {
        let got = [
            net::bytes_are_free(&m, true, true),
            net::bytes_are_free(&m, true, false),
            net::bytes_are_free(&m, false, true),
            net::bytes_are_free(&m, false, false),
        ];
        assert_eq!(got, want, "{}", m.name());
    }
}

/// R1-a outside IBD, honest side: a peer that answers every GetHeaders is limited to ~1
/// ask/s, a deferred ask is not lost (it goes out on a later tick), and the peer is not
/// scored, banned, cooled or dropped (the builder's flip dropped those two asserts).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn getheaders_limit_defers_without_penalizing_an_honest_peer() {
    let g = unix_now() - SPACING * 400;
    let a = Node::new({
        let mut c = base_cfg(121, g);
        c.limits.peer_bytes_per_sec = 1e4;
        c.limits.blocks_in_flight_per_peer = 1;
        c
    })
    .unwrap();
    grow(&a, g, 300);
    assert!(!a.in_ibd());
    let headers: Vec<BlockHeader> = blocks_of(&a, 300).into_iter().map(|b| b.header).collect();
    let b = Node::new(base_cfg(122, g)).unwrap();
    let (addr, _ep) = net::start(a.clone()).unwrap();
    let (mut est, _keep) = raw_peer(&a, &b, addr, 0x72, "127.0.0.1:0").await;
    // drain the handshake-time ask(s)
    while let Some(m) = recv(&mut est, 600).await {
        if let Message::GetHeaders { .. } = m {
            est.send.send(&Message::Headers(headers.clone())).await;
        }
    }
    let inv = |i: u32| {
        let mut x = [0xED; 32];
        x[..4].copy_from_slice(&i.to_le_bytes());
        Message::Inv {
            kind: InvKind::Block,
            ids: vec![Hash32(x)],
        }
    };
    let t0 = Instant::now();
    let mut asks: Vec<f64> = Vec::new();
    let mut i = 0u32;
    while t0.elapsed() < Duration::from_millis(4_000) {
        est.send.send(&inv(i)).await;
        i += 1;
        if let Some(Message::GetHeaders { .. }) = recv(&mut est, 50).await {
            asks.push(t0.elapsed().as_secs_f64());
            est.send.send(&Message::Headers(headers.clone())).await;
        }
    }
    // one Inv, then quiet: a deferred ask must still arrive
    let last = Instant::now();
    est.send.send(&inv(i)).await;
    let mut late = None;
    while last.elapsed() < Duration::from_millis(2_500) {
        if let Some(Message::GetHeaders { .. }) = recv(&mut est, 100).await {
            late = Some(last.elapsed().as_secs_f64());
            est.send.send(&Message::Headers(headers.clone())).await;
            break;
        }
    }
    eprintln!(
        "R1-a r4: {} asks for {i} Invs in 4 s at {asks:?}; late ask after {late:?} s",
        asks.len()
    );
    assert!((3..=6).contains(&asks.len()), "~1/s: {asks:?}");
    for w in asks.windows(2) {
        assert!(
            w[1] - w[0] >= 0.9,
            "asks closer than GETHEADERS_MIN: {asks:?}"
        );
    }
    assert!(late.is_some(), "a deferred GetHeaders was dropped");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let s = a.net.lock().unwrap();
    assert_eq!((s.bans_issued, s.overrun_disconnects), (0, 0));
    assert_eq!(s.peers.len(), 1, "honest responder kept");
    drop(s);
    assert_eq!(peer_score(&a), 0, "honest responder unscored");
    a.shutdown();
}

/// R1-a in IBD (residual, INFO): IBD is `best_work < min_chain_work`, which only falls as
/// work grows, so a peer cannot flip a synced node back into IBD (best header work never
/// decreases). This checks the monotonic part: announcing / sending lower or equal work
/// headers never re-enters IBD, and the 1/s limit applies to every non-IBD peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ibd_cannot_be_reentered_by_a_peer() {
    let g = unix_now() - SPACING * 400;
    let a = Node::new(base_cfg(123, g)).unwrap();
    grow(&a, g, 50);
    let w = a.chain.lock().unwrap().best_work();
    a.chain.lock().unwrap().set_min_chain_work(w);
    assert!(!a.in_ibd(), "best_work == min_chain_work is out of IBD");
    // a peer on a shorter fork (same genesis, own 10 blocks) announces and serves headers
    let b = Node::new(base_cfg(124, g)).unwrap();
    grow(&b, g + 7, 10);
    let fork: Vec<BlockHeader> = blocks_of(&b, 10).into_iter().map(|x| x.header).collect();
    let (addr, _ep) = net::start(a.clone()).unwrap();
    let (mut est, _keep) = raw_peer(&a, &b, addr, 0x73, "127.0.0.1:0").await;
    for i in 0..20u32 {
        let mut x = [0xEC; 32];
        x[..4].copy_from_slice(&i.to_le_bytes());
        est.send
            .send(&Message::Inv {
                kind: InvKind::Block,
                ids: vec![Hash32(x)],
            })
            .await;
        if let Some(Message::GetHeaders { .. }) = recv(&mut est, 100).await {
            est.send.send(&Message::Headers(fork.clone())).await;
        }
        assert!(!a.in_ibd(), "round {i}: peer flipped the node into IBD");
    }
    assert!(a.chain.lock().unwrap().best_work() >= w);
    a.shutdown();
}
