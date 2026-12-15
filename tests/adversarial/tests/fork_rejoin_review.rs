//! Security review a90efc3 (fix/fork-rejoin): adversarial tests for the inbound
//! eviction-refusal rule, short-inbound churn bar and the new QUIC close codes.
//! All nodes are regtest on loopback; nothing touches mainnet.
//!
//! FR-1 (PoC, expected to FAIL on a90efc3): the inbound slot policy evicts at QUIC
//! `Incoming` time, before the BBC handshake. A newcomer that never completes the handshake
//! still evicts a peer, and is never barred (the churn bar is only applied in the tail of
//! `run_connection`, which an aborted or refused handshake never reaches). The bar only lands
//! on the evicted, often honest, peer.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use bbc_node::NodeConfig;
use bbc_node::net;
use bbc_node::node::Node;
use bbc_p2p::handshake::{NodeIdentity, Role};
use bbc_p2p::transport::{SERVER_NAME, endpoint, handshake};
use std::net::IpAddr;
use std::time::{Duration, Instant};

fn cfg(seed: u8, bind: &str) -> NodeConfig {
    NodeConfig {
        p2p_bind: bind.parse().unwrap(),
        rpc: false,
        default_seeds: false,
        node_key_seed: Some(hex::encode([seed; 32])), // public test constant
        ..NodeConfig::default()
    }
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

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// B has two inbound slots: P0 (protected oldest of 127.0/16) and A1. An attacker on
/// 127.0.0.2 opens a raw QUIC connection and drops it without the BBC handshake, four
/// times. Each attempt evicts A1. The fix claims churners cannot evict; the attacker IP must
/// end up barred and evictions must stay at most 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fr1_handshake_less_newcomer_evicts_and_is_never_barred() {
    let mut cb = cfg(0x61, "127.0.0.1:0");
    cb.limits.max_inbound = 2;
    let b = Node::new(cb).unwrap();
    let (b_addr, _eb) = net::start(b.clone()).unwrap();

    let mut c0 = cfg(0x62, "127.0.0.4:0");
    c0.seeds = vec![b_addr];
    let p0 = Node::new(c0).unwrap();
    let _e0 = net::start(p0.clone()).unwrap();
    let bb = b.clone();
    wait_for("p0 connected", 20, || peers(&bb) == 1).await;

    let mut c1 = cfg(0x63, "127.0.0.3:0");
    c1.seeds = vec![b_addr];
    let a1 = Node::new(c1).unwrap();
    let _e1 = net::start(a1.clone()).unwrap();
    wait_for("a1 connected", 20, || peers(&bb) == 2).await;

    let atk = endpoint("127.0.0.2:0".parse().unwrap(), Duration::from_secs(30)).unwrap();
    let mut rounds = 0;
    for _ in 0..4 {
        // Slots full again (A1 redialled), then one handshake-less connection.
        wait_for("b full", 40, || peers(&bb) == 2).await;
        if let Ok(c) = atk.connect(b_addr, SERVER_NAME)
            && let Ok(conn) = c.await
        {
            conn.close(0u32.into(), b"x");
        }
        rounds += 1;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let (ev, atk_may_evict) = {
        let n = b.net.lock().unwrap();
        (n.evictions, n.may_evict(&ip("127.0.0.2"), Instant::now()))
    };
    eprintln!(
        "FR-1: {rounds} handshake-less connections -> {ev} evictions; attacker may still evict: {atk_may_evict}"
    );
    // The property that matters (FR-1): a newcomer that never completes the BBC handshake
    // evicts nobody. Whether its IP is barred is secondary: only repeated failures from a
    // validated address bar it (FR2-1).
    assert_eq!(
        ev, 0,
        "FR-1: a newcomer that never completes the BBC handshake evicted {ev} peers in {rounds} tries (may_evict={atk_may_evict})"
    );
}

/// FR-1 variant with an authenticated but refused newcomer: the attacker completes the BBC
/// handshake with P0's node id (refused as a duplicate after the handshake). It still
/// evicts A1 and is not barred.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fr1b_refused_duplicate_newcomer_evicts_and_is_never_barred() {
    let mut cb = cfg(0x71, "127.0.0.1:0");
    cb.limits.max_inbound = 2;
    let b = Node::new(cb).unwrap();
    let (b_addr, _eb) = net::start(b.clone()).unwrap();
    let mut c0 = cfg(0x72, "127.0.0.4:0");
    c0.seeds = vec![b_addr];
    let p0 = Node::new(c0).unwrap();
    let _e0 = net::start(p0.clone()).unwrap();
    let bb = b.clone();
    wait_for("p0 connected", 20, || peers(&bb) == 1).await;
    let mut c1 = cfg(0x73, "127.0.0.3:0");
    c1.seeds = vec![b_addr];
    let a1 = Node::new(c1).unwrap();
    let _e1 = net::start(a1.clone()).unwrap();
    wait_for("a1 connected", 20, || peers(&bb) == 2).await;

    let dup = NodeIdentity::from_seed(&[0x72; 32]); // P0's identity
    let mut hello = b.hello();
    hello.nonce ^= 0xA5A5;
    let atk = endpoint("127.0.0.2:0".parse().unwrap(), Duration::from_secs(30)).unwrap();
    for _ in 0..3 {
        wait_for("b full", 40, || peers(&bb) == 2).await;
        if let Ok(c) = atk.connect(b_addr, SERVER_NAME)
            && let Ok(conn) = c.await
        {
            let _ = handshake(&conn, Role::Dialer, &dup, &hello, Duration::from_secs(10)).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            conn.close(0u32.into(), b"x");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let (ev, atk_may_evict) = {
        let n = b.net.lock().unwrap();
        (n.evictions, n.may_evict(&ip("127.0.0.2"), Instant::now()))
    };
    eprintln!(
        "FR-1b: duplicate-id newcomer -> {ev} evictions; attacker may still evict: {atk_may_evict}"
    );
    assert_eq!(
        ev, 0,
        "FR-1b: refused duplicate newcomer evicted {ev} peers (may_evict={atk_may_evict})"
    );
}

/// FR-2 (updated with the fix on fix/fork-rejoin): the churn bar for an authenticated short
/// inbound connection is keyed by node id, so one short connection from a shared address
/// (NAT, CGNAT, a shared /64) no longer bars every other node behind it. Repeated short
/// connections from one IP (fresh node ids are cheap) still bar that IP.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fr2_short_inbound_bars_the_node_id_not_the_shared_ip() {
    let b = Node::new(cfg(0x81, "127.0.0.1:0")).unwrap();
    let (b_addr, _eb) = net::start(b.clone()).unwrap();
    let bb = b.clone();
    let shared = ip("127.0.0.5");
    let mut ids = Vec::new();
    for (round, seed) in [0x82u8, 0x83].into_iter().enumerate() {
        let x = Node::new(cfg(seed, "127.0.0.5:0")).unwrap();
        let (_xa, ex) = net::start(x.clone()).unwrap();
        assert!(net::dial(x.clone(), &ex, b_addr).await);
        wait_for("x connected", 20, || peers(&bb) == 1).await;
        x.shutdown();
        ex.close(0u32.into(), b"bye");
        wait_for("x gone", 20, || peers(&bb) == 0).await;
        ids.push(x.identity.id());
        let n = b.net.lock().unwrap();
        let now = Instant::now();
        assert!(
            !n.may_evict_peer(&shared, &ids[round], now),
            "short connection bars its node id"
        );
        if round == 0 {
            assert!(
                n.may_evict(&shared, now),
                "one short connection must not bar everyone behind a shared IP"
            );
            let other = NodeIdentity::from_seed(&[0x8F; 32]).id();
            assert!(n.may_evict_peer(&shared, &other, now));
        } else {
            assert!(
                !n.may_evict(&shared, now),
                "repeated short connections bar the IP"
            );
        }
        assert!(n.may_evict(&ip("127.0.0.6"), now));
    }
}

/// Close codes: a malformed frame is answered with application close code 4 and the
/// node does not panic; a peer that closes with an unknown code (77) is neither scored
/// nor banned. Older nodes (b91a42e) map every read error to RecvError::Closed, so the
/// new codes 3/4 reach them as a plain close (checked by reading that source).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fr_close_codes_are_diagnostic_only() {
    let b = Node::new(cfg(0x91, "127.0.0.1:0")).unwrap();
    let (b_addr, _eb) = net::start(b.clone()).unwrap();
    let bb = b.clone();

    // 1) malformed frame -> close code 4
    let id = NodeIdentity::from_seed(&[0x92; 32]);
    let mut hello = b.hello();
    hello.nonce ^= 0x5A5A;
    let ep = endpoint("127.0.0.7:0".parse().unwrap(), Duration::from_secs(30)).unwrap();
    let conn = ep.connect(b_addr, SERVER_NAME).unwrap().await.unwrap();
    let mut est = handshake(&conn, Role::Dialer, &id, &hello, Duration::from_secs(10))
        .await
        .unwrap();
    wait_for("raw peer registered", 20, || peers(&bb) == 1).await;
    let mut frame = 4u32.to_le_bytes().to_vec();
    frame.extend_from_slice(&[0xFF; 4]);
    est.send.0.write_all(&frame).await.unwrap();
    let _ = est.recv.recv().await; // wait for the close
    let reason = format!("{:?}", conn.closed().await);
    eprintln!("close after malformed frame: {reason}");
    assert!(reason.contains("error_code: 4"), "{reason}");
    wait_for("malformed peer dropped", 20, || peers(&bb) == 0).await;

    // 2) unknown close code from the peer -> no score, no ban
    let bans_before = b.net.lock().unwrap().bans_issued;
    let id2 = NodeIdentity::from_seed(&[0x93; 32]);
    let mut hello2 = b.hello();
    hello2.nonce ^= 0x6B6B;
    let ep2 = endpoint("127.0.0.8:0".parse().unwrap(), Duration::from_secs(30)).unwrap();
    let conn2 = ep2.connect(b_addr, SERVER_NAME).unwrap().await.unwrap();
    let _est2 = handshake(&conn2, Role::Dialer, &id2, &hello2, Duration::from_secs(10))
        .await
        .unwrap();
    wait_for("second raw peer registered", 20, || peers(&bb) == 1).await;
    conn2.close(77u32.into(), b"unknown");
    wait_for("second raw peer dropped", 20, || peers(&bb) == 0).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let n = b.net.lock().unwrap();
    assert_eq!(
        n.bans_issued, bans_before,
        "unknown close code must not ban"
    );
    assert!(!n.bans.ip_banned(&ip("127.0.0.8"), Instant::now()));
}
