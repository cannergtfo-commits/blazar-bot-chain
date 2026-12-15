//! Security recheck of 88021b3 (fix/fork-rejoin): adversarial tests for the post-handshake
//! eviction rule. All nodes are regtest on loopback; nothing touches mainnet.
//!
//! FR2-1 (PoC, expected to FAIL on 88021b3): a QUIC/TLS setup failure bars the source IP from
//! evicting, but while inbound slots are free the node takes the connection without a QUIC
//! Retry, so the source address was never validated. A spoofed Initial, or one aborted
//! connection from a NAT neighbour, bars an honest node behind that IP for `EVICT_REJOIN`.
//!
//! FR2-2 (residual, passes on 88021b3, documents behaviour): an attacker that completes the
//! handshake and holds the slot for `SHORT_INBOUND` (10 s) is never barred; it evicts an
//! honest inbound peer every round, rotating node ids or not.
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
use bbc_p2p::transport::{SERVER_NAME, endpoint};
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

/// B has free slots, so `admit_inbound` says `Yes` and no Retry is sent. A raw QUIC client on
/// 127.0.0.9 sends its Initial and goes away (what a spoofed Initial or a NAT neighbour does).
/// The setup fails and `accept_loop` bars 127.0.0.9. Later B is full and an honest node H on
/// 127.0.0.9, never seen before, must be able to evict like any other newcomer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fr2_1_unvalidated_setup_failure_bars_an_honest_ip() {
    let mut cb = cfg(0x91, "127.0.0.1:0");
    cb.limits.max_inbound = 2;
    let b = Node::new(cb).unwrap();
    let (b_addr, _eb) = net::start(b.clone()).unwrap();
    let bb = b.clone();
    let victim = ip("127.0.0.9");

    {
        let atk = endpoint("127.0.0.9:0".parse().unwrap(), Duration::from_secs(30)).unwrap();
        let c = atk.connect(b_addr, SERVER_NAME).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(c);
        atk.close(0u32.into(), b"");
    }
    // HANDSHAKE_TIMEOUT is 10 s; a close frame ends it sooner.
    let _ = tokio::time::timeout(Duration::from_secs(15), async {
        while b.net.lock().unwrap().may_evict(&victim, Instant::now()) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;

    // Fill B: P0 and A1.
    let mut c0 = cfg(0x92, "127.0.0.4:0");
    c0.seeds = vec![b_addr];
    let p0 = Node::new(c0).unwrap();
    let _e0 = net::start(p0.clone()).unwrap();
    wait_for("p0 connected", 20, || peers(&bb) == 1).await;
    let mut c1 = cfg(0x93, "127.0.0.3:0");
    c1.seeds = vec![b_addr];
    let a1 = Node::new(c1).unwrap();
    let _e1 = net::start(a1.clone()).unwrap();
    wait_for("a1 connected", 20, || peers(&bb) == 2).await;

    // The honest node behind 127.0.0.9.
    let mut ch = cfg(0x95, "127.0.0.9:0");
    ch.seeds = vec![b_addr];
    let h = Node::new(ch).unwrap();
    let _eh = net::start(h.clone()).unwrap();
    let h_id = h.identity.id();
    let mut joined = false;
    let end = tokio::time::Instant::now() + Duration::from_secs(8);
    while tokio::time::Instant::now() < end {
        if b.net
            .lock()
            .unwrap()
            .peers
            .values()
            .any(|p| p.node_id == h_id)
        {
            joined = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (ev, may) = {
        let n = b.net.lock().unwrap();
        (n.evictions, n.may_evict(&victim, Instant::now()))
    };
    eprintln!(
        "FR2-1: honest node on a pre-barred IP joined={joined}, evictions={ev}, may_evict={may}"
    );
    assert!(
        joined && may,
        "FR2-1: one unvalidated (no Retry) QUIC setup failure barred 127.0.0.9; the honest node there could not join a full node (joined={joined}, evictions={ev}, may_evict={may})"
    );
}

/// B has two inbound slots: P0 and A1. The attacker on 127.0.0.2 completes the BBC handshake
/// (a real node with a fresh node id), holds the slot for 11 s and leaves; then again with
/// another id.
/// Each round evicts an honest inbound peer and the attacker IP is never barred.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fr2_2_valid_handshake_attacker_holding_10s_evicts_every_round() {
    let mut cb = cfg(0xA0, "127.0.0.1:0");
    cb.limits.max_inbound = 2;
    let b = Node::new(cb).unwrap();
    let (b_addr, _eb) = net::start(b.clone()).unwrap();
    let bb = b.clone();
    let mut c0 = cfg(0xA8, "127.0.0.4:0");
    c0.seeds = vec![b_addr];
    let p0 = Node::new(c0).unwrap();
    let _e0 = net::start(p0.clone()).unwrap();
    wait_for("p0 connected", 20, || peers(&bb) == 1).await;
    let mut c1 = cfg(0xA9, "127.0.0.3:0");
    c1.seeds = vec![b_addr];
    let a1 = Node::new(c1).unwrap();
    let _e1 = net::start(a1.clone()).unwrap();
    wait_for("a1 connected", 20, || peers(&bb) == 2).await;

    let mut done = 0u64;
    for seed in [0xB1u8, 0xB2] {
        wait_for("b full", 90, || peers(&bb) == 2).await;
        // A real node with a fresh id: it keeps the session alive like any peer.
        let x = Node::new(cfg(seed, "127.0.0.2:0")).unwrap();
        let (_xa, ex) = net::start(x.clone()).unwrap();
        assert!(net::dial(x.clone(), &ex, b_addr).await);
        let x_id = x.identity.id();
        wait_for("x admitted", 20, || {
            bb.net
                .lock()
                .unwrap()
                .peers
                .values()
                .any(|p| p.node_id == x_id)
        })
        .await;
        tokio::time::sleep(Duration::from_secs(11)).await;
        assert!(
            bb.net
                .lock()
                .unwrap()
                .peers
                .values()
                .any(|p| p.node_id == x_id),
            "attacker held its slot"
        );
        x.shutdown();
        ex.close(0u32.into(), b"bye");
        done += 1;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let (ev, may) = {
        let n = b.net.lock().unwrap();
        (n.evictions, n.may_evict(&ip("127.0.0.2"), Instant::now()))
    };
    eprintln!("FR2-2: {done} held connections -> {ev} evictions; attacker may still evict: {may}");
    assert_eq!(ev, done, "each held connection evicted an honest peer");
    assert!(may, "holding 10 s is never barred");
}
