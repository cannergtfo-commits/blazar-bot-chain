//! Security recheck of 7c12d9f (fix/fork-rejoin), round 4. Regtest on loopback only; nothing
//! touches mainnet.
//!
//! FR4-1 (residual of FR3-1, expected to FAIL on 7c12d9f): the per-group share (2 evictions per
//! newcomer /16) is spread over five groups, so five /16s spend the whole node-wide budget
//! (10 per 60 s). An honest newcomer from a sixth, unused group is then refused although
//! evictable peers exist.
//!
//! FR4-2 (regression for FR3-2, passes on 7c12d9f): unvalidated Initials claiming a victim's IP
//! take at most one pending slot for that IP, and the real node there still connects.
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
use bbc_p2p::handshake::NodeId;
use bbc_p2p::transport::{SERVER_NAME, endpoint};
use std::sync::Arc;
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

fn has_peer(b: &Node, id: &NodeId) -> bool {
    b.net
        .lock()
        .unwrap()
        .peers
        .values()
        .any(|p| p.node_id == *id)
}

/// B has 11 inbound slots, full of honest peers: P0 and six more in 127.0/16, four in
/// 127.10/16. An attacker with two nodes in each of five other /16s (127.1 .. 127.5) connects
/// ten times; every connection evicts an evictable peer and no group exceeds its share of 2.
/// The honest newcomer in 127.9/16 is then refused by the node-wide budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fr4_1_five_groups_spend_the_node_wide_budget() {
    let mut cb = cfg(0x30, "127.0.0.1:0");
    cb.limits.max_inbound = 11;
    let b = Node::new(cb).unwrap();
    let (b_addr, _eb) = net::start(b.clone()).unwrap();
    let mut keep = Vec::new();
    let mut honest: Vec<String> = vec!["127.0.0.4".into()];
    honest.extend((5..=10).map(|i| format!("127.0.0.{i}")));
    honest.extend((1..=4).map(|i| format!("127.10.0.{i}")));
    for (i, ip) in honest.iter().enumerate() {
        let mut c = cfg(0x40 + u8::try_from(i).unwrap(), &format!("{ip}:0"));
        c.seeds = vec![b_addr];
        let n = Node::new(c).unwrap();
        keep.push((n.clone(), net::start(n).unwrap()));
        let bb = b.clone();
        wait_for("honest peer connected", 20, || peers(&bb) == i + 1).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert_eq!(peers(&b), 11);
    let start = Instant::now();
    let mut admitted = 0;
    for g in 1..=5u8 {
        for k in 1..=2u8 {
            let x = Node::new(cfg(0x80 + g * 4 + k, &format!("127.{g}.0.{k}:0"))).unwrap();
            let (xa, ex) = net::start(x.clone()).unwrap();
            let _ = net::dial(x.clone(), &ex, b_addr).await;
            let id = x.identity.id();
            let bb = b.clone();
            let end = tokio::time::Instant::now() + Duration::from_secs(5);
            while tokio::time::Instant::now() < end && !has_peer(&bb, &id) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if has_peer(&b, &id) {
                admitted += 1;
            }
            keep.push((x, (xa, ex)));
        }
    }
    let (ev, left) = {
        let n = b.net.lock().unwrap();
        (n.evictions, n.eviction_budget_left(Instant::now()))
    };
    eprintln!(
        "FR4-1: {admitted} attacker nodes admitted, {ev} evictions in {:?}; node-wide budget left: {left}",
        start.elapsed()
    );

    let mut ch = cfg(0xF0, "127.9.1.1:0");
    ch.seeds = vec![b_addr];
    let h = Node::new(ch).unwrap();
    let _eh = net::start(h.clone()).unwrap();
    let h_id = h.identity.id();
    let mut joined = false;
    let end = tokio::time::Instant::now() + Duration::from_secs(8);
    while tokio::time::Instant::now() < end && start.elapsed() < Duration::from_secs(50) {
        if has_peer(&b, &h_id) {
            joined = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    eprintln!("FR4-1: honest newcomer in an unused /16 joined={joined}");
    assert!(
        joined,
        "FR4-1: five attacker /16s caused {ev} evictions (2 each) and used the node-wide budget; an honest newcomer from an unused /16 could not evict (budget left: {left})"
    );
}

/// B has free slots. A relay sends eight QUIC connections' Initials from 127.0.0.9 and ignores
/// B's answers, as spoofed Initials would. They must take at most one pending slot for that
/// IP; the real node on 127.0.0.9 still connects and completes the BBC handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fr4_2_spoofed_initials_take_at_most_one_pending_slot_per_ip() {
    let b = Node::new(cfg(0xE0, "127.0.0.1:0")).unwrap();
    let (b_addr, _eb) = net::start(b.clone()).unwrap();
    let relay_in = tokio::net::UdpSocket::bind("127.0.0.200:0").await.unwrap();
    let relay_addr = relay_in.local_addr().unwrap();
    let relay_out = tokio::net::UdpSocket::bind("127.0.0.9:0").await.unwrap();
    relay_out.connect(b_addr).await.unwrap();
    let relay_out = Arc::new(relay_out);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, _)) = relay_in.recv_from(&mut buf).await {
            let _ = relay_out.send(&buf[..n]).await;
        }
    });
    let cl = endpoint("127.0.0.201:0".parse().unwrap(), Duration::from_secs(30)).unwrap();
    for _ in 0..8 {
        let c = cl.connect(relay_addr, SERVER_NAME).unwrap();
        tokio::spawn(async move {
            let _ = c.await;
        });
    }
    tokio::time::sleep(Duration::from_millis(700)).await;
    let victim_slots = b
        .net
        .lock()
        .unwrap()
        .pending_inbound
        .get(&"127.0.0.9".parse().unwrap())
        .copied()
        .unwrap_or(0);
    eprintln!("FR4-2: pending slots held by the spoofed 127.0.0.9: {victim_slots}");
    assert!(
        victim_slots <= 1,
        "spoofed Initials hold {victim_slots} slots"
    );

    let v = Node::new(cfg(0xE1, "127.0.0.9:0")).unwrap();
    let (_va, vep) = net::start(v.clone()).unwrap();
    assert!(net::dial(v.clone(), &vep, b_addr).await, "real node dials");
    let v_id = v.identity.id();
    let bb = b.clone();
    wait_for("real node on the victim IP admitted", 15, || {
        has_peer(&bb, &v_id)
    })
    .await;
}
