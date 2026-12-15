//! Security recheck of cfe0306 (fix/fork-rejoin), round 5. Regtest on loopback only; nothing
//! touches mainnet.
//!
//! FR5-1 (expected to FAIL on cfe0306): "is this a new network group" is decided from the
//! inbound peers connected right now (`NetState::is_new_group`). An attacker that disconnects
//! its only peer in a /16 makes that /16 "new" again, so its second newcomer there spends the
//! reserved budget too. Five /16s (two evictions each, the per-group share) therefore still
//! drain the whole node-wide budget of 10, as before the reserve, and an honest newcomer from an
//! unused /16 is refused.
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

async fn poll(secs: u64, mut f: impl FnMut() -> bool) -> bool {
    let end = tokio::time::Instant::now() + Duration::from_secs(secs);
    while tokio::time::Instant::now() < end {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    f()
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

/// B has 11 inbound slots, full of honest peers (P0 and six more in 127.0/16, four in
/// 127.10/16). For each of five other /16s (127.1 .. 127.5) the attacker connects once, leaves
/// (the /16 has no inbound peer again), the slot is refilled, and it connects once more from
/// another address of the same /16. That is ten evictions, each from a "new" group, two per
/// group. The honest newcomer in the unused 127.9/16 is then refused by the node-wide budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fr5_1_group_flipping_defeats_the_reserve() {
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
    let mut fillers = 0u8;
    for g in 1..=5u8 {
        for k in 1..=2u8 {
            let x = Node::new(cfg(0x80 + g * 4 + k, &format!("127.{g}.0.{k}:0"))).unwrap();
            let (xa, ex) = net::start(x.clone()).unwrap();
            let _ = net::dial(x.clone(), &ex, b_addr).await;
            let id = x.identity.id();
            let bb = b.clone();
            if poll(5, || has_peer(&bb, &id)).await {
                admitted += 1;
            }
            if k == 1 {
                // Leave: 127.g/16 hosts no inbound peer again. Then refill the free slot so
                // the next newcomer has to evict (the evicted honest peers redial into it, or
                // a filler from an attacker-owned group does).
                x.shutdown();
                ex.close(0u32.into(), b"bye");
                let bb = b.clone();
                assert!(poll(5, || !has_peer(&bb, &id)).await, "attacker left");
                let bb = b.clone();
                if !poll(3, || peers(&bb) == 11).await {
                    fillers += 1;
                    let f =
                        Node::new(cfg(0xA0 + fillers, &format!("127.30.0.{fillers}:0"))).unwrap();
                    let (fa, fe) = net::start(f.clone()).unwrap();
                    let _ = net::dial(f.clone(), &fe, b_addr).await;
                    let bb = b.clone();
                    assert!(poll(5, || peers(&bb) == 11).await, "slot refilled");
                    keep.push((f, (fa, fe)));
                }
            }
            keep.push((x, (xa, ex)));
        }
    }
    let (ev, left) = {
        let n = b.net.lock().unwrap();
        (n.evictions, n.eviction_budget_left(Instant::now()))
    };
    eprintln!(
        "FR5-1: {admitted} attacker nodes admitted ({fillers} fillers), {ev} evictions in {:?}; node-wide budget left: {left}",
        start.elapsed()
    );

    let mut ch = cfg(0xF0, "127.9.1.1:0");
    ch.seeds = vec![b_addr];
    let h = Node::new(ch).unwrap();
    let _eh = net::start(h.clone()).unwrap();
    let h_id = h.identity.id();
    let joined = poll(8, || has_peer(&b, &h_id)).await;
    eprintln!("FR5-1: honest newcomer in an unused /16 joined={joined}");
    assert!(
        joined,
        "FR5-1: five attacker /16s (each flipped to a new group between its two connections) caused {ev} evictions and used the whole budget including the reserve; an honest newcomer from an unused /16 could not evict (budget left: {left})"
    );
}
