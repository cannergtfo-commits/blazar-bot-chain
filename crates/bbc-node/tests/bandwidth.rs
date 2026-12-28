//! Per-peer gossip dedup and the configurable serve-byte cap (IBD / block relay exempt).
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tx_gossip_is_deduped_and_block_relay_still_works() {
    let a = run(node(100));
    let b = run(node(101));
    assert!(net::dial(a.node.clone(), &a.ep, b.addr).await);
    let (x, y) = (a.node.clone(), b.node.clone());
    wait_for("peering", 15, || {
        x.net.lock().unwrap().peers.len() == 1 && y.net.lock().unwrap().peers.len() == 1
    })
    .await;

    let alice = user(1);
    let tx = transfer(&a.node, &alice, 0, payout(9), 1_000);
    let w = a.node.submit_tx(tx, None).unwrap();
    wait_for("tx relay", 15, || {
        y.chain.lock().unwrap().mempool.contains_wtxid(&w)
    })
    .await;
    // B already knows the tx; a second local submit on A must not require a new fetch.
    let _ = a
        .node
        .submit_tx(transfer(&a.node, &alice, 0, payout(9), 1_000), None);
    mine(&a.node, 1, 2).await;
    wait_for("block relay", 15, || x.tip() == y.tip()).await;
    assert_eq!(a.node.tip().0, 1);

    // Known-tx set on the peer is populated (dedup state).
    let known = b
        .node
        .net
        .lock()
        .unwrap()
        .peers
        .values()
        .any(|p| p.known_txs.contains(&w));
    assert!(known, "peer did not remember the relayed tx");
}

#[test]
fn bandwidth_caps_have_safe_defaults_and_range_checks() {
    let c = NodeConfig::default();
    assert!(c.limits.peer_bytes_per_sec >= 1_000_000.0);
    assert!(c.limits.peer_serve_bytes_per_sec >= 100_000.0);
    assert!(c.limits.getheaders_idle_secs >= 10);
    let mut bad = NodeConfig::default();
    bad.limits.peer_serve_bytes_per_sec = 1.0;
    assert!(bad.validate().is_err());
    let mut ok = NodeConfig::default();
    ok.limits.peer_serve_bytes_per_sec = 512.0 * 1024.0;
    ok.limits.getheaders_idle_secs = 30;
    assert!(ok.validate().is_ok());
}
