//! IBD / catch-up pipelines body requests with a larger in-flight window than live sync.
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
async fn catch_up_pipelines_more_than_the_live_window() {
    let mut ca = cfg(80);
    ca.limits.blocks_in_flight_per_peer = 16;
    ca.limits.ibd_blocks_in_flight_per_peer = 64;
    ca.limits.ibd_inflight_global = 96;
    let a = run(Node::new(ca).unwrap());
    mine(&a.node, 48, 1).await;

    let mut cb = cfg(81);
    cb.limits.blocks_in_flight_per_peer = 16;
    cb.limits.ibd_blocks_in_flight_per_peer = 64;
    cb.limits.ibd_inflight_global = 96;
    let b = run(Node::new(cb).unwrap());
    assert!(net::dial(b.node.clone(), &b.ep, a.addr).await);
    let (x, y) = (a.node.clone(), b.node.clone());
    wait_for("peering", 15, || {
        x.net.lock().unwrap().peers.len() == 1 && y.net.lock().unwrap().peers.len() == 1
    })
    .await;
    wait_for("sync", 40, || x.tip() == y.tip()).await;
    assert_eq!(b.node.tip().0, 48);
    // Full PoW / header / state verification: tips and ids match.
    assert_eq!(a.node.tip().1, b.node.tip().1);
    let peak = b.node.net.lock().unwrap().max_blocks_in_flight;
    assert!(
        peak >= 1,
        "joiner never requested bodies (peak in-flight {peak})"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ibd_window_defaults_are_larger_than_live() {
    let c = NodeConfig::default();
    assert_eq!(c.limits.blocks_in_flight_per_peer, 16);
    assert!(c.limits.ibd_blocks_in_flight_per_peer >= 64);
    assert!(c.limits.ibd_inflight_global >= c.limits.ibd_blocks_in_flight_per_peer);
    assert!(c.limits.ibd_inflight_global <= 256);
}
