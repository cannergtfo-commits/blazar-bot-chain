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
