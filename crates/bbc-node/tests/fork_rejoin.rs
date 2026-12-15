//! Fork rejoin and reconnect (Dec 2026 mainnet incident): a node that mined a private
//! side branch while cut off must rejoin the main chain on reconnect without either side
//! dropping the connection; a node whose seed dial failed must keep redialling it (with
//! backoff) instead of forgetting it; and inbound eviction must not ping-pong between two
//! nodes that keep redialling a full peer.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

mod common;

use bbc_node::net;
use bbc_node::node::Node;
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

fn peer_keys(n: &Node) -> Vec<u64> {
    let mut k: Vec<u64> = n.net.lock().unwrap().peers.keys().copied().collect();
    k.sort_unstable();
    k
}

/// The incident: A and B share a chain, A then mines an 18-block private branch while B
/// extends the main chain by 25. When A reconnects (A dials, as the stuck node did) it
/// must reorg onto B's chain over the same connection: no disconnect on either side.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_branch_rejoins_main_chain_without_disconnect() {
    let a = run(node(90));
    let b = run(node(91));
    mine(&a.node, 3, 1).await;
    feed(&b.node, 999, &active_blocks(&a.node)).await;
    assert_eq!(a.node.tip(), b.node.tip());
    mine(&a.node, 18, 1).await; // A's private branch: heights 4..=21
    mine(&b.node, 25, 2).await; // the main chain: heights 4..=28
    let main_tip = b.node.tip();
    assert_eq!(main_tip.0, 28);
    assert_ne!(a.node.tip(), main_tip);

    assert!(net::dial(a.node.clone(), &a.ep, b.addr).await);
    let (x, y) = (a.node.clone(), b.node.clone());
    wait_for("peering", 15, || peers(&x) == 1 && peers(&y) == 1).await;
    let (ka, kb) = (peer_keys(&a.node), peer_keys(&b.node));
    // Sample the connection while A reorgs: it must never drop.
    let end = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut converged = false;
    while tokio::time::Instant::now() < end {
        assert_eq!(
            peer_keys(&a.node),
            ka,
            "A dropped the connection during the reorg"
        );
        assert_eq!(
            peer_keys(&b.node),
            kb,
            "B dropped the connection during the reorg"
        );
        if a.node.tip() == main_tip {
            converged = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(converged, "A did not reorg onto the main chain");
    // Still connected (same connection) a few ticks later, and nobody was scored.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(peer_keys(&a.node), ka);
    assert_eq!(peer_keys(&b.node), kb);
    assert_eq!(a.node.net.lock().unwrap().bans_issued, 0);
    assert_eq!(b.node.net.lock().unwrap().bans_issued, 0);
    // A new block on the main chain still reaches A over that connection.
    mine(&b.node, 1, 2).await;
    let t = b.node.tip();
    wait_for("relay after rejoin", 15, || x.tip() == t).await;
}

/// A seed whose dial fails (here: it refuses inbound) is not forgotten: once it accepts
/// connections again the node reconnects on its own. Before the fix a single failed dial
/// removed the seed from the address manager for good, so a node that lost its only peer
/// to a network blip stayed isolated (and kept mining alone) until restarted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_seed_dial_is_retried_with_backoff() {
    // The seed first refuses every inbound connection (no inbound slots).
    let mut c0 = cfg(92);
    c0.limits.max_inbound = 0;
    let b0 = run(Node::new(c0).unwrap());
    let seed_addr = b0.addr;

    let mut ca = cfg(93);
    ca.seeds = vec![seed_addr];
    let a = run(Node::new(ca).unwrap());
    let x = a.node.clone();
    wait_for("a refused seed dial", 15, || {
        x.net
            .lock()
            .unwrap()
            .redial_state(&seed_addr)
            .is_some_and(|m| m.failures >= 1)
    })
    .await;
    assert_eq!(peers(&a.node), 0);

    // The seed restarts on the same address and now accepts connections.
    b0.node.shutdown();
    b0.ep.close(0u32.into(), b"restart");
    b0.ep.wait_idle().await;
    drop(b0);
    let mut c1 = cfg(94);
    c1.p2p_bind = seed_addr;
    let mut b1 = None;
    for _ in 0..50 {
        if let Ok(n) = Node::new(c1.clone())
            && let Ok((addr, ep)) = net::start(n.clone())
        {
            b1 = Some(Running { node: n, addr, ep });
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let b1 = b1.expect("rebind the seed address");
    assert_eq!(b1.addr, seed_addr);
    let y = b1.node.clone();
    wait_for("reconnect to the seed", 30, || {
        peers(&x) == 1 && peers(&y) == 1
    })
    .await;
    // A stable connection is not penalised: the address is still known.
    assert!(a.node.net.lock().unwrap().is_seed(&seed_addr));
}

/// Seen live on the mainnet seed (inbound slots full): two nodes keep redialling it. The
/// newcomer evicts the other once; the evicted node's redial must then be refused (not
/// evict in turn), so the connections settle instead of swapping every half second. P0
/// connects first and holds the protected "oldest in its network group" slot (every peer
/// here is on loopback, one group), so A1 and A2 compete for the second slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inbound_eviction_does_not_ping_pong() {
    let mut cb = cfg(95);
    cb.limits.max_inbound = 2;
    let b = run(Node::new(cb).unwrap());
    let mut c0 = cfg(98);
    c0.seeds = vec![b.addr];
    let p0 = run(Node::new(c0).unwrap());
    let x0 = p0.node.clone();
    wait_for("p0 connected", 15, || peers(&x0) == 1).await;
    let mut c1 = cfg(96);
    c1.seeds = vec![b.addr];
    let a1 = run(Node::new(c1).unwrap());
    let x1 = a1.node.clone();
    wait_for("a1 connected", 15, || peers(&x1) == 1).await;
    let mut c2 = cfg(97);
    c2.seeds = vec![b.addr];
    let a2 = run(Node::new(c2).unwrap());
    let x2 = a2.node.clone();
    // Count connection flips of A1 and A2 over 8 s.
    let mut flips = 0u32;
    let mut last = (peers(&x1), peers(&x2));
    let end = tokio::time::Instant::now() + Duration::from_secs(8);
    while tokio::time::Instant::now() < end {
        let now = (peers(&x1), peers(&x2));
        if now != last {
            flips += 1;
            last = now;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let ev = b.node.net.lock().unwrap().evictions;
    assert!(ev <= 1, "evictions: {ev}");
    assert!(flips <= 3, "connections kept swapping: {flips} flips");
    assert_eq!(peers(&b.node), 2);
    assert_eq!(peers(&p0.node), 1, "the protected oldest peer stays");
}
