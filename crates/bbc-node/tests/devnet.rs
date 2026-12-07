//! T8 acceptance: a 4-node devnet (in process, real PQ-hybrid QUIC on loopback, file
//! stores) mines 100 blocks, survives the kill and restart of one node and a network
//! partition, and converges on the most-work chain.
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
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Member {
    node: Arc<Node>,
    addr: SocketAddr,
    ep: quinn::Endpoint,
    seed: u8,
    dir: PathBuf,
}

fn member_cfg(seed: u8, dir: &std::path::Path, port: u16) -> NodeConfig {
    let mut c = cfg(seed);
    c.data_dir = Some(dir.to_path_buf());
    c.p2p_bind = SocketAddr::from(([127, 0, 0, 1], port));
    c
}

fn start(seed: u8, dir: PathBuf, port: u16) -> Member {
    let node = Node::new(member_cfg(seed, &dir, port)).unwrap();
    let (addr, ep) = net::start(node.clone()).unwrap();
    Member {
        node,
        addr,
        ep,
        seed,
        dir,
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

fn connected(a: &Node, b: &Node) -> bool {
    let id = b.identity.id();
    a.net
        .lock()
        .unwrap()
        .peers
        .values()
        .any(|p| p.node_id == id)
}

async fn link(a: &Member, b: &Member) {
    if connected(&a.node, &b.node) {
        return;
    }
    let _ = net::dial(a.node.clone(), &a.ep, b.addr).await;
    let (x, y) = (a.node.clone(), b.node.clone());
    wait_for("link", 20, || connected(&x, &y) && connected(&y, &x)).await;
}

/// Cut every connection between `a` and `b` and keep it cut (node-id bans both ways).
fn cut(a: &Member, b: &Member) {
    for (x, y) in [(&a.node, &b.node), (&b.node, &a.node)] {
        let mut n = x.net.lock().unwrap();
        n.bans
            .ban_id(y.identity.id(), Instant::now(), Duration::from_secs(3_600));
        let id = y.identity.id();
        for p in n.peers.values().filter(|p| p.node_id == id) {
            p.close.notify_one();
        }
    }
}

fn heal(a: &Member, b: &Member) {
    a.node
        .net
        .lock()
        .unwrap()
        .bans
        .unban_id(&b.node.identity.id());
    b.node
        .net
        .lock()
        .unwrap()
        .bans
        .unban_id(&a.node.identity.id());
}

fn tips(ms: &[&Member]) -> Vec<(u64, bbc_types::Hash32)> {
    ms.iter().map(|m| m.node.tip()).collect()
}

async fn converge(what: &str, ms: &[&Member], secs: u64) {
    let nodes: Vec<Arc<Node>> = ms.iter().map(|m| m.node.clone()).collect();
    wait_for(what, secs, || {
        let t: Vec<_> = nodes.iter().map(|n| n.tip()).collect();
        t.windows(2).all(|w| w[0] == w[1])
    })
    .await;
}

fn free_port() -> u16 {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn four_node_devnet_mines_100_survives_restart_and_partition() {
    let root = std::env::temp_dir().join(format!("bbc-devnet-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let mk = |s: u8| start(s, root.join(format!("n{s}")), free_port());
    let a = mk(41);
    let b = mk(42);
    let c = mk(43);
    let mut d = mk(44);

    // Full mesh.
    link(&a, &b).await;
    link(&a, &c).await;
    link(&a, &d).await;
    link(&b, &c).await;
    link(&b, &d).await;
    link(&c, &d).await;

    // 1. Mine 100 blocks, round-robin over all four miners; everyone follows.
    for i in 0..100u32 {
        let m = [&a, &b, &c, &d][(i % 4) as usize];
        let before = m.node.tip().0;
        mine(&m.node, 1, m.seed).await;
        assert_eq!(m.node.tip().0, before + 1);
        // Keep miners on the shared tip so the chain is linear (no self-made forks).
        converge("block relay", &[&a, &b, &c, &d], 30).await;
    }
    assert_eq!(a.node.tip().0, 100);
    let at_100 = a.node.tip();

    // 2. Kill D, mine 10 more without it, restart D from its data dir.
    d.node.shutdown();
    d.ep.close(0u32.into(), b"kill");
    let (dseed, ddir, dport) = (d.seed, d.dir.clone(), d.addr.port());
    let dead = d.node.clone();
    wait_for("D gone", 20, || {
        !connected(&a.node, &dead) && !connected(&b.node, &dead) && !connected(&c.node, &dead)
    })
    .await;
    drop(d);
    drop(dead);
    mine(&a.node, 10, 41).await;
    converge("A-B-C", &[&a, &b, &c], 30).await;
    assert_eq!(a.node.tip().0, 110);
    // Give the old endpoint a moment to release the UDP port, then restart.
    tokio::time::sleep(Duration::from_millis(200)).await;
    d = start(dseed, ddir, dport);
    // Recovered from disk, before any peer: at least the 100 blocks it had.
    assert!(
        d.node.tip().0 >= 100,
        "restart lost blocks: {:?}",
        d.node.tip()
    );
    assert_eq!(
        d.node.chain.lock().unwrap().active_at(100),
        Some(at_100.1),
        "restart recovered a different chain"
    );
    link(&d, &a).await;
    link(&d, &b).await;
    link(&d, &c).await;
    converge("restart catch-up", &[&a, &b, &c, &d], 60).await;
    assert_eq!(d.node.tip().0, 110);

    // 3. Partition {A,B} | {C,D}. Each side mines; {C,D} mines more work.
    for (x, y) in [(&a, &c), (&a, &d), (&b, &c), (&b, &d)] {
        cut(x, y);
    }
    wait_for("partition", 20, || {
        !connected(&a.node, &c.node)
            && !connected(&a.node, &d.node)
            && !connected(&b.node, &c.node)
            && !connected(&b.node, &d.node)
    })
    .await;
    for _ in 0..3 {
        mine(&a.node, 1, 41).await;
        converge("side AB", &[&a, &b], 30).await;
    }
    for i in 0..6 {
        let m = if i % 2 == 0 { &c } else { &d };
        mine(&m.node, 1, m.seed).await;
        converge("side CD", &[&c, &d], 30).await;
    }
    let ab = a.node.tip();
    let cd = c.node.tip();
    assert_ne!(ab, cd, "the sides must have diverged");
    assert_eq!(ab.0, 113);
    assert_eq!(cd.0, 116);

    // 4. Heal; everyone reorgs to the heavier side.
    for (x, y) in [(&a, &c), (&a, &d), (&b, &c), (&b, &d)] {
        heal(x, y);
    }
    link(&a, &c).await;
    link(&b, &d).await;
    converge("heal", &[&a, &b, &c, &d], 60).await;
    assert_eq!(tips(&[&a, &b, &c, &d]), vec![cd; 4]);
    // Nobody was banned for honest behaviour.
    for m in [&a, &b, &c, &d] {
        assert_eq!(m.node.net.lock().unwrap().bans_issued, 0);
    }

    // The stored chains agree with the active chains.
    for m in [&a, &b, &c, &d] {
        assert_eq!(active_blocks(&m.node).len(), 116);
    }
    for m in [&a, &b, &c, &d] {
        m.node.shutdown();
    }
    drop((a, b, c, d));
    let _ = std::fs::remove_dir_all(&root);
}
