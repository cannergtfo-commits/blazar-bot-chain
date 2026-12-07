//! IBD presync (T8 side-branch low-work limits): below `min_chain_work` a node stores no
//! header until one sync peer's chain has proven that much work; a peer whose chain ends
//! short is dropped (not banned); the depth rule cannot lock out the honest chain.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

mod common;

use bbc_node::chain::HeaderReject;
use bbc_node::node::{HeaderOutcome, Node};
use bbc_node::{NodeConfig, net};
use common::*;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

fn work_hex(n: &Node) -> String {
    let w = n.chain.lock().unwrap().best_work();
    format!("{w:x}")
}

fn ibd_node(seed: u8, min_work_hex: String, depth: u64) -> Arc<Node> {
    let mut c: NodeConfig = cfg(seed);
    c.min_chain_work = Some(min_work_hex);
    c.limits.max_reorg_depth = depth;
    c.limits.max_fork_header_depth = depth;
    Node::new(c).unwrap()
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

struct Running {
    node: Arc<Node>,
    addr: SocketAddr,
    ep: quinn::Endpoint,
}

fn run(node: Arc<Node>) -> Running {
    let (addr, ep) = net::start(node.clone()).unwrap();
    Running { node, addr, ep }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn short_chain_peer_is_dropped_and_honest_chain_syncs_after_presync() {
    let honest = run(node(60));
    mine(&honest.node, 30, 1).await;
    let short = run(node(61));
    mine(&short.node, 12, 2).await;
    let min = work_hex(&honest.node);

    let b = run(ibd_node(62, min, 1_000));
    assert!(b.node.in_ibd());
    // 1. The short-chain peer gets the sync slot first; its chain ends below min work.
    assert!(net::dial(b.node.clone(), &b.ep, short.addr).await);
    let (bn, sn) = (b.node.clone(), short.node.clone());
    let sid = sn.identity.id();
    wait_for("short peer dropped", 20, || {
        !bn.net
            .lock()
            .unwrap()
            .peers
            .values()
            .any(|p| p.node_id == sid)
            && bn.sync_peer().is_none()
    })
    .await;
    // Nothing of it was stored (presync keeps only sparse commitments), nobody banned.
    assert_eq!(b.node.chain.lock().unwrap().index().len(), 1);
    assert_eq!(b.node.tip().0, 0);
    assert_eq!(b.node.net.lock().unwrap().bans_issued, 0);

    // 2. The honest peer: presync proves min work, redownload stores, bodies follow.
    assert!(net::dial(b.node.clone(), &b.ep, honest.addr).await);
    let hn = honest.node.clone();
    wait_for("ibd complete", 30, || bn.tip() == hn.tip()).await;
    assert!(!b.node.in_ibd());
    assert_eq!(b.node.tip().0, 30);
    assert_eq!(b.node.net.lock().unwrap().bans_issued, 0);
    // The slot is freed once IBD is over.
    wait_for("slot freed", 10, || bn.sync_peer().is_none()).await;
    // And the node now follows new blocks normally.
    mine(&honest.node, 1, 1).await;
    wait_for("follow", 15, || bn.tip() == hn.tip()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn depth_rule_is_off_in_ibd_so_a_stored_low_work_branch_cannot_lock_out() {
    // A node in IBD that (via the local API) holds a 12-header branch must still accept
    // the honest 30-header branch forking at genesis, even with max_reorg_depth = 2.
    let honest = node(63);
    mine(&honest, 30, 1).await;
    let short = node(64);
    mine(&short, 12, 2).await;
    let b = ibd_node(65, work_hex(&honest), 2);
    for blk in active_blocks(&short) {
        assert!(matches!(
            b.process_header(9, blk.header.clone()).await,
            HeaderOutcome::Added(_)
        ));
    }
    let hon = active_blocks(&honest);
    for blk in &hon {
        let o = b.process_header(8, blk.header.clone()).await;
        assert!(matches!(o, HeaderOutcome::Added(_)), "{o:?}");
    }
    assert!(!b.in_ibd());
    // Outside IBD the depth rule applies again.
    let late = node(66);
    mine(&late, 1, 3).await;
    assert_eq!(
        b.process_header(9, active_blocks(&late)[0].header.clone())
            .await,
        HeaderOutcome::Rejected(HeaderReject::TooDeep)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outbound_peer_is_preferred_and_inbound_only_is_a_fallback() {
    let honest = run(node(67));
    mine(&honest.node, 5, 1).await;
    let short = run(node(69));
    mine(&short.node, 2, 2).await;
    let b = run(ibd_node(68, work_hex(&honest.node), 1_000));
    // B dials the short-chain node (outbound) and the honest node dials B (inbound):
    // while the outbound peer exists, the inbound one does not get the slot.
    assert!(net::dial(b.node.clone(), &b.ep, short.addr).await);
    let bn = b.node.clone();
    wait_for("outbound peered", 15, || {
        bn.net.lock().unwrap().peers.len() == 1
    })
    .await;
    // Only the outbound peer may hold the slot at this point.
    if let Some((k, _)) = b.node.sync_peer() {
        assert!(!b.node.net.lock().unwrap().peers[&k].inbound);
    }
    // The short peer ends below min work and is dropped; then the honest node connects
    // inbound and, with no eligible outbound peer, B falls back to it and syncs.
    let sid = short.node.identity.id();
    // (It may be redialled later from the address book, but it is skipped for the slot.)
    wait_for("short skipped", 20, || bn.presync_skipped(&sid)).await;
    assert_eq!(b.node.tip().0, 0);
    assert!(net::dial(honest.node.clone(), &honest.ep, b.addr).await);
    let hn = honest.node.clone();
    wait_for("ibd via inbound fallback", 30, || bn.tip() == hn.tip()).await;
    assert_eq!(b.node.net.lock().unwrap().bans_issued, 0);
}
