//! e2e P4: the pre-PoW fork-depth bound after a restart from a persistent state snapshot
//! (the reorg guard after a restart: `guard_survives_a_snapshot_restart`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

mod common;

use bbc_node::NodeConfig;
use bbc_node::chain::HeaderReject;
use bbc_node::node::{HeaderOutcome, Node};
use common::*;
use std::path::{Path, PathBuf};

fn test_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bbc-depth-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn conf(dir: Option<&Path>, seed: u8) -> NodeConfig {
    let mut c = NodeConfig {
        data_dir: dir.map(Path::to_path_buf),
        ..cfg(seed)
    };
    c.limits.state_snapshot_interval = 16;
    c.limits.state_snapshots_kept = 2;
    c.limits.max_reorg_depth = 16;
    c.limits.max_fork_header_depth = 16;
    c
}

async fn run(restart: bool) -> HeaderOutcome {
    let dir = test_dir(if restart { "restart" } else { "live" });
    // shared prefix of 17 blocks
    let x = Node::new(conf(Some(&dir), 70)).unwrap();
    mine(&x, 17, 1).await;
    let y = Node::new(conf(None, 71)).unwrap();
    feed(&y, 1, &active_blocks(&x)).await;
    mine(&x, 20, 1).await; // X: 37
    mine(&y, 30, 2).await; // Y: 47 (more work), fork point 17 → 20 deep for X
    let x = if restart {
        drop(x);
        Node::new(conf(Some(&dir), 70)).unwrap()
    } else {
        x
    };
    assert_eq!(x.tip().0, 37);
    let yb = active_blocks(&y);
    let first = yb[17].header.clone(); // height 18
    assert_eq!(first.height, 18);
    let o = x.process_header(9, first).await;
    let _ = std::fs::remove_dir_all(&dir);
    o
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn too_deep_fork_refused_live() {
    assert_eq!(
        run(false).await,
        HeaderOutcome::Rejected(HeaderReject::TooDeep)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn too_deep_fork_refused_after_snapshot_restart() {
    assert_eq!(
        run(true).await,
        HeaderOutcome::Rejected(HeaderReject::TooDeep)
    );
}

/// The reorg guard (activation policy) after a snapshot restart: with only the guard at
/// 16 (header bound at its default 1,000), the 20-deep heavier branch is verified, then
/// parked instead of adopted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guard_survives_a_snapshot_restart() {
    let dir = test_dir("guard");
    let mk = |d: Option<&Path>, seed: u8| {
        let mut c = conf(d, seed);
        c.limits.max_fork_header_depth = 1_000;
        c.min_chain_work = Some("1".into());
        c
    };
    let x = Node::new(mk(Some(&dir), 72)).unwrap();
    mine(&x, 17, 1).await;
    let y = Node::new(mk(None, 73)).unwrap();
    feed(&y, 1, &active_blocks(&x)).await;
    mine(&x, 20, 1).await;
    mine(&y, 30, 2).await;
    drop(x);
    let x = Node::new(mk(Some(&dir), 72)).unwrap();
    assert_eq!(x.tip().0, 37);
    let mut refused = false;
    for b in &active_blocks(&y)[17..] {
        if x.process_header(9, b.header.clone()).await
            == HeaderOutcome::Rejected(HeaderReject::ReorgRefused)
        {
            refused = true;
            break;
        }
    }
    assert!(refused);
    assert_eq!(x.tip().0, 37);
    assert_eq!(x.reorg_status().refused_total, 1);
    let _ = std::fs::remove_dir_all(&dir);
}
