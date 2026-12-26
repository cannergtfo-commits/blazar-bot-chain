//! Pruned retention, packfiles, restart from snapshot + remaining bodies, RPC not-found
//! on pruned heights, and backward-compatible reads of loose block files.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::panic
)]

mod common;

use bbc_node::NodeConfig;
use bbc_node::node::Node;
use bbc_node::rpc::NodeBackend;
use bbc_node::store::{ChainStore, FileStore};
use bbc_rpc::backend::{BlockRef, StateBackend};
use bbc_state::StateWrite;
use bbc_types::Hash32;
use common::*;
use std::path::{Path, PathBuf};

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bbc-prune-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn prune_conf(d: &Path, seed: u8) -> NodeConfig {
    let mut c = cfg(seed);
    c.data_dir = Some(d.to_path_buf());
    c.prune = true;
    c.keep_blocks = 48;
    c.limits.max_reorg_depth = 8;
    c.limits.state_snapshot_interval = 16;
    c.limits.state_snapshots_kept = 2;
    c
}

fn archive_conf(d: &Path, seed: u8) -> NodeConfig {
    let mut c = cfg(seed);
    c.data_dir = Some(d.to_path_buf());
    c.prune = false;
    c.keep_blocks = 0;
    c.limits.max_reorg_depth = 8;
    c.limits.state_snapshot_interval = 16;
    c.limits.state_snapshots_kept = 2;
    c
}

fn active_ids(n: &Node) -> Vec<Hash32> {
    let c = n.chain.lock().unwrap();
    (0..=c.tip_height())
        .map(|h| c.active_at(h).unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prune_keeps_floor_and_restarts_from_snapshot() {
    let d = dir("restart");
    let n = Node::new(prune_conf(&d, 201)).unwrap();
    mine(&n, 80, 1).await;
    let (tip, from, keep) = {
        let c = n.chain.lock().unwrap();
        (c.tip_height(), c.bodies_from_height(), c.keep_blocks())
    };
    assert_eq!(tip, 80);
    assert_eq!(keep, 48);
    assert_eq!(from, 80 - 48 + 1);
    let ids = active_ids(&n);
    {
        let c = n.chain.lock().unwrap();
        // Bodies below the window are gone; headers remain.
        assert!(c.store().get_block(&ids[1]).is_none());
        assert!(c.store().get_header(&ids[1]).is_some());
        assert!(c.store().get_block(&ids[from as usize]).is_some());
        assert!(c.store().get_block(&ids[80]).is_some());
        // Retention floor: we never drop the newest keep_blocks bodies.
        let kept = (1..=80)
            .filter(|h| c.store().has_block(&ids[*h as usize]))
            .count();
        assert!(kept >= 48, "kept {kept}");
    }
    let root = n.chain.lock().unwrap().state().state_root();
    drop(n);

    let n = Node::new(prune_conf(&d, 201)).unwrap();
    let r = n.recovery().unwrap().0.clone();
    assert!(r.snapshot.is_some(), "{r:?}");
    assert!(!r.truncated, "{r:?}");
    assert_eq!(n.tip().0, 80);
    assert_eq!(n.chain.lock().unwrap().state().state_root(), root);
    // Can still extend the chain after a pruned restart.
    mine(&n, 2, 1).await;
    assert_eq!(n.tip().0, 82);
    drop(n);
    let _ = std::fs::remove_dir_all(&d);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn archive_mode_keeps_every_body_and_packs_finalized() {
    let d = dir("archive");
    let n = Node::new(archive_conf(&d, 202)).unwrap();
    mine(&n, 50, 1).await;
    let ids = active_ids(&n);
    {
        let c = n.chain.lock().unwrap();
        assert!(c.archive_mode());
        for id in ids.iter().skip(1) {
            assert!(
                c.store().get_block(id).is_some(),
                "archive must keep bodies"
            );
        }
    }
    drop(n);
    // recommended_confirmations = 8+20 = 28, so height 1 is packed; the loose file is gone.
    let loose = d.join("blocks").join(format!("{}.blk", ids[1].to_hex()));
    assert!(!loose.exists(), "finalized block should live in a packfile");
    let fs = FileStore::open(&d).unwrap();
    assert!(fs.get_block(&ids[1]).is_some());
    assert!(fs.get_block(&ids[50]).is_some());
    drop(fs);

    let n = Node::new(archive_conf(&d, 202)).unwrap();
    assert_eq!(n.tip().0, 50);
    assert!(n.recovery().unwrap().0.snapshot.is_some());
    drop(n);
    let _ = std::fs::remove_dir_all(&d);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rpc_reports_pruned_heights_as_not_found() {
    let d = dir("rpc");
    let n = Node::new(prune_conf(&d, 203)).unwrap();
    mine(&n, 70, 1).await;
    let be = NodeBackend::new(n.clone());
    let info = be.chain_info();
    let st = info.storage.expect("storage advertised");
    assert!(st.prune);
    assert_eq!(st.keep_blocks, 48);
    assert!(st.bodies_from_height > 1);
    assert!(be.block(BlockRef::Height(1)).is_err());
    assert!(be.block(BlockRef::Height(70)).is_ok());
    // Logs over a pruned height must not panic or fail the process.
    let logs = be.logs(&bbc_rpc::backend::LogQuery {
        from_height: 1,
        to_height: 70,
        contract: None,
        topic: None,
        limit: 10,
        start: bbc_rpc::backend::LogPos {
            height: 1,
            tx: 0,
            log: 0,
        },
    });
    assert!(logs.is_ok(), "{logs:?}");
    drop(n);
    let _ = std::fs::remove_dir_all(&d);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loose_block_files_from_an_older_dir_still_load() {
    let d = dir("compat");
    let n = Node::new(archive_conf(&d, 204)).unwrap();
    mine(&n, 6, 1).await;
    let ids = active_ids(&n);
    drop(n);
    // Simulate a pre-packfile data dir: bodies only as loose files, no packs/index.
    let _ = std::fs::remove_dir_all(d.join("packs"));
    for id in ids.iter().skip(1) {
        let p = d.join("blocks").join(format!("{}.blk", id.to_hex()));
        if !p.exists() {
            // Height 6 may still be loose (inside the confirmation window).
            panic!("expected loose file for {}", id.to_hex());
        }
    }
    let n = Node::new(archive_conf(&d, 204)).unwrap();
    assert_eq!(n.tip().0, 6);
    let c = n.chain.lock().unwrap();
    assert!(c.store().get_block(&ids[3]).is_some());
    drop(c);
    drop(n);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn prune_floor_is_enforced_in_config() {
    let floor = NodeConfig::from_toml(
        "network = \"regtest\"\n[limits]\nmax_reorg_depth = 8\nstate_snapshot_interval = 16\n",
    )
    .unwrap()
    .prune_floor()
    .unwrap();
    assert!(floor >= 48, "floor {floor}");
    let too_small = format!(
        "network = \"regtest\"\nprune = true\nkeep_blocks = {}\n[limits]\nmax_reorg_depth = 8\nstate_snapshot_interval = 16\n",
        floor.saturating_sub(1)
    );
    assert!(NodeConfig::from_toml(&too_small).is_err());
    let ok = format!(
        "network = \"regtest\"\nprune = true\nkeep_blocks = {floor}\n[limits]\nmax_reorg_depth = 8\nstate_snapshot_interval = 16\n"
    );
    assert!(NodeConfig::from_toml(&ok).is_ok());
}
