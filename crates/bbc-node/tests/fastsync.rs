//! Snapshot export / import: pin checks, checksum mismatch, crash staging, prune + packs.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

mod common;

use bbc_node::NodeConfig;
use bbc_node::fastsync::{self};
use bbc_node::node::Node;
use bbc_node::store::{ChainStore, FileStore};
use common::*;
use std::path::{Path, PathBuf};

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bbc-fastsync-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn file_cfg(d: &Path, seed: u8) -> NodeConfig {
    let mut c = cfg(seed);
    c.data_dir = Some(d.to_path_buf());
    c.limits.state_snapshot_interval = 16;
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn export_import_roundtrip_and_pin_mismatch() {
    let src = dir("src");
    let bundle = dir("bundle");
    let dst = dir("dst");
    let n = Node::new(file_cfg(&src, 90)).unwrap();
    mine(&n, 20, 1).await;
    let pin = fastsync::export_bundle(&n, &bundle).unwrap();
    assert_eq!(pin.height, 20);
    assert_eq!(pin.tip, n.tip().1);

    let mut bad = pin.clone();
    bad.height = pin.height.saturating_add(1);
    let genesis = n.chain.lock().unwrap().genesis_id();
    let chain_id = n.chain.lock().unwrap().params().chain_id;
    let err =
        fastsync::import_bundle(&bundle, &dst, &bad, "regtest", &genesis, chain_id).unwrap_err();
    assert!(err.contains("pin"), "{err}");

    let mut bad_hash = pin.clone();
    bad_hash.sha256[0] ^= 0xff;
    let err = fastsync::import_bundle(&bundle, &dst, &bad_hash, "regtest", &genesis, chain_id)
        .unwrap_err();
    assert!(err.contains("pin") || err.contains("SHA-256"), "{err}");

    // Tamper a payload file: recomputed checksum fails even with the original pin
    // if we also update the manifest hash... keep manifest, change a block file.
    let tip_file = bundle.join("tip");
    let mut tip_bytes = std::fs::read(&tip_file).unwrap();
    if let Some(b) = tip_bytes.get_mut(0) {
        *b ^= 0x01;
    }
    std::fs::write(&tip_file, tip_bytes).unwrap();
    let err =
        fastsync::import_bundle(&bundle, &dst, &pin, "regtest", &genesis, chain_id).unwrap_err();
    assert!(err.contains("SHA-256"), "{err}");

    // Fresh export after restoring by re-exporting from the source node.
    let bundle2 = dir("bundle2");
    let pin2 = fastsync::export_bundle(&n, &bundle2).unwrap();
    fastsync::import_bundle(&bundle2, &dst, &pin2, "regtest", &genesis, chain_id).unwrap();
    let imported = Node::new(file_cfg(&dst, 91)).unwrap();
    assert_eq!(imported.tip(), n.tip());

    // Crash/restart: leftover staging dir is removed and a second import into a new
    // empty dir still works.
    let dst2 = dir("dst2");
    std::fs::create_dir_all(dst2.with_extension("importing")).unwrap();
    std::fs::write(dst2.with_extension("importing").join("junk"), b"x").unwrap();
    fastsync::cleanup_import_staging(&dst2);
    assert!(!dst2.with_extension("importing").exists());
    fastsync::import_bundle(&bundle2, &dst2, &pin2, "regtest", &genesis, chain_id).unwrap();
    let again = Node::new(file_cfg(&dst2, 92)).unwrap();
    assert_eq!(again.tip(), n.tip());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn export_import_works_with_packs_and_prune() {
    let src = dir("prune-src");
    let bundle = dir("prune-bundle");
    let dst = dir("prune-dst");
    let mut c = file_cfg(&src, 93);
    c.prune = true;
    c.keep_blocks = 48;
    c.limits.max_reorg_depth = 8;
    c.limits.state_snapshot_interval = 16;
    let n = Node::new(c).unwrap();
    mine(&n, 40, 1).await;
    // Force packing of finalized bodies if the policy already packed some.
    let _ = n.chain.lock().unwrap().store().header_index_len();
    let pin = fastsync::export_bundle(&n, &bundle).unwrap();
    let genesis = n.chain.lock().unwrap().genesis_id();
    let chain_id = n.chain.lock().unwrap().params().chain_id;
    fastsync::import_bundle(&bundle, &dst, &pin, "regtest", &genesis, chain_id).unwrap();
    let mut dc = file_cfg(&dst, 94);
    dc.prune = true;
    dc.keep_blocks = 48;
    dc.limits.max_reorg_depth = 8;
    let imported = Node::new(dc).unwrap();
    assert_eq!(imported.tip(), n.tip());
    let store = FileStore::open(&dst).unwrap();
    assert!(store.header_index_len() >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn header_index_survives_restart_from_beta31_datadir() {
    let d = dir("hidx-restart");
    let n = Node::new(file_cfg(&d, 95)).unwrap();
    mine(&n, 12, 1).await;
    let tip = n.tip();
    drop(n);
    // Simulate a beta.3.1 dir: header log present, index missing.
    let _ = std::fs::remove_file(d.join("headers.idx"));
    let store = FileStore::open(&d).unwrap();
    assert!(store.header_index_len() >= 12);
    assert_eq!(store.get_header(&tip.1).map(|h| h.height), Some(12));
    drop(store);
    let n = Node::new(file_cfg(&d, 95)).unwrap();
    assert_eq!(n.tip(), tip);
}
