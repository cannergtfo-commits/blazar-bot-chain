//! Regression tests for the beta.3 wire-compatible fixes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

mod common;

use bbc_node::node::{Node, release_checkpoint, release_min_chain_work};
use bbc_node::store::{ChainStore, FileStore};
use bbc_node::{NodeConfig, net};
use bbc_p2p::handshake::{NodeIdentity, Role};
use bbc_p2p::transport::{SERVER_NAME, endpoint, handshake};
use bbc_types::encode::Canonical;
use common::*;
use std::path::{Path, PathBuf};
use std::time::Duration;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bbc-beta3-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn archive(d: &Path, seed: u8) -> NodeConfig {
    let mut c = cfg(seed);
    c.data_dir = Some(d.to_path_buf());
    c.prune = false;
    c.limits.max_reorg_depth = 8;
    c.limits.state_snapshot_interval = 16;
    c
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

#[test]
fn mainnet_release_pins_are_present() {
    let (h, id) = release_checkpoint("mainnet").expect("checkpoint");
    assert_eq!(h, 22_338);
    assert_eq!(
        id,
        "2798715188a67c3c93c90632221ab14d276d83492eb32e63808f39ba31cdbefc"
    );
    assert_eq!(
        release_min_chain_work("mainnet"),
        Some("0000000000000000000000000000000000000000000000000000c8660dd07bc5")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn older_loose_dir_is_packed_on_restart() {
    let d = dir("migrate");
    let n = Node::new(archive(&d, 210)).unwrap();
    mine(&n, 40, 1).await;
    let ids: Vec<_> = {
        let c = n.chain.lock().unwrap();
        (1..=c.tip_height())
            .map(|h| c.active_at(h).unwrap())
            .collect()
    };
    drop(n);
    // Rebuild a pre-packfile layout: write each body back as a loose file and drop packs/.
    let fs = FileStore::open(&d).unwrap();
    for id in &ids {
        let b = fs.get_block(id).expect("body");
        let p = d.join("blocks").join(format!("{}.blk", id.to_hex()));
        std::fs::create_dir_all(d.join("blocks")).unwrap();
        std::fs::write(&p, b.to_canonical_bytes()).unwrap();
    }
    drop(fs);
    let _ = std::fs::remove_dir_all(d.join("packs"));
    for id in &ids {
        let p = d.join("blocks").join(format!("{}.blk", id.to_hex()));
        assert!(p.exists(), "loose file missing before migration");
    }
    let n = Node::new(archive(&d, 210)).unwrap();
    assert_eq!(n.tip().0, 40);
    drop(n);
    let packed = d.join("packs").join("index");
    assert!(packed.exists(), "restart must pack finalized loose files");
    let still_loose = d.join("blocks").join(format!("{}.blk", ids[0].to_hex()));
    assert!(
        !still_loose.exists(),
        "finalized height 1 should leave the loose layout"
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_replaces_stale_session_instead_of_duplicate_refuse() {
    let a = node(211);
    let b = node(212);
    let (a_addr, _ae) = net::start(a.clone()).unwrap();
    let (_b_addr, be) = net::start(b.clone()).unwrap();
    assert!(net::dial(b.clone(), &be, a_addr).await);
    let bn = b.clone();
    wait_for("first session", 10, || {
        bn.net.lock().unwrap().peers.len() == 1
    })
    .await;

    // Same node key, new process: dial again while the old session is still up.
    let id = NodeIdentity::from_seed(&[212; 32]);
    let mut hello = b.hello();
    hello.nonce ^= 0x5A5A;
    let ep = endpoint("127.0.0.1:0".parse().unwrap(), Duration::from_secs(10)).unwrap();
    let conn = ep.connect(a_addr, SERVER_NAME).unwrap().await.unwrap();
    let est = handshake(&conn, Role::Dialer, &id, &hello, Duration::from_secs(10)).await;
    assert!(est.is_ok(), "restart handshake must succeed");
    let an = a.clone();
    wait_for("one live session", 10, || {
        an.net.lock().unwrap().peers.len() == 1
    })
    .await;
    assert_eq!(a.net.lock().unwrap().bans_issued, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ibd_syncs_with_checkpoint_and_min_work() {
    let honest = node(213);
    mine(&honest, 24, 1).await;
    let min = {
        let w = honest.chain.lock().unwrap().best_work();
        format!("{w:x}")
    };
    let ckpt = honest.chain.lock().unwrap().active_at(8).unwrap();
    let mut c = cfg(214);
    c.min_chain_work = Some(min);
    c.checkpoint = Some((8, ckpt.to_hex()));
    let victim = Node::new(c).unwrap();
    assert!(victim.in_ibd());
    let (h_addr, _he) = net::start(honest.clone()).unwrap();
    let (_v_addr, ve) = net::start(victim.clone()).unwrap();
    assert!(net::dial(victim.clone(), &ve, h_addr).await);
    let v = victim.clone();
    let hn = honest.clone();
    wait_for("anchored IBD sync", 40, || v.tip() == hn.tip()).await;
    assert!(!victim.in_ibd());
    assert_eq!(victim.net.lock().unwrap().bans_issued, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pruned_pack_records_do_not_reappear_after_restart() {
    let d = dir("prune-scan");
    let mut c = cfg(215);
    c.data_dir = Some(d.clone());
    c.prune = true;
    c.keep_blocks = 48;
    c.limits.max_reorg_depth = 8;
    c.limits.state_snapshot_interval = 16;
    c.limits.state_snapshots_kept = 2;
    let n = Node::new(c.clone()).unwrap();
    mine(&n, 80, 1).await;
    let old = n.chain.lock().unwrap().active_at(1).unwrap();
    drop(n);
    let n = Node::new(c).unwrap();
    assert!(
        n.chain.lock().unwrap().store().get_block(&old).is_none(),
        "pruned body must stay gone after pack scan"
    );
    drop(n);
    let _ = std::fs::remove_dir_all(&d);
}
