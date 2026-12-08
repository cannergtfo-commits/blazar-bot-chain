//! Pre-beta F6 / W3R3-a: a data dir is bound to one chain (network + genesis). After a
//! regenesis a node refuses the old dir instead of replaying history the current rules
//! reject; pre-F6 dirs are adopted only if their blocks connect to this genesis.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use bbc_node::node::{CHAIN_FILE, Node};
use common::*;

fn dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("bbc-chainfile-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_dir_is_bound_to_its_genesis() {
    let d = dir("a");
    let mut c = cfg(160);
    c.data_dir = Some(d.clone());
    let n = Node::new(c.clone()).unwrap();
    mine(&n, 3, 1).await;
    let g = n.chain.lock().unwrap().genesis_id();
    drop(n);
    let body = std::fs::read_to_string(d.join(CHAIN_FILE)).unwrap();
    assert!(body.contains("network=regtest"), "{body}");
    assert!(body.contains(&g.to_hex()), "{body}");
    // Same chain: fine, and the blocks are recovered.
    let n = Node::new(c.clone()).unwrap();
    assert_eq!(n.tip().0, 3);
    drop(n);
    // Regenesis (another genesis timestamp): refused with a clear message.
    let mut other = c.clone();
    other.genesis_timestamp = bbc_types::params::REGTEST_GENESIS_TIMESTAMP + 1;
    let e = Node::new(other.clone())
        .err()
        .expect("must refuse")
        .to_string();
    assert!(e.contains("another chain"), "{e}");
    // A pre-F6 dir (no CHAIN file) holding blocks of another genesis is refused too.
    std::fs::remove_file(d.join(CHAIN_FILE)).unwrap();
    let e = Node::new(other).err().expect("must refuse").to_string();
    assert!(e.contains("do not connect"), "{e}");
    assert!(!d.join(CHAIN_FILE).exists());
    // ...and adopted (file written) when they do connect.
    let n = Node::new(c).unwrap();
    assert_eq!(n.tip().0, 3);
    drop(n);
    assert_eq!(std::fs::read_to_string(d.join(CHAIN_FILE)).unwrap(), body);
    // A tampered file is refused, not overwritten.
    std::fs::write(d.join(CHAIN_FILE), "BBC chain v1\nnetwork=testnet\n").unwrap();
    let mut c2 = cfg(160);
    c2.data_dir = Some(d.clone());
    assert!(Node::new(c2).is_err());
    std::fs::remove_dir_all(&d).unwrap();
}
