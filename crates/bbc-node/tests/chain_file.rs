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

/// PB-01: the read-only "does this dir link to our genesis" check falls back to the header
/// log when a block file is missing, and a refusal never writes anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn link_check_uses_header_log_and_never_writes() {
    let d = dir("b");
    let mut c = cfg(161);
    c.data_dir = Some(d.clone());
    let n = Node::new(c.clone()).unwrap();
    mine(&n, 4, 1).await;
    let ids: Vec<_> = {
        let c = n.chain.lock().unwrap();
        (0..=4).map(|h| c.active_at(h).unwrap()).collect()
    };
    drop(n);
    std::fs::remove_file(d.join(CHAIN_FILE)).unwrap();
    // Remove the middle block files: only the header log still knows those links.
    for id in &ids[2..4] {
        std::fs::remove_file(d.join("blocks").join(format!("{}.blk", id.to_hex()))).unwrap();
    }
    let snap = |p: &str| std::fs::read(d.join(p)).unwrap();
    let (tip0, log0) = (snap("tip"), snap("headers.log"));
    // Another genesis: refused, and tip + headers.log are byte-identical afterwards.
    let mut other = c.clone();
    other.genesis_timestamp = bbc_types::params::REGTEST_GENESIS_TIMESTAMP + 1;
    let e = Node::new(other).err().expect("must refuse").to_string();
    assert!(e.contains("do not connect"), "{e}");
    assert_eq!((snap("tip"), snap("headers.log")), (tip0, log0));
    assert!(!d.join(CHAIN_FILE).exists());
    // Our own genesis: the link is found through the header log, so the dir is adopted.
    let n = Node::new(c).unwrap();
    assert!(d.join(CHAIN_FILE).exists());
    drop(n);
    std::fs::remove_dir_all(&d).unwrap();
}

/// PB2-03: the marker records the consensus-rules version. A dir of this chain from older
/// rules (the unversioned v1 marker, or a lower `rules=`) is adopted on testnet/regtest only
/// by replaying every block from genesis (its snapshots are deleted, never trusted), and the
/// marker is rewritten; a newer rules version is refused; mainnet refuses both kinds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn older_rules_dir_is_replayed_from_genesis_not_trusted() {
    use bbc_node::node::{CHAIN_RULES, ChainMark, adoption_replays, check_chain_file};
    let d = dir("rules");
    let mut c = cfg(162);
    c.data_dir = Some(d.clone());
    c.limits.state_snapshot_interval = 16;
    let n = Node::new(c.clone()).unwrap();
    mine(&n, 20, 1).await;
    let g = n.chain.lock().unwrap().genesis_id();
    drop(n);
    let body = std::fs::read_to_string(d.join(CHAIN_FILE)).unwrap();
    assert!(body.ends_with(&format!("rules={CHAIN_RULES}\n")), "{body}");
    assert_eq!(
        check_chain_file(&d, "regtest", &g).unwrap(),
        ChainMark::Current
    );
    // Same chain, current rules: the snapshot is trusted (no full replay).
    let n = Node::new(c.clone()).unwrap();
    let r = n.recovery().unwrap().0.clone();
    assert!(r.snapshot.is_some() && r.replayed < 20, "{r:?}");
    drop(n);
    // The unversioned (pre-PB2-03) marker = rules 1: full replay, marker upgraded.
    let legacy = body.replace(&format!("rules={CHAIN_RULES}\n"), "");
    std::fs::write(d.join(CHAIN_FILE), &legacy).unwrap();
    assert_eq!(
        check_chain_file(&d, "regtest", &g).unwrap(),
        ChainMark::OlderRules(1)
    );
    let n = Node::new(c.clone()).unwrap();
    let r = n.recovery().unwrap().0.clone();
    assert_eq!((r.snapshot, r.replayed, n.tip().0), (None, 20, 20), "{r:?}");
    drop(n);
    assert_eq!(std::fs::read_to_string(d.join(CHAIN_FILE)).unwrap(), body);
    // A newer rules version is refused, not downgraded.
    let newer = body.replace(
        &format!("rules={CHAIN_RULES}\n"),
        &format!("rules={}\n", CHAIN_RULES + 1),
    );
    std::fs::write(d.join(CHAIN_FILE), &newer).unwrap();
    let e = Node::new(c.clone()).err().expect("refuse").to_string();
    assert!(e.contains("newer release"), "{e}");
    assert_eq!(std::fs::read_to_string(d.join(CHAIN_FILE)).unwrap(), newer);
    // Garbage after the prefix is "another chain".
    std::fs::write(d.join(CHAIN_FILE), legacy.clone() + "rules=x\n").unwrap();
    assert!(Node::new(c).is_err());
    // Policy table (mainnet cannot be configured in this release, so tested directly).
    assert_eq!(
        adoption_replays("mainnet", ChainMark::Current, true),
        Ok(false)
    );
    assert_eq!(
        adoption_replays("mainnet", ChainMark::Missing, false),
        Ok(false)
    );
    assert!(adoption_replays("mainnet", ChainMark::Missing, true).is_err());
    assert!(adoption_replays("mainnet", ChainMark::OlderRules(1), true).is_err());
    assert_eq!(
        adoption_replays("testnet", ChainMark::OlderRules(1), true),
        Ok(true)
    );
    assert_eq!(
        adoption_replays("testnet", ChainMark::Missing, true),
        Ok(true)
    );
    assert_eq!(
        adoption_replays("regtest", ChainMark::Missing, false),
        Ok(false)
    );
    std::fs::remove_dir_all(&d).unwrap();
}
