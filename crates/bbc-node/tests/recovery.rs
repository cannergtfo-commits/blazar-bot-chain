//! Start-up recovery from persistent state snapshots: snapshot restart == full replay,
//! corrupt / foreign / reorged-out snapshots fall back, a writer killed mid-snapshot
//! (a real SIGKILL of a child process) leaves the store usable, torn header logs and
//! data dirs written before snapshots existed.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

mod common;

use bbc_node::NodeConfig;
use bbc_node::chain::Recovery;
use bbc_node::node::{Node, unix_now};
use bbc_node::rpc::NodeBackend;
use bbc_node::store::{ChainStore, FileStore};
use bbc_rpc::backend::StateBackend;
use bbc_state::{StateView, StateWrite};
use bbc_types::{Address, Block, Hash32};
use common::*;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const SPACING: u64 = 30;
const N: u64 = 70;
/// Heights whose block carries a transfer from user(1).
const TX_AT: [u64; 4] = [5, 20, 40, 65];

fn test_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bbc-recovery-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn genesis_ts() -> u64 {
    // Far enough in the past for 200 blocks at the target spacing.
    unix_now() - SPACING * 210
}

fn conf(dir: &Path, seed: u8, genesis: u64) -> NodeConfig {
    let mut c = NodeConfig {
        data_dir: Some(dir.to_path_buf()),
        genesis_timestamp: genesis,
        ..cfg(seed)
    };
    c.limits.state_snapshot_interval = 16;
    c.limits.state_snapshots_kept = 2;
    c
}

/// Extend `a`'s active chain to `to` on the synthetic clock (block h at genesis + 30·h).
fn grow(a: &Node, genesis: u64, to: u64, pay: u8, txs: &[(u64, u64)]) -> Vec<Hash32> {
    let pow = a.verifier.pow().clone();
    let alice = user(1);
    let mut out = Vec::new();
    let from = a.tip().0 + 1;
    for h in from..=to {
        for (at, nonce) in txs {
            if *at == h {
                let tx = transfer(a, &alice, *nonce, payout(9), 1_000 + h as u128);
                out.push(tx.body.txid());
                a.submit_tx(tx, None).unwrap();
            }
        }
        let ts = genesis + SPACING * h;
        let mut c = a.chain.lock().unwrap();
        let mut b = c.template(payout(pay), ts).unwrap().block;
        let (nonce, o) = bbc_pow::search(pow.as_ref(), &b.header, 0, 1 << 24)
            .unwrap()
            .unwrap();
        b.header.nonce = nonce;
        b.header.mix_hash = o.mix_hash;
        c.insert_verified(b.header.clone(), ts, &a.gate).unwrap();
        let act = c.accept_block(b).unwrap();
        assert_eq!(act.connected.len(), 1);
    }
    out
}

fn tx_plan() -> Vec<(u64, u64)> {
    TX_AT
        .iter()
        .enumerate()
        .map(|(i, h)| (*h, i as u64))
        .collect()
}

/// Everything a restart must reproduce exactly.
#[derive(Debug, PartialEq)]
struct View {
    tip: (u64, Hash32),
    state_root: Hash32,
    header_root: Hash32,
    balances: Vec<u128>,
    nonce: u64,
    txs: Vec<String>,
    active: Vec<Hash32>,
}

fn view(a: &Arc<Node>, txids: &[Hash32]) -> View {
    let be = NodeBackend::new(a.clone());
    let txs = txids
        .iter()
        .map(|t| {
            format!(
                "{:?} {:?}",
                be.transaction(t).unwrap(),
                be.receipt(t).unwrap()
            )
        })
        .collect();
    let c = a.chain.lock().unwrap();
    let addrs: [Address; 3] = [user(1).addr, payout(9), payout(1)];
    View {
        tip: (c.tip_height(), c.tip_id()),
        state_root: c.state().state_root(),
        header_root: c.tip_header().state_root,
        balances: addrs
            .iter()
            .map(|x| c.state().account(x).balance.0)
            .collect(),
        nonce: c.state().account(&user(1).addr).nonce,
        txs,
        active: (0..=c.tip_height())
            .map(|h| c.active_at(h).unwrap())
            .collect(),
    }
}

fn rec(a: &Node) -> Recovery {
    a.recovery().unwrap().0.clone()
}

fn snaps(dir: &Path) -> Vec<(u64, Hash32)> {
    FileStore::open(dir).unwrap().snapshots()
}

fn snap_file(dir: &Path, h: u64, id: &Hash32) -> PathBuf {
    FileStore::open(dir).unwrap().snapshot_path(h, id)
}

fn copy_dir(from: &Path, to: &Path) {
    let _ = std::fs::remove_dir_all(to);
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let p = e.path();
        if p.is_dir() {
            copy_dir(&p, &to.join(e.file_name()));
        } else {
            std::fs::copy(&p, to.join(e.file_name())).unwrap();
        }
    }
}

/// Build the reference chain (70 blocks, 4 transfers) in `dir`; returns (genesis, txids,
/// view).
fn reference(dir: &Path, seed: u8) -> (u64, Vec<Hash32>, View) {
    let g = genesis_ts();
    let a = Node::new(conf(dir, seed, g)).unwrap();
    let txids = grow(&a, g, N, 1, &tx_plan());
    let v = view(&a, &txids);
    assert_eq!(v.tip.0, N);
    assert_eq!(v.state_root, v.header_root);
    // Snapshots every 16 blocks, the newest two kept.
    let s: Vec<u64> = snaps(dir).iter().map(|(h, _)| *h).collect();
    assert_eq!(s, vec![64, 48]);
    (g, txids, v)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_restart_equals_full_replay() {
    let dir = test_dir("equiv");
    let (g, txids, want) = reference(&dir, 60);

    // 1. Snapshot restart: state from height 64, only the 6-block tail replayed, PoW
    //    re-verified only above the snapshot.
    let a = Node::new(conf(&dir, 60, g)).unwrap();
    let r = rec(&a);
    assert_eq!(r.snapshot, Some(64), "{r:?}");
    assert_eq!(r.replayed, N - 64);
    assert_eq!(r.headers_from_log, N);
    assert_eq!(r.headers_from_blocks, 0);
    assert_eq!(r.pow_verified, N - 64);
    assert!(r.rejected_snapshots.is_empty() && !r.truncated);
    assert_eq!(view(&a, &txids), want);
    drop(a);

    // 2. Full replay of a copy without snapshots or header log (a data dir written
    //    before this feature existed).
    let old = test_dir("equiv-old");
    copy_dir(&dir, &old);
    std::fs::remove_dir_all(old.join("snapshots")).unwrap();
    std::fs::remove_file(old.join("headers.log")).unwrap();
    let b = Node::new(conf(&old, 60, g)).unwrap();
    let r = rec(&b);
    assert_eq!(r.snapshot, None);
    assert_eq!(r.replayed, N);
    assert_eq!(r.headers_from_log, 0);
    assert_eq!(r.headers_from_blocks, N);
    assert_eq!(view(&b, &txids), want);
    drop(b);
    // ... which rewrote the header log and the snapshots, so the next start is fast.
    assert_eq!(
        snaps(&old).iter().map(|(h, _)| *h).collect::<Vec<_>>(),
        vec![64, 48]
    );
    let b = Node::new(conf(&old, 60, g)).unwrap();
    let r = rec(&b);
    assert_eq!(
        (r.snapshot, r.headers_from_log, r.headers_from_blocks),
        (Some(64), N, 0)
    );
    assert_eq!(view(&b, &txids), want);
    drop(b);

    // 3. recovery_full_pow: same result, every header's PoW re-verified.
    let mut c = conf(&dir, 60, g);
    c.recovery_full_pow = true;
    let a = Node::new(c).unwrap();
    let r = rec(&a);
    assert_eq!(r.snapshot, Some(64));
    assert_eq!(r.pow_verified, N);
    assert_eq!(view(&a, &txids), want);
    drop(a);

    // 4. Equal snapshot bytes: the snapshot rewritten by the full replay is identical.
    for (h, id) in snaps(&dir) {
        let x = std::fs::read(snap_file(&dir, h, &id)).unwrap();
        let y = std::fs::read(snap_file(&old, h, &id)).unwrap();
        assert_eq!(x, y, "snapshot {h}");
    }
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&old);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_snapshots_fall_back_to_older_then_full_replay() {
    let dir = test_dir("corrupt");
    let (g, txids, want) = reference(&dir, 61);
    let list = snaps(&dir);
    let (h64, id64) = list[0];
    let (h48, id48) = list[1];
    let (p64, p48) = (snap_file(&dir, h64, &id64), snap_file(&dir, h48, &id48));

    // A single flipped bit in the newest snapshot: integrity check fails, the older
    // one is used, the result is unchanged.
    let mut bytes = std::fs::read(&p64).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x10;
    std::fs::write(&p64, &bytes).unwrap();
    let a = Node::new(conf(&dir, 61, g)).unwrap();
    let r = rec(&a);
    assert_eq!(r.snapshot, Some(48), "{r:?}");
    assert_eq!(r.rejected_snapshots.len(), 1);
    assert_eq!(r.rejected_snapshots[0].0, 64);
    assert_eq!(r.replayed, N - 48);
    assert_eq!(r.pow_verified, N - 48);
    assert_eq!(view(&a, &txids), want);
    drop(a);

    // A valid snapshot under the wrong name (48's bytes as 64): the listing check
    // refuses it (it claims another block); 48 itself still loads.
    std::fs::copy(&p48, &p64).unwrap();
    let a = Node::new(conf(&dir, 61, g)).unwrap();
    let r = rec(&a);
    assert_eq!(r.snapshot, Some(48), "{r:?}");
    assert_eq!(r.rejected_snapshots[0].0, 64);
    assert_eq!(view(&a, &txids), want);
    drop(a);

    // Every snapshot corrupt (truncated): full replay from genesis, same result.
    for (h, id) in snaps(&dir) {
        let p = snap_file(&dir, h, &id);
        let b = std::fs::read(&p).unwrap();
        std::fs::write(&p, &b[..b.len() - 7]).unwrap();
    }
    let a = Node::new(conf(&dir, 61, g)).unwrap();
    let r = rec(&a);
    assert_eq!(r.snapshot, None, "{r:?}");
    assert_eq!(r.replayed, N);
    assert_eq!(r.rejected_snapshots.len(), 2);
    assert_eq!(view(&a, &txids), want);
    drop(a);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_of_a_reorged_out_branch_is_not_used() {
    let g = genesis_ts();
    let dir = test_dir("reorg");
    let other = test_dir("reorg-other");
    // X mines branch A to 33 (snapshots at 16 and 32).
    let x = Node::new(conf(&dir, 62, g)).unwrap();
    grow(&x, g, 33, 1, &[]);
    let (a32h, a32) = snaps(&dir)[0];
    assert_eq!(a32h, 32);
    let a32_bytes = std::fs::read(snap_file(&dir, 32, &a32)).unwrap();
    // Y mines a heavier branch B to 40 from the same genesis; X reorgs onto it.
    let y = Node::new(conf(&other, 63, g)).unwrap();
    grow(&y, g, 40, 2, &[]);
    let b_blocks: Vec<Block> = active_blocks(&y);
    {
        let mut c = x.chain.lock().unwrap();
        for b in &b_blocks {
            c.insert_verified(b.header.clone(), unix_now(), &x.gate)
                .unwrap();
        }
        for b in &b_blocks {
            let _ = c.accept_block(b.clone()).unwrap();
        }
    }
    assert_eq!(x.tip(), y.tip());
    let want = view(&x, &[]);
    drop(x);
    // X's snapshots are B's now; put A's (valid, its block is still stored) back and
    // drop B's 32 so A's is the newest candidate.
    let s = snaps(&dir);
    assert!(s.iter().all(|(_, id)| *id != a32), "{s:?}");
    std::fs::write(snap_file(&dir, 32, &a32), a32_bytes).unwrap();
    for (h, id) in s {
        if h == 32 {
            std::fs::remove_file(snap_file(&dir, h, &id)).unwrap();
        }
    }
    let x = Node::new(conf(&dir, 62, g)).unwrap();
    let r = rec(&x);
    assert_eq!(
        r.rejected_snapshots,
        vec![(32, "not on the stored chain".into())]
    );
    assert_eq!(r.snapshot, Some(16));
    assert_eq!(view(&x, &[]), want);
    drop((x, y));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&other);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn torn_or_corrupt_header_log_is_repaired_from_block_files() {
    let dir = test_dir("torn");
    let (g, txids, want) = reference(&dir, 64);
    let log = dir.join("headers.log");
    let len = std::fs::metadata(&log).unwrap().len();
    // Torn tail (crash during an append).
    let f = std::fs::OpenOptions::new().write(true).open(&log).unwrap();
    f.set_len(len - 5).unwrap();
    drop(f);
    let a = Node::new(conf(&dir, 64, g)).unwrap();
    let r = rec(&a);
    assert_eq!(r.headers_from_log, N - 1);
    assert_eq!(r.headers_from_blocks, 1);
    assert_eq!(view(&a, &txids), want);
    drop(a);
    // Compacted: complete again.
    assert_eq!(std::fs::metadata(&log).unwrap().len(), len);
    // A flipped byte in the middle: the log is cut at the bad record and the rest
    // comes from the block files.
    let mut b = std::fs::read(&log).unwrap();
    let mid = b.len() / 2;
    b[mid] ^= 0x01;
    std::fs::write(&log, &b).unwrap();
    let a = Node::new(conf(&dir, 64, g)).unwrap();
    let r = rec(&a);
    assert!(r.headers_from_log < N && r.headers_from_blocks > 0, "{r:?}");
    assert_eq!(r.headers_from_log + r.headers_from_blocks, N);
    assert_eq!(r.snapshot, Some(64));
    assert_eq!(view(&a, &txids), want);
    drop(a);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Child half of `writer_killed_mid_snapshot_leaves_store_usable`: streams an endless
/// snapshot into the store until it is killed. A no-op unless the parent set the env.
#[test]
fn kill_child_writer() {
    let Ok(dir) = std::env::var("BBC_RECOVERY_KILL_CHILD") else {
        return;
    };
    let s = FileStore::open(Path::new(&dir)).unwrap();
    let chunk = vec![0xA5u8; 64 * 1024];
    let _ = s.put_snapshot(80, &Hash32([7; 32]), &mut |w| loop {
        w.write_all(&chunk)?;
        w.flush()?;
        std::thread::sleep(std::time::Duration::from_millis(5));
    });
    panic!("the writer must never finish");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn writer_killed_mid_snapshot_leaves_store_usable() {
    let dir = test_dir("kill");
    let (g, txids, want) = reference(&dir, 65);
    let before = snaps(&dir);
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "kill_child_writer",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("BBC_RECOVERY_KILL_CHILD", &dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    // Wait until the temp file has real data in it, then SIGKILL the writer.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let tmp = loop {
        let found = std::fs::read_dir(dir.join("snapshots"))
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| {
                p.extension().is_some_and(|e| e == "tmp")
                    && std::fs::metadata(p).is_ok_and(|m| m.len() > 256 * 1024)
            });
        if let Some(p) = found {
            break p;
        }
        assert!(std::time::Instant::now() < deadline, "child never wrote");
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    child.kill().unwrap();
    let _ = child.wait();
    assert!(tmp.exists());
    // The half-written snapshot was never visible under its final name.
    assert_eq!(snaps(&dir), before);
    let a = Node::new(conf(&dir, 65, g)).unwrap();
    // ... and the leftover temp file was deleted at open.
    assert!(!tmp.exists());
    let r = rec(&a);
    assert_eq!(r.snapshot, Some(64));
    assert!(r.rejected_snapshots.is_empty());
    assert_eq!(view(&a, &txids), want);
    drop(a);

    // A writer that fails mid-stream (disk full) leaves nothing behind either.
    let s = FileStore::open(&dir).unwrap();
    let e = s.put_snapshot(96, &Hash32([8; 32]), &mut |w| {
        w.write_all(&[1u8; 4096])?;
        Err(std::io::Error::other("disk full"))
    });
    assert!(e.is_err());
    assert_eq!(s.snapshots(), before);
    let leftovers = std::fs::read_dir(dir.join("snapshots"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "tmp"))
        .count();
    assert_eq!(leftovers, 0);
    drop(s);

    // A snapshot whose final file is truncated in place (a filesystem that does not
    // honour rename atomicity): rejected by the integrity hash, older one used.
    let (h, id) = before[0];
    let p = snap_file(&dir, h, &id);
    let b = std::fs::read(&p).unwrap();
    std::fs::write(&p, &b[..b.len() / 3]).unwrap();
    let a = Node::new(conf(&dir, 65, g)).unwrap();
    let r = rec(&a);
    assert_eq!(r.snapshot, Some(48), "{r:?}");
    assert_eq!(view(&a, &txids), want);
    drop(a);
    let _ = std::fs::remove_dir_all(&dir);
}
