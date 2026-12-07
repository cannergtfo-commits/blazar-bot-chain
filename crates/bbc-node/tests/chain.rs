//! Node-level chain tests (no networking): reorg, base fee vs parent, invalid bodies,
//! reorg depth and checkpoint floor, side-branch eviction, mempool inclusion, recovery.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

mod common;

use bbc_node::chain::{BlockReject, HeaderReject};
use bbc_node::node::{HeaderOutcome, Node};
use bbc_node::{Limits, NodeConfig};
use bbc_state::StateView;
use bbc_types::Hash32;
use common::*;
use std::sync::Arc;

fn with_limits(seed: u8, f: impl FnOnce(&mut Limits)) -> Arc<Node> {
    let mut c = cfg(seed);
    f(&mut c.limits);
    Node::new(c).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn heavier_branch_reorgs_and_pins_tip_epoch() {
    let a = node(10);
    let b = node(11);
    assert_eq!(
        a.chain.lock().unwrap().genesis_id(),
        b.chain.lock().unwrap().genesis_id()
    );
    mine(&a, 3, 1).await;
    mine(&b, 5, 2).await;
    let a_old = a.tip().1;
    feed(&a, 7, &active_blocks(&b)).await;
    assert_eq!(a.tip(), b.tip());
    assert_eq!(a.tip().0, 5);
    // The old branch is a side branch now; the gate is pinned to the new tip's epoch.
    assert!(a.chain.lock().unwrap().index().contains(&a_old));
    assert_eq!(a.gate.pinned_epoch(), Some(0));
    // State equals the other node's state (same blocks).
    assert_eq!(
        a.chain.lock().unwrap().tip_header().state_root,
        b.chain.lock().unwrap().tip_header().state_root
    );
    // And back again: extend A's old branch past B's.
    let c = node(12);
    mine(&c, 7, 3).await;
    feed(&a, 8, &active_blocks(&c)).await;
    assert_eq!(a.tip(), c.tip());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn base_fee_must_follow_parent() {
    let a = node(13);
    mine(&a, 2, 1).await;
    let (_, t) = a.work(payout(1)).unwrap();
    let mut h = t.block.header.clone();
    h.base_fee = h.base_fee.saturating_add(1);
    solve(&a, &mut h);
    match a.process_header(9, h).await {
        HeaderOutcome::Rejected(HeaderReject::Invalid(e)) => {
            assert!(e.to_lowercase().contains("base fee"), "{e}");
        }
        o => panic!("{o:?}"),
    }
    // The honest template is accepted.
    let mut h = t.block.header.clone();
    solve(&a, &mut h);
    assert!(matches!(
        a.process_header(9, h).await,
        HeaderOutcome::Added(_)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_pow_is_detected() {
    let a = node(14);
    let (_, t) = a.work(payout(1)).unwrap();
    let mut h = t.block.header.clone();
    solve(&a, &mut h);
    h.mix_hash = Hash32([0xAB; 32]);
    assert_eq!(a.process_header(9, h).await, HeaderOutcome::PowInvalid);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn body_mismatch_keeps_header_but_invalid_body_drops_subtree() {
    let a = node(15);
    let b = node(16);
    mine(&b, 1, 2).await;
    let good = active_blocks(&b)[0].clone();
    a.process_header(9, good.header.clone()).await;
    // A body that does not match the header's tx_root: the sender lied, header stays.
    let mut lie = good.clone();
    lie.coinbase[0].amount = lie.coinbase[0].amount.saturating_sub(1);
    assert!(matches!(a.process_block(lie), Err(BlockReject::Mismatch)));
    assert!(a.chain.lock().unwrap().index().contains(&good.id()));
    a.process_block(good).unwrap();
    assert_eq!(a.tip().0, 1);

    // A self-consistent header with a wrong state_root: body invalid, header removed.
    let (_, t) = a.work(payout(1)).unwrap();
    let mut blk = t.block.clone();
    blk.header.state_root = Hash32([9; 32]);
    solve(&a, &mut blk.header);
    let id = blk.id();
    assert!(matches!(
        a.process_header(9, blk.header.clone()).await,
        HeaderOutcome::Added(_)
    ));
    assert!(matches!(
        a.process_block(blk.clone()),
        Err(BlockReject::Invalid(_))
    ));
    assert!(!a.chain.lock().unwrap().index().contains(&id));
    assert_eq!(a.tip().0, 1);
    // Re-sending it is refused cheaply.
    assert_eq!(
        a.process_header(9, blk.header).await,
        HeaderOutcome::Rejected(HeaderReject::KnownInvalid)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reorg_deeper_than_limit_is_refused_before_pow() {
    // The pre-PoW header bound (max_fork_header_depth; the reorg guard is separate,
    // tests/reorg_guard.rs).
    let a = with_limits(17, |l| {
        l.max_reorg_depth = 2;
        l.max_fork_header_depth = 2;
    });
    let b = node(18);
    mine(&a, 5, 1).await;
    mine(&b, 8, 2).await;
    let fork = active_blocks(&b);
    assert_eq!(
        a.process_header(9, fork[0].header.clone()).await,
        HeaderOutcome::Rejected(HeaderReject::TooDeep)
    );
    assert_eq!(a.tip().0, 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checkpoint_pins_height_and_floors_forks() {
    let b = node(19);
    mine(&b, 4, 2).await;
    let main = active_blocks(&b);
    let other = node(20);
    mine(&other, 6, 3).await;
    let fork = active_blocks(&other);

    let a = Node::new(NodeConfig {
        checkpoint: Some((2, hex::encode(main[1].id().0))),
        ..cfg(21)
    })
    .unwrap();
    // A different block at the checkpoint height is refused (provable).
    a.process_header(9, fork[0].header.clone()).await;
    let r = a.process_header(9, fork[1].header.clone()).await;
    assert_eq!(r, HeaderOutcome::Rejected(HeaderReject::Checkpoint));
    // After the main chain passes the checkpoint, forks below it are refused even if
    // they would be heavier.
    feed(&a, 9, &main).await;
    let late = node(25);
    mine(&late, 1, 4).await;
    let r = a
        .process_header(9, active_blocks(&late)[0].header.clone())
        .await;
    assert_eq!(r, HeaderOutcome::Rejected(HeaderReject::Checkpoint));
    assert_eq!(a.tip().1, b.tip().1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn side_branches_are_bounded() {
    let a = with_limits(22, |l| l.max_side_headers = 16);
    mine(&a, 2, 1).await;
    // 40 competing single-header side branches off genesis.. tip.
    for i in 0..40u8 {
        let other = node(100 + i);
        mine(&other, 1, i).await;
        let blk = active_blocks(&other)[0].clone();
        a.process_header(9, blk.header).await;
    }
    let len = a.chain.lock().unwrap().index().len();
    // tip chain (3) + max_side_headers (16) + pruning slack (16)
    assert!(len <= 3 + 16 + 16, "index len {len}");
    assert!(len >= 3 + 16, "pruned too far: {len}");
    assert_eq!(a.tip().0, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mempool_tx_is_mined_and_removed() {
    let a = node(23);
    let alice = user(1);
    let tx = transfer(&a, &alice, 0, payout(9), 5_000);
    let txid = tx.body.txid();
    a.submit_tx(tx.clone(), None).unwrap();
    assert!(a.submit_tx(tx, None).is_err());
    // A second tx from the same sender with the next nonce is admitted (sandboxed after
    // the first).
    a.submit_tx(transfer(&a, &alice, 1, payout(9), 7), None)
        .unwrap();
    mine(&a, 1, 1).await;
    let c = a.chain.lock().unwrap();
    let loc = c.tx(&txid).expect("included");
    assert_eq!(loc.height, 1);
    assert_eq!(c.mempool.len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn file_store_recovers_after_restart() {
    let dir = std::env::temp_dir().join(format!("bbc-node-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let c = NodeConfig {
        data_dir: Some(dir.clone()),
        ..cfg(24)
    };
    let tip = {
        let a = Node::new(c.clone()).unwrap();
        let alice = user(1);
        a.submit_tx(transfer(&a, &alice, 0, payout(9), 5), None)
            .unwrap();
        mine(&a, 3, 1).await;
        a.tip()
    };
    let a = Node::new(c).unwrap();
    assert_eq!(a.tip(), tip);
    assert_eq!(
        a.chain
            .lock()
            .unwrap()
            .state()
            .account(&payout(9))
            .balance
            .0,
        5
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn only_state_independent_tx_errors_are_scored() {
    use bbc_node::chain::tx_error_is_provable;
    use bbc_runtime::TxError;
    for e in [
        TxError::TooLarge,
        TxError::WrongChain,
        TxError::ReservedAddress,
    ] {
        assert!(tx_error_is_provable(&e), "{e:?}");
    }
    // Races with a new block can make an honest relay hit these: never scored.
    for e in [
        TxError::FeeTooLow,
        TxError::InsufficientFunds,
        TxError::Expired,
        TxError::MissingKey,
        TxError::KeyMismatch,
    ] {
        assert!(!tx_error_is_provable(&e), "{e:?}");
    }
}
