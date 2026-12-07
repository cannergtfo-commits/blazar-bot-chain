//! Testnet getwork templates when the slow-start subsidy is below the coinbase dust floor.
//!
//! Height is advanced with [`ChainManager::insert_verified`] + [`ChainManager::accept_block`]
//! and [`PreVerified`] (PoW already vouched for that header id). Real testnet ProgPoW
//! search is not practical in CI; these tests still run `bbc_getWork` / [`Node::work`]
//! and the same body-acceptance path a solved block would take.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

mod common;

use bbc_consensus::block_reward;
use bbc_consensus::coinbase::COINBASE_DUST_FLOOR;
use bbc_crypto::sig::contexts;
use bbc_node::chain::ChainManager;
use bbc_node::node::{Node, unix_now};
use bbc_node::powgate::{PowGate, oracle_for};
use bbc_node::store::MemStore;
use bbc_node::{Limits, NodeConfig};
use bbc_pow::PowAlgorithm;
use bbc_runtime::{BlockEnv, BlockOutcome, apply_block};
use bbc_state::StateView;
use bbc_types::params::{ChainParams, SUPPLY_CAP};
use bbc_types::{Action, Address, Amount, Block, Network, SignedTx, TxBody, Witness};
use common::User;
use std::sync::Arc;

fn testnet_node() -> Arc<Node> {
    let cfg = NodeConfig {
        network: "testnet".into(),
        p2p_bind: "127.0.0.1:0".parse().unwrap(),
        rpc: false,
        node_key_seed: Some(hex::encode([42; 32])),
        genesis_alloc: vec![],
        ..NodeConfig::default()
    };
    Node::new(cfg).expect("testnet node")
}

/// Connect a getwork template without evaluating ProgPoW (see module docs).
fn connect_template(n: &Node, t: &bbc_node::chain::Template) {
    let now = unix_now().max(t.block.header.timestamp);
    let mut c = n.chain.lock().unwrap();
    c.insert_verified(t.block.header.clone(), now, &n.gate)
        .expect("insert_verified");
    c.accept_block(t.block.clone()).expect("accept_block");
}

fn settle_template(c: &ChainManager, b: &Block) -> BlockOutcome {
    let mut state = c.state().clone();
    let parent = c.tip_header();
    let env = BlockEnv::from_header(c.params(), c.genesis_id(), &parent, &b.header, b.miner())
        .expect("block env");
    apply_block(&mut state, c.params(), &env, &b.coinbase_pairs(), &b.txs).expect("apply_block")
}

fn connect_chain(c: &mut ChainManager, gate: &PowGate, t: &bbc_node::chain::Template) {
    let now = unix_now().max(t.block.header.timestamp);
    c.insert_verified(t.block.header.clone(), now, gate)
        .expect("insert_verified");
    c.accept_block(t.block.clone()).expect("accept_block");
}

/// Fresh testnet genesis: getwork for blocks 1–3 emits an empty coinbase that
/// consensus accepts. Height advances, subsidy is unminted, and the supply cap
/// is unchanged. The height-4 template then pays the miner once subsidy >= dust.
#[test]
fn getwork_testnet_blocks_1_to_3_empty_coinbase() {
    let params = ChainParams::testnet();
    assert!(
        block_reward(&params, 1) < COINBASE_DUST_FLOOR
            && block_reward(&params, 2) < COINBASE_DUST_FLOOR
            && block_reward(&params, 3) < COINBASE_DUST_FLOOR
            && block_reward(&params, 4) >= COINBASE_DUST_FLOOR,
        "this test assumes testnet slow-start blocks 1–3 are below dust and 4 is not"
    );

    let n = testnet_node();
    let payout = common::payout(1);
    let supply0 = {
        let c = n.chain.lock().unwrap();
        assert_eq!(c.tip_height(), 0);
        assert_eq!(c.params().network, Network::Testnet);
        c.state().total_native().expect("supply")
    };
    assert_eq!(supply0, 0);

    let mut unminted = 0u128;
    for height in 1u64..=3 {
        let (work_id, t) = n.work(payout).expect("getwork template");
        assert_ne!(work_id, bbc_types::Hash32::ZERO);
        assert_eq!(t.block.header.height, height);
        assert!(
            t.block.coinbase.is_empty(),
            "height {height} coinbase should be empty, got {:?}",
            t.block.coinbase
        );
        assert_eq!(t.block.miner(), Address([0; 32]));

        let outcome = {
            let c = n.chain.lock().unwrap();
            settle_template(&c, &t.block)
        };
        let subsidy = block_reward(&params, height);
        assert_eq!(outcome.settlement.minted, 0);
        assert_eq!(outcome.settlement.subsidy_forgone, subsidy);
        unminted += subsidy;

        connect_template(&n, &t);
        let c = n.chain.lock().unwrap();
        assert_eq!(c.tip_height(), height);
        assert_eq!(c.state().total_native().expect("supply"), supply0);
        assert_eq!(c.state().account(&payout).balance, Amount(0));
        assert_eq!(c.state().account(&Address([0; 32])).balance, Amount(0));
    }

    assert_eq!(
        unminted,
        block_reward(&params, 1) + block_reward(&params, 2) + block_reward(&params, 3)
    );
    let c = n.chain.lock().unwrap();
    let supply = c.state().total_native().expect("supply");
    assert_eq!(supply, supply0);
    assert!(supply <= SUPPLY_CAP);
    // Forgone subsidy was never minted, so it does not consume the cap.
    assert!(supply.saturating_add(unminted) <= SUPPLY_CAP);

    drop(c);
    let (_, t4) = n.work(payout).expect("getwork height 4");
    assert_eq!(t4.block.header.height, 4);
    assert_eq!(t4.block.coinbase.len(), 1);
    assert_eq!(t4.block.coinbase[0].address, payout);
    assert_eq!(t4.block.coinbase[0].amount, block_reward(&params, 4));
    assert!(t4.block.coinbase[0].amount >= COINBASE_DUST_FLOOR);
}

/// A testnet block whose fees (plus subsidy and release) meet the dust floor still
/// pays the miner that claim — the empty-coinbase path is only for a below-dust claim.
#[test]
fn template_pays_when_fees_lift_claim_above_dust() {
    let params = ChainParams::testnet();
    assert!(
        block_reward(&params, 1) < COINBASE_DUST_FLOOR,
        "this test assumes testnet block 1 subsidy is below dust"
    );

    let alice = common::user(1);
    let pay = common::payout(7);
    let alloc = 10u128.pow(24);
    let pow: Arc<dyn PowAlgorithm> = Arc::from(bbc_pow::verifier_for(&params).unwrap());
    let mut c = ChainManager::new(
        params.clone(),
        1_767_225_600,
        &[(alice.addr, alloc)],
        Arc::new(MemStore::new()),
        Limits::default(),
        None,
        pow,
    )
    .expect("testnet chain with alloc");
    let gate = PowGate::new(
        oracle_for(&params),
        Limits::default().offwindow_builds_per_peer_per_hour,
        Limits::default().offwindow_builds_global_per_hour,
    );
    gate.on_tip(0);

    // Priority fee large enough that even a modest gas_used lifts claim above dust.
    let max_priority = COINBASE_DUST_FLOOR;
    let tx = signed_transfer(&c, &alice, 0, common::payout(2), 1, max_priority);
    c.admit(tx).expect("admit");

    let t = c
        .template(pay, unix_now())
        .expect("template with fees above dust");
    assert_eq!(t.block.header.height, 1);
    assert_eq!(t.block.txs.len(), 1);
    assert_eq!(t.block.coinbase.len(), 1);
    assert_eq!(t.block.coinbase[0].address, pay);
    let paid = t.block.coinbase[0].amount;
    assert!(
        paid >= COINBASE_DUST_FLOOR,
        "claim {paid} should meet the dust floor"
    );
    let subsidy = block_reward(&params, 1);
    assert!(
        paid > subsidy,
        "fees must be included in the coinbase: paid={paid} subsidy={subsidy}"
    );

    let supply0 = c.state().total_native().expect("supply");
    let outcome = settle_template(&c, &t.block);
    assert_eq!(outcome.settlement.minted, subsidy);
    assert_eq!(outcome.settlement.subsidy_forgone, 0);
    // Tips are claimed (they are part of `paid` above the minted subsidy).
    assert_eq!(paid, subsidy.saturating_add(outcome.fees.tips()));
    assert!(outcome.fees.tips() > 0);

    connect_chain(&mut c, &gate, &t);
    assert_eq!(c.tip_height(), 1);
    // Fees move existing units; only the subsidy is minted.
    assert_eq!(
        c.state().total_native().expect("supply"),
        supply0.saturating_add(subsidy)
    );
    assert!(c.state().total_native().expect("supply") <= SUPPLY_CAP);
    // The miner is paid immediately, but the coinbase is locked until maturity.
    assert_eq!(c.state().account(&pay).balance, Amount(paid));
}

fn signed_transfer(
    c: &ChainManager,
    from: &User,
    nonce: u64,
    to: Address,
    amount: u128,
    max_priority_fee_per_gas: u128,
) -> SignedTx {
    let p = c.params().clone();
    let g = c.genesis_id();
    let body = TxBody {
        chain_id: p.chain_id,
        sender: from.addr,
        nonce,
        valid_until: 1_000_000,
        gas_limit: 1_000_000,
        max_fee_per_gas: p.min_base_fee.saturating_add(max_priority_fee_per_gas),
        max_priority_fee_per_gas,
        action: Action::Transfer {
            to,
            amount: Amount(amount),
        },
        max_storage_deposit: 0,
    };
    let sig = from
        .kp
        .sign_deterministic(body.signing_message(&g).as_bytes(), contexts::TX)
        .unwrap();
    SignedTx {
        body,
        witness: Witness {
            scheme: 1,
            public_key: (nonce == 0).then(|| from.kp.public_key()),
            signature: sig,
        },
    }
}
