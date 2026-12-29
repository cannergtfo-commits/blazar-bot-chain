//! Regtest only: deploy the job board and mailbox, simulate, then submit signed txs.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use bbc_crypto::sig::{SigScheme, contexts, signing::MlDsa65Keypair};
use bbc_node::NodeConfig;
use bbc_node::node::Node;
use bbc_types::{Action, Address, Amount, Network, SignedTx, TxBody, Witness};
use std::sync::Arc;

const JOB: &[u8] = include_bytes!("../../contracts/agents/fixtures/job_board.wasm");
const MAIL: &[u8] = include_bytes!("../../contracts/agents/fixtures/mailbox.wasm");

struct User {
    kp: MlDsa65Keypair,
    addr: Address,
}

fn user(seed: u8) -> User {
    let kp = MlDsa65Keypair::from_seed(&[seed; 32]);
    let addr = Address::from_public_key(SigScheme::MlDsa65, &kp.public_key());
    User { kp, addr }
}

fn signed(n: &Node, from: &User, nonce: u64, action: Action) -> SignedTx {
    let (p, g) = {
        let c = n.chain.lock().unwrap();
        (c.params().clone(), c.genesis_id())
    };
    let body = TxBody {
        chain_id: p.chain_id,
        sender: from.addr,
        nonce,
        valid_until: 1_000_000,
        gas_limit: 8_000_000,
        max_fee_per_gas: p.min_base_fee * 4 + 2_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        action,
        max_storage_deposit: 10_000_000_000_000_000_000,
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

fn simulate_ok(n: &Node, tx: &SignedTx) {
    let mut c = n.chain.lock().unwrap();
    let (_env, res, _) = c.simulate(tx);
    let receipt = res.expect("simulate");
    assert_eq!(
        receipt.status,
        bbc_runtime::TxStatus::Success,
        "simulate failed: {receipt:?}"
    );
}

async fn mine(n: &Node) {
    n.mine_one(Address([9; 32])).await.expect("mined");
}

fn node() -> Arc<Node> {
    let a = user(1);
    let b = user(2);
    Node::new(NodeConfig {
        p2p_bind: "127.0.0.1:0".parse().unwrap(),
        rpc: false,
        genesis_alloc: vec![
            (
                a.addr.encode(Network::Regtest),
                "1000000000000000000000000".into(),
            ),
            (
                b.addr.encode(Network::Regtest),
                "1000000000000000000000000".into(),
            ),
        ],
        ..NodeConfig::default()
    })
    .unwrap()
}

#[tokio::test]
async fn job_board_and_mailbox_regtest() {
    let n = node();
    let alice = user(1);
    let bob = user(2);

    let deploy = signed(
        &n,
        &alice,
        0,
        Action::DeployContract {
            code: JOB.to_vec(),
            init_args: [0u8; 32].to_vec(),
            salt: [7; 32],
        },
    );
    simulate_ok(&n, &deploy);
    n.submit_tx(deploy, None).unwrap();
    mine(&n).await;

    let code_hash = bbc_vm::validate(JOB, &bbc_vm::VmLimits::default())
        .unwrap()
        .code_hash;
    let board = bbc_runtime::contract_address(&alice.addr, &[7; 32], &code_hash);

    let mut post = Vec::new();
    post.extend([0xAAu8; 32]);
    post.extend([0u8; 32]);
    post.extend([0u8; 32]);
    post.extend(10_000u64.to_le_bytes());
    post.extend(20u64.to_le_bytes());
    post.extend(1_000u128.to_le_bytes());
    post.extend([0u8; 32]);
    post.extend(0u128.to_le_bytes());
    let post_tx = signed(
        &n,
        &alice,
        1,
        Action::CallContract {
            contract: board,
            value: Amount(1_000),
            entry: b"post".to_vec(),
            args: post,
        },
    );
    simulate_ok(&n, &post_tx);
    n.submit_tx(post_tx, None).unwrap();
    mine(&n).await;

    // nonce 0 of alice on this contract
    let id = {
        // read via a view is not on Node; recompute is hard because of mock hash vs chain hash.
        // Fetch from storage is internal. Call get after accept using events? Simpler: call
        // next_nonce is 1, but we need the id. Use bbc_call equivalent: chain simulate of get
        // needs the id. Compute with the same tagged hash the runtime uses.
        // The contract uses host hash BBC/v1/contract-hash, not a test mock.
        let mut buf = Vec::new();
        buf.extend(b"BBC/job-board/v1/id");
        buf.extend(board.0);
        buf.extend(alice.addr.0);
        buf.extend(0u64.to_le_bytes());
        bbc_crypto::hash::tagged_hash("BBC/v1/contract-hash", &[&buf]).0
    };

    let acc = signed(
        &n,
        &bob,
        0,
        Action::CallContract {
            contract: board,
            value: Amount::ZERO,
            entry: b"accept".to_vec(),
            args: id.to_vec(),
        },
    );
    simulate_ok(&n, &acc);
    n.submit_tx(acc, None).unwrap();
    mine(&n).await;

    let mut sub = id.to_vec();
    sub.extend([0xBBu8; 32]);
    let sub_tx = signed(
        &n,
        &bob,
        1,
        Action::CallContract {
            contract: board,
            value: Amount::ZERO,
            entry: b"submit".to_vec(),
            args: sub,
        },
    );
    simulate_ok(&n, &sub_tx);
    n.submit_tx(sub_tx, None).unwrap();
    mine(&n).await;

    let ap = signed(
        &n,
        &alice,
        2,
        Action::CallContract {
            contract: board,
            value: Amount::ZERO,
            entry: b"approve".to_vec(),
            args: id.to_vec(),
        },
    );
    simulate_ok(&n, &ap);
    n.submit_tx(ap, None).unwrap();
    mine(&n).await;

    let deploy_m = signed(
        &n,
        &alice,
        3,
        Action::DeployContract {
            code: MAIL.to_vec(),
            init_args: vec![],
            salt: [8; 32],
        },
    );
    simulate_ok(&n, &deploy_m);
    n.submit_tx(deploy_m, None).unwrap();
    mine(&n).await;
    let mh = bbc_vm::validate(MAIL, &bbc_vm::VmLimits::default())
        .unwrap()
        .code_hash;
    let mailbox = bbc_runtime::contract_address(&alice.addr, &[8; 32], &mh);
    let mut pargs = Vec::new();
    pargs.extend(bob.addr.0);
    pargs.extend(4u16.to_le_bytes());
    pargs.extend([1u8; 4]);
    pargs.extend(3u16.to_le_bytes());
    pargs.extend(b"enc");
    let post_m = signed(
        &n,
        &alice,
        4,
        Action::CallContract {
            contract: mailbox,
            value: Amount(1_000_000_000_000_000),
            entry: b"post".to_vec(),
            args: pargs,
        },
    );
    simulate_ok(&n, &post_m);
    n.submit_tx(post_m, None).unwrap();
    mine(&n).await;
}
