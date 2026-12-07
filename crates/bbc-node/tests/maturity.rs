//! BUG-1 / BUG-5: coinbase maturity at mempool admission and across reorgs, and the
//! explicit RPC reasons of mempool policy refusals.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

mod common;

use bbc_crypto::sig::contexts;
use bbc_node::chain::AdmitError;
use bbc_node::rpc::NodeBackend;
use bbc_rpc::api::{Api, ApiConfig, Caller};
use bbc_rpc::jsonrpc;
use bbc_runtime::TxError;
use bbc_state::StateView as _;
use bbc_types::encode::Canonical;
use bbc_types::{Address, Network, SignedTx};
use common::*;
use serde_json::{Value, json};
use std::sync::Arc;

fn call(a: &Api, m: &str, params: Value) -> Value {
    let body = json!({"jsonrpc":"2.0","id":1,"method":m,"params":params});
    let c = Caller {
        admin: false,
        loopback: true,
        forwarded: false,
    };
    jsonrpc::handle(a, body.to_string().as_bytes(), c).unwrap()
}

fn api(n: &Arc<bbc_node::node::Node>) -> Arc<Api> {
    Arc::new(Api::new(
        Arc::new(NodeBackend::new(n.clone())),
        ApiConfig {
            allow_writes: true,
            ..ApiConfig::default()
        },
    ))
}

fn resign(n: &bbc_node::node::Node, u: &User, mut tx: SignedTx, pct: u128) -> SignedTx {
    let g = n.chain.lock().unwrap().genesis_id();
    tx.body.max_fee_per_gas = tx.body.max_fee_per_gas * pct / 100;
    tx.body.max_priority_fee_per_gas = tx.body.max_priority_fee_per_gas * pct / 100;
    tx.witness.signature =
        u.kp.sign_deterministic(tx.body.signing_message(&g).as_bytes(), contexts::TX)
            .unwrap();
    tx
}

fn maturity(n: &bbc_node::node::Node) -> u64 {
    n.chain.lock().unwrap().params().coinbase_maturity
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn immature_coinbase_refused_then_admitted_at_maturity() {
    let x = node(80);
    assert_eq!(maturity(&x), 10, "regtest coinbase_maturity");
    let m = user(5);
    x.mine_one(m.addr).await.unwrap(); // block 1 pays m: spendable from block 11
    mine(&x, 8, 1).await; // tip 9: the next block is 10
    let spend = transfer(&x, &m, 0, Address([9; 32]), 10u128.pow(18));
    match x.submit_tx(spend.clone(), None) {
        Err(AdmitError::Invalid(TxError::ImmatureCoinbase { spendable_from, .. })) => {
            assert_eq!(spendable_from, 11);
        }
        other => panic!("expected ImmatureCoinbase, got {other:?}"),
    }
    mine(&x, 1, 1).await; // tip 10: the next block is 11
    x.submit_tx(spend.clone(), None).unwrap();
    mine(&x, 1, 1).await;
    let txid = spend.body.txid();
    assert!(x.chain.lock().unwrap().tx(&txid).is_some(), "spend mined");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reorg_evicts_txs_spending_a_coinbase_that_is_immature_again() {
    let m = user(5);
    // X: m mines block 1, then 10 more blocks: m's spend is valid and pending.
    let x = node(81);
    x.mine_one(m.addr).await.unwrap();
    mine(&x, 10, 1).await; // tip 11
    let spend = transfer(&x, &m, 0, Address([9; 32]), 10u128.pow(18));
    x.submit_tx(spend.clone(), None).unwrap();
    let txid = spend.body.txid();
    assert!(x.chain.lock().unwrap().mempool.get_by_txid(&txid).is_some());
    // Y (same genesis, more work): m mined block 9 there, so its coinbase is immature
    // until block 19.
    let y = node(82);
    mine(&y, 8, 2).await;
    y.mine_one(m.addr).await.unwrap();
    mine(&y, 4, 2).await; // tip 13 > 11
    feed(&x, 7, &active_blocks(&y)).await;
    assert_eq!(x.tip().0, 13, "X reorganized onto Y");
    assert!(
        x.chain.lock().unwrap().mempool.get_by_txid(&txid).is_none(),
        "the spend of a coinbase that is immature on the new branch is evicted"
    );
    match x.submit_tx(spend, None) {
        Err(AdmitError::Invalid(TxError::ImmatureCoinbase { spendable_from, .. })) => {
            assert_eq!(spendable_from, 19);
        }
        other => panic!("expected ImmatureCoinbase, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reorg_keeps_still_valid_pending_txs() {
    // Control: a funded sender's pending tx survives a reorg that does not touch it.
    let a = user(1);
    let x = node(83);
    mine(&x, 3, 1).await;
    let t = transfer(&x, &a, 0, Address([9; 32]), 5);
    x.submit_tx(t.clone(), None).unwrap();
    let y = node(84);
    mine(&y, 5, 2).await;
    feed(&x, 7, &active_blocks(&y)).await;
    assert_eq!(x.tip().0, 5);
    assert!(
        x.chain
            .lock()
            .unwrap()
            .mempool
            .get_by_txid(&t.body.txid())
            .is_some()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rpc_reasons_for_immature_coinbase_and_pool_refusals() {
    let mut c = cfg(85);
    c.limits.mempool_per_sender = 1;
    c.limits.mempool_txs = 2;
    for s in [2u8, 3] {
        c.genesis_alloc.push((
            user(s).addr.encode(Network::Regtest),
            "1000000000000000000000000".into(),
        ));
    }
    let n = bbc_node::node::Node::new(c).unwrap();
    let m = user(5);
    n.mine_one(m.addr).await.unwrap();
    let (a, b, d) = (user(1), user(2), user(3));
    let imm =
        hex::encode(transfer(&n, &m, 0, Address([9; 32]), 10u128.pow(18)).to_canonical_bytes());
    let t0 = transfer(&n, &a, 0, Address([9; 32]), 5);
    let bump5 = hex::encode(resign(&n, &a, t0.clone(), 105).to_canonical_bytes());
    let bump10 = resign(&n, &a, t0.clone(), 110);
    let t1 = hex::encode(transfer(&n, &a, 1, Address([9; 32]), 5).to_canonical_bytes());
    let tb = hex::encode(transfer(&n, &b, 0, Address([9; 32]), 5).to_canonical_bytes());
    let td = hex::encode(transfer(&n, &d, 0, Address([9; 32]), 5).to_canonical_bytes());
    let t0 = hex::encode(t0.to_canonical_bytes());
    let bump10_id = bump10.body.txid().to_hex();
    let bump10 = hex::encode(bump10.to_canonical_bytes());
    let api = api(&n);
    tokio::task::spawn_blocking(move || {
        let send = |raw: &str| call(&api, "bbc_sendRawTransaction", json!([raw]));
        let e = send(&imm);
        assert_eq!(e["error"]["code"], -32010, "{e}");
        assert_eq!(e["error"]["data"]["reason"], "ImmatureCoinbase", "{e}");
        assert_eq!(
            e["error"]["data"]["detail"]["spendable_from_height"], 11,
            "{e}"
        );
        assert!(send(&t0)["result"]["txid"].is_string());
        let e = send(&bump5);
        assert_eq!(e["error"]["code"], -32010, "{e}");
        assert_eq!(
            e["error"]["data"]["reason"], "ReplacementUnderpriced",
            "{e}"
        );
        assert_eq!(e["error"]["data"]["detail"]["min_bump_percent"], 10, "{e}");
        let r = send(&bump10);
        assert_eq!(r["result"]["txid"], bump10_id.as_str(), "{r}");
        let e = send(&t1);
        assert_eq!(e["error"]["data"]["reason"], "SenderLimit", "{e}");
        assert!(send(&tb)["result"]["txid"].is_string());
        let e = send(&td);
        assert_eq!(e["error"]["code"], -32010, "{e}");
        assert_eq!(e["error"]["data"]["reason"], "PoolFull", "{e}");
        // No internals: only a hint, no pool sizes or fee levels.
        let detail = e["error"]["data"]["detail"].as_object().unwrap();
        assert_eq!(detail.keys().collect::<Vec<_>>(), vec!["hint"], "{e}");
    })
    .await
    .unwrap();
}

/// Sign `action` from `from` with explicit gas (generous deposit cap).
fn signed_action(
    n: &bbc_node::node::Node,
    from: &User,
    nonce: u64,
    gas: u64,
    action: bbc_types::Action,
) -> SignedTx {
    let mut t = transfer(n, from, nonce, Address([9; 32]), 0);
    let g = n.chain.lock().unwrap().genesis_id();
    t.body.gas_limit = gas;
    t.body.action = action;
    t.body.max_storage_deposit = 10u128.pow(22);
    t.witness.signature = from
        .kp
        .sign_deterministic(t.body.signing_message(&g).as_bytes(), contexts::TX)
        .unwrap();
    t
}

/// `pay(addr)`: the contract transfers 1 BBC (10^18 base units) to `addr`.
fn payer_contract() -> Vec<u8> {
    wat::parse_str(
        r#"(module
      (import "bbc" "transfer" (func $tr (param i32 i32) (result i32)))
      (import "bbc" "input_read" (func $iread (param i32)))
      (memory (export "memory") 1 4)
      (data (i32.const 100) "\00\00\64\a7\b3\b6\e0\0d\00\00\00\00\00\00\00\00")
      (func (export "pay")
        (call $iread (i32.const 0))
        (if (i32.ne (call $tr (i32.const 0) (i32.const 100)) (i32.const 0)) (then unreachable))))"#,
    )
    .unwrap()
}

/// HoS F3: funds credited by a contract `transfer` (not visible in any block body as a
/// recipient) vanish in a reorg; the recipient's pending spend of them is evicted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reorg_evicts_spends_of_funds_credited_by_a_contract() {
    let a = user(1);
    let r = user(6);
    let x = node(86);
    let deploy = signed_action(
        &x,
        &a,
        0,
        20_000_000,
        bbc_types::Action::DeployContract {
            code: payer_contract(),
            init_args: vec![],
            salt: [2; 32],
        },
    );
    let (_, sim, _) = x.chain.lock().unwrap().simulate(&deploy);
    let c = sim.unwrap().contract_address.unwrap();
    x.submit_tx(deploy, None).unwrap();
    mine(&x, 1, 1).await;
    let fund = signed_action(
        &x,
        &a,
        1,
        1_000_000,
        bbc_types::Action::CallContract {
            contract: c,
            value: bbc_types::Amount(5 * 10u128.pow(18)),
            entry: b"pay".to_vec(),
            args: Address([7; 32]).0.to_vec(),
        },
    );
    x.submit_tx(fund, None).unwrap();
    mine(&x, 1, 1).await;
    let pay_r = signed_action(
        &x,
        &a,
        2,
        1_000_000,
        bbc_types::Action::CallContract {
            contract: c,
            value: bbc_types::Amount(0),
            entry: b"pay".to_vec(),
            args: r.addr.0.to_vec(),
        },
    );
    x.submit_tx(pay_r, None).unwrap();
    mine(&x, 1, 1).await; // tip 3: r holds 1 BBC, credited by the contract
    assert_eq!(
        x.chain.lock().unwrap().state().account(&r.addr).balance.0,
        10u128.pow(18)
    );
    let spend = transfer(&x, &r, 0, Address([9; 32]), 10u128.pow(17));
    x.submit_tx(spend.clone(), None).unwrap();
    // Y: same genesis, more work, none of these blocks.
    let y = node(87);
    mine(&y, 6, 2).await;
    feed(&x, 7, &active_blocks(&y)).await;
    assert_eq!(x.tip().0, 6);
    assert!(
        x.chain
            .lock()
            .unwrap()
            .mempool
            .get_by_txid(&spend.body.txid())
            .is_none(),
        "the spend of contract-credited funds that vanished is evicted"
    );
}

/// HoS F1: Σ pending gas per sender is capped (RPC reason SenderPendingGasLimit); the
/// balance RPC shows locked / spendable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_gas_cap_and_balance_lock_fields() {
    let n = node(88);
    let a = user(1);
    let m = user(5);
    n.mine_one(m.addr).await.unwrap();
    let (block_gas, reward) = {
        let c = n.chain.lock().unwrap();
        (
            c.params().block_gas_limit,
            c.state().account(&m.addr).balance.0,
        )
    };
    let cap = block_gas * bbc_node::chain::MAX_PENDING_GAS_BLOCKS;
    let big = |nonce: u64| {
        let mut t = transfer(&n, &a, nonce, Address([9; 32]), 1);
        let g = n.chain.lock().unwrap().genesis_id();
        t.body.gas_limit = block_gas;
        t.witness.signature =
            a.kp.sign_deterministic(t.body.signing_message(&g).as_bytes(), contexts::TX)
                .unwrap();
        t
    };
    let mut raws = Vec::new();
    for k in 0..=(cap / block_gas) {
        raws.push(hex::encode(big(k).to_canonical_bytes()));
    }
    let api = api(&n);
    let ma = m.addr.encode(Network::Regtest);
    tokio::task::spawn_blocking(move || {
        let send = |raw: &str| call(&api, "bbc_sendRawTransaction", json!([raw]));
        for raw in &raws[..raws.len() - 1] {
            let r = send(raw);
            assert!(r["result"]["txid"].is_string(), "{r}");
        }
        let e = send(raws.last().unwrap());
        assert_eq!(e["error"]["code"], -32010, "{e}");
        assert_eq!(e["error"]["data"]["reason"], "SenderPendingGasLimit", "{e}");
        assert_eq!(e["error"]["data"]["detail"]["max_pending_gas"], cap, "{e}");
        let bal = call(&api, "bbc_getBalance", json!([ma]));
        assert_eq!(
            bal["result"]["locked_base_units"],
            reward.to_string(),
            "{bal}"
        );
        assert_eq!(bal["result"]["spendable_base_units"], "0", "{bal}");
        let acct = call(&api, "bbc_getAccount", json!([ma]));
        assert_eq!(acct["result"]["locked"], reward.to_string(), "{acct}");
        assert_eq!(acct["result"]["spendable"], "0", "{acct}");
    })
    .await
    .unwrap();
}

/// `bbc_simulate` reports the receipt status and revert data (e2e C3 reads the reason).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn simulate_reports_status_and_revert_data() {
    let n = node(89);
    let a = user(1);
    let reverter = wat::parse_str(
        r#"(module
      (import "bbc" "revert" (func $revert (param i32 i32)))
      (memory (export "memory") 1 1)
      (data (i32.const 0) "\09\10\00\00")
      (func (export "f") (call $revert (i32.const 0) (i32.const 4))))"#,
    )
    .unwrap();
    let d = signed_action(
        &n,
        &a,
        0,
        20_000_000,
        bbc_types::Action::DeployContract {
            code: reverter,
            init_args: vec![],
            salt: [4; 32],
        },
    );
    let (_, sim, _) = n.chain.lock().unwrap().simulate(&d);
    let c = sim.unwrap().contract_address.unwrap();
    n.submit_tx(d, None).unwrap();
    mine(&n, 1, 1).await;
    let call_f = signed_action(
        &n,
        &a,
        1,
        1_000_000,
        bbc_types::Action::CallContract {
            contract: c,
            value: bbc_types::Amount(0),
            entry: b"f".to_vec(),
            args: vec![],
        },
    );
    let ok = transfer(&n, &a, 1, Address([9; 32]), 1);
    let (raw_f, raw_ok) = (
        hex::encode(call_f.to_canonical_bytes()),
        hex::encode(ok.to_canonical_bytes()),
    );
    let api = api(&n);
    tokio::task::spawn_blocking(move || {
        let s = call(&api, "bbc_simulate", json!([raw_f]));
        assert_eq!(s["result"]["ok"], true, "{s}");
        assert_eq!(s["result"]["status"], "reverted", "{s}");
        assert_eq!(s["result"]["revert_data"], "09100000", "{s}");
        let s = call(&api, "bbc_simulate", json!([raw_ok]));
        assert_eq!(s["result"]["status"], "success", "{s}");
        assert!(s["result"]["revert_data"].is_null(), "{s}");
    })
    .await
    .unwrap();
}
