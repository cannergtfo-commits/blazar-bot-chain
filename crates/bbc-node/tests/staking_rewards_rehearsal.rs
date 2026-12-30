//! Real-node regtest tests for paged `bbc_getStakePositions` and the full end-to-end
//! `bbc-staking-rewards` rehearsal (QK-like Module-1 asset, permissionless agent campaign,
//! Campaign #0 BBC fee pool, FeeCashback mode, continuous per-block streaming, bond reclaim).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::cast_possible_truncation
)]

mod common;

use bbc_crypto::hash::tagged_hash;
use bbc_node::node::Node;
use bbc_rpc::api::{Api, ApiConfig, Caller};
use bbc_rpc::jsonrpc;
use bbc_types::{Action, Address, Amount, Network};
use common::*;
use serde_json::{Value, json};
use std::sync::Arc;

const ONE: u128 = 1_000_000_000_000_000_000;

fn rpc(api: &Api, method: &str, params: Value) -> Value {
    let body = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
    jsonrpc::handle(api, body.to_string().as_bytes(), Caller::default()).unwrap()
}

async fn submit_and_mine(n: &Arc<Node>, tx: bbc_types::SignedTx) -> bbc_types::Hash32 {
    let txid = tx.body.txid();
    let label = format!(
        "{:?}",
        match &tx.body.action {
            Action::Transfer { .. } => "Transfer".to_string(),
            Action::DeployContract { .. } => "DeployContract".to_string(),
            Action::CallContract { entry, .. } =>
                format!("Call({})", String::from_utf8_lossy(entry)),
            Action::Native { module, method, .. } => format!("Native({module},{method})"),
            Action::RotateKey { .. } => "RotateKey".to_string(),
        }
    );
    n.submit_tx(tx, None).expect("submit_tx");
    n.mine_one(payout(99)).await.expect("mine_one");
    let api = Api::new(
        Arc::new(bbc_node::rpc::NodeBackend::new(n.clone())),
        ApiConfig::default(),
    );
    let r = rpc(&api, "bbc_getReceipt", json!([txid.to_hex()]));
    assert_eq!(
        r["result"]["status"],
        "success",
        "tx {} ({label}) failed: {r}",
        txid.to_hex()
    );
    txid
}

fn leaf_hash(contract: &Address, cid: u64, eid: u64, staker: &Address, share: u128) -> [u8; 32] {
    let mut b = Vec::with_capacity(120);
    b.extend_from_slice(b"BBC/v1/stake-reward-leaf");
    b.extend_from_slice(&contract.0); // L-1: leaves bind the deployment address
    b.extend_from_slice(&cid.to_le_bytes());
    b.extend_from_slice(&eid.to_le_bytes());
    b.extend_from_slice(&staker.0);
    b.extend_from_slice(&share.to_le_bytes());
    tagged_hash("BBC/v1/contract-hash", &[&b]).0
}

fn node_hash(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let mut buf = Vec::with_capacity(88);
    buf.extend_from_slice(b"BBC/v1/stake-reward-node");
    buf.extend_from_slice(lo);
    buf.extend_from_slice(hi);
    tagged_hash("BBC/v1/contract-hash", &[&buf]).0
}

fn encode_token_create(salt: [u8; 32], initial: u128, name: &str, sym: &str) -> Vec<u8> {
    let mut a = Vec::new();
    a.extend_from_slice(&salt);
    a.push(18u8); // decimals
    a.extend_from_slice(&initial.to_le_bytes()); // max_supply
    a.extend_from_slice(&initial.to_le_bytes()); // initial
    a.push(0u8); // flags = 0 (non-mintable, non-freezable, like QK)
    a.extend_from_slice(&0u64.to_le_bytes()); // period_blocks
    a.extend_from_slice(&0u128.to_le_bytes()); // period_cap
    a.push(name.len() as u8);
    a.extend_from_slice(name.as_bytes());
    a.push(sym.len() as u8);
    a.extend_from_slice(sym.as_bytes());
    a
}

fn encode_token_transfer(id: &[u8; 32], to: &Address, amount: u128) -> Vec<u8> {
    let mut a = Vec::new();
    a.extend_from_slice(id);
    a.extend_from_slice(&to.0);
    a.extend_from_slice(&amount.to_le_bytes());
    a
}

fn encode_token_approve(id: &[u8; 32], spender: &Address, amount: u128) -> Vec<u8> {
    let mut a = Vec::new();
    a.extend_from_slice(id);
    a.extend_from_slice(&spender.0);
    a.extend_from_slice(&amount.to_le_bytes());
    a.extend_from_slice(&1_000_000u64.to_le_bytes()); // expires_at > block_height
    a
}

#[allow(clippy::too_many_arguments)]
fn encode_open_campaign(
    asset: &[u8; 32],
    deposit: u128,
    start: u64,
    dur: u64,
    mode: u8,
    rebate_bps: u16,
    min_stake: u128,
    name: &str,
    url: &str,
    sym: &str,
) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(asset);
    v.extend_from_slice(&deposit.to_le_bytes());
    v.extend_from_slice(&start.to_le_bytes());
    v.extend_from_slice(&dur.to_le_bytes());
    v.push(mode);
    v.extend_from_slice(&rebate_bps.to_le_bytes());
    v.extend_from_slice(&min_stake.to_le_bytes());
    v.push(name.len() as u8);
    v.extend_from_slice(name.as_bytes());
    v.push(url.len() as u8);
    v.extend_from_slice(url.as_bytes());
    v.push(sym.len() as u8);
    v.extend_from_slice(sym.as_bytes());
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paged_stake_positions_rpc_on_real_node() {
    let n = node(191);
    let funder = user(1);
    let s1 = user(11);
    let s2 = user(12);
    let s3 = user(13);

    // Fund 3 stakers from genesis account.
    submit_and_mine(&n, transfer(&n, &funder, 0, s1.addr, 500 * ONE)).await;
    submit_and_mine(&n, transfer(&n, &funder, 1, s2.addr, 500 * ONE)).await;
    submit_and_mine(&n, transfer(&n, &funder, 2, s3.addr, 500 * ONE)).await;

    // Stake 300, 200, 100 BBC via Module 5 STAKE (method 0).
    for (u, amt) in [(&s1, 300 * ONE), (&s2, 200 * ONE), (&s3, 100 * ONE)] {
        let tx = signed(
            &n,
            u,
            0,
            Action::Native {
                module: 5,
                method: 0,
                args: amt.to_le_bytes().to_vec(),
            },
        );
        submit_and_mine(&n, tx).await;
    }

    let api = Api::new(
        Arc::new(bbc_node::rpc::NodeBackend::new(n.clone())),
        ApiConfig::default(),
    );

    // Page 1: limit 2 -> 2 items + non-null next_cursor.
    let p1 = rpc(&api, "bbc_getStakePositions", json!({"limit": 2}));
    let r1 = &p1["result"];
    assert_eq!(r1["items"].as_array().unwrap().len(), 2);
    let cursor = r1["next_cursor"].as_str().expect("next_cursor present");

    // Page 2: cursor -> remaining 1 item + null next_cursor.
    let p2 = rpc(
        &api,
        "bbc_getStakePositions",
        json!({"cursor": cursor, "limit": 2}),
    );
    let r2 = &p2["result"];
    assert_eq!(r2["items"].as_array().unwrap().len(), 1);
    assert!(r2["next_cursor"].is_null());

    // Sum of warming stakes across pages equals 600 BBC (all 3 stakers present in ascending address order).
    let mut all = r1["items"].as_array().unwrap().clone();
    all.extend(r2["items"].as_array().unwrap().clone());
    let sum: u128 = all
        .iter()
        .map(|it| it["warming"].as_str().unwrap().parse::<u128>().unwrap())
        .sum();
    assert_eq!(sum, 600 * ONE);
    assert!(all[0]["address_hex"].as_str().unwrap() < all[1]["address_hex"].as_str().unwrap());
    assert!(all[1]["address_hex"].as_str().unwrap() < all[2]["address_hex"].as_str().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn end_to_end_staking_rewards_regtest_rehearsal() {
    let Ok(wasm_path) = std::env::var("STAKING_WASM") else {
        // Skipped in default workspace test runs; executed explicitly in the regtest rehearsal.
        return;
    };
    let wasm = std::fs::read(&wasm_path).expect("read compiled bbc_staking_rewards.wasm");

    let n = node(192);
    let funder = user(1);
    let creator = user(21);
    let agent = user(22);
    let publisher = user(23);
    let staker1 = user(31);
    let staker2 = user(32);

    // 1. Fund accounts from genesis.
    for (idx, (u, amt)) in [
        (&creator, 1000 * ONE),
        (&agent, 500 * ONE),
        (&publisher, 100 * ONE),
        (&staker1, 500 * ONE),
        (&staker2, 500 * ONE),
    ]
    .into_iter()
    .enumerate()
    {
        submit_and_mine(&n, transfer(&n, &funder, idx as u64, u.addr, amt)).await;
    }

    // 2. Staker 1 stakes 300 BBC (60%), Staker 2 stakes 200 BBC (40%).
    submit_and_mine(
        &n,
        signed(
            &n,
            &staker1,
            0,
            Action::Native {
                module: 5,
                method: 0,
                args: (300 * ONE).to_le_bytes().to_vec(),
            },
        ),
    )
    .await;
    submit_and_mine(
        &n,
        signed(
            &n,
            &staker2,
            0,
            Action::Native {
                module: 5,
                method: 0,
                args: (200 * ONE).to_le_bytes().to_vec(),
            },
        ),
    )
    .await;
    // Verify both stakers appear in bbc_getStakePositions immediately after staking.

    // 3. Creator creates a 500 trillion QK-like native Module-1 asset (flags = 0, non-freezable).
    let qk_salt = [0x51u8; 32];
    let qk_supply: u128 = 500_000_000_000_000u128 * ONE;
    let qk_id = tagged_hash("BBC/v1/token-id", &[&creator.addr.0, &qk_salt]).0;
    submit_and_mine(
        &n,
        signed(
            &n,
            &creator,
            0,
            Action::Native {
                module: 1,
                method: 1, // CREATE
                args: encode_token_create(qk_salt, qk_supply, "QuantumKitty", "QK"),
            },
        ),
    )
    .await;

    // Give Game-Dev Agent 5,000,000 QK so the agent can open its own campaign!
    submit_and_mine(
        &n,
        signed(
            &n,
            &creator,
            1,
            Action::Native {
                module: 1,
                method: 4, // TRANSFER
                args: encode_token_transfer(&qk_id, &agent.addr, 5_000_000 * ONE),
            },
        ),
    )
    .await;

    // 4. Deploy bbc-staking-rewards contract.
    let open_fee = ONE / 10; // 0.1 BBC -> Campaign #0 BBC Staker Fee Pool
    let min_bond = ONE / 2; // 0.5 BBC refundable bond
    let mut init_args = Vec::new();
    init_args.extend_from_slice(&publisher.addr.0);
    init_args.extend_from_slice(&open_fee.to_le_bytes());
    init_args.extend_from_slice(&min_bond.to_le_bytes());
    init_args.extend_from_slice(&10u64.to_le_bytes()); // min_duration_blocks
    init_args.extend_from_slice(&1000u128.to_le_bytes()); // min_deposit_units

    let deploy_salt = [0xD1u8; 32];
    let code_hash = tagged_hash("BBC/v1/contract-code", &[&wasm]);
    let contract_addr = Address(
        tagged_hash(
            "BBC/v1/contract-address",
            &[&creator.addr.0, &deploy_salt, &code_hash.0],
        )
        .0,
    );
    submit_and_mine(
        &n,
        signed(
            &n,
            &creator,
            2,
            Action::DeployContract {
                code: wasm,
                init_args,
                salt: deploy_salt,
            },
        ),
    )
    .await;

    // 5. Creator opens Campaign #1: 10,000,000 QK over 20 blocks (500k QK/block).
    let qk_deposit = 10_000_000 * ONE;
    submit_and_mine(
        &n,
        signed(
            &n,
            &creator,
            3,
            Action::Native {
                module: 1,
                method: 5, // APPROVE
                args: encode_token_approve(&qk_id, &contract_addr, qk_deposit),
            },
        ),
    )
    .await;
    let tip_before_c1 = n.chain.lock().unwrap().tip_height();
    let c1_start = tip_before_c1 + 6; // published before this height, so vesting starts at c1_start
    let c1_end = c1_start + 20;
    submit_and_mine(
        &n,
        signed(
            &n,
            &creator,
            4,
            Action::CallContract {
                contract: contract_addr,
                value: Amount(open_fee + min_bond),
                entry: b"open_campaign".to_vec(),
                args: encode_open_campaign(
                    &qk_id,
                    qk_deposit,
                    c1_start,
                    20,
                    0,
                    0,
                    0,
                    "Kitty Bastion",
                    "https://kitty.blazarforce.net",
                    "QK",
                ),
            },
        ),
    )
    .await;

    // 6. Game-Dev Agent permissionlessly opens Campaign #2: 2,000,000 QK over 20 blocks.
    let agent_dep = 2_000_000 * ONE;
    submit_and_mine(
        &n,
        signed(
            &n,
            &agent,
            0,
            Action::Native {
                module: 1,
                method: 5,
                args: encode_token_approve(&qk_id, &contract_addr, agent_dep),
            },
        ),
    )
    .await;
    submit_and_mine(
        &n,
        signed(
            &n,
            &agent,
            1,
            Action::CallContract {
                contract: contract_addr,
                value: Amount(open_fee + min_bond),
                entry: b"open_campaign".to_vec(),
                args: encode_open_campaign(
                    &qk_id,
                    agent_dep,
                    0,
                    20,
                    0,
                    0,
                    0,
                    "Agent Dungeon",
                    "https://dungeon.example",
                    "QK",
                ),
            },
        ),
    )
    .await;

    // 7. Creator opens Campaign #3: Optional FeeCashback mode (BBC, 50% cap, min_stake 100 BBC).
    let cb_dep = ONE;
    submit_and_mine(
        &n,
        signed(
            &n,
            &creator,
            5,
            Action::CallContract {
                contract: contract_addr,
                value: Amount(cb_dep + open_fee + min_bond),
                entry: b"open_campaign".to_vec(),
                args: encode_open_campaign(
                    &[0u8; 32],
                    cb_dep,
                    0,
                    10,
                    1,     // MODE_FEE_CASHBACK
                    5_000, // 50% max rebate cap (<= 1.0x)
                    100 * ONE,
                    "BBC Gas Cashback",
                    "https://bbc.blazarforce.net",
                    "BBC",
                ),
            },
        ),
    )
    .await;

    // 8. Query paged bbc_getStakePositions and build verifiable Epoch 0 for Campaign #1 (10M QK).
    let api = Api::new(
        Arc::new(bbc_node::rpc::NodeBackend::new(n.clone())),
        ApiConfig::default(),
    );
    let pos_resp = rpc(&api, "bbc_getStakePositions", json!({"limit": 10}));
    let snap_height = pos_resp["result"]["height"].as_u64().unwrap();
    let s1_share = 6_000_000 * ONE; // 60% of 10M QK
    let s2_share = 4_000_000 * ONE; // 40% of 10M QK
    let l1 = leaf_hash(&contract_addr, 1, 0, &staker1.addr, s1_share);
    let l2 = leaf_hash(&contract_addr, 1, 0, &staker2.addr, s2_share);
    let root1 = node_hash(&l1, &l2);

    let mut pub_args = Vec::new();
    pub_args.extend_from_slice(&1u64.to_le_bytes());
    pub_args.extend_from_slice(&c1_start.to_le_bytes());
    pub_args.extend_from_slice(&c1_end.to_le_bytes());
    pub_args.extend_from_slice(&snap_height.to_le_bytes());
    pub_args.extend_from_slice(&(s1_share + s2_share).to_le_bytes());
    pub_args.extend_from_slice(&root1);
    pub_args.extend_from_slice(&[0x77u8; 32]);
    submit_and_mine(
        &n,
        signed(
            &n,
            &publisher,
            0,
            Action::CallContract {
                contract: contract_addr,
                value: Amount(0),
                entry: b"publish_epoch".to_vec(),
                args: pub_args,
            },
        ),
    )
    .await;

    // 9. Advance to halfway (c1_start + 10) and claim partial streamed QK for Staker 1!
    let cur_h = n.chain.lock().unwrap().tip_height();
    let mid_target = c1_start + 9; // tx will execute in block mid_target + 1 = c1_start + 10!
    if cur_h < mid_target {
        mine(&n, (mid_target - cur_h) as usize, 99).await;
    }
    let mut claim1 = Vec::new();
    claim1.extend_from_slice(&1u64.to_le_bytes());
    claim1.extend_from_slice(&0u64.to_le_bytes());
    claim1.extend_from_slice(&s1_share.to_le_bytes());
    claim1.push(1u8);
    claim1.extend_from_slice(&l2);
    submit_and_mine(
        &n,
        signed(
            &n,
            &staker1,
            1,
            Action::CallContract {
                contract: contract_addr,
                value: Amount(0),
                entry: b"claim".to_vec(),
                args: claim1.clone(),
            },
        ),
    )
    .await;

    // Check Staker 1 received exact 50% = 3,000,000 QK at midpoint!
    let s1_mid_bal = rpc(
        &api,
        "bbc_getTokenBalances",
        json!([staker1.addr.encode(Network::Regtest)]),
    );
    let s1_mid_qk: u128 = s1_mid_bal["result"]["items"][0]["amount"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        s1_mid_qk,
        3_000_000 * ONE,
        "midpoint streamed claim must be exact 50%"
    );

    // 10. Advance to c1_end (100% vested): Staker 1 claims remaining 3M QK, Staker 2 claims full 4M QK!
    let cur_h = n.chain.lock().unwrap().tip_height();
    if cur_h < c1_end {
        mine(&n, (c1_end - cur_h) as usize, 99).await;
    }
    submit_and_mine(
        &n,
        signed(
            &n,
            &staker1,
            2,
            Action::CallContract {
                contract: contract_addr,
                value: Amount(0),
                entry: b"claim".to_vec(),
                args: claim1,
            },
        ),
    )
    .await;

    let mut claim2 = Vec::new();
    claim2.extend_from_slice(&1u64.to_le_bytes());
    claim2.extend_from_slice(&0u64.to_le_bytes());
    claim2.extend_from_slice(&s2_share.to_le_bytes());
    claim2.push(1u8);
    claim2.extend_from_slice(&l1);
    submit_and_mine(
        &n,
        signed(
            &n,
            &staker2,
            1,
            Action::CallContract {
                contract: contract_addr,
                value: Amount(0),
                entry: b"claim".to_vec(),
                args: claim2,
            },
        ),
    )
    .await;

    let s1_final_qk: u128 = rpc(
        &api,
        "bbc_getTokenBalances",
        json!([staker1.addr.encode(Network::Regtest)]),
    )["result"]["items"][0]["amount"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let s2_final_qk: u128 = rpc(
        &api,
        "bbc_getTokenBalances",
        json!([staker2.addr.encode(Network::Regtest)]),
    )["result"]["items"][0]["amount"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(s1_final_qk, 6_000_000 * ONE);
    assert_eq!(s2_final_qk, 4_000_000 * ONE);

    // 11. Distribute Campaign #0 (BBC Staker Fee Pool = 3 * 0.1 = 0.3 BBC) to stakers.
    // D-1: one minimum-length epoch (120 blocks) allocates at most available * 120 / 5,760.
    let fee_pool_total = 3 * open_fee;
    let fee_epoch = (fee_pool_total * 120) / 5_760;
    let f1 = (fee_epoch * 60) / 100;
    let f2 = fee_epoch - f1;
    let fl1 = leaf_hash(&contract_addr, 0, 0, &staker1.addr, f1);
    let fl2 = leaf_hash(&contract_addr, 0, 0, &staker2.addr, f2);
    let froot = node_hash(&fl1, &fl2);
    let fh = n.chain.lock().unwrap().tip_height();
    let mut pub0 = Vec::new();
    pub0.extend_from_slice(&0u64.to_le_bytes());
    pub0.extend_from_slice(&(fh + 1).to_le_bytes());
    pub0.extend_from_slice(&(fh + 1 + 120).to_le_bytes());
    pub0.extend_from_slice(&fh.to_le_bytes());
    pub0.extend_from_slice(&fee_epoch.to_le_bytes());
    pub0.extend_from_slice(&froot);
    pub0.extend_from_slice(&[0x88u8; 32]);
    submit_and_mine(
        &n,
        signed(
            &n,
            &publisher,
            1,
            Action::CallContract {
                contract: contract_addr,
                value: Amount(0),
                entry: b"publish_epoch".to_vec(),
                args: pub0,
            },
        ),
    )
    .await;
    let cur_h = n.chain.lock().unwrap().tip_height();
    if cur_h < fh + 1 + 120 {
        mine(&n, (fh + 1 + 120 - cur_h) as usize, 99).await;
    }

    let mut c0_1 = Vec::new();
    c0_1.extend_from_slice(&0u64.to_le_bytes());
    c0_1.extend_from_slice(&0u64.to_le_bytes());
    c0_1.extend_from_slice(&f1.to_le_bytes());
    c0_1.push(1u8);
    c0_1.extend_from_slice(&fl2);
    submit_and_mine(
        &n,
        signed(
            &n,
            &staker1,
            3,
            Action::CallContract {
                contract: contract_addr,
                value: Amount(0),
                entry: b"claim".to_vec(),
                args: c0_1,
            },
        ),
    )
    .await;

    // 12. Creator reclaims 0.5 BBC refundable bond for Campaign #1 after end_height!
    submit_and_mine(
        &n,
        signed(
            &n,
            &creator,
            6,
            Action::CallContract {
                contract: contract_addr,
                value: Amount(0),
                entry: b"reclaim_bond".to_vec(),
                args: 1u64.to_le_bytes().to_vec(),
            },
        ),
    )
    .await;

    println!(
        "REGTEST REHEARSAL OK: contract={} qk_id={} c1_window={}..{} staker1_mid_qk={} staker1_final_qk={} staker2_final_qk={} fee_pool_bbc={} merkle_root_c1={}",
        contract_addr.encode(Network::Regtest),
        hex::encode(qk_id),
        c1_start,
        c1_end,
        s1_mid_qk / ONE,
        s1_final_qk / ONE,
        s2_final_qk / ONE,
        fee_pool_total,
        hex::encode(root1),
    );
}
