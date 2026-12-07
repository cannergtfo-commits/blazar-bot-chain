//! getwork v2 against the real node backend, the way `bbc-miner` uses it.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

mod common;

use bbc_crypto::hash::merkle_root_from_first;
use bbc_node::rpc::NodeBackend;
use bbc_rpc::api::{Api, ApiConfig, Caller};
use bbc_rpc::jsonrpc;
use bbc_types::{Address, BlockHeader, Hash32, Network, U256};
use common::*;
use serde_json::{Value, json};
use std::sync::Arc;

fn h32(v: &Value) -> Hash32 {
    let b = hex::decode(v.as_str().unwrap()).unwrap();
    Hash32(b.try_into().unwrap())
}

fn call(a: &Api, m: &str, params: Value) -> Value {
    let body = json!({"jsonrpc":"2.0","id":1,"method":m,"params":params});
    let c = Caller {
        admin: false,
        loopback: true,
    };
    jsonrpc::handle(a, body.to_string().as_bytes(), c).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn getwork_v2_round_trip_mines_a_block() {
    let n = node(40);
    let api = Arc::new(Api::new(
        Arc::new(NodeBackend::new(n.clone())),
        ApiConfig {
            allow_writes: true,
            ..ApiConfig::default()
        },
    ));
    let pow = n.verifier.pow().clone();
    let payout = Address([5; 32]);
    let pa = payout.encode(Network::Regtest);
    let a2 = api.clone();
    let res = tokio::task::spawn_blocking(move || {
        let w = call(&a2, "bbc_getWork", json!({ "address": pa }))["result"].clone();
        assert_eq!(w["version"], 2);
        let h = &w["header"];
        let header = BlockHeader {
            version: u32::try_from(h["version"].as_u64().unwrap()).unwrap(),
            chain_id: u32::try_from(h["chain_id"].as_u64().unwrap()).unwrap(),
            height: h["height"].as_u64().unwrap(),
            prev_id: h32(&h["prev_id"]),
            timestamp: h["timestamp"].as_u64().unwrap(),
            tx_root: h32(&h["tx_root"]),
            state_root: h32(&h["state_root"]),
            receipts_root: h32(&h["receipts_root"]),
            target: U256::from_be_bytes(h32(&h["target"]).0),
            base_fee: h["base_fee"].as_str().unwrap().parse().unwrap(),
            gas_used: h["gas_used"].as_u64().unwrap(),
            gas_limit: h["gas_limit"].as_u64().unwrap(),
            nonce: 0,
            mix_hash: Hash32::ZERO,
        };
        assert_eq!(h32(&w["pow_preimage"]), header.pow_preimage_hash());
        // The miner's own check: every output pays it, and the branch folds to tx_root.
        let pairs: Vec<(Address, u128)> = w["coinbase"]["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| {
                assert_eq!(o["address"], pa.as_str());
                (payout, o["amount"].as_str().unwrap().parse().unwrap())
            })
            .collect();
        let branch: Vec<Hash32> = w["coinbase_branch"]
            .as_array()
            .unwrap()
            .iter()
            .map(h32)
            .collect();
        let leaf = bbc_types::coinbase_id(header.chain_id, header.height, &pairs);
        assert_eq!(
            merkle_root_from_first(&leaf, &branch, w["tx_count"].as_u64().unwrap()),
            Some(header.tx_root)
        );
        let (nonce, out) = bbc_pow::search(pow.as_ref(), &header, 0, 1 << 24)
            .unwrap()
            .unwrap();
        let r = call(
            &a2,
            "bbc_submitWork",
            json!({
                "template": w["template"],
                "nonce": nonce,
                "mix": hex::encode(out.mix_hash.0),
            }),
        );
        // Re-submitting the same solution is stale (the tip moved).
        let again = call(
            &a2,
            "bbc_submitWork",
            json!({
                "template": w["template"],
                "nonce": nonce,
                "mix": hex::encode(out.mix_hash.0),
            }),
        );
        (r, again)
    })
    .await
    .unwrap();
    assert_eq!(res.0["result"]["status"], "accepted", "{}", res.0);
    assert_eq!(res.1["result"]["status"], "stale", "{}", res.1);
    assert_eq!(n.tip().0, 1);
}

#[test]
fn server_config_maps_rpc_limits_and_flags() {
    use bbc_node::NodeConfig;
    let mut c = NodeConfig::default();
    c.rpc_limits.burst = 50;
    c.rpc_limits.per_sec = 5;
    c.rpc_limits.mining_burst = 600;
    c.rpc_limits.mining_per_sec = 300;
    c.rpc_limits.max_concurrency = 64;
    c.validate().unwrap();
    // Out-of-bounds values are refused at start-up.
    let mut bad = c.clone();
    bad.rpc_limits.mining_per_sec = 601;
    assert!(bad.validate().is_err());
    // Mining (writes) off: no separate budget, peer list off.
    let s = bbc_node::rpc::server_config(&c);
    assert_eq!((s.rate.burst, s.rate.per_sec), (50, 5));
    assert_eq!(s.max_concurrency, 64);
    assert!(s.mining_rate.is_none());
    assert!(!s.api.allow_writes && !s.api.peer_list);
    // Mining on: the loopback getWork / submitWork budget comes from the config.
    c.rpc_allow_writes = true;
    c.rpc_peer_list = true;
    let s = bbc_node::rpc::server_config(&c);
    let m = s.mining_rate.unwrap();
    assert_eq!((m.burst, m.per_sec), (600, 300));
    assert_eq!((s.rate.burst, s.rate.per_sec), (50, 5));
    assert!(s.api.allow_writes && s.api.peer_list);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn getwork_waits_while_chain_time_is_near_the_future_limit() {
    use bbc_node::NodeConfig;
    use bbc_node::node::{Node, unix_now};
    // Genesis 100 s ahead: every template's timestamp is > now + 90 (3/4 of the 120 s
    // drift), so a solution could be rejected as too new by the time it arrives.
    let ahead = Node::new(NodeConfig {
        genesis_timestamp: unix_now() + 100,
        ..cfg(44)
    })
    .unwrap();
    assert!(ahead.work(payout(1)).is_err());
    let api = Api::new(
        Arc::new(NodeBackend::new(ahead.clone())),
        ApiConfig {
            allow_writes: true,
            ..ApiConfig::default()
        },
    );
    let r = call(
        &api,
        "bbc_getWork",
        json!({ "address": payout(1).encode(Network::Regtest) }),
    );
    // "unavailable": the miner retries with backoff instead of mining a dead template.
    assert_eq!(r["error"]["code"], bbc_rpc::errors::UNAVAILABLE, "{r}");
    // 50 s ahead is fine.
    let ok = Node::new(NodeConfig {
        genesis_timestamp: unix_now() + 50,
        ..cfg(45)
    })
    .unwrap();
    assert!(ok.work(payout(1)).is_ok());
}
