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
        forwarded: false,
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

/// HoS E2R-a: proxied-listener mode. `rpc_trust_loopback = false` turns loopback
/// privileges off on `rpc_bind`; `rpc_operator_bind` is a second loopback listener with
/// them, and is only accepted together with the mode.
#[test]
fn proxied_listener_mode_and_operator_listener_config() {
    use bbc_node::NodeConfig;
    let c = NodeConfig::default();
    assert!(c.rpc_trust_loopback && c.rpc_operator_bind.is_none());
    assert!(bbc_node::rpc::server_config(&c).trust_loopback);
    assert!(bbc_node::rpc::operator_server_config(&c).is_none());
    let mut p = NodeConfig::from_toml(
        "rpc_allow_writes = true\nrpc_peer_list = true\nrpc_trust_loopback = false\nrpc_operator_bind = \"127.0.0.1:8646\"\n",
    )
    .unwrap();
    p.validate().unwrap();
    let public = bbc_node::rpc::server_config(&p);
    assert!(!public.trust_loopback);
    let op = bbc_node::rpc::operator_server_config(&p).unwrap();
    assert!(op.trust_loopback);
    assert_eq!(op.bind, "127.0.0.1:8646".parse().unwrap());
    assert!(op.mining_rate.is_some() && op.api.peer_list && op.api.allow_writes);
    // Refused: operator listener without the mode, non-loopback, or on rpc_bind.
    for bad in [
        "rpc_operator_bind = \"127.0.0.1:8646\"\n",
        "rpc_trust_loopback = false\nrpc_operator_bind = \"10.0.0.5:8646\"\n",
        "rpc_trust_loopback = false\nrpc_operator_bind = \"127.0.0.1:8645\"\n",
    ] {
        assert!(NodeConfig::from_toml(bad).is_err(), "{bad}");
    }
    p.rpc_operator_bind = None;
    p.validate().unwrap(); // the mode alone is fine (no mining / admin at all)
    assert_eq!(
        bbc_node::rpc::server_config(&p).proxy_client_header,
        "x-forwarded-for"
    );
    let p = NodeConfig::from_toml(
        "rpc_trust_loopback = false\nrpc_proxy_client_header = \"X-Real-IP\"\n",
    )
    .unwrap();
    assert_eq!(
        bbc_node::rpc::server_config(&p).proxy_client_header,
        "x-real-ip"
    );
    assert!(NodeConfig::from_toml("rpc_proxy_client_header = \"via\"\n").is_err());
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

/// e2e BUG-2/3/4: `bbc_sendRawTransaction` answers the txid (the id getTransaction and
/// getReceipt look up, not the wtxid), is idempotent for the same tx, refuses a gas limit
/// no block can hold, and `bbc_getBlock` serves the genesis block at height 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_raw_returns_txid_idempotently_and_genesis_is_served() {
    use bbc_crypto::sig::contexts;
    use bbc_types::encode::Canonical;
    let n = node(41);
    let api = Arc::new(Api::new(
        Arc::new(NodeBackend::new(n.clone())),
        ApiConfig {
            allow_writes: true,
            ..ApiConfig::default()
        },
    ));
    let u = user(1);
    let tx = transfer(&n, &u, 0, Address([9; 32]), 5);
    let raw = hex::encode(tx.to_canonical_bytes());
    let mut huge = transfer(&n, &u, 0, Address([9; 32]), 5);
    let (limit, g) = {
        let c = n.chain.lock().unwrap();
        (c.params().block_gas_limit, c.genesis_id())
    };
    huge.body.gas_limit = limit + 1;
    huge.body.max_fee_per_gas = 4_000_000_000;
    huge.witness.signature =
        u.kp.sign_deterministic(huge.body.signing_message(&g).as_bytes(), contexts::TX)
            .unwrap();
    let huge_raw = hex::encode(huge.to_canonical_bytes());
    let a = api.clone();
    let want = tx.body.txid().to_hex();
    let gid = g.to_hex();
    let wtxid = tx.wtxid().to_hex();
    tokio::task::spawn_blocking(move || {
        let r = call(&a, "bbc_sendRawTransaction", json!([raw]));
        assert_eq!(r["result"]["txid"], want.as_str(), "{r}");
        assert_ne!(want, wtxid);
        let again = call(&a, "bbc_sendRawTransaction", json!([raw]));
        assert_eq!(again["result"]["txid"], want.as_str(), "{again}");
        let e = call(&a, "bbc_sendRawTransaction", json!([huge_raw]));
        assert_eq!(e["error"]["code"], -32010, "{e}");
        assert_eq!(
            e["error"]["data"]["reason"], "GasLimitAboveBlockLimit",
            "{e}"
        );
        let g0 = call(&a, "bbc_getBlock", json!([0]));
        assert_eq!(g0["result"]["id"], gid.as_str(), "{g0}");
        assert_eq!(g0["result"]["height"], 0);
        assert_eq!(g0["result"]["tx_ids"], json!([]));
        let by_id = call(&a, "bbc_getBlock", json!([gid]));
        assert_eq!(by_id["result"], g0["result"]);
    })
    .await
    .unwrap();
    // Mined, the tx is found by the returned id; a resubmission still answers that id.
    n.mine_one(payout(3)).await.unwrap();
    let a = api.clone();
    let want = tx.body.txid().to_hex();
    let raw = hex::encode(tx.to_canonical_bytes());
    tokio::task::spawn_blocking(move || {
        let rc = call(&a, "bbc_getReceipt", json!([want]));
        assert_eq!(rc["result"]["status"], "success", "{rc}");
        let again = call(&a, "bbc_sendRawTransaction", json!([raw]));
        assert_eq!(again["result"]["txid"], want.as_str(), "{again}");
    })
    .await
    .unwrap();
}
