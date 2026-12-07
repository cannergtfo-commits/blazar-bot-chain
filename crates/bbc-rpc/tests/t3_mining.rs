//! T3: getwork v2 fields, loopback-only mining, storage_deposit_needed.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use bbc_crypto::hash::merkle_root_from_first;
use bbc_crypto::sig::{SigScheme, contexts, signing::MlDsa65Keypair};
use bbc_rpc::api::{Api, ApiConfig, Caller};
use bbc_rpc::backend::StateBackend;
use bbc_rpc::mock::MockBackend;
use bbc_rpc::{errors, jsonrpc};
use bbc_types::encode::Canonical;
use bbc_types::params::ChainParams;
use bbc_types::{Action, Address, BlockHeader, Hash32, Network, SignedTx, TxBody, U256, Witness};
use serde_json::{Value, json};
use std::sync::Arc;

const TOKEN_WASM: &[u8] = include_bytes!("../../bbc-vm/tests/fixtures/token.wasm");
const LOCAL: Caller = Caller {
    admin: false,
    loopback: true,
    forwarded: false,
};

fn h32(v: &Value) -> Hash32 {
    let b = hex::decode(v.as_str().unwrap()).unwrap();
    Hash32(b.try_into().unwrap())
}

fn call(a: &Api, m: &str, params: Value, c: Caller) -> Value {
    let body = json!({"jsonrpc":"2.0","id":1,"method":m,"params":params});
    jsonrpc::handle(a, body.to_string().as_bytes(), c).unwrap()
}

fn setup() -> (Arc<MockBackend>, Api) {
    let b = Arc::new(MockBackend::new(ChainParams::regtest()).unwrap());
    let a = Api::new(
        b.clone(),
        ApiConfig {
            allow_writes: true,
            ..ApiConfig::default()
        },
    );
    (b, a)
}

#[test]
fn getwork_v2_is_self_consistent_and_pays_only_the_payout() {
    let (b, a) = setup();
    let payout = Address([7; 32]);
    let pa = payout.encode(Network::Regtest);
    let w = call(&a, "bbc_getWork", json!({ "address": pa }), LOCAL)["result"].clone();
    assert_eq!(w["version"], 2);
    assert_eq!(w["network"], "regtest");
    assert_eq!(w["chain_id"], b.params().chain_id);
    assert_eq!(w["genesis_hash"], b.chain_info().genesis_id);
    assert_eq!(w["algo"], "dev-sha3");
    assert_eq!(w["epoch"], 0);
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
    assert_eq!(w["height"], header.height);
    assert_eq!(w["target"], h["target"]);
    let outs = w["coinbase"]["outputs"].as_array().unwrap();
    assert!(!outs.is_empty());
    let pairs: Vec<(Address, u128)> = outs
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
}

#[test]
fn getwork_request_identity_must_match() {
    let (b, a) = setup();
    let pa = Address([7; 32]).encode(Network::Regtest);
    let g = b.chain_info().genesis_id;
    let ok = call(
        &a,
        "bbc_getWork",
        json!({"address": pa, "network": "regtest", "chain_id": b.params().chain_id, "genesis_hash": g}),
        LOCAL,
    );
    assert!(ok["result"].is_object(), "{ok}");
    for bad in [
        json!({"address": pa, "network": "testnet"}),
        json!({"address": pa, "chain_id": 1}),
        json!({"address": pa, "genesis_hash": "00".repeat(32)}),
    ] {
        let r = call(&a, "bbc_getWork", bad, LOCAL);
        assert_eq!(r["error"]["code"], errors::INVALID_PARAMS, "{r}");
    }
}

#[test]
fn mining_methods_are_loopback_only() {
    let (_b, a) = setup();
    let pa = Address([7; 32]).encode(Network::Regtest);
    let remote = Caller::default();
    let r = call(&a, "bbc_getWork", json!({ "address": pa }), remote);
    assert_eq!(r["error"]["code"], errors::METHOD_NOT_FOUND, "{r}");
    let r = call(
        &a,
        "bbc_submitWork",
        json!({"template": "11".repeat(32), "nonce": 1, "mix": "22".repeat(32)}),
        remote,
    );
    assert_eq!(r["error"]["code"], errors::METHOD_NOT_FOUND, "{r}");
    // Admin does not imply loopback-mining either (both flags are set by the transport).
    let r = call(
        &a,
        "bbc_getWork",
        json!({ "address": pa }),
        Caller {
            admin: true,
            loopback: false,
            forwarded: false,
        },
    );
    assert_eq!(r["error"]["code"], errors::METHOD_NOT_FOUND);
}

fn deploy_tx(b: &MockBackend, kp: &MlDsa65Keypair, cap: u128) -> SignedTx {
    let p = b.params();
    let sender = Address::from_public_key(SigScheme::MlDsa65, &kp.public_key());
    let body = TxBody {
        chain_id: p.chain_id,
        sender,
        nonce: 0,
        valid_until: 1_000,
        gas_limit: 20_000_000,
        max_fee_per_gas: p.min_base_fee * 4 + 2_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        action: Action::DeployContract {
            code: TOKEN_WASM.to_vec(),
            init_args: [1_000u128.to_le_bytes(), 1_000u128.to_le_bytes()].concat(),
            salt: [5; 32],
        },
        max_storage_deposit: cap,
    };
    let sig = kp
        .sign_deterministic(
            body.signing_message(&b.genesis_id()).as_bytes(),
            contexts::TX,
        )
        .unwrap();
    SignedTx {
        body,
        witness: Witness {
            scheme: 1,
            public_key: Some(kp.public_key()),
            signature: sig,
        },
    }
}

#[test]
fn simulate_and_estimate_report_storage_deposit_needed() {
    let (b, a) = setup();
    let kp = MlDsa65Keypair::from_seed(&[1; 32]);
    let sender = Address::from_public_key(SigScheme::MlDsa65, &kp.public_key());
    b.fund(sender, 10u128.pow(24));
    // Signed cap 0: the deploy would fail its deposit, but simulate says how much to sign.
    let tx = deploy_tx(&b, &kp, 0);
    let hex_tx = hex::encode(tx.to_canonical_bytes());
    let sim = call(&a, "bbc_simulate", json!([hex_tx]), Caller::default())["result"].clone();
    let needed: u128 = sim["storage_deposit_needed"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(needed > 0, "{sim}");
    assert_eq!(sim["storage_deposit_charged"], "0");
    let est = call(
        &a,
        "bbc_estimateFee",
        json!({ "tx": hex_tx }),
        Caller::default(),
    )["result"]
        .clone();
    assert_eq!(est["storage_deposit_needed"], needed.to_string());
    assert_eq!(est["gas_limit"], 20_000_000);
    // Re-signed with exactly that cap, the deploy locks exactly that much.
    let tx = deploy_tx(&b, &kp, needed);
    let sim = call(
        &a,
        "bbc_simulate",
        json!([hex::encode(tx.to_canonical_bytes())]),
        Caller::default(),
    )["result"]
        .clone();
    assert_eq!(sim["ok"], true);
    assert_eq!(sim["storage_deposit_charged"], needed.to_string(), "{sim}");
    // Without a tx the field is absent.
    let est = call(&a, "bbc_estimateFee", json!({}), Caller::default())["result"].clone();
    assert!(est.get("storage_deposit_needed").is_none());
}

/// `Work::build` keeps the T6 call shape (header by value, tx leaves without the
/// coinbase) and recomputes `tx_root`, so the served branch folds to the served root for
/// any number of transaction leaves, whatever `tx_root` the caller passed in.
#[test]
fn work_build_recomputes_tx_root_with_tx_leaves() {
    use bbc_crypto::hash::merkle_root;
    use bbc_rpc::backend::Work;
    let p = ChainParams::regtest();
    let payout = Address([9; 32]);
    let outputs = [(payout, 123u128)];
    for n in 0u8..6 {
        let txs: Vec<Hash32> = (0..n).map(|i| Hash32([i.wrapping_add(1); 32])).collect();
        let header = BlockHeader {
            version: bbc_types::header::HEADER_VERSION,
            chain_id: p.chain_id,
            height: 7,
            prev_id: Hash32([3; 32]),
            timestamp: 1,
            tx_root: Hash32([0xee; 32]),
            state_root: Hash32::ZERO,
            receipts_root: Hash32::ZERO,
            target: p.pow_limit,
            base_fee: 1,
            gas_used: 0,
            gas_limit: p.block_gas_limit,
            nonce: 99,
            mix_hash: Hash32([1; 32]),
        };
        let w = Work::build(&p, &Hash32::ZERO, &Hash32::ZERO, header, &outputs, &txs);
        let cb = bbc_types::coinbase_id(p.chain_id, 7, &outputs);
        let mut leaves = vec![cb];
        leaves.extend_from_slice(&txs);
        let root = merkle_root(&leaves);
        assert_eq!(w.header.tx_root, root.to_hex());
        assert_eq!(w.tx_count, u64::from(n) + 1);
        let branch: Vec<Hash32> = w
            .coinbase_branch
            .iter()
            .map(|s| h32(&Value::String(s.clone())))
            .collect();
        assert_eq!(merkle_root_from_first(&cb, &branch, w.tx_count), Some(root));
        assert_eq!(w.algo, p.pow.algo_name());
    }
}
