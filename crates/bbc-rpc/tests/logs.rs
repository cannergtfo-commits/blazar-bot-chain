//! Wave 3: contract events in receipts and `bbc_getLogs` (mock backend, real runtime/VM).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use bbc_crypto::sig::{SigScheme, contexts, signing::MlDsa65Keypair};
use bbc_rpc::api::{Api, ApiConfig, Caller};
use bbc_rpc::backend::{LogPos, StateBackend};
use bbc_rpc::mock::MockBackend;
use bbc_rpc::{errors, jsonrpc};
use bbc_types::params::ChainParams;
use bbc_types::{Action, Address, Amount, Network, SignedTx, TxBody, Witness};
use serde_json::{Value, json};
use std::sync::Arc;

const TOKEN_WASM: &[u8] = include_bytes!("../../bbc-vm/tests/fixtures/token.wasm");

fn sign(b: &MockBackend, kp: &MlDsa65Keypair, nonce: u64, action: Action) -> SignedTx {
    let p = b.params();
    let sender = Address::from_public_key(SigScheme::MlDsa65, &kp.public_key());
    let body = TxBody {
        chain_id: p.chain_id,
        sender,
        nonce,
        valid_until: 10_000,
        gas_limit: 5_000_000,
        max_fee_per_gas: p.min_base_fee * 4 + 2_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        action,
        max_storage_deposit: 10_000_000_000_000_000_000,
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
            public_key: (nonce == 0).then(|| kp.public_key()),
            signature: sig,
        },
    }
}

fn rpc(api: &Api, method: &str, params: Value) -> Value {
    let body = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
    jsonrpc::handle(api, body.to_string().as_bytes(), Caller::default()).unwrap()
}

fn u128le(v: u128) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

/// Deploy the token example and make `n` transfers (one per block); returns the
/// contract, the transfer txids and the api.
fn setup(n: usize) -> (Arc<MockBackend>, Api, Address, Vec<String>) {
    let b = Arc::new(MockBackend::new(ChainParams::regtest()).unwrap());
    let kp = MlDsa65Keypair::from_seed(&[7; 32]);
    let alice = Address::from_public_key(SigScheme::MlDsa65, &kp.public_key());
    b.fund(alice, 1_000_000_000_000_000_000_000);
    let api = Api::new(
        b.clone(),
        ApiConfig {
            allow_writes: true,
            ..ApiConfig::default()
        },
    );
    let mut init = u128le(1_000_000);
    init.extend(u128le(2_000_000));
    let deploy = sign(
        &b,
        &kp,
        0,
        Action::DeployContract {
            code: TOKEN_WASM.to_vec(),
            init_args: init,
            salt: [1; 32],
        },
    );
    b.submit(&deploy).unwrap();
    b.mine();
    let r = b.receipt(&deploy.body.txid()).unwrap();
    assert_eq!(r.status, "success", "{r:?}");
    let code_hash = bbc_vm::validate(TOKEN_WASM, &bbc_vm::VmLimits::default())
        .unwrap()
        .code_hash;
    let contract = bbc_runtime::contract_address(&alice, &[1; 32], &code_hash);
    let mut ids = Vec::new();
    for i in 0..n {
        let mut args = vec![0xb0 + u8::try_from(i % 8).unwrap(); 32];
        args.extend(u128le(10 + i as u128));
        let tx = sign(
            &b,
            &kp,
            1 + i as u64,
            Action::CallContract {
                contract,
                value: Amount::ZERO,
                entry: b"transfer".to_vec(),
                args,
            },
        );
        b.submit(&tx).unwrap();
        b.mine();
        ids.push(tx.body.txid().to_hex());
    }
    (b, api, contract, ids)
}

#[test]
fn receipts_carry_events() {
    let (_b, api, contract, ids) = setup(1);
    let r = rpc(&api, "bbc_getReceipt", json!([ids[0]]))["result"].clone();
    assert_eq!(r["status"], "success", "{r}");
    assert_eq!(r["events_available"], true);
    let ev = r["events"].as_array().unwrap();
    assert_eq!(ev.len(), 1, "{r}");
    assert_eq!(ev[0]["index"], 0);
    assert_eq!(ev[0]["contract"], contract.encode(Network::Regtest));
    // Transfer(from, to, amount): 32 + 32 + 16 bytes.
    assert_eq!(ev[0]["data"].as_str().unwrap().len(), 160);
}

#[test]
fn get_logs_filters_and_pages() {
    let (_b, api, contract, ids) = setup(5);
    let cs = contract.encode(Network::Regtest);
    let all = rpc(
        &api,
        "bbc_getLogs",
        json!({"from_height": 1, "to_height": 50}),
    )["result"]
        .clone();
    let items = all["items"].as_array().unwrap();
    // init may or may not emit; the 5 transfers each emit exactly one Transfer.
    let transfers: Vec<&Value> = items
        .iter()
        .filter(|l| ids.contains(&l["txid"].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(transfers.len(), 5, "{all}");
    assert!(all["next_cursor"].is_null());
    assert_eq!(all["to_height"], 6);
    let topic = transfers[0]["topic"].as_str().unwrap().to_string();

    // Filter by contract + topic, page size 2: 2 + 2 + rest, no duplicates, in order.
    let mut seen = Vec::new();
    let mut cursor = Value::Null;
    for _ in 0..10 {
        let mut p =
            json!({"from_height": 2, "to_height": 6, "contract": cs, "topic": topic, "limit": 2});
        if !cursor.is_null() {
            p["cursor"] = cursor.clone();
        }
        let page = rpc(&api, "bbc_getLogs", p)["result"].clone();
        for l in page["items"].as_array().unwrap() {
            seen.push(l["txid"].as_str().unwrap().to_string());
        }
        cursor = page["next_cursor"].clone();
        if cursor.is_null() {
            break;
        }
    }
    assert_eq!(seen, ids);

    // A topic that never occurs.
    let none = rpc(
        &api,
        "bbc_getLogs",
        json!({"from_height": 1, "to_height": 6, "topic": "00".repeat(32)}),
    )["result"]
        .clone();
    assert!(none["items"].as_array().unwrap().is_empty());
}

#[test]
fn get_logs_is_bounded() {
    let (_b, api, _c, _ids) = setup(0);
    let bad = |p: Value| rpc(&api, "bbc_getLogs", p)["error"]["code"].clone();
    assert_eq!(
        bad(json!({"from_height": 10, "to_height": 9})),
        errors::INVALID_PARAMS
    );
    assert_eq!(
        bad(json!({"from_height": 0, "to_height": 1000})),
        errors::INVALID_PARAMS
    );
    assert_eq!(
        bad(json!({"from_height": 0, "limit": 0})),
        errors::INVALID_PARAMS
    );
    assert_eq!(
        bad(json!({"from_height": 0, "limit": 257})),
        errors::INVALID_PARAMS
    );
    assert_eq!(
        bad(json!({"from_height": 5, "to_height": 9, "cursor": "1-0-0"})),
        errors::INVALID_PARAMS
    );
    assert_eq!(
        bad(json!({"from_height": 0, "cursor": "x"})),
        errors::INVALID_PARAMS
    );
    assert_eq!(
        bad(json!({"from_height": 0, "cursor": "1-0-0-0"})),
        errors::INVALID_PARAMS
    );
    assert_eq!(
        bad(json!({"from_height": 0, "cursor": "+1-0-0"})),
        errors::INVALID_PARAMS
    );
    assert_eq!(bad(json!({})), errors::INVALID_PARAMS);
    // the full 1000-block span is fine
    assert!(
        rpc(
            &api,
            "bbc_getLogs",
            json!({"from_height": 0, "to_height": 999})
        )["result"]
            .is_object()
    );
}

#[test]
fn cursor_round_trip() {
    for p in [
        LogPos {
            height: 0,
            tx: 0,
            log: 0,
        },
        LogPos {
            height: u64::MAX,
            tx: u32::MAX,
            log: 7,
        },
    ] {
        assert_eq!(LogPos::parse_cursor(&p.to_cursor()), Some(p));
    }
    for s in [
        "",
        "1",
        "1-2",
        "1-2-3-4",
        "1--3",
        "-1-2-3",
        "1-4294967296-0",
        "a-b-c",
        " 1-2-3",
    ] {
        assert_eq!(LogPos::parse_cursor(s), None, "{s}");
    }
}
