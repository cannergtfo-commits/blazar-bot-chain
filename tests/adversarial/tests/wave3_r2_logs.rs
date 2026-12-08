//! Re-review d1a1606 (W3-A fix): the `bbc_getLogs` byte/time budget and its resume cursor
//! never skip or duplicate a log at chunk edges, whatever the page size and budget, and a
//! zero budget still makes progress. Defense-in-depth only.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use bbc_crypto::sig::{SigScheme, contexts, signing::MlDsa65Keypair};
use bbc_node::NodeConfig;
use bbc_node::node::Node;
use bbc_node::rpc::NodeBackend;
use bbc_rpc::api::{Api, ApiConfig, Caller};
use bbc_rpc::jsonrpc;
use bbc_types::{Action, Address, Amount, Network, SignedTx, TxBody, Witness};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

const EMITTER: &str = r#"(module
  (import "bbc" "input_read" (func $iread (param i32)))
  (import "bbc" "emit" (func $emit (param i32 i32 i32)))
  (memory (export "memory") 1 1)
  (func (export "emitn") (local $i i32) (local $n i32)
    (call $iread (i32.const 0))
    (local.set $n (i32.load (i32.const 0)))
    (block $d (loop $l
      (br_if $d (i32.ge_u (local.get $i) (local.get $n)))
      ;; data = (tag u32 from input[4..8], i u32)
      (i32.store (i32.const 200) (i32.load (i32.const 4)))
      (i32.store (i32.const 204) (local.get $i))
      (call $emit (i32.const 100) (i32.const 200) (i32.const 8))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))))"#;

struct U {
    kp: MlDsa65Keypair,
    addr: Address,
}

fn u(seed: u8) -> U {
    let kp = MlDsa65Keypair::from_seed(&[seed; 32]);
    let addr = Address::from_public_key(SigScheme::MlDsa65, &kp.public_key());
    U { kp, addr }
}

fn signed(n: &Node, from: &U, nonce: u64, action: Action) -> SignedTx {
    let (p, g) = {
        let c = n.chain.lock().unwrap();
        (c.params().clone(), c.genesis_id())
    };
    let body = TxBody {
        chain_id: p.chain_id,
        sender: from.addr,
        nonce,
        valid_until: 1_000_000,
        gas_limit: 2_000_000,
        max_fee_per_gas: p.min_base_fee * 4 + 2_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        action,
        max_storage_deposit: 10u128.pow(22),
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

fn call(a: &Api, params: Value) -> Value {
    let body = json!({"jsonrpc":"2.0","id":1,"method":"bbc_getLogs","params":params});
    jsonrpc::handle(a, body.to_string().as_bytes(), Caller::default()).unwrap()
}

/// (height, tx_index, txid, data) of every log, following cursors.
fn follow(a: &Api, limit: u64, max_calls: usize) -> (Vec<(u64, u64, String, String)>, usize) {
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    for calls in 1..=max_calls {
        let mut p = json!({"from_height": 1, "to_height": 20, "limit": limit});
        if let Some(c) = &cursor {
            p["cursor"] = json!(c);
        }
        let r = call(a, p);
        let r = r.get("result").unwrap_or_else(|| panic!("{r}")).clone();
        for l in r["items"].as_array().unwrap() {
            out.push((
                l["height"].as_u64().unwrap(),
                l["tx_index"].as_u64().unwrap(),
                l["txid"].as_str().unwrap().to_string(),
                {
                    let e = l.get("event").unwrap_or(l);
                    format!("{}#{}", e["data"], e["index"])
                },
            ));
        }
        match r["next_cursor"].as_str() {
            Some(c) => cursor = Some(c.to_string()),
            None => return (out, calls),
        }
    }
    panic!("cursor loop did not terminate in {max_calls} calls");
}

#[tokio::test]
async fn get_logs_budget_cursor_has_no_gaps_or_duplicates() {
    let a = u(1);
    let cfg = NodeConfig {
        p2p_bind: "127.0.0.1:0".parse().unwrap(),
        rpc: false,
        node_key_seed: Some(hex::encode([97u8; 32])), // public test constant
        genesis_alloc: vec![(
            a.addr.encode(Network::Regtest),
            "1000000000000000000000000".into(),
        )],
        ..NodeConfig::default()
    };
    let n = Node::new(cfg).unwrap();
    let code = wat::parse_str(EMITTER).unwrap();
    let hash = bbc_vm::validate(&code, &bbc_vm::VmLimits::default())
        .unwrap()
        .code_hash;
    let c = bbc_runtime::contract_address(&a.addr, &[1; 32], &hash);
    n.submit_tx(
        signed(
            &n,
            &a,
            0,
            Action::DeployContract {
                code,
                init_args: vec![],
                salt: [1; 32],
            },
        ),
        None,
    )
    .unwrap();
    n.mine_one(Address([3; 32])).await.unwrap();
    let mut nonce = 1;
    // Blocks: [2,0,5], [], [7], [1,3], [], [256 is the per-call cap; 4]
    for blk in [
        vec![2u32, 0, 5],
        vec![],
        vec![7],
        vec![1, 3],
        vec![],
        vec![4],
    ] {
        for (i, k) in blk.iter().enumerate() {
            let mut args = k.to_le_bytes().to_vec();
            args.extend((nonce as u32 * 100 + i as u32).to_le_bytes());
            let t = signed(
                &n,
                &a,
                nonce,
                Action::CallContract {
                    contract: c,
                    value: Amount::ZERO,
                    entry: b"emitn".to_vec(),
                    args,
                },
            );
            n.submit_tx(t, None).unwrap();
            nonce += 1;
        }
        n.mine_one(Address([3; 32])).await.unwrap();
    }
    let total: usize = 2 + 5 + 7 + 1 + 3 + 4;
    let full = Api::new(Arc::new(NodeBackend::new(n.clone())), ApiConfig::default());
    let (reference, calls) = follow(&full, 256, 2);
    assert_eq!(calls, 1);
    assert_eq!(reference.len(), total, "{reference:?}");
    assert!(
        !reference.iter().any(|r| r.3.contains("null")),
        "{reference:?}"
    );
    let mut sorted = reference.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), total, "unique logs");
    // Every page size × byte budget (1 byte = one block per call, ~one block, unlimited)
    // × time budget (0 = one block per call, 60 s).
    for limit in [1u64, 2, 3, 4, 5, 7, 256] {
        for bytes in [1usize, 150, 400, 1 << 30] {
            for time in [Duration::ZERO, Duration::from_secs(60)] {
                let api = Api::new(
                    Arc::new(NodeBackend::new(n.clone()).with_logs_budget(bytes, time)),
                    ApiConfig::default(),
                );
                let (got, calls) = follow(&api, limit, 200);
                assert_eq!(
                    got, reference,
                    "limit {limit} bytes {bytes} time {time:?} ({calls} calls)"
                );
            }
        }
    }
}
