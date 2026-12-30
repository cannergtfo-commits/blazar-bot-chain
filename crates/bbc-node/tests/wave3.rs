//! Wave 3 features on a live node: receipt events and logs (C6), view calls (C5),
//! native-module holdings (I6) and MCP (I5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::cast_possible_truncation
)]

mod common;

use bbc_node::rpc::NodeBackend;
use bbc_node::{Node, NodeConfig};
use bbc_rpc::api::{Api, ApiConfig, Caller};
use bbc_rpc::jsonrpc;
use bbc_types::{Action, Address, Amount, Network};
use common::*;
use serde_json::{Value, json};
use std::sync::Arc;

const TOKEN_WASM: &[u8] = include_bytes!("../../bbc-vm/tests/fixtures/token.wasm");

fn api(n: &Arc<Node>) -> Api {
    Api::new(Arc::new(NodeBackend::new(n.clone())), ApiConfig::default())
}

fn call(a: &Api, m: &str, params: Value) -> Value {
    let body = json!({"jsonrpc":"2.0","id":1,"method":m,"params":params});
    jsonrpc::handle(a, body.to_string().as_bytes(), Caller::default()).unwrap()
}

fn u128le(v: u128) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

/// Deploy the token example from user 1 and make `n` transfers, one block each.
/// Returns (contract, transfer txids).
async fn token_chain(node: &Node, n: usize) -> (Address, Vec<bbc_types::Hash32>) {
    let alice = user(1);
    let mut init = u128le(1_000_000);
    init.extend(u128le(2_000_000));
    node.submit_tx(
        signed(
            node,
            &alice,
            0,
            Action::DeployContract {
                code: TOKEN_WASM.to_vec(),
                init_args: init,
                salt: [3; 32],
            },
        ),
        None,
    )
    .unwrap();
    mine(node, 1, 1).await;
    let code_hash = bbc_vm::validate(TOKEN_WASM, &bbc_vm::VmLimits::default())
        .unwrap()
        .code_hash;
    let contract = bbc_runtime::contract_address(&alice.addr, &[3; 32], &code_hash);
    let mut ids = Vec::new();
    for i in 0..n {
        let mut args = vec![0xd0 + i as u8; 32];
        args.extend(u128le(5 + i as u128));
        let tx = signed(
            node,
            &alice,
            1 + i as u64,
            Action::CallContract {
                contract,
                value: Amount::ZERO,
                entry: b"transfer".to_vec(),
                args,
            },
        );
        ids.push(tx.body.txid());
        node.submit_tx(tx, None).unwrap();
        mine(node, 1, 1).await;
    }
    (contract, ids)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receipts_and_logs_are_served_and_authenticated() {
    let dir = std::env::temp_dir().join(format!("bbc-w3-events-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let c = NodeConfig {
        data_dir: Some(dir.clone()),
        ..cfg(61)
    };
    let (contract, ids) = {
        let n = Node::new(c.clone()).unwrap();
        let (contract, ids) = token_chain(&n, 3).await;
        let a = api(&n);
        let r = call(&a, "bbc_getReceipt", json!([ids[0].to_hex()]))["result"].clone();
        assert_eq!(r["events_available"], true, "{r}");
        assert_eq!(r["events"].as_array().unwrap().len(), 1, "{r}");
        assert_eq!(
            r["events"][0]["contract"],
            contract.encode(Network::Regtest)
        );
        (contract, ids)
    };
    // Restart: events survive (stored per block) and are re-authenticated.
    let n = Node::new(c.clone()).unwrap();
    let a = api(&n);
    let logs = call(
        &a,
        "bbc_getLogs",
        json!({"from_height": 1, "to_height": 10, "contract": contract.encode(Network::Regtest)}),
    )["result"]
        .clone();
    let got: Vec<String> = logs["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|l| l["tx_index"] == 0)
        .map(|l| l["txid"].as_str().unwrap().to_string())
        .filter(|t| ids.iter().any(|i| i.to_hex() == *t))
        .collect();
    assert_eq!(
        got,
        ids.iter().map(|i| i.to_hex()).collect::<Vec<_>>(),
        "{logs}"
    );
    assert_eq!(logs["to_height"], 4);

    // Tamper with the stored events of the block holding ids[1]: one data byte flipped.
    let blk = n.chain.lock().unwrap().tx(&ids[1]).unwrap().block;
    let path = dir.join("events").join(format!("{}.evt", blk.to_hex()));
    let mut raw = std::fs::read(&path).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 1;
    std::fs::write(&path, &raw).unwrap();
    let r = call(&a, "bbc_getReceipt", json!([ids[1].to_hex()]))["result"].clone();
    assert_eq!(
        r["events_available"], false,
        "tampered events must not be served: {r}"
    );
    assert!(r["events"].as_array().unwrap().is_empty());
    // HoS W3-F: the tampered block is listed as unavailable and contributes no logs;
    // the other blocks of the range are still served (authenticated).
    let blk_h = n.chain.lock().unwrap().tx(&ids[1]).unwrap().height;
    let e = call(
        &a,
        "bbc_getLogs",
        json!({"from_height": 1, "to_height": 10}),
    )["result"]
        .clone();
    assert_eq!(e["unavailable_blocks"], json!([blk_h]), "{e}");
    let served: Vec<&str> = e["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["txid"].as_str().unwrap())
        .collect();
    assert!(!served.contains(&ids[1].to_hex().as_str()), "{e}");
    assert!(served.contains(&ids[2].to_hex().as_str()), "{e}");
    assert!(
        e["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|l| l["height"] != blk_h),
        "{e}"
    );
    // Deleting the file of a block that had events is also detected (not "no events").
    std::fs::remove_file(&path).unwrap();
    let r = call(&a, "bbc_getReceipt", json!([ids[1].to_hex()]))["result"].clone();
    assert_eq!(r["events_available"], false, "{r}");
    // Other blocks are unaffected.
    let r = call(&a, "bbc_getReceipt", json!([ids[2].to_hex()]))["result"].clone();
    assert_eq!(r["events_available"], true, "{r}");
    drop(a);
    drop(n);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocks_without_events_need_no_file() {
    let n = node(62);
    let alice = user(1);
    let tx = transfer(&n, &alice, 0, payout(9), 5);
    let id = tx.body.txid();
    n.submit_tx(tx, None).unwrap();
    mine(&n, 1, 1).await;
    let a = api(&n);
    let r = call(&a, "bbc_getReceipt", json!([id.to_hex()]))["result"].clone();
    assert_eq!(r["events_available"], true, "{r}");
    assert!(r["events"].as_array().unwrap().is_empty());
    let l = call(&a, "bbc_getLogs", json!({"from_height": 0}))["result"].clone();
    assert!(l["items"].as_array().unwrap().is_empty(), "{l}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn view_call_reads_contract_state_on_node() {
    // e2e C5: `bbc_call` answers from the node (it was `Unavailable`).
    let n = node(63);
    let (contract, _) = token_chain(&n, 2).await;
    let a = api(&n);
    let bal = |who: &Address| {
        let r = call(
            &a,
            "bbc_call",
            json!({"address": contract.encode(Network::Regtest), "entry": "balance_of",
                   "args": hex::encode(who.0)}),
        );
        let r = r["result"].clone();
        assert_eq!(r["ok"], true, "{r}");
        let b = hex::decode(r["output"].as_str().unwrap()).unwrap();
        u128::from_le_bytes(b.try_into().unwrap())
    };
    assert_eq!(bal(&user(1).addr), 1_000_000 - 5 - 6);
    assert_eq!(bal(&Address([0xd0; 32])), 5);
    assert_eq!(bal(&Address([0xd1; 32])), 6);
    let root = n.chain.lock().unwrap().tip_header().state_root;
    // A writing entry from the (unfunded, zero) view caller fails and changes nothing.
    let mut args = vec![0xd0; 32];
    args.extend(u128le(1));
    let r = call(
        &a,
        "bbc_call",
        json!({"address": contract.encode(Network::Regtest), "entry": "transfer",
               "args": hex::encode(&args)}),
    )["result"]
        .clone();
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(bal(&Address([0xd0; 32])), 5);
    assert_eq!(n.chain.lock().unwrap().tip_header().state_root, root);
    // Unknown contract: not found; bad entry: a typed failure, not a node error.
    let e = call(
        &a,
        "bbc_call",
        json!({"address": Address([0x77; 32]).encode(Network::Regtest), "entry": "x"}),
    );
    assert_eq!(e["error"]["code"], bbc_rpc::errors::NOT_FOUND, "{e}");
    let r = call(
        &a,
        "bbc_call",
        json!({"address": contract.encode(Network::Regtest), "entry": "nope"}),
    )["result"]
        .clone();
    assert_eq!(r["ok"], false, "{r}");
}

fn create_token_args(salt: u8, supply: u128, symbol: &[u8]) -> Vec<u8> {
    let mut a = vec![salt; 32];
    a.push(2);
    a.extend(supply.to_le_bytes());
    a.extend(supply.to_le_bytes());
    a.push(0);
    a.extend(0u64.to_le_bytes());
    a.extend(0u128.to_le_bytes());
    a.push(4);
    a.extend(b"Gold");
    a.push(symbol.len() as u8);
    a.extend(symbol);
    a
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_tokens_and_items_show_in_holdings() {
    // e2e C7 / I6: native modules on a live node; bbc_getTokenBalances lists them.
    let n = node(64);
    let alice = user(1);
    let bob = user(2);
    n.submit_tx(
        signed(
            &n,
            &alice,
            0,
            Action::Native {
                module: 1,
                method: 1,
                args: create_token_args(1, 500, b"GLD"),
            },
        ),
        None,
    )
    .unwrap();
    let id = bbc_runtime::native::tokens::token_id(&alice.addr, &[1; 32]);
    let mut xfer = id.to_vec();
    xfer.extend(bob.addr.0);
    xfer.extend(20u128.to_le_bytes());
    n.submit_tx(
        signed(
            &n,
            &alice,
            1,
            Action::Native {
                module: 1,
                method: 4,
                args: xfer,
            },
        ),
        None,
    )
    .unwrap();
    let mut mint = bob.addr.0.to_vec();
    mint.extend(7u64.to_le_bytes());
    n.submit_tx(
        signed(
            &n,
            &alice,
            2,
            Action::Native {
                module: 2,
                method: 1,
                args: mint,
            },
        ),
        None,
    )
    .unwrap();
    mine(&n, 1, 1).await;
    let a = api(&n);
    let page = |who: &Address, cursor: Option<&str>| {
        let mut p = json!({"address": who.encode(Network::Regtest), "limit": 1});
        if let Some(c) = cursor {
            p["cursor"] = json!(c);
        }
        call(&a, "bbc_getTokenBalances", p)["result"].clone()
    };
    let al = page(&alice.addr, None);
    assert_eq!(al["items"][0]["module"], 1, "{al}");
    assert_eq!(al["items"][0]["asset"], hex::encode(id));
    assert_eq!(al["items"][0]["amount"], "480");
    assert_eq!(al["items"][0]["symbol"], "GLD");
    assert_eq!(al["items"][0]["decimals"], 2, "{al}");
    assert!(al["next_cursor"].is_null(), "{al}");
    let b1 = page(&bob.addr, None);
    assert_eq!(b1["items"][0]["amount"], "20", "{b1}");
    let cur = b1["next_cursor"].as_str().unwrap().to_string();
    let b2 = page(&bob.addr, Some(&cur));
    assert_eq!(b2["items"][0]["module"], 2, "{b2}");
    assert!(b2["items"][0]["asset"].as_str().unwrap().ends_with(":7"));
    assert_eq!(b2["items"][0]["amount"], "1");
    // Malformed cursors are refused.
    let e = call(
        &a,
        "bbc_getTokenBalances",
        json!({"address": alice.addr.encode(Network::Regtest), "cursor": "9-00"}),
    );
    assert!(e["error"].is_object(), "{e}");
    // A failed native tx (transfer more than held) is included and pays its fee.
    let mut over = id.to_vec();
    over.extend(bob.addr.0);
    over.extend(481u128.to_le_bytes());
    let tx = signed(
        &n,
        &alice,
        3,
        Action::Native {
            module: 1,
            method: 4,
            args: over,
        },
    );
    let txid = tx.body.txid();
    n.submit_tx(tx, None).unwrap();
    mine(&n, 1, 1).await;
    let r = call(&a, "bbc_getReceipt", json!([txid.to_hex()]))["result"].clone();
    assert_eq!(r["status"], "failed", "{r}");
}

fn mcp_call(s: &bbc_mcp::McpServer, tool: &str, args: Value) -> Value {
    let r = s
        .handle(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":tool,"arguments":args}}))
        .unwrap();
    assert_eq!(r["result"]["isError"], false, "{r}");
    r["result"]["structuredContent"]["result"].clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_on_a_live_node_mirrors_rpc_reads_and_has_no_signing_tools() {
    let n = node(63);
    let (contract, _) = token_chain(&n, 1).await;
    let c = NodeConfig {
        mcp_bind: Some("127.0.0.1:0".parse().unwrap()),
        ..cfg(63)
    };
    c.validate().unwrap();
    let m = bbc_node::mcp::server(n.clone(), &c);
    let a = api(&n);
    let alice = user(1).addr.encode(Network::Regtest);
    let k = contract.encode(Network::Regtest);
    for (tool, method, args) in [
        (
            "bbc_get_balance",
            "bbc_getBalance",
            json!({"address": alice}),
        ),
        ("bbc_chain_info", "bbc_chainInfo", json!({})),
        (
            "bbc_get_logs",
            "bbc_getLogs",
            json!({"from_height": 1, "to_height": 5, "contract": k}),
        ),
        (
            "bbc_get_token_balances",
            "bbc_getTokenBalances",
            json!({"address": alice}),
        ),
    ] {
        let via_rpc = call(&a, method, args.clone())["result"].clone();
        assert!(!via_rpc.is_null(), "{method}");
        assert_eq!(mcp_call(&m, tool, args), via_rpc, "{tool}");
    }
    let list = m
        .handle(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))
        .unwrap();
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"bbc_call"), "{names:?}");
    for n in &names {
        assert!(
            !["send", "submit", "admin", "sign", "wallet", "key"]
                .iter()
                .any(|bad| n.contains(bad)),
            "unexpected tool {n}"
        );
    }
    let r = m
        .handle(&json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"bbc_send_raw_transaction","arguments":{"tx":"00"}}}))
        .unwrap();
    assert!(r.get("error").is_some(), "{r}");

    // Writes only with both switches; never a signing tool.
    let w = NodeConfig {
        rpc_allow_writes: true,
        mcp_allow_writes: true,
        ..c.clone()
    };
    w.validate().unwrap();
    let names: Vec<String> = bbc_node::mcp::server(n.clone(), &w)
        .tools()
        .iter()
        .map(|t| t.name.clone())
        .collect();
    assert!(names.iter().any(|t| t == "bbc_send_raw_transaction"));
    assert!(
        names
            .iter()
            .all(|t| !t.contains("sign") && !t.contains("wallet") && !t.starts_with("admin"))
    );

    // Config: loopback only; writes need RPC writes and a bind.
    for bad in [
        NodeConfig {
            mcp_bind: Some("0.0.0.0:8650".parse().unwrap()),
            ..cfg(63)
        },
        NodeConfig {
            mcp_allow_writes: true,
            ..c.clone()
        },
        NodeConfig {
            mcp_allow_writes: true,
            rpc_allow_writes: true,
            ..cfg(63)
        },
    ] {
        assert!(bad.validate().is_err(), "{bad:?}");
    }
    assert_eq!(NodeConfig::default().mcp_bind, None);
    // The transport itself refuses a public bind.
    let err = bbc_mcp::http::serve(m, "0.0.0.0:0".parse().unwrap())
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
}

/// Review W3-A: a call stops at its byte budget (here: one events file) and hands back a
/// cursor at the next block; following the cursors yields exactly the full result.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_logs_stops_at_its_budget_and_resumes_by_cursor() {
    let n = node(64);
    let (contract, ids) = token_chain(&n, 3).await;
    let full = call(
        &api(&n),
        "bbc_getLogs",
        json!({"from_height": 1, "to_height": 10}),
    )["result"]
        .clone();
    let tight = Api::new(
        Arc::new(
            NodeBackend::new(n.clone()).with_logs_budget(1, std::time::Duration::from_secs(60)),
        ),
        ApiConfig::default(),
    );
    let mut got = Vec::new();
    let mut cursor: Option<String> = None;
    let mut calls = 0;
    loop {
        let mut p = json!({"from_height": 1, "to_height": 10, "contract": contract.encode(Network::Regtest)});
        if let Some(c) = &cursor {
            p["cursor"] = json!(c);
        }
        let r = call(&tight, "bbc_getLogs", p)["result"].clone();
        assert!(!r.is_null());
        calls += 1;
        got.extend(r["items"].as_array().unwrap().iter().cloned());
        match r["next_cursor"].as_str() {
            Some(c) => cursor = Some(c.to_string()),
            None => break,
        }
        assert!(calls < 20, "cursor loop");
    }
    assert!(calls >= 3, "budget must split the scan: {calls}");
    let want: Vec<Value> = full["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|l| l["contract"] == contract.encode(Network::Regtest))
        .cloned()
        .collect();
    assert_eq!(got, want);
    assert!(want.len() >= ids.len());
}

/// Review W3-C: the node caps a view call's gas at `rpc_call_gas_cap` (default 5M), below
/// the block gas limit the API allows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn view_call_gas_is_capped_by_config() {
    assert_eq!(NodeConfig::default().rpc_call_gas_cap, 5_000_000);
    for bad in [0, 99_999, 30_000_001] {
        let c = NodeConfig {
            rpc_call_gas_cap: bad,
            ..cfg(65)
        };
        assert!(c.validate().is_err(), "{bad}");
    }
    let n = Node::new(NodeConfig {
        rpc_call_gas_cap: 100_000,
        ..cfg(65)
    })
    .unwrap();
    let (contract, _) = token_chain(&n, 1).await;
    // A call asking for 30M gas runs with at most the cap.
    let r = call(
        &api(&n),
        "bbc_call",
        json!({"address": contract.encode(Network::Regtest), "entry": "balance_of",
               "args": hex::encode(user(1).addr.0), "gas_limit": 30_000_000}),
    )["result"]
        .clone();
    assert!(r["gas_used"].as_u64().unwrap() <= 100_000, "{r}");
}

/// Review R2-4: `bbc_simulate` refuses (does not run) a tx whose gas limit is above
/// `rpc_simulate_gas_cap` (default 5M); at or below the cap it simulates as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn simulate_gas_is_capped_by_config() {
    assert_eq!(NodeConfig::default().rpc_simulate_gas_cap, 5_000_000);
    for bad in [0, 99_999, 30_000_001] {
        let c = NodeConfig {
            rpc_simulate_gas_cap: bad,
            ..cfg(66)
        };
        assert!(c.validate().is_err(), "{bad}");
    }
    let n = Node::new(NodeConfig {
        rpc_simulate_gas_cap: 1_000_000,
        ..cfg(66)
    })
    .unwrap();
    mine(&n, 2, 1).await;
    let a = api(&n);
    let sim = |t: &bbc_types::SignedTx| {
        call(
            &a,
            "bbc_simulate",
            json!([hex::encode(
                bbc_types::encode::Canonical::to_canonical_bytes(t)
            )]),
        )["result"]
            .clone()
    };
    // `transfer` uses gas_limit 1M (= cap): simulated.
    let ok = sim(&transfer(&n, &user(1), 0, user(2).addr, 1));
    assert_ne!(ok["error"]["reason"], "GasAboveSimulateCap", "{ok}");
    // `signed` uses gas_limit 5M (> cap): refused before running.
    let big = signed(
        &n,
        &user(1),
        0,
        Action::Transfer {
            to: user(2).addr,
            amount: Amount(1),
        },
    );
    let r = sim(&big);
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["error"]["reason"], "GasAboveSimulateCap", "{r}");
    assert_eq!(r["error"]["detail"]["rpc_simulate_gas_cap"], 1_000_000);
    assert_eq!(r["gas_used"], 0);
}

/// Wallet/indexer asks: `bbc_estimateFee` serves the exact gas of a first-spend transfer
/// (public key in the witness), and a tx signed with exactly that limit simulates OK;
/// one less is refused (`GasLimitTooLow`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn estimate_covers_a_first_spend_transfer() {
    let n = node(67);
    mine(&n, 3, 1).await;
    let a = api(&n);
    let est = call(&a, "bbc_estimateFee", json!({}))["result"].clone();
    let first = est["transfer_gas_first_spend"].as_u64().unwrap();
    let later = est["transfer_gas"].as_u64().unwrap();
    assert!(first > 150_000 && first < 400_000, "{est}");
    // Exact pins (review W3R3-f): a change to the signature scheme, witness encoding or
    // intrinsic-gas constants must update `fees::transfer_gas` and these numbers together.
    assert_eq!((first, later), (177_848, 106_552), "{est}");
    assert!(first - later >= 40_000 + 16 * 1952, "{est}");
    // user(1) is funded at genesis in `cfg` and has never spent.
    let with_gas = |g: u64| {
        let mut t = transfer(&n, &user(1), 0, user(2).addr, 1);
        t.body.gas_limit = g;
        let (p, gid) = {
            let c = n.chain.lock().unwrap();
            (c.params().clone(), c.genesis_id())
        };
        let _ = p;
        t.witness.signature = user(1)
            .kp
            .sign_deterministic(
                t.body.signing_message(&gid).as_bytes(),
                bbc_crypto::sig::contexts::TX,
            )
            .unwrap();
        t
    };
    let sim = |t: &bbc_types::SignedTx| {
        call(
            &a,
            "bbc_simulate",
            json!([hex::encode(
                bbc_types::encode::Canonical::to_canonical_bytes(t)
            )]),
        )["result"]
            .clone()
    };
    let ok = sim(&with_gas(first));
    assert_eq!(ok["ok"], true, "{ok}");
    assert_eq!(ok["gas_used"].as_u64().unwrap(), first, "{ok}");
    let low = sim(&with_gas(first - 1));
    assert_eq!(low["error"]["reason"], "GasLimitTooLow", "{low}");
}

/// Indexer asks: `bbc_getBlock` serves every header field (the block id and PoW
/// pre-image recompute from them) plus the coinbase with its fee totals, and
/// `bbc_getReceipt` serves `contract_address` for a deploy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_serves_full_header_and_coinbase_and_receipt_serves_contract_address() {
    use bbc_crypto::hash::{tagged_hash, tags};
    let n = node(68);
    let (contract, ids) = token_chain(&n, 1).await;
    let a = api(&n);
    let net = Network::Regtest;
    let params = n.chain.lock().unwrap().params().clone();
    for h in 1..=2u64 {
        let b = call(&a, "bbc_getBlock", json!([h]))["result"].clone();
        let hd = &b["header"];
        let raw = hex::decode(hd["raw"].as_str().unwrap()).unwrap();
        assert_eq!(tagged_hash(tags::HEADER, &[&raw]).to_hex(), b["id"], "{b}");
        // pre-image = raw without nonce (8) and mix_hash (32)
        let pre = &raw[..raw.len() - 40];
        assert_eq!(
            tagged_hash(tags::POW_HEADER, &[pre]).to_hex(),
            hd["pow_preimage"]
        );
        let dec =
            <bbc_types::BlockHeader as bbc_types::encode::Canonical>::from_canonical_bytes(&raw)
                .unwrap();
        assert_eq!(hd["nonce"], dec.nonce);
        assert_eq!(hd["mix_hash"], dec.mix_hash.to_hex());
        assert_eq!(hd["prev_id"], dec.prev_id.to_hex());
        assert_eq!(hd["tx_root"], dec.tx_root.to_hex());
        assert_eq!(hd["state_root"], dec.state_root.to_hex());
        assert_eq!(hd["receipts_root"], dec.receipts_root.to_hex());
        assert_eq!(hd["target"], hex::encode(dec.target.to_be_bytes::<32>()));
        assert_eq!(hd["gas_limit"], dec.gas_limit);
        assert_eq!(hd["version"], dec.version);
        assert_eq!(hd["chain_id"], dec.chain_id);
        assert_eq!(hd["timestamp"], dec.timestamp);
        assert_eq!(hd["base_fee"], dec.base_fee.to_string());
        let cb = &b["coinbase"];
        let outs = cb["outputs"].as_array().unwrap();
        assert!(!outs.is_empty(), "{cb}");
        assert_eq!(outs[0]["address"], payout(1).encode(net));
        let paid: u128 = outs
            .iter()
            .map(|o| o["amount"].as_str().unwrap().parse::<u128>().unwrap())
            .sum();
        assert_eq!(cb["paid"], paid.to_string());
        assert_eq!(
            cb["subsidy"],
            bbc_consensus::emission::block_reward(&params, h).to_string()
        );
        let tips: u128 = cb["tips"].as_str().unwrap().parse().unwrap();
        assert!(tips > 0, "a tx paid a tip: {cb}");
        assert_eq!(
            cb["tips_paid"],
            tips.to_string(),
            "the miner claims all tips"
        );
        let rest: u128 = cb["paid_from_pool_and_subsidy"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(rest + tips, paid);
        assert!(cb["base_fee_to_miner_pool"].as_str().is_some());
    }
    // Genesis: header (no coinbase).
    let g = call(&a, "bbc_getBlock", json!([0]))["result"].clone();
    let raw = hex::decode(g["header"]["raw"].as_str().unwrap()).unwrap();
    assert_eq!(tagged_hash(tags::HEADER, &[&raw]).to_hex(), g["id"]);
    assert!(g.get("coinbase").is_none(), "{g}");
    // Receipts: contract_address on the deploy only.
    let b1 = call(&a, "bbc_getBlock", json!([1]))["result"].clone();
    let deploy = b1["tx_ids"][0].as_str().unwrap().to_string();
    let rc = call(&a, "bbc_getReceipt", json!([deploy]))["result"].clone();
    assert_eq!(rc["contract_address"], contract.encode(net), "{rc}");
    let rc = call(&a, "bbc_getReceipt", json!([ids[0].to_hex()]))["result"].clone();
    assert!(rc["contract_address"].is_null(), "{rc}");
    // Events end to end: the transfer's receipt carries the token's Transfer event.
    assert_eq!(rc["events_available"], true);
    assert_eq!(rc["events"][0]["contract"], contract.encode(net), "{rc}");
    // Review HT-a: `bbc_getAccount` serves a contract's code hash (null for a key account).
    let want = bbc_vm::validate(TOKEN_WASM, &bbc_vm::VmLimits::default())
        .unwrap()
        .code_hash
        .to_hex();
    let acct = call(&a, "bbc_getAccount", json!([contract.encode(net)]))["result"].clone();
    assert_eq!(acct["code_hash"], want, "{acct}");
    let eoa = call(&a, "bbc_getAccount", json!([user(1).addr.encode(net)]))["result"].clone();
    assert!(eoa["code_hash"].is_null(), "{eoa}");
}
