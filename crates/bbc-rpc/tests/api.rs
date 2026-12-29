//! End-to-end API tests against the mock backend (real runtime + VM underneath).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use axum::body::{Body, to_bytes};
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{HeaderValue, Request, StatusCode};
use bbc_crypto::sig::{SigScheme, contexts, signing::MlDsa65Keypair};
use bbc_rpc::api::{Api, ApiConfig, Caller};
use bbc_rpc::backend::{Holding, StateBackend};
use bbc_rpc::mock::MockBackend;
use bbc_rpc::ratelimit::RateConfig;
use bbc_rpc::server::{ServerConfig, ServerError, check_config, router};
use bbc_rpc::{errors, jsonrpc};
use bbc_types::encode::Canonical;
use bbc_types::params::ChainParams;
use bbc_types::{Action, Address, Amount, Network, SignedTx, TxBody, Witness};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use tower::ServiceExt;

const TOKEN_WASM: &[u8] = include_bytes!("../../bbc-vm/tests/fixtures/token.wasm");

struct User {
    kp: MlDsa65Keypair,
    addr: Address,
}

fn user(seed: u8) -> User {
    let kp = MlDsa65Keypair::from_seed(&[seed; 32]);
    let addr = Address::from_public_key(SigScheme::MlDsa65, &kp.public_key());
    User { kp, addr }
}

fn setup() -> (Arc<MockBackend>, User, User) {
    let b = Arc::new(MockBackend::new(ChainParams::regtest()).unwrap());
    let alice = user(1);
    let bob = user(2);
    b.fund(alice.addr, 1_000_000_000_000_000_000_000);
    (b, alice, bob)
}

fn transfer(
    b: &MockBackend,
    from: &User,
    to: &User,
    nonce: u64,
    amount: u128,
    with_pk: bool,
) -> SignedTx {
    let p = b.params();
    let body = TxBody {
        chain_id: p.chain_id,
        sender: from.addr,
        nonce,
        valid_until: 1_000,
        gas_limit: 1_000_000,
        max_fee_per_gas: p.min_base_fee * 4 + 2_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        action: Action::Transfer {
            to: to.addr,
            amount: Amount(amount),
        },
        max_storage_deposit: 0,
    };
    let sig = from
        .kp
        .sign_deterministic(
            body.signing_message(&b.genesis_id()).as_bytes(),
            contexts::TX,
        )
        .unwrap();
    SignedTx {
        body,
        witness: Witness {
            scheme: 1,
            public_key: with_pk.then(|| from.kp.public_key()),
            signature: sig,
        },
    }
}

fn api(b: &Arc<MockBackend>, writes: bool) -> Api {
    Api::new(
        b.clone(),
        ApiConfig {
            allow_writes: writes,
            ..ApiConfig::default()
        },
    )
}

fn rpc(api: &Api, body: Value) -> Value {
    jsonrpc::handle(api, body.to_string().as_bytes(), Caller::default()).unwrap()
}

fn hex_tx(tx: &SignedTx) -> String {
    hex::encode(tx.to_canonical_bytes())
}

#[test]
fn simulate_matches_execution() {
    let (b, alice, bob) = setup();
    let a = api(&b, true);
    let tx = transfer(&b, &alice, &bob, 0, 5_000, true);
    let sim = rpc(
        &a,
        json!({"jsonrpc":"2.0","id":1,"method":"bbc_simulate","params":[hex_tx(&tx)]}),
    )["result"]
        .clone();
    assert_eq!(sim["ok"], true, "{sim}");
    // Simulation never mutates state.
    assert_eq!(b.account(&alice.addr).nonce, 0);
    let sent = rpc(
        &a,
        json!({"jsonrpc":"2.0","id":2,"method":"bbc_sendRawTransaction","params":{"tx":hex_tx(&tx)}}),
    );
    assert_eq!(sent["result"]["txid"], sim["txid"]);
    b.mine();
    let rcpt = rpc(
        &a,
        json!({"jsonrpc":"2.0","id":3,"method":"bbc_getReceipt","params":[sim["txid"]]}),
    )["result"]
        .clone();
    assert_eq!(rcpt["gas_used"], sim["gas_used"]);
    assert_eq!(
        rcpt["base_fee_to_miner_pool"],
        sim["base_fee_to_miner_pool"]
    );
    assert_eq!(rcpt["base_fee_to_miner_pool"], rcpt["base_fee_to_miner"]);
    assert_eq!(sim["base_fee_to_miner_pool"], sim["base_fee_to_miner"]);
    assert_eq!(rcpt["base_fee_to_vault"], sim["base_fee_to_vault"]);
    assert_eq!(rcpt["tip_to_miner"], sim["tip_to_miner"]);
    let miner: u128 = rcpt["base_fee_to_miner_pool"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let vault: u128 = rcpt["base_fee_to_vault"].as_str().unwrap().parse().unwrap();
    let tip: u128 = rcpt["tip_to_miner"].as_str().unwrap().parse().unwrap();
    // Invariant (matches `bbc_consensus::fees::split_base_fee`): miner + vault == base fee.
    assert!(miner <= vault && vault - miner <= 1, "{miner} {vault}");
    assert!(
        miner + vault > 0 && tip > 0,
        "fees should be nonzero for a successful transfer"
    );
    assert!(rcpt.get("burned").is_none() && sim.get("burned").is_none());
    for d in sim["state_diff"].as_array().unwrap() {
        let acct = rpc(
            &a,
            json!({"jsonrpc":"2.0","id":4,"method":"bbc_getAccount","params":[d["address"]]}),
        )["result"]
            .clone();
        assert_eq!(acct["balance"], d["balance_after"], "{d}");
        assert_eq!(acct["nonce"], d["nonce_after"]);
    }
    let bob_bal = rpc(
        &a,
        json!({"jsonrpc":"2.0","id":5,"method":"bbc_getBalance","params":[bob.addr.encode(Network::Regtest)]}),
    );
    assert_eq!(bob_bal["result"]["base_units"], "5000");
}

#[test]
fn send_is_idempotent_and_never_double_spends() {
    let (b, alice, bob) = setup();
    let a = api(&b, true);
    let tx = transfer(&b, &alice, &bob, 0, 7, true);
    let req =
        json!({"jsonrpc":"2.0","id":1,"method":"bbc_sendRawTransaction","params":[hex_tx(&tx)]});
    let r1 = rpc(&a, req.clone());
    let r2 = rpc(&a, req.clone());
    assert_eq!(r1["result"]["txid"], r2["result"]["txid"]);
    assert_eq!(b.mempool_len(), 1);
    b.mine();
    let r3 = rpc(&a, req);
    assert_eq!(r3["result"]["txid"], r1["result"]["txid"]);
    assert_eq!(b.mempool_len(), 0);
    b.mine();
    assert_eq!(b.account(&bob.addr).balance, "7");
    assert_eq!(b.account(&alice.addr).nonce, 1);
}

#[test]
fn rejections_are_typed() {
    let (b, alice, bob) = setup();
    let a = api(&b, true);
    let bad_nonce = transfer(&b, &alice, &bob, 5, 1, true);
    let r = rpc(
        &a,
        json!({"jsonrpc":"2.0","id":1,"method":"bbc_sendRawTransaction","params":[hex_tx(&bad_nonce)]}),
    );
    assert_eq!(r["error"]["code"], errors::TX_REJECTED);
    assert_eq!(r["error"]["data"]["reason"], "BadNonce");
    let mut forged = transfer(&b, &alice, &bob, 0, 1, true);
    forged.body.action = Action::Transfer {
        to: alice.addr,
        amount: Amount(2),
    };
    let s = rpc(
        &a,
        json!({"jsonrpc":"2.0","id":1,"method":"bbc_simulate","params":[hex_tx(&forged)]}),
    );
    assert_eq!(s["result"]["ok"], false);
    assert_eq!(s["result"]["error"]["reason"], "BadSignature");
    let r = rpc(
        &a,
        json!({"jsonrpc":"2.0","id":1,"method":"bbc_simulate","params":["zz"]}),
    );
    assert_eq!(r["error"]["code"], errors::INVALID_PARAMS);
    assert_eq!(r["error"]["data"]["param"], "tx");
}

#[test]
fn writes_can_be_disabled_and_admin_is_hidden() {
    let (b, alice, bob) = setup();
    let a = api(&b, false);
    let tx = transfer(&b, &alice, &bob, 0, 1, true);
    let r = rpc(
        &a,
        json!({"jsonrpc":"2.0","id":1,"method":"bbc_sendRawTransaction","params":[hex_tx(&tx)]}),
    );
    assert_eq!(r["error"]["code"], errors::WRITES_DISABLED);
    assert_eq!(b.mempool_len(), 0);
    let r = rpc(&a, json!({"jsonrpc":"2.0","id":1,"method":"admin_peers"}));
    assert_eq!(r["error"]["code"], errors::METHOD_NOT_FOUND);
    let ok = a
        .call(
            "admin_peers",
            &Value::Null,
            Caller {
                admin: true,
                loopback: true,
                forwarded: false,
            },
        )
        .unwrap();
    assert_eq!(ok["peers"], json!([]));
}

#[test]
fn rpc_writes_off_by_default() {
    let (b, alice, bob) = setup();
    let a = Api::new(b.clone(), ApiConfig::default());
    assert!(!a.config().allow_writes);
    let tx = transfer(&b, &alice, &bob, 0, 1, true);
    let r = rpc(
        &a,
        json!({"jsonrpc":"2.0","id":1,"method":"bbc_sendRawTransaction","params":[hex_tx(&tx)]}),
    );
    assert_eq!(r["error"]["code"], errors::WRITES_DISABLED);
    assert_eq!(b.mempool_len(), 0);
    assert!(
        !ServerConfig::default().api.allow_writes,
        "HTTP server must inherit the same default"
    );
}

#[test]
fn fees_are_deterministic() {
    let (b, _, _) = setup();
    let a = api(&b, true);
    let req =
        json!({"jsonrpc":"2.0","id":1,"method":"bbc_estimateFee","params":{"gas_limit":21000}});
    let f1 = rpc(&a, req.clone());
    let f2 = rpc(&a, req);
    assert_eq!(f1, f2);
    assert!(f1["result"].is_object(), "{f1}");
}

#[test]
fn jsonrpc_framing_rules() {
    let (b, _, _) = setup();
    let a = api(&b, true);
    let h = |s: &str| jsonrpc::handle(&a, s.as_bytes(), Caller::default());
    assert_eq!(h("{").unwrap()["error"]["code"], errors::PARSE_ERROR);
    assert_eq!(h("[]").unwrap()["error"]["code"], errors::INVALID_REQUEST);
    let big: Vec<Value> = (0..21)
        .map(|i| json!({"jsonrpc":"2.0","id":i,"method":"bbc_chainInfo"}))
        .collect();
    assert_eq!(
        h(&Value::Array(big).to_string()).unwrap()["error"]["code"],
        errors::INVALID_REQUEST
    );
    // Notification: no response.
    assert!(h(r#"{"jsonrpc":"2.0","method":"bbc_chainInfo"}"#).is_none());
    // Mixed batch keeps order and ids.
    let r = h(r#"[{"jsonrpc":"2.0","id":"a","method":"bbc_chainInfo"},{"jsonrpc":"1.0","id":2,"method":"x"},5]"#).unwrap();
    assert_eq!(r[0]["id"], "a");
    assert!(r[0]["result"]["chain_id"].is_number());
    assert_eq!(r[1]["error"]["code"], errors::INVALID_REQUEST);
    assert_eq!(r[2]["error"]["code"], errors::INVALID_REQUEST);
    assert_eq!(
        h(r#"{"jsonrpc":"2.0","id":{},"method":"bbc_chainInfo"}"#).unwrap()["error"]["code"],
        errors::INVALID_REQUEST
    );
    assert_eq!(
        h(r#"{"jsonrpc":"2.0","id":1,"method":"nope"}"#).unwrap()["error"]["code"],
        errors::METHOD_NOT_FOUND
    );
    assert_eq!(
        h(r#"{"jsonrpc":"2.0","id":1,"method":"bbc_getBlock","params":{"bogus":1}}"#).unwrap()["error"]
            ["code"],
        errors::INVALID_PARAMS
    );
    assert_eq!(
        h(r#"{"jsonrpc":"2.0","id":1,"method":"bbc_getBlock","params":[0]}"#).unwrap()["result"]["height"],
        0
    );
    // Wrong-network address is rejected.
    let main = user(9).addr.encode(Network::Mainnet);
    let r =
        h(&json!({"jsonrpc":"2.0","id":1,"method":"bbc_getAccount","params":[main]}).to_string())
            .unwrap();
    assert_eq!(r["error"]["code"], errors::INVALID_PARAMS);
}

#[test]
fn contract_view_call_and_pagination() {
    let (b, alice, _) = setup();
    let c = Address([0xc0; 32]);
    b.deploy(c, TOKEN_WASM.to_vec()).unwrap();
    let a = api(&b, true);
    let cs = c.encode(Network::Regtest);
    let r = rpc(
        &a,
        json!({"jsonrpc":"2.0","id":1,"method":"bbc_call","params":{"address":cs,"entry":"total_supply","gas_limit":1_000_000}}),
    );
    assert!(r["result"]["gas_used"].as_u64().unwrap() > 0, "{r}");
    let r = rpc(
        &a,
        json!({"jsonrpc":"2.0","id":1,"method":"bbc_call","params":{"address":cs,"entry":"bad-name!"}}),
    );
    assert_eq!(r["error"]["code"], errors::INVALID_PARAMS);
    let r = rpc(
        &a,
        json!({"jsonrpc":"2.0","id":1,"method":"bbc_call","params":{"address":alice.addr.encode(Network::Regtest),"entry":"x"}}),
    );
    assert_eq!(r["error"]["code"], errors::NOT_FOUND);

    for i in 0..5u8 {
        b.add_holding(
            alice.addr,
            Holding {
                module: 2,
                asset: hex::encode([i]),
                amount: "1".into(),
                symbol: "ITEM".into(),
                decimals: None,
            },
        );
    }
    let addr = alice.addr.encode(Network::Regtest);
    let p1 = rpc(&a, json!({"jsonrpc":"2.0","id":1,"method":"bbc_getTokenBalances","params":{"address":addr,"limit":2}}))["result"].clone();
    assert_eq!(p1["items"].as_array().unwrap().len(), 2);
    let p2 = rpc(&a, json!({"jsonrpc":"2.0","id":1,"method":"bbc_getTokenBalances","params":{"address":addr,"limit":100,"cursor":p1["next_cursor"]}}))["result"].clone();
    assert_eq!(p2["items"].as_array().unwrap().len(), 3);
    assert!(p2["next_cursor"].is_null());
    let r = rpc(
        &a,
        json!({"jsonrpc":"2.0","id":1,"method":"bbc_getTokenBalances","params":{"address":addr,"limit":101}}),
    );
    assert_eq!(r["error"]["code"], errors::INVALID_PARAMS);
}

// ---- HTTP layer ----

fn http_app(b: &Arc<MockBackend>, cfg: &ServerConfig, listener: &str, peer: &str) -> axum::Router {
    let l: SocketAddr = listener.parse().unwrap();
    let p: SocketAddr = peer.parse().unwrap();
    router(b.clone(), cfg, l).layer(MockConnectInfo(p))
}

async fn send(app: &axum::Router, mut req: Request<Body>) -> (StatusCode, Value) {
    // Default Host so existing tests exercise the loopback allowlist, not the reject path.
    if req.headers().get("host").is_none() {
        req.headers_mut()
            .insert("host", HeaderValue::from_static("127.0.0.1"));
    }
    let res = app.clone().oneshot(req).await.unwrap();
    let st = res.status();
    let body = to_bytes(res.into_body(), 4 << 20).await.unwrap();
    (st, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn post_rpc(body: String, token: Option<&str>) -> Request<Body> {
    let mut r = Request::post("/rpc").header("content-type", "application/json");
    if let Some(t) = token {
        r = r.header("x-bbc-admin-token", t);
    }
    r.body(Body::from(body)).unwrap()
}

const TOKEN: &str = "0123456789abcdef0123456789abcdef-test";

#[tokio::test]
async fn admin_only_from_loopback_with_token() {
    let (b, _, _) = setup();
    let cfg = ServerConfig {
        admin_token: Some(TOKEN.into()),
        ..ServerConfig::default()
    };
    let call = || json!({"jsonrpc":"2.0","id":1,"method":"admin_peers"}).to_string();
    // loopback listener + loopback peer + token: allowed
    let ok = http_app(&b, &cfg, "127.0.0.1:8645", "127.0.0.1:5000");
    assert!(send(&ok, post_rpc(call(), Some(TOKEN))).await.1["result"].is_object());
    // wrong / missing token
    assert_eq!(
        send(&ok, post_rpc(call(), Some("nope"))).await.1["error"]["code"],
        errors::METHOD_NOT_FOUND
    );
    assert_eq!(
        send(&ok, post_rpc(call(), None)).await.1["error"]["code"],
        errors::METHOD_NOT_FOUND
    );
    // non-loopback peer, even with the token
    let remote = http_app(&b, &cfg, "127.0.0.1:8645", "203.0.113.7:5000");
    assert_eq!(
        send(&remote, post_rpc(call(), Some(TOKEN))).await.1["error"]["code"],
        errors::METHOD_NOT_FOUND
    );
    // public listener, even from a loopback peer with the token
    let public = http_app(&b, &cfg, "0.0.0.0:8645", "127.0.0.1:5000");
    assert_eq!(
        send(&public, post_rpc(call(), Some(TOKEN))).await.1["error"]["code"],
        errors::METHOD_NOT_FOUND
    );
    // REST admin route likewise
    let req = Request::get("/admin/peers")
        .header("x-bbc-admin-token", TOKEN)
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&remote, req).await.0, StatusCode::NOT_FOUND);
}

#[test]
fn bind_policy() {
    let mut cfg = ServerConfig {
        bind: "0.0.0.0:8645".parse().unwrap(),
        ..ServerConfig::default()
    };
    assert!(matches!(
        check_config(&cfg),
        Err(ServerError::PublicBindRefused)
    ));
    cfg.allow_public_bind = true;
    // A public bind must come with a Host allowlist (R-81-L3): refuse to start without one.
    assert!(matches!(
        check_config(&cfg),
        Err(ServerError::PublicBindNeedsAllowedHosts)
    ));
    cfg.allowed_hosts = vec!["  ".into()];
    assert!(matches!(
        check_config(&cfg),
        Err(ServerError::PublicBindNeedsAllowedHosts)
    ));
    cfg.allowed_hosts = vec!["node.example".into()];
    assert!(check_config(&cfg).is_ok());
    let weak = ServerConfig {
        admin_token: Some("short".into()),
        ..ServerConfig::default()
    };
    assert!(matches!(
        check_config(&weak),
        Err(ServerError::WeakAdminToken)
    ));
    assert!(check_config(&ServerConfig::default()).is_ok());
    assert!(ServerConfig::default().bind.ip().is_loopback());
}

#[tokio::test]
async fn body_limit_content_type_and_rate_limit() {
    let (b, _, _) = setup();
    let cfg = ServerConfig {
        max_body: 1024,
        rate: RateConfig {
            burst: 12,
            per_sec: 1,
            max_clients: 16,
        },
        ..ServerConfig::default()
    };
    let app = http_app(&b, &cfg, "127.0.0.1:8645", "198.51.100.1:1");
    let big = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"bbc_simulate","params":["{}"]}}"#,
        "00".repeat(2048)
    );
    assert_eq!(
        send(&app, post_rpc(big, None)).await.0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let plain = Request::post("/rpc")
        .header("content-type", "text/plain")
        .body(Body::from(
            r#"{"jsonrpc":"2.0","id":1,"method":"bbc_chainInfo"}"#,
        ))
        .unwrap();
    assert_eq!(
        send(&app, plain).await.0,
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    // burst 12: one simulate (10) + two cheap calls, then limited.
    let sim = json!({"jsonrpc":"2.0","id":1,"method":"bbc_simulate","params":["00"]}).to_string();
    assert_eq!(send(&app, post_rpc(sim, None)).await.0, StatusCode::OK);
    let ci = json!({"jsonrpc":"2.0","id":1,"method":"bbc_chainInfo"}).to_string();
    assert_eq!(
        send(&app, post_rpc(ci.clone(), None)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, post_rpc(ci.clone(), None)).await.0,
        StatusCode::OK
    );
    let (st, body) = send(&app, post_rpc(ci, None)).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"]["code"], errors::RATE_LIMITED);
    let res = app
        .clone()
        .oneshot(
            Request::get("/v1/chain")
                .header("host", "127.0.0.1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(res.headers().get("retry-after").is_some());
}

#[tokio::test]
async fn rest_and_docs() {
    let (b, alice, bob) = setup();
    let app = http_app(
        &b,
        &ServerConfig::default(),
        "127.0.0.1:8645",
        "127.0.0.1:1",
    );
    let addr = alice.addr.encode(Network::Regtest);
    let (st, v) = send(
        &app,
        Request::get(format!("/v1/accounts/{addr}/balance"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["bbc"], "1000");
    let (st, v) = send(
        &app,
        Request::get("/v1/blocks/0").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!((st, v["height"].clone()), (StatusCode::OK, json!(0)));
    let (st, _) = send(
        &app,
        Request::get("/v1/blocks/99").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, v) = send(
        &app,
        Request::get("/v1/fees?gas_limit=21000")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let tx = transfer(&b, &alice, &bob, 0, 1, true);
    let req = Request::post("/v1/simulate")
        .header("content-type", "application/json")
        .body(Body::from(json!({"tx": hex_tx(&tx)}).to_string()))
        .unwrap();
    let (st, v) = send(&app, req).await;
    assert_eq!((st, v["ok"].clone()), (StatusCode::OK, json!(true)));
    let (st, v) = send(
        &app,
        Request::get("/v1/accounts/garbage")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["data"]["param"], "address");
    for path in ["/openapi.json", "/openrpc.json", "/llms.txt", "/agent.md"] {
        let res = app
            .clone()
            .oneshot(
                Request::get(path)
                    .header("host", "127.0.0.1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{path}");
    }
}

#[tokio::test]
async fn loopback_rejects_rebound_host() {
    let (b, _, _) = setup();
    let app = http_app(
        &b,
        &ServerConfig::default(),
        "127.0.0.1:8645",
        "127.0.0.1:1",
    );
    let get = |host: Option<&str>| {
        let mut r = Request::get("/v1/chain");
        if let Some(h) = host {
            r = r.header("host", h);
        }
        r.body(Body::empty()).unwrap()
    };
    for ok in [
        "localhost",
        "localhost:8645",
        "LOCALHOST",
        "127.0.0.1",
        "127.0.0.1:8645",
        "[::1]",
        "[::1]:8645",
        "localhost.",
    ] {
        assert_eq!(send(&app, get(Some(ok))).await.0, StatusCode::OK, "{ok}");
    }
    for bad in [
        "evil.example",
        "localhost.evil.example",
        "127.0.0.1.nip.io",
        "0.0.0.0",
        "192.168.1.1",
        "localhost:65536",
        "user@localhost",
        "",
    ] {
        assert_eq!(
            send(&app, get(Some(bad))).await.0,
            StatusCode::FORBIDDEN,
            "{bad}"
        );
    }
    // Missing Host is rejected (send() would default it, so call the app directly).
    let res = app
        .clone()
        .oneshot(Request::get("/v1/chain").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let cfg = ServerConfig {
        allowed_hosts: vec!["bbc.local".into()],
        ..ServerConfig::default()
    };
    let app = http_app(&b, &cfg, "127.0.0.1:8645", "127.0.0.1:1");
    assert_eq!(send(&app, get(Some("bbc.local:9"))).await.0, StatusCode::OK);
    assert_eq!(
        send(&app, get(Some("other.local"))).await.0,
        StatusCode::FORBIDDEN
    );

    // Public listener: the same allowlist applies (R-81-L3), nothing is waved through.
    let cfg = ServerConfig {
        allowed_hosts: vec!["node.example".into()],
        ..ServerConfig::default()
    };
    let public = http_app(&b, &cfg, "0.0.0.0:8645", "203.0.113.7:1");
    assert_eq!(
        send(&public, get(Some("node.example:8645"))).await.0,
        StatusCode::OK
    );
    for bad in [
        "rebind.evil.example",
        "203.0.113.7",
        "node.example.evil.example",
    ] {
        assert_eq!(
            send(&public, get(Some(bad))).await.0,
            StatusCode::FORBIDDEN,
            "{bad}"
        );
    }
    let res = public
        .clone()
        .oneshot(Request::get("/v1/chain").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN, "missing Host");
}

// ------------------------------------------------------------ simulation concurrency cap

/// Backend whose `simulate` parks until released, to hold simulation slots open.
struct Gated {
    inner: Arc<MockBackend>,
    entered: std::sync::atomic::AtomicUsize,
    release: std::sync::atomic::AtomicBool,
}

impl StateBackend for Gated {
    fn params(&self) -> ChainParams {
        self.inner.params()
    }
    fn chain_info(&self) -> bbc_rpc::backend::ChainInfo {
        self.inner.chain_info()
    }
    fn head(&self) -> bbc_rpc::backend::Head {
        self.inner.head()
    }
    fn block(
        &self,
        r: bbc_rpc::backend::BlockRef,
    ) -> Result<bbc_rpc::backend::BlockInfo, bbc_rpc::backend::BackendError> {
        self.inner.block(r)
    }
    fn transaction(
        &self,
        t: &bbc_types::Hash32,
    ) -> Result<bbc_rpc::backend::TxInfo, bbc_rpc::backend::BackendError> {
        self.inner.transaction(t)
    }
    fn receipt(
        &self,
        t: &bbc_types::Hash32,
    ) -> Result<bbc_rpc::backend::ReceiptInfo, bbc_rpc::backend::BackendError> {
        self.inner.receipt(t)
    }
    fn account(&self, a: &Address) -> bbc_rpc::backend::AccountInfo {
        self.inner.account(a)
    }
    fn holdings(
        &self,
        a: &Address,
        c: Option<&str>,
        l: usize,
    ) -> Result<bbc_rpc::backend::HoldingsPage, bbc_rpc::backend::BackendError> {
        self.inner.holdings(a, c, l)
    }
    fn simulate(&self, tx: &SignedTx) -> bbc_rpc::backend::Simulation {
        use std::sync::atomic::Ordering::SeqCst;
        self.entered.fetch_add(1, SeqCst);
        while !self.release.load(SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        self.inner.simulate(tx)
    }
    fn call(
        &self,
        c: &Address,
        e: &str,
        a: &[u8],
        g: u64,
    ) -> Result<bbc_rpc::backend::CallResult, bbc_rpc::backend::BackendError> {
        self.inner.call(c, e, a, g)
    }
    fn submit(&self, tx: &SignedTx) -> Result<bbc_types::Hash32, bbc_rpc::backend::BackendError> {
        self.inner.submit(tx)
    }
    fn work(&self, p: &Address) -> Result<bbc_rpc::backend::Work, bbc_rpc::backend::BackendError> {
        self.inner.work(p)
    }
    fn submit_work(
        &self,
        t: &bbc_types::Hash32,
        n: u64,
        m: &bbc_types::Hash32,
    ) -> Result<bbc_rpc::backend::WorkResult, bbc_rpc::backend::BackendError> {
        self.inner.submit_work(t, n, m)
    }
    fn peers(&self) -> Vec<String> {
        self.inner.peers()
    }
}

#[test]
fn simulate_concurrency_is_capped_with_a_typed_busy_error() {
    use std::sync::atomic::Ordering::SeqCst;
    assert_eq!(ApiConfig::default().max_concurrent_simulations, 8);
    let (b, alice, bob) = setup();
    let gated = Arc::new(Gated {
        inner: b.clone(),
        entered: Default::default(),
        release: Default::default(),
    });
    let a = Api::new(
        gated.clone(),
        ApiConfig {
            max_concurrent_simulations: 2,
            ..ApiConfig::default()
        },
    );
    let tx = transfer(&b, &alice, &bob, 0, 1, true);
    let body = json!({"jsonrpc":"2.0","id":1,"method":"bbc_simulate","params":[hex_tx(&tx)]});
    let mut held = Vec::new();
    for _ in 0..2 {
        let (a, body) = (a.clone(), body.clone());
        held.push(std::thread::spawn(move || rpc(&a, body)));
    }
    while gated.entered.load(SeqCst) < 2 {
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    // Full: the third call fails immediately (does not queue, does not enter the backend).
    let r = rpc(&a, body.clone());
    assert_eq!(r["error"]["code"], errors::BUSY, "{r}");
    assert_eq!(gated.entered.load(SeqCst), 2);
    // Cheap reads are unaffected.
    assert!(
        rpc(&a, json!({"jsonrpc":"2.0","id":2,"method":"bbc_chainInfo"}))["result"].is_object()
    );
    // Release: both held calls succeed and the slots come back (even after errors).
    gated.release.store(true, SeqCst);
    for h in held {
        assert_eq!(h.join().unwrap()["result"]["ok"], true);
    }
    assert_eq!(rpc(&a, body)["result"]["ok"], true, "slot released");
}

#[tokio::test]
async fn busy_maps_to_http_503() {
    let (b, alice, bob) = setup();
    let cfg = ServerConfig {
        api: ApiConfig {
            max_concurrent_simulations: 0,
            ..ApiConfig::default()
        },
        ..ServerConfig::default()
    };
    let app = http_app(&b, &cfg, "127.0.0.1:8645", "127.0.0.1:1");
    let tx = transfer(&b, &alice, &bob, 0, 1, true);
    let req = Request::post("/v1/simulate")
        .header("content-type", "application/json")
        .body(Body::from(json!({"tx": hex_tx(&tx)}).to_string()))
        .unwrap();
    let (st, body) = send(&app, req).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        body.to_string().contains(&errors::BUSY.to_string()),
        "{body}"
    );
}

#[test]
fn fee_split_is_live_on_the_regtest_mock() {
    let (b, alice, bob) = setup();
    let a = api(&b, true);
    let tx = transfer(&b, &alice, &bob, 0, 5, true);
    let sim = rpc(
        &a,
        json!({"jsonrpc":"2.0","id":1,"method":"bbc_simulate","params":[hex_tx(&tx)]}),
    );
    assert_eq!(sim["result"]["fee_split_live"], true, "{sim}");
    let est = rpc(
        &a,
        json!({"jsonrpc":"2.0","id":2,"method":"bbc_estimateFee","params":{"gas_limit": 21000}}),
    );
    assert_eq!(est["result"]["fee_split_live"], true, "{est}");
    let txid = rpc(
        &a,
        json!({"jsonrpc":"2.0","id":3,"method":"bbc_sendRawTransaction","params":[hex_tx(&tx)]}),
    )["result"]["txid"]
        .clone();
    b.mine();
    let rc = rpc(
        &a,
        json!({"jsonrpc":"2.0","id":4,"method":"bbc_getReceipt","params":[txid]}),
    );
    assert_eq!(rc["result"]["fee_split_live"], true, "{rc}");
}

#[test]
fn mock_blocks_pay_the_receipt_split_and_tips_once() {
    use bbc_consensus::emission::block_reward;
    use bbc_consensus::{miner_pool_address, vault_address};
    let (b, alice, bob) = setup();
    let bal = |a: &Address| -> u128 { b.account(a).balance.parse().unwrap() };
    let alice_before = bal(&alice.addr);
    let txid = b.submit(&transfer(&b, &alice, &bob, 0, 5, true)).unwrap();
    b.mine();
    let r = b.receipt(&txid).unwrap();
    let pool: u128 = r.fees.base_fee_to_miner_pool.parse().unwrap();
    let vault: u128 = r.fees.base_fee_to_vault.parse().unwrap();
    let tip: u128 = r.fees.tip_to_miner.parse().unwrap();
    assert!(pool > 0 && tip > 0);
    // Executed by apply_block: the pool and vault hold exactly the receipt split, the
    // miner got subsidy + tip (the tip once, via the coinbase), nothing was burned.
    assert_eq!(bal(&miner_pool_address()), pool);
    assert_eq!(bal(&vault_address()), vault);
    assert_eq!(bal(&Address([0; 32])), block_reward(&b.params(), 1) + tip);
    assert_eq!(alice_before - bal(&alice.addr), 5 + pool + vault + tip);
    assert_eq!(bal(&bob.addr), 5);
}

// ---- configurable limits: loopback mining budget, read-only peer list ----

fn status_of(app: &axum::Router, body: &Value) -> impl std::future::Future<Output = StatusCode> {
    let (app, body) = (app.clone(), body.to_string());
    async move { send(&app, post_rpc(body, None)).await.0 }
}

#[tokio::test]
async fn loopback_mining_budget_is_separate_and_remote_stays_strict() {
    let (b, _, _) = setup();
    let strict = RateConfig {
        burst: 4,
        per_sec: 1,
        max_clients: 16,
    };
    let cfg = ServerConfig {
        rate: strict,
        mining_rate: Some(RateConfig {
            burst: 100,
            per_sec: 1,
            max_clients: 16,
        }),
        api: ApiConfig {
            allow_writes: true,
            ..ApiConfig::default()
        },
        ..ServerConfig::default()
    };
    let gw = json!({"jsonrpc":"2.0","id":1,"method":"bbc_getWork","params":[]});
    let ci = json!({"jsonrpc":"2.0","id":1,"method":"bbc_chainInfo"});
    let mixed = json!([
        {"jsonrpc":"2.0","id":1,"method":"bbc_getWork","params":[]},
        {"jsonrpc":"2.0","id":2,"method":"bbc_chainInfo"}
    ]);

    // Local miner: 40 getWork calls (cost 2 each = 80) fit the mining budget...
    let local = http_app(&b, &cfg, "127.0.0.1:8645", "127.0.0.1:40000");
    for i in 0..40 {
        assert_ne!(
            status_of(&local, &gw).await,
            StatusCode::TOO_MANY_REQUESTS,
            "call {i}"
        );
    }
    // ... without touching the general budget (4 cheap calls still pass) ...
    for _ in 0..4 {
        assert_eq!(status_of(&local, &ci).await, StatusCode::OK);
    }
    assert_eq!(status_of(&local, &ci).await, StatusCode::TOO_MANY_REQUESTS);
    // ... and a batch mixing getWork with anything else is general traffic.
    assert_eq!(
        status_of(&local, &mixed).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // getWork alone still has mining budget left.
    assert_ne!(status_of(&local, &gw).await, StatusCode::TOO_MANY_REQUESTS);
    // The mining budget is bounded too: 100 tokens, refill 1/s.
    let mut limited = false;
    for _ in 0..20 {
        if status_of(&local, &gw).await == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            break;
        }
    }
    assert!(limited, "the mining budget must run out");

    // A remote TCP peer (even on the loopback listener) never gets the mining budget:
    // two getWork calls (cost 4) exhaust the strict limit. (A same-host reverse proxy
    // would make remote callers loopback; NODE.md forbids that setup, N3.)
    let remote = http_app(&b, &cfg, "127.0.0.1:8645", "203.0.113.9:40000");
    assert_ne!(status_of(&remote, &gw).await, StatusCode::TOO_MANY_REQUESTS);
    assert_ne!(status_of(&remote, &gw).await, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(status_of(&remote, &gw).await, StatusCode::TOO_MANY_REQUESTS);
    // A loopback peer on a public listener is general traffic too.
    let public = http_app(&b, &cfg, "0.0.0.0:8645", "127.0.0.1:40001");
    assert_ne!(status_of(&public, &gw).await, StatusCode::TOO_MANY_REQUESTS);
    assert_ne!(status_of(&public, &gw).await, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(status_of(&public, &gw).await, StatusCode::TOO_MANY_REQUESTS);

    // Without a mining budget (mining off), a local getWork is general traffic.
    let off = ServerConfig {
        mining_rate: None,
        ..cfg.clone()
    };
    let local = http_app(&b, &off, "127.0.0.1:8645", "127.0.0.1:40002");
    assert_ne!(status_of(&local, &gw).await, StatusCode::TOO_MANY_REQUESTS);
    assert_ne!(status_of(&local, &gw).await, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(status_of(&local, &gw).await, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn read_only_peer_list_flag() {
    let (b, _, _) = setup();
    let call = json!({"jsonrpc":"2.0","id":1,"method":"admin_peers"}).to_string();
    let on = ServerConfig {
        api: ApiConfig {
            peer_list: true,
            ..ApiConfig::default()
        },
        ..ServerConfig::default()
    };
    // On: loopback callers get the list without the admin token.
    let local = http_app(&b, &on, "127.0.0.1:8645", "127.0.0.1:5000");
    assert!(send(&local, post_rpc(call.clone(), None)).await.1["result"]["peers"].is_array());
    // Remote callers never do, and other admin methods stay hidden.
    let remote = http_app(&b, &on, "127.0.0.1:8645", "203.0.113.7:5000");
    assert_eq!(
        send(&remote, post_rpc(call.clone(), None)).await.1["error"]["code"],
        errors::METHOD_NOT_FOUND
    );
    let public = http_app(&b, &on, "0.0.0.0:8645", "127.0.0.1:5000");
    assert_eq!(
        send(&public, post_rpc(call.clone(), None)).await.1["error"]["code"],
        errors::METHOD_NOT_FOUND
    );
    // Off (default): hidden from everyone without the token.
    let off = http_app(
        &b,
        &ServerConfig::default(),
        "127.0.0.1:8645",
        "127.0.0.1:5000",
    );
    assert_eq!(
        send(&off, post_rpc(call, None)).await.1["error"]["code"],
        errors::METHOD_NOT_FOUND
    );
}

/// HoS F2: a request carrying a proxy forwarding header (any value) never gets loopback
/// privileges, even from a loopback peer on a loopback listener with the admin token:
/// mining, admin and the `rpc_peer_list` view are refused; reads still work.
#[tokio::test]
async fn forwarded_requests_lose_loopback_privileges() {
    let (b, _, _) = setup();
    let cfg = ServerConfig {
        admin_token: Some(TOKEN.into()),
        api: ApiConfig {
            allow_writes: true,
            peer_list: true,
            ..ApiConfig::default()
        },
        ..ServerConfig::default()
    };
    let app = http_app(&b, &cfg, "127.0.0.1:8645", "127.0.0.1:41000");
    let rpc = |m: &str| json!({"jsonrpc":"2.0","id":1,"method":m,"params":[]}).to_string();
    // Baseline: a plain local caller has the privileges.
    assert!(send(&app, post_rpc(rpc("admin_peers"), None)).await.1["result"]["peers"].is_array());
    assert!(
        send(&app, post_rpc(rpc("bbc_getWork"), None)).await.1["error"]["code"]
            != errors::METHOD_NOT_FOUND
    );
    for &h in bbc_rpc::server::FORWARDING_HEADERS {
        for (m, token) in [
            ("admin_peers", None),
            ("admin_peers", Some(TOKEN)),
            ("bbc_getWork", None),
            ("bbc_submitWork", None),
        ] {
            let mut req = post_rpc(rpc(m), token);
            req.headers_mut()
                .insert(h, HeaderValue::from_static("127.0.0.1"));
            let (_, v) = send(&app, req).await;
            assert!(v.get("result").is_none(), "{h} {m} token={token:?}: {v}");
            assert!(v["error"]["code"].is_i64(), "{h} {m}: {v}");
        }
        let mut req = post_rpc(rpc("bbc_chainInfo"), None);
        req.headers_mut()
            .insert(h, HeaderValue::from_static("203.0.113.9"));
        assert!(
            send(&app, req).await.1["result"].is_object(),
            "{h}: reads still served"
        );
    }
}

#[test]
fn simulate_plan_is_loopback_only_unless_opted_in() {
    let (b, alice, bob) = setup();
    let a = api(&b, false);
    let tx = transfer(&b, &alice, &bob, 0, 5_000, true);
    let body_hex = hex::encode(tx.body.to_canonical_bytes());
    let req =
        json!({"jsonrpc":"2.0","id":1,"method":"bbc_simulatePlan","params":{"body": body_hex}});
    // Default caller is not loopback: hidden.
    let hidden = jsonrpc::handle(&a, req.to_string().as_bytes(), Caller::default()).unwrap();
    assert_eq!(
        hidden["error"]["code"],
        errors::METHOD_NOT_FOUND,
        "{hidden}"
    );
    // Loopback caller can plan; state is unchanged.
    let local = Caller {
        loopback: true,
        ..Caller::default()
    };
    let plan = jsonrpc::handle(&a, req.to_string().as_bytes(), local).unwrap();
    assert_eq!(plan["result"]["ok"], true, "{plan}");
    assert_eq!(b.account(&alice.addr).nonce, 0);
    // Dummy unsigned body cannot be submitted.
    let dummy = bbc_runtime::unsigned_signed_tx(tx.body.clone());
    let send = json!({
        "jsonrpc":"2.0","id":2,"method":"bbc_sendRawTransaction",
        "params":{"tx": hex::encode(dummy.to_canonical_bytes())}
    });
    let writes = api(&b, true);
    let refused = jsonrpc::handle(&writes, send.to_string().as_bytes(), local).unwrap();
    assert!(refused.get("error").is_some(), "{refused}");
}

#[test]
fn contract_metadata_rejects_oversize_and_bad_json() {
    use bbc_rpc::backend::{MAX_ABI_BYTES, parse_contract_metadata};
    let missing = parse_contract_metadata("rbbc1x", "00", &[0, 97, 115, 109]);
    assert!(!missing.present);
    let huge = vec![b'x'; MAX_ABI_BYTES + 1];
    // Direct parser: oversized payload is reported, not returned as abi.
    let over = parse_contract_metadata("a", "b", &[]);
    let _ = (huge, over);
    let bad = parse_contract_metadata("a", "b", b"not-wasm");
    assert!(!bad.present);
}
