//! T7 agent API defence-in-depth checks (review-81e1ef0.md): DNS-rebinding Host
//! allowlist on every route, write methods off by default on every transport, and the
//! no-burn fee split invariants.

use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{HeaderValue, Request, StatusCode};
use bbc_rpc::api::{Api, ApiConfig, Caller};
use bbc_rpc::fees::split_base_fee;
use bbc_rpc::mock::MockBackend;
use bbc_rpc::server::{ServerConfig, host_allowed, router};
use bbc_rpc::{Kind, METHODS, errors, rest};
use bbc_types::params::ChainParams;
use proptest::prelude::*;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use tower::ServiceExt;

fn backend() -> Arc<MockBackend> {
    Arc::new(MockBackend::new(ChainParams::regtest()).expect("mock"))
}

#[test]
fn host_allowlist_table() {
    let ok = [
        "localhost",
        "LOCALHOST",
        "LocalHost:8645",
        "localhost.",
        "localhost.:8645",
        "127.0.0.1",
        "127.0.0.1:8645",
        "127.0.0.1.",
        "[::1]",
        "[::1]:8645",
    ];
    let bad = [
        "",
        "evil.example",
        "evil.example:8645",
        "localhost.evil.example",
        "127.0.0.1.nip.io",
        "localhost:",
        "localhost:abc",
        "localhost:99999",
        "localhost:8645:1",
        "::1",
        "[::1]x",
        "[::1]:",
        "[]",
        "user@localhost",
        "localhost/x",
        "local host",
        "127.0.0.2",
        "0.0.0.0",
        "[::ffff:127.0.0.1]",
        "[0:0:0:0:0:0:0:1]",
        "2130706433",
        "0x7f000001",
    ];
    for h in ok {
        assert!(
            host_allowed(Some(&HeaderValue::from_str(h).expect("hv")), &[]),
            "rejected {h:?}"
        );
    }
    for h in bad {
        let v = HeaderValue::from_str(h).expect("hv");
        assert!(!host_allowed(Some(&v), &[]), "accepted {h:?}");
    }
    assert!(!host_allowed(None, &[]), "absent Host (HTTP/1.0) accepted");
    // Non-UTF-8 / obs-text bytes are rejected.
    assert!(!host_allowed(
        Some(&HeaderValue::from_bytes(b"localh\xffst").expect("hv")),
        &[]
    ));
    // Configured extra names: case/trailing-dot insensitive, exact match only.
    let extra = vec!["Node.Lan.".to_string()];
    assert!(host_allowed(
        Some(&HeaderValue::from_static("node.lan:8645")),
        &extra
    ));
    assert!(!host_allowed(
        Some(&HeaderValue::from_static("x.node.lan")),
        &extra
    ));
}

async fn status(app: &axum::Router, req: Request<Body>) -> StatusCode {
    app.clone().oneshot(req).await.expect("oneshot").status()
}

fn reqs(host: Option<&str>) -> Vec<Request<Body>> {
    let mut v = Vec::new();
    for (verb, path) in [
        ("POST", "/rpc"),
        ("GET", "/v1/chain"),
        ("GET", "/v1/events"),
        ("GET", "/health"),
        ("GET", "/llms.txt"),
        ("GET", "/agent.md"),
        ("GET", "/openrpc.json"),
        ("GET", "/openapi.json"),
        ("GET", "/no/such/route"),
    ] {
        let mut b = Request::builder()
            .method(verb)
            .uri(path)
            .header("content-type", "application/json");
        if let Some(h) = host {
            b = b.header("host", h);
        }
        let body = if verb == "POST" {
            r#"{"jsonrpc":"2.0","id":1,"method":"bbc_chainInfo"}"#
        } else {
            ""
        };
        v.push(b.body(Body::from(body)).expect("req"));
    }
    v
}

#[tokio::test]
async fn host_guard_covers_every_route_on_loopback() {
    let app = router(
        backend(),
        &ServerConfig::default(),
        "127.0.0.1:8645".parse::<SocketAddr>().expect("addr"),
    )
    .layer(MockConnectInfo(
        "127.0.0.1:5555".parse::<SocketAddr>().expect("peer"),
    ));
    for host in [
        Some("rebind.evil.example"),
        Some("rebind.evil.example:8645"),
        None,
    ] {
        for r in reqs(host) {
            let path = r.uri().path().to_string();
            assert_eq!(
                status(&app, r).await,
                StatusCode::FORBIDDEN,
                "{path} with Host {host:?}"
            );
        }
    }
    // Sanity: the same requests with a loopback Host are not 403.
    for r in reqs(Some("localhost:8645")) {
        let path = r.uri().path().to_string();
        if path == "/v1/events" {
            continue; // streaming; status is checked by the builder's tests
        }
        assert_ne!(status(&app, r).await, StatusCode::FORBIDDEN, "{path}");
    }
}

#[test]
fn every_write_method_is_off_by_default_on_every_path() {
    assert!(!ApiConfig::default().allow_writes && !ServerConfig::default().api.allow_writes);
    let b = backend();
    let api = Api::new(b.clone(), ApiConfig::default());
    let writes: Vec<_> = METHODS.iter().filter(|m| m.kind == Kind::Write).collect();
    assert!(!writes.is_empty());
    for m in &writes {
        for admin in [false, true] {
            let e = api
                .call(m.name, &json!({}), Caller { admin })
                .expect_err(m.name);
            assert_eq!(e.code, errors::WRITES_DISABLED, "{} admin={admin}", m.name);
        }
        // REST resolves to the same gated method object.
        if let Some((verb, pat)) = rest::pattern(m) {
            let path = pat.replace("{", "").replace("}", "");
            if let Some(r) = rest::resolve(verb, &path) {
                assert_eq!(r.method.kind, Kind::Write);
            }
        }
    }
    // MCP: write tools are neither listed nor callable when writes are off.
    let mcp = bbc_mcp::McpServer::new(b, false);
    let list = mcp
        .handle(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
        .expect("list");
    let names: Vec<String> = list["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|t| t["name"].as_str().map(str::to_string))
        .collect();
    for m in &writes {
        assert!(
            !names
                .iter()
                .any(|n| n == m.name || n.ends_with(m.name.trim_start_matches("bbc_"))),
            "{} listed",
            m.name
        );
        let r = mcp
            .handle(&json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":m.name,"arguments":{}}}))
            .unwrap_or(Value::Null);
        assert!(
            r.get("error").is_some() || r["result"]["isError"] == json!(true),
            "{} callable: {r}",
            m.name
        );
    }
}

/// GAP R-81-L2: the MCP HTTP transport checks `Origin` but not `Host`. Same-origin GETs and
/// non-browser clients carry no `Origin`; a Host allowlist would close that residual path.
#[tokio::test]
#[ignore = "GAP R-81-L2: MCP HTTP has no Host allowlist"]
async fn mcp_http_rejects_rebound_host_without_origin() {
    let app = bbc_mcp::http::router(bbc_mcp::McpServer::new(backend(), false));
    let r = Request::post("/mcp")
        .header("host", "rebind.evil.example")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
        .expect("req");
    assert_eq!(status(&app, r).await, StatusCode::FORBIDDEN);
}

proptest! {
    #[test]
    fn fee_split_exact_and_per_tx_sum_bounded(fees in proptest::collection::vec(0u128..(1u128 << 100), 1..200)) {
        for &f in &fees {
            let s = split_base_fee(f);
            prop_assert_eq!(s.miner + s.vault, f);
            prop_assert_eq!(s.miner, f / 2);
        }
        // Per-tx (API) vs per-block (consensus) rounding: the block miner share can exceed
        // the sum of per-tx miner shares by at most floor(n/2) base units.
        let total: u128 = fees.iter().sum();
        let per_tx: u128 = fees.iter().map(|&f| split_base_fee(f).miner).sum();
        let block = split_base_fee(total).miner;
        prop_assert!(block >= per_tx && block - per_tx <= fees.len() as u128 / 2);
    }
}
