//! MCP server tests: handshake, tool list, write gating, untrusted wrapping, transports.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use bbc_mcp::{FENCE_CLOSE, FENCE_OPEN, McpServer, http, stdio};
use bbc_rpc::mock::MockBackend;
use bbc_types::params::ChainParams;
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

fn server(writes: bool) -> McpServer {
    McpServer::new(
        Arc::new(MockBackend::new(ChainParams::regtest()).unwrap()),
        writes,
    )
}

fn call(s: &McpServer, method: &str, params: Value) -> Value {
    s.handle(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
        .unwrap()
}

#[test]
fn handshake_and_tool_list() {
    let s = server(false);
    let init = call(
        &s,
        "initialize",
        json!({"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"0"}}),
    );
    assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
    assert!(init["result"]["capabilities"]["tools"].is_object());
    let unknown = call(&s, "initialize", json!({"protocolVersion":"1999-01-01"}));
    assert_eq!(unknown["result"]["protocolVersion"], "2025-06-18");
    assert!(
        s.handle(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .is_none()
    );
    assert_eq!(call(&s, "ping", json!({}))["result"], json!({}));
    let list = call(&s, "tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().unwrap();
    assert!(!tools.is_empty());
    for t in tools {
        assert_eq!(t["annotations"]["readOnlyHint"], true, "{t}");
        assert_eq!(t["inputSchema"]["type"], "object");
        assert_eq!(t["inputSchema"]["additionalProperties"], false);
    }
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"bbc_simulate") && names.contains(&"bbc_estimate_fee"));
    assert!(!names.contains(&"bbc_send_raw_transaction") && !names.contains(&"admin_peers"));
    assert_eq!(
        call(&s, "resources/list", json!({}))["error"]["code"],
        -32601
    );
}

#[test]
fn write_tools_off_by_default() {
    let s = server(false);
    let r = call(
        &s,
        "tools/call",
        json!({"name":"bbc_send_raw_transaction","arguments":{"tx":"00"}}),
    );
    assert_eq!(r["error"]["code"], -32602);
    let r = call(&s, "tools/call", json!({"name":"admin_peers"}));
    assert_eq!(r["error"]["code"], -32602);
    let w = server(true);
    let r = call(
        &w,
        "tools/call",
        json!({"name":"bbc_send_raw_transaction","arguments":{"tx":"00"}}),
    );
    // Reaches the API (and is rejected there as a malformed tx), proving the tool is live.
    assert_eq!(r["result"]["isError"], true);
    assert_eq!(
        r["result"]["structuredContent"]["result"]["error"]["code"],
        -32602
    );
}

#[test]
fn results_are_fenced_untrusted_data() {
    let s = server(false);
    let r = call(
        &s,
        "tools/call",
        json!({"name":"bbc_chain_info","arguments":{}}),
    );
    let res = &r["result"];
    assert_eq!(res["isError"], false);
    assert_eq!(res["structuredContent"]["untrusted_chain_data"], true);
    assert_eq!(res["structuredContent"]["result"]["ticker"], "BBC");
    let text = res["content"][0]["text"].as_str().unwrap();
    assert!(text.starts_with(FENCE_OPEN) && text.ends_with(FENCE_CLOSE));
    let r = call(
        &s,
        "tools/call",
        json!({"name":"bbc_get_block","arguments":{"id_or_height":7}}),
    );
    assert_eq!(r["result"]["isError"], true);
    let r = call(
        &s,
        "tools/call",
        json!({"name":"bbc_get_block","arguments":"x"}),
    );
    assert_eq!(r["error"]["code"], -32602);
}

#[test]
fn stdio_transport_caps_lines() {
    let s = server(false);
    let mut input = Vec::new();
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
    input.push(b'\n');
    input.extend(std::iter::repeat_n(b'a', stdio::MAX_LINE + 10));
    input.push(b'\n');
    input.extend_from_slice(b"\n");
    input.extend_from_slice(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    input.push(b'\n');
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#);
    let mut out = Vec::new();
    stdio::run(&s, &input[..], &mut out).unwrap();
    let lines: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[1]["error"]["code"], -32700);
    assert_eq!(lines[2]["id"], 2);
}

#[test]
fn origin_policy() {
    use axum::http::HeaderValue;
    let ok = |s: &str| http::origin_allowed(Some(&HeaderValue::from_str(s).unwrap()));
    assert!(http::origin_allowed(None));
    assert!(
        ok("http://localhost:3000")
            && ok("http://127.0.0.1")
            && ok("http://[::1]:8080")
            && ok("https://localhost")
    );
    assert!(
        !ok("http://evil.com")
            && !ok("http://localhost.evil.com")
            && !ok("http://127.0.0.1.nip.io:80")
    );
    assert!(!ok("null") && !ok("http://localhost:") && !ok("http://[::1]x") && !ok("file://"));
}

#[tokio::test]
async fn http_transport() {
    let app = http::router(server(false));
    let req = |origin: Option<&str>, ct: &str, body: &str| {
        let mut r = Request::post("/mcp")
            .header("host", "localhost:8646")
            .header("content-type", ct);
        if let Some(o) = origin {
            r = r.header("origin", o);
        }
        r.body(Body::from(body.to_string())).unwrap()
    };
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let res = app
        .clone()
        .oneshot(req(None, "application/json", ping))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap();
    assert_eq!(body["id"], 1);
    let res = app
        .clone()
        .oneshot(req(Some("http://evil.example"), "application/json", ping))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let res = app
        .clone()
        .oneshot(req(None, "text/plain", ping))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let note = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let res = app
        .clone()
        .oneshot(req(None, "application/json", note))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    // DNS rebinding: a foreign Host is refused even with no Origin; configured names pass.
    let rebound = |host: Option<&str>| {
        let mut r = Request::post("/mcp").header("content-type", "application/json");
        if let Some(h) = host {
            r = r.header("host", h);
        }
        r.body(Body::from(ping.to_string())).unwrap()
    };
    for bad in [
        Some("rebind.evil.example"),
        Some("localhost.evil.example"),
        Some("0.0.0.0:8646"),
        Some("user@localhost"),
        None,
    ] {
        let res = app.clone().oneshot(rebound(bad)).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{bad:?}");
    }
    for ok in ["localhost", "127.0.0.1:8646", "[::1]:8646"] {
        let res = app.clone().oneshot(rebound(Some(ok))).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{ok}");
    }
    let named = http::router_with_hosts(server(false), vec!["mcp.local".into()]);
    let res = named
        .clone()
        .oneshot(rebound(Some("MCP.local:9")))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = named.oneshot(rebound(Some("other.local"))).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let big = "x".repeat(http::MAX_BODY + 1);
    let res = app
        .clone()
        .oneshot(req(None, "application/json", &big))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let err = http::serve(server(false), "0.0.0.0:0".parse().unwrap())
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
}
