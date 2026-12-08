#![no_main]
//! T7: RPC request parsing and dispatch.
//!
//! Feeds arbitrary bytes to the JSON-RPC framing + dispatcher, the REST route resolver and
//! the MCP server, all over the mock backend. Properties: never panics; every response is
//! well-formed JSON-RPC (or none, for notifications); non-admin callers never reach admin
//! methods; write-disabled dispatch never mutates the mempool.

use bbc_mcp::McpServer;
use bbc_rpc::api::{Api, ApiConfig, Caller};
use bbc_rpc::mock::MockBackend;
use bbc_rpc::{jsonrpc, rest};
use bbc_types::params::ChainParams;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use std::sync::{Arc, OnceLock};

struct Fixture {
    backend: Arc<MockBackend>,
    rw: Api,
    ro: Api,
    mcp: McpServer,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let backend = Arc::new(MockBackend::new(ChainParams::regtest()).expect("mock"));
        backend.fund(bbc_types::Address([1; 32]), 1_000_000);
        Fixture {
            rw: Api::new(backend.clone(), ApiConfig {
                    allow_writes: true,
                    ..ApiConfig::default()
                }),
            ro: Api::new(
                backend.clone(),
                ApiConfig {
                    allow_writes: false,
                    ..ApiConfig::default()
                },
            ),
            mcp: McpServer::new(backend.clone(), false),
            backend,
        }
    })
}

fn check_response(v: &Value) {
    let check_one = |o: &Value| {
        assert_eq!(o["jsonrpc"], "2.0");
        assert!(o.get("result").is_some() ^ o.get("error").is_some());
        if let Some(e) = o.get("error") {
            assert!(e["code"].is_i64());
            assert!(e["message"].is_string());
        }
        if let Some(r) = o.get("result") {
            assert!(
                r.get("peers").is_none(),
                "admin result leaked to a non-admin caller"
            );
        }
    };
    match v {
        Value::Array(a) => {
            assert!(!a.is_empty() && a.len() <= jsonrpc::MAX_BATCH);
            a.iter().for_each(check_one);
        }
        o => check_one(o),
    }
}

fuzz_target!(|data: &[u8]| {
    let f = fixture();
    let before = f.backend.mempool_len();
    if let Some(v) = jsonrpc::handle(&f.ro, data, Caller::default()) {
        check_response(&v);
    }
    assert_eq!(
        f.backend.mempool_len(),
        before,
        "read-only API mutated the mempool"
    );
    if let Some(v) = jsonrpc::handle(&f.rw, data, Caller::default()) {
        check_response(&v);
    }
    if let Ok(r) = jsonrpc::parse(data) {
        let _ = jsonrpc::cost(&r);
    }
    if let Ok(s) = std::str::from_utf8(data) {
        let (verb, path) = s.split_once(' ').unwrap_or(("GET", s));
        let _ = rest::resolve(verb, path);
    }
    let _ = f.mcp.handle_bytes(data);
});
