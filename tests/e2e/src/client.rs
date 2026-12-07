//! JSON-RPC / REST client for one node (public interfaces only).

use crate::http;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering};

/// JSON-RPC error codes (crates/bbc-rpc/src/lib.rs `errors`).
pub mod codes {
    pub const PARSE_ERROR: i64 = -32700;
    pub const METHOD_NOT_FOUND: i64 = -32601;
    pub const INVALID_PARAMS: i64 = -32602;
    pub const NOT_FOUND: i64 = -32004;
    pub const RATE_LIMITED: i64 = -32005;
    pub const WRITES_DISABLED: i64 = -32006;
    pub const UNAVAILABLE: i64 = -32007;
    pub const TX_REJECTED: i64 = -32010;
}

#[derive(Debug, Clone)]
pub struct RpcErr {
    pub code: i64,
    pub message: String,
    pub data: Option<Value>,
}

impl std::fmt::Display for RpcErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "rpc error {} {}", self.code, self.message)?;
        if let Some(d) = &self.data {
            write!(f, " {d}")?;
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct Client {
    /// `http://host:port` (no trailing slash).
    pub base: String,
    id: AtomicU64,
}

static RPC_CALLS: AtomicU64 = AtomicU64::new(0);

pub fn calls_made() -> u64 {
    RPC_CALLS.load(Ordering::Relaxed)
}

impl Client {
    pub fn new(base: &str) -> Self {
        Client {
            base: base.trim_end_matches('/').to_string(),
            id: AtomicU64::new(1),
        }
    }

    /// Raw JSON-RPC call: Ok(result) or Err(Ok(rpc error)) / Err(Err(transport)).
    pub fn try_call(&self, method: &str, params: Value) -> Result<Value, Result<RpcErr, String>> {
        RPC_CALLS.fetch_add(1, Ordering::Relaxed);
        let id = self.id.fetch_add(1, Ordering::Relaxed);
        let req = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let r = http::post_json(&format!("{}/rpc", self.base), &req).map_err(Err)?;
        let v = r.json().map_err(Err)?;
        if let Some(e) = v.get("error") {
            return Err(Ok(RpcErr {
                code: e.get("code").and_then(Value::as_i64).unwrap_or(0),
                message: e
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                data: e.get("data").cloned(),
            }));
        }
        v.get("result")
            .cloned()
            .ok_or_else(|| Err(format!("no result: {}", http::trunc(&v.to_string()))))
    }

    /// Call, mapping every failure to a string.
    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        self.try_call(method, params).map_err(|e| match e {
            Ok(r) => format!("{method}: {r}"),
            Err(t) => format!("{method}: transport: {t}"),
        })
    }

    /// Expect an RPC error and return it.
    pub fn call_err(&self, method: &str, params: Value) -> Result<RpcErr, String> {
        match self.try_call(method, params) {
            Ok(v) => Err(format!(
                "{method}: expected an error, got {}",
                http::trunc(&v.to_string())
            )),
            Err(Ok(e)) => Ok(e),
            Err(Err(t)) => Err(format!("{method}: transport: {t}")),
        }
    }

    pub fn rest(&self, path: &str) -> Result<http::Resp, String> {
        http::get(&format!("{}{}", self.base, path))
    }

    pub fn rest_json(&self, path: &str) -> Result<Value, String> {
        let r = self.rest(path)?;
        if r.status != 200 {
            return Err(format!(
                "GET {path}: HTTP {} {}",
                r.status,
                http::trunc(&r.text())
            ));
        }
        r.json()
    }

    // ---- typed helpers ----
    pub fn chain_info(&self) -> Result<Value, String> {
        self.call("bbc_chainInfo", json!([]))
    }
    pub fn height(&self) -> Result<u64, String> {
        self.chain_info()?["best_height"]
            .as_u64()
            .ok_or("no best_height".into())
    }
    pub fn tip(&self) -> Result<(u64, String), String> {
        let c = self.chain_info()?;
        Ok((
            c["best_height"].as_u64().unwrap_or(0),
            c["best_id"].as_str().unwrap_or("").to_string(),
        ))
    }
    pub fn block(&self, h: u64) -> Result<Value, String> {
        self.call("bbc_getBlock", json!([h]))
    }
    pub fn account(&self, addr: &str) -> Result<Value, String> {
        self.call("bbc_getAccount", json!([addr]))
    }
    pub fn balance(&self, addr: &str) -> Result<u128, String> {
        let a = self.account(addr)?;
        a["balance"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or(format!("bad balance {a}"))
    }
    /// balance + storage deposit locked on the account.
    pub fn holdings_total(&self, addr: &str) -> Result<u128, String> {
        let a = self.account(addr)?;
        let b: u128 = a["balance"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or("bad balance")?;
        let d: u128 = a["storage_deposit"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or("bad deposit")?;
        Ok(b + d)
    }
    pub fn nonce(&self, addr: &str) -> Result<(u64, u64), String> {
        let a = self.account(addr)?;
        Ok((
            a["nonce"].as_u64().unwrap_or(0),
            a["next_nonce"].as_u64().unwrap_or(0),
        ))
    }
    pub fn receipt(&self, txid: &str) -> Result<Value, String> {
        self.call("bbc_getReceipt", json!([txid]))
    }
    pub fn send_raw(&self, raw_hex: &str) -> Result<String, String> {
        let r = self.call("bbc_sendRawTransaction", json!([raw_hex]))?;
        r["txid"]
            .as_str()
            .map(str::to_string)
            .ok_or("no txid".into())
    }
    pub fn try_send_raw(&self, raw_hex: &str) -> Result<String, Result<RpcErr, String>> {
        let r = self.try_call("bbc_sendRawTransaction", json!([raw_hex]))?;
        Ok(r["txid"].as_str().unwrap_or("").to_string())
    }
    pub fn peers(&self) -> Result<Vec<String>, String> {
        let r = self.call("admin_peers", json!([]))?;
        Ok(r["peers"]
            .as_array()
            .map(|a| a.iter().map(|p| p.to_string()).collect())
            .unwrap_or_default())
    }
    pub fn health(&self) -> bool {
        self.rest("/health")
            .map(|r| r.status == 200)
            .unwrap_or(false)
    }
}

pub fn u128_of(v: &Value) -> u128 {
    match v {
        Value::String(s) => s.parse().unwrap_or(0),
        Value::Number(n) => n.as_u64().map(u128::from).unwrap_or(0),
        _ => 0,
    }
}
