//! JSON-RPC 2.0 framing: strict parse, batch caps, cost accounting, execution.
//!
//! Parsing is separate from execution so the server can charge the rate limiter the full
//! cost of a request (a batch costs the sum of its calls) before doing any work.

use crate::api::{Api, Caller, RpcError};
use crate::errors;
use serde_json::{Map, Value, json};

/// Max calls in one batch.
pub const MAX_BATCH: usize = 20;
/// Max length of a string id.
pub const MAX_ID_LEN: usize = 128;
/// Max method-name length considered (longer is "method not found" without lookup).
pub const MAX_METHOD_LEN: usize = 64;

/// One parsed call. `id == None` is a notification (executed, no response).
#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    /// Request id (`Some(Value::Null)` for an explicit null id).
    pub id: Option<Value>,
    /// Method and params, or the error to answer with.
    pub call: Result<(String, Value), RpcError>,
}

/// A parsed request body.
#[derive(Clone, Debug, PartialEq)]
pub enum Request {
    /// Single call.
    Single(Item),
    /// Batch.
    Batch(Vec<Item>),
}

fn error_response(id: Value, e: &RpcError) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": e.to_json() })
}

fn valid_id(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Number(n) => n.is_i64() || n.is_u64(),
        Value::String(s) => s.len() <= MAX_ID_LEN,
        _ => false,
    }
}

fn parse_item(v: Value) -> Item {
    let Value::Object(mut o) = v else {
        return Item {
            id: Some(Value::Null),
            call: Err(RpcError::new(errors::INVALID_REQUEST, "invalid request")),
        };
    };
    let id = match o.remove("id") {
        None => None,
        Some(id) if valid_id(&id) => Some(id),
        Some(_) => {
            return Item {
                id: Some(Value::Null),
                call: Err(RpcError::new(errors::INVALID_REQUEST, "invalid id")),
            };
        }
    };
    let bad = |id: Option<Value>, msg| Item {
        id: Some(id.unwrap_or(Value::Null)),
        call: Err(RpcError::new(errors::INVALID_REQUEST, msg)),
    };
    if o.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return bad(id, "jsonrpc must be \"2.0\"");
    }
    let name = match o.remove("method") {
        Some(Value::String(s)) => s,
        _ => return bad(id, "method must be a string"),
    };
    let params = o.remove("params").unwrap_or(Value::Null);
    if !matches!(params, Value::Null | Value::Array(_) | Value::Object(_)) {
        return bad(id, "params must be an array or object");
    }
    if o.keys().any(|k| k != "jsonrpc") {
        return bad(id, "unknown member");
    }
    Item {
        id,
        call: Ok((name, params)),
    }
}

/// Parse a body. `Err` is a complete error response (parse error / empty or oversized batch).
pub fn parse(body: &[u8]) -> Result<Request, Value> {
    let v: Value = serde_json::from_slice(body).map_err(|_| {
        error_response(
            Value::Null,
            &RpcError::new(errors::PARSE_ERROR, "parse error"),
        )
    })?;
    match v {
        Value::Array(items) => {
            if items.is_empty() {
                return Err(error_response(
                    Value::Null,
                    &RpcError::new(errors::INVALID_REQUEST, "empty batch"),
                ));
            }
            if items.len() > MAX_BATCH {
                return Err(error_response(
                    Value::Null,
                    &RpcError {
                        code: errors::INVALID_REQUEST,
                        message: "batch too large",
                        data: Some(json!({ "max_batch": MAX_BATCH })),
                    },
                ));
            }
            Ok(Request::Batch(items.into_iter().map(parse_item).collect()))
        }
        other => Ok(Request::Single(parse_item(other))),
    }
}

fn item_cost(i: &Item) -> u32 {
    match &i.call {
        Ok((name, params)) if name.len() <= MAX_METHOD_LEN => {
            crate::api::call_cost(name, params).unwrap_or(1)
        }
        _ => 1,
    }
}

/// Rate-limit cost of a request.
pub fn cost(r: &Request) -> u32 {
    match r {
        Request::Single(i) => item_cost(i),
        Request::Batch(v) => v.iter().map(item_cost).fold(0u32, u32::saturating_add),
    }
}

/// Whether every call of `r` is a local mining method (`bbc_getWork` / `bbc_submitWork`).
/// Such requests from a loopback caller may be charged to the separate mining budget.
pub fn mining_only(r: &Request) -> bool {
    let is_mining = |i: &Item| matches!(&i.call, Ok((name, _)) if crate::api::LOOPBACK_ONLY.contains(&name.as_str()));
    match r {
        Request::Single(i) => is_mining(i),
        Request::Batch(v) => !v.is_empty() && v.iter().all(is_mining),
    }
}

fn exec_item(api: &Api, i: Item, caller: Caller) -> Option<Value> {
    let result = match i.call {
        Ok((name, params)) if name.len() <= MAX_METHOD_LEN => api.call(&name, &params, caller),
        Ok(_) => Err(RpcError::new(errors::METHOD_NOT_FOUND, "method not found")),
        Err(e) => Err(e),
    };
    let id = i.id?; // notification: no response
    Some(match result {
        Ok(v) => {
            let mut m = Map::new();
            m.insert("jsonrpc".into(), json!("2.0"));
            m.insert("id".into(), id);
            m.insert("result".into(), v);
            Value::Object(m)
        }
        Err(e) => error_response(id, &e),
    })
}

/// Execute a parsed request. `None` means "no response body" (only notifications).
pub fn execute(api: &Api, r: Request, caller: Caller) -> Option<Value> {
    match r {
        Request::Single(i) => exec_item(api, i, caller),
        Request::Batch(v) => {
            let out: Vec<Value> = v
                .into_iter()
                .filter_map(|i| exec_item(api, i, caller))
                .collect();
            (!out.is_empty()).then_some(Value::Array(out))
        }
    }
}

/// Parse + execute (no rate limiting; used by tests, fuzzing and stdio transports).
pub fn handle(api: &Api, body: &[u8], caller: Caller) -> Option<Value> {
    match parse(body) {
        Ok(r) => execute(api, r, caller),
        Err(e) => Some(e),
    }
}
