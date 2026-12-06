//! # bbc-rpc
//!
//! Agent/bot API catalog (track T7). One method table drives JSON-RPC 2.0, the REST
//! mapping, the generated OpenRPC/OpenAPI documents and the MCP tool list, so the
//! machine-readable docs can never drift from the implementation.
//!
//! Rules for every method:
//! * read methods are side-effect free and safe to retry;
//! * `bbc_sendRawTransaction` is idempotent (txid is deterministic; resending the same
//!   bytes returns the same id, never a second spend);
//! * the node never holds user keys: transactions arrive already signed;
//! * stable numeric error codes, no internal paths or stack traces in errors;
//! * rate limited per client (token bucket), admin methods only on localhost + auth token.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

/// Method classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Pure read.
    Read,
    /// Broadcasts a signed transaction.
    Write,
    /// Node-local administration (disabled on public interfaces).
    Admin,
}

/// One API method.
#[derive(Clone, Copy, Debug)]
pub struct Method {
    /// JSON-RPC method name.
    pub name: &'static str,
    /// REST route (`METHOD /path`).
    pub rest: &'static str,
    /// Classification.
    pub kind: Kind,
    /// One-line description (used in OpenRPC and MCP tool descriptions).
    pub summary: &'static str,
}

/// The method table.
pub const METHODS: &[Method] = &[
    Method {
        name: "bbc_chainInfo",
        rest: "GET /v1/chain",
        kind: Kind::Read,
        summary: "Chain id, genesis id, network, best height, ticker, decimals, protocol params.",
    },
    Method {
        name: "bbc_getBlock",
        rest: "GET /v1/blocks/{id_or_height}",
        kind: Kind::Read,
        summary: "Block header and tx ids by id or height.",
    },
    Method {
        name: "bbc_getTransaction",
        rest: "GET /v1/txs/{txid}",
        kind: Kind::Read,
        summary: "Transaction, inclusion height and confirmations.",
    },
    Method {
        name: "bbc_getReceipt",
        rest: "GET /v1/txs/{txid}/receipt",
        kind: Kind::Read,
        summary: "Execution receipt: status, gas used, fee burned, tip, events.",
    },
    Method {
        name: "bbc_getAccount",
        rest: "GET /v1/accounts/{address}",
        kind: Kind::Read,
        summary: "Balance, next nonce, registered key scheme, storage deposit.",
    },
    Method {
        name: "bbc_getBalance",
        rest: "GET /v1/accounts/{address}/balance",
        kind: Kind::Read,
        summary: "Native BBC balance in base units and as a decimal string.",
    },
    Method {
        name: "bbc_getTokenBalances",
        rest: "GET /v1/accounts/{address}/tokens",
        kind: Kind::Read,
        summary: "Native token and NFT holdings (paginated).",
    },
    Method {
        name: "bbc_estimateFee",
        rest: "GET /v1/fees",
        kind: Kind::Read,
        summary: "Exact next-block base fee plus suggested tips; deterministic from the head header.",
    },
    Method {
        name: "bbc_simulate",
        rest: "POST /v1/simulate",
        kind: Kind::Read,
        summary: "Dry-run an unsigned or signed tx against head state: gas used, events, state diff, error.",
    },
    Method {
        name: "bbc_call",
        rest: "POST /v1/contracts/{address}/call",
        kind: Kind::Read,
        summary: "Read-only contract view call.",
    },
    Method {
        name: "bbc_sendRawTransaction",
        rest: "POST /v1/txs",
        kind: Kind::Write,
        summary: "Submit a signed, canonically encoded tx (hex). Idempotent; returns txid.",
    },
    Method {
        name: "bbc_getWork",
        rest: "GET /v1/mining/work",
        kind: Kind::Read,
        summary: "Mining template: pow pre-image hash, height (epoch), target, for a payout address.",
    },
    Method {
        name: "bbc_submitWork",
        rest: "POST /v1/mining/submit",
        kind: Kind::Write,
        summary: "Submit nonce + mix for a template; returns accepted/stale/invalid.",
    },
    Method {
        name: "bbc_subscribe",
        rest: "GET /v1/events (SSE)",
        kind: Kind::Read,
        summary: "Stream new heads, txs for an address, contract events.",
    },
    Method {
        name: "admin_peers",
        rest: "GET /admin/peers",
        kind: Kind::Admin,
        summary: "Connected peers (localhost + token only).",
    },
];

/// Stable JSON-RPC error codes.
pub mod errors {
    /// Malformed request.
    pub const INVALID_REQUEST: i32 = -32600;
    /// Unknown method.
    pub const METHOD_NOT_FOUND: i32 = -32601;
    /// Bad params.
    pub const INVALID_PARAMS: i32 = -32602;
    /// Rate limited (retry after the `retry_after_ms` in error data).
    pub const RATE_LIMITED: i32 = -32005;
    /// Transaction rejected (data carries a machine-readable reason, e.g. `BadNonce`).
    pub const TX_REJECTED: i32 = -32010;
    /// Not found.
    pub const NOT_FOUND: i32 = -32004;
}

/// Look up a method by name.
pub fn method(name: &str) -> Option<&'static Method> {
    METHODS.iter().find(|m| m.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn names_unique_and_namespaced() {
        let mut seen = HashSet::new();
        for m in METHODS {
            assert!(seen.insert(m.name), "duplicate {}", m.name);
            assert!(m.name.starts_with("bbc_") || m.name.starts_with("admin_"));
            assert_eq!(m.name.starts_with("admin_"), m.kind == Kind::Admin);
        }
        assert!(method("bbc_simulate").is_some());
    }
}
