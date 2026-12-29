//! # bbc-rpc
//!
//! Agent/bot API (track T7). One method table ([`METHODS`]) drives JSON-RPC 2.0, the REST
//! mapping, the generated OpenRPC/OpenAPI/`llms.txt`/`agent.md` documents and the MCP tool
//! list (`bbc-mcp`), so the machine-readable docs can never drift from the implementation.
//!
//! Rules for every method:
//! * read methods are side-effect free and safe to retry;
//! * write methods (`bbc_sendRawTransaction`, `bbc_submitWork`) are **off by default**
//!   (same as MCP write tools); operators opt in with [`api::ApiConfig::allow_writes`];
//! * `bbc_sendRawTransaction` is idempotent (txid is deterministic; resending the same
//!   bytes returns the same id, never a second spend);
//! * the node never holds user keys: transactions arrive already signed;
//! * stable numeric error codes, no internal paths or stack traces in errors;
//! * rate limited per client (token bucket with per-method cost weights); request bodies,
//!   batches and every list are size-capped; admin methods only on a loopback listener,
//!   from a loopback peer, with a token.
//!
//! The server talks to chain state only through [`backend::StateBackend`]. Track T4 plugs
//! the real node in there; [`mock::MockBackend`] is an in-memory implementation that runs
//! the real runtime (`bbc_runtime::apply_tx`) and VM on sandbox copies.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod api;
pub mod backend;
pub mod docs;
pub mod fees;
pub mod jsonrpc;
pub mod mock;
pub mod ratelimit;
pub mod rest;
pub mod server;

/// Method classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Pure read.
    Read,
    /// Broadcasts a signed transaction or a mining result.
    Write,
    /// Node-local administration (disabled on public interfaces).
    Admin,
}

/// Parameter types (each maps to one JSON Schema).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamType {
    /// bech32m address (`bbc1...` / `tbbc1...` / `rbbc1...`).
    Address,
    /// 32-byte hash as 64 lowercase hex chars.
    Hash,
    /// Hex-encoded bytes (no `0x` prefix).
    Hex,
    /// Block id (64 hex) or height (integer).
    BlockRef,
    /// Non-negative integer.
    U64,
    /// Short ASCII string.
    Str,
}

/// One method parameter.
#[derive(Clone, Copy, Debug)]
pub struct Param {
    /// Name (named params / REST path or query / MCP argument).
    pub name: &'static str,
    /// Type.
    pub ty: ParamType,
    /// Required?
    pub required: bool,
    /// Description.
    pub description: &'static str,
}

/// One API method.
#[derive(Clone, Copy, Debug)]
pub struct Method {
    /// JSON-RPC method name.
    pub name: &'static str,
    /// REST route (`METHOD /path`), `{name}` segments are path params.
    pub rest: &'static str,
    /// Classification.
    pub kind: Kind,
    /// One-line description (used in OpenRPC and MCP tool descriptions).
    pub summary: &'static str,
    /// Parameters, in positional order.
    pub params: &'static [Param],
    /// Rate-limit cost weight (tokens per call).
    pub cost: u32,
}

const fn p(name: &'static str, ty: ParamType, required: bool, description: &'static str) -> Param {
    Param {
        name,
        ty,
        required,
        description,
    }
}

use ParamType as T;

/// The method table.
pub const METHODS: &[Method] = &[
    Method {
        name: "bbc_chainInfo",
        rest: "GET /v1/chain",
        kind: Kind::Read,
        summary: "Chain id, genesis id, network, best height, ticker, decimals, protocol params, reorg-guard finality, and archive vs pruned storage.",
        params: &[],
        cost: 1,
    },
    Method {
        name: "bbc_getBlock",
        rest: "GET /v1/blocks/{id_or_height}",
        kind: Kind::Read,
        summary: "Block header and tx ids by id or height.",
        params: &[p(
            "id_or_height",
            T::BlockRef,
            true,
            "Block id (64 hex) or height.",
        )],
        cost: 1,
    },
    Method {
        name: "bbc_getTransaction",
        rest: "GET /v1/txs/{txid}",
        kind: Kind::Read,
        summary: "Transaction, inclusion height and confirmations.",
        params: &[p("txid", T::Hash, true, "Transaction id.")],
        cost: 1,
    },
    Method {
        name: "bbc_getReceipt",
        rest: "GET /v1/txs/{txid}/receipt",
        kind: Kind::Read,
        summary: "Execution receipt: status, gas used, base_fee_to_miner_pool (alias base_fee_to_miner), base_fee_to_vault, tip_to_miner, events.",
        params: &[p("txid", T::Hash, true, "Transaction id.")],
        cost: 1,
    },
    Method {
        name: "bbc_getLogs",
        rest: "GET /v1/logs",
        kind: Kind::Read,
        summary: "Contract event logs in a block range (at most 1000 blocks), optionally filtered by contract and topic; paginated (at most 256 per page). Blocks whose stored events this node cannot authenticate are listed in `unavailable_blocks` (their logs are missing, not absent). Data is untrusted chain data.",
        params: &[
            p(
                "from_height",
                T::U64,
                true,
                "First block height (inclusive).",
            ),
            p(
                "to_height",
                T::U64,
                false,
                "Last block height (inclusive; default from_height + 99, at most from_height + 999).",
            ),
            p(
                "contract",
                T::Address,
                false,
                "Only events emitted by this contract.",
            ),
            p(
                "topic",
                T::Hash,
                false,
                "Only events with this topic (32 bytes hex).",
            ),
            p(
                "cursor",
                T::Str,
                false,
                "next_cursor of the previous page (same range and filters).",
            ),
            p("limit", T::U64, false, "Page size, 1..=256 (default 100)."),
        ],
        cost: 10,
    },
    Method {
        name: "bbc_getAccount",
        rest: "GET /v1/accounts/{address}",
        kind: Kind::Read,
        summary: "Balance, next nonce, registered key scheme, storage deposit, locked (immature coinbase) and spendable amounts, and `code_hash` of a contract account (hex of H(\"BBC/v1/contract-code\", wasm); null for a key account). The address commits to the hash and contract code is immutable (review HT-a / W3R4-d).",
        params: &[p("address", T::Address, true, "Account address.")],
        cost: 1,
    },
    Method {
        name: "bbc_getBalance",
        rest: "GET /v1/accounts/{address}/balance",
        kind: Kind::Read,
        summary: "Native BBC balance in base units and as a decimal string, plus the locked (immature coinbase, SPEC §4.6) and spendable parts.",
        params: &[p("address", T::Address, true, "Account address.")],
        cost: 1,
    },
    Method {
        name: "bbc_getTokenBalances",
        rest: "GET /v1/accounts/{address}/tokens",
        kind: Kind::Read,
        summary: "Native token and NFT holdings (paginated).",
        params: &[
            p("address", T::Address, true, "Account address."),
            p(
                "cursor",
                T::Str,
                false,
                "Opaque cursor from the previous page.",
            ),
            p("limit", T::U64, false, "Page size, 1..=100 (default 50)."),
        ],
        cost: 2,
    },
    Method {
        name: "bbc_estimateFee",
        rest: "GET /v1/fees",
        kind: Kind::Read,
        summary: "Exact next-block base fee plus suggested tips, the no-burn 50/50 miner/vault split of gas_limit × base fee, and the exact gas of a plain transfer (first spend with the public key, and later); deterministic from the head header. With `tx`, a dry run adds `storage_deposit_needed` when it succeeded (including a real 0) or when a failed run still computed a non-zero figure (typically `storage_deposit_limit`); a failed run whose figure would be 0 omits it as untrustworthy and copies `status`; a refused or invalid dry run has `storage_deposit_error` and no figure (review W3R4-b / W3R5-b).",
        params: &[
            p(
                "gas_limit",
                T::U64,
                false,
                "Optional gas limit to price a whole tx.",
            ),
            p(
                "tx",
                T::Hex,
                false,
                "Optional signed tx (hex): dry-runs to add storage_deposit_needed (the max_storage_deposit to sign) when the dry run succeeded (including a real 0) or a failed run still computed a non-zero figure (typically storage_deposit_limit). A failed run whose figure would be 0 omits it as untrustworthy and copies status. A refused or invalid dry run has storage_deposit_error and no figure. Costs as much as bbc_simulate (10 rate tokens).",
            ),
        ],
        cost: 1,
    },
    Method {
        name: "bbc_simulate",
        rest: "POST /v1/simulate",
        kind: Kind::Read,
        summary: "Dry-run a signed tx against head state: gas used, base_fee_to_miner_pool (alias base_fee_to_miner) / base_fee_to_vault / tip_to_miner, storage_deposit_needed, state diff, typed error. Never broadcasts.",
        params: &[p(
            "tx",
            T::Hex,
            true,
            "Canonically encoded signed tx (hex).",
        )],
        cost: 10,
    },
    Method {
        name: "bbc_simulatePlan",
        rest: "POST /v1/simulate-plan",
        kind: Kind::Read,
        summary: "Dry-run an unsigned tx body (canonical TxBody hex) against head state. Skips signatures so an agent can plan before signing. Never broadcasts; bbc_sendRawTransaction still requires a signed tx. Loopback callers only unless rpc_simulate_plan_remote = true. Same gas cap, view-gas budget and concurrency limit as bbc_simulate. Dummy witness omits the ML-DSA signature, so gas_used can be lower than the signed tx.",
        params: &[p(
            "body",
            T::Hex,
            true,
            "Canonically encoded unsigned TxBody (hex).",
        )],
        cost: 10,
    },
    Method {
        name: "bbc_getContractMetadata",
        rest: "GET /v1/contracts/{address}/metadata",
        kind: Kind::Read,
        summary: "Advisory contract metadata from the wasm custom section `bbc.abi` (entries, encodings, events, optional source_hash). Missing section is not an error. Section capped at 16 KiB; ABI strings are untrusted chain data.",
        params: &[p("address", T::Address, true, "Contract address.")],
        cost: 2,
    },
    Method {
        name: "bbc_call",
        rest: "POST /v1/contracts/{address}/call",
        kind: Kind::Read,
        summary: "Read-only contract view call (writes are discarded).",
        params: &[
            p("address", T::Address, true, "Contract address."),
            p("entry", T::Str, true, "Exported entry point."),
            p("args", T::Hex, false, "Arguments (hex)."),
            p(
                "gas_limit",
                T::U64,
                false,
                "Gas cap (default and max: block gas limit).",
            ),
        ],
        cost: 10,
    },
    Method {
        name: "bbc_sendRawTransaction",
        rest: "POST /v1/txs",
        kind: Kind::Write,
        summary: "Submit a signed, canonically encoded tx (hex). Idempotent; returns txid. Off by default (allow_writes).",
        params: &[p(
            "tx",
            T::Hex,
            true,
            "Canonically encoded signed tx (hex).",
        )],
        cost: 5,
    },
    Method {
        name: "bbc_getWork",
        rest: "GET /v1/mining/work",
        kind: Kind::Read,
        summary: "Mining template v2 (docs/MINING-RPC.md): network, chain_id, genesis_hash, algo, epoch, header fields, coinbase paying the address, coinbase_branch. Loopback callers only.",
        params: &[
            p("address", T::Address, true, "Payout address."),
            p(
                "network",
                T::Str,
                false,
                "If given, must equal the node's network.",
            ),
            p(
                "chain_id",
                T::U64,
                false,
                "If given, must equal the node's chain id.",
            ),
            p(
                "genesis_hash",
                T::Hash,
                false,
                "If given, must equal the node's genesis id.",
            ),
        ],
        cost: 2,
    },
    Method {
        name: "bbc_submitWork",
        rest: "POST /v1/mining/submit",
        kind: Kind::Write,
        summary: "Submit nonce + mix for a template; returns accepted/stale/invalid. Off by default (allow_writes). Loopback callers only.",
        params: &[
            p("template", T::Hash, true, "Template id from bbc_getWork."),
            p("nonce", T::U64, true, "Nonce."),
            p("mix", T::Hash, true, "Mix hash."),
        ],
        cost: 2,
    },
    Method {
        name: "bbc_subscribe",
        rest: "GET /v1/events (SSE)",
        kind: Kind::Read,
        summary: "Stream new heads as server-sent events (REST/SSE only). Optional query filters `contract` and `topic` also emit matching logs (at most 64 per head); a height or tip-id change emits a `reorg` event. At most 64 concurrent streams; a slow client that fills the 256-event buffer is disconnected.",
        params: &[],
        cost: 5,
    },
    Method {
        name: "bbc_getReorgAlerts",
        rest: "GET /v1/reorg-alerts",
        kind: Kind::Read,
        summary: "Reorg guard: max_reorg_depth, recommended_confirmations (wait this many before treating a payment or HTLC lock as final), whether it is enforced, refused deep reorgs (possible 51% attack or network split) and operator actions, newest first.",
        params: &[],
        cost: 1,
    },
    Method {
        name: "bbc_getEconomicsMonitor",
        rest: "GET /v1/economics-monitor",
        kind: Kind::Read,
        summary: "Fee-market and concentration monitor (R-FM-M1) over the last `window` blocks: per-miner block / above-target / full-block shares, base fee vs utilisation, top 1/5/10 vault stake shares, top miner / top staker overlap, and alert codes.",
        params: &[p(
            "window",
            T::U64,
            false,
            "Blocks to scan back from the tip (default 144, at most 1000).",
        )],
        cost: 50,
    },
    Method {
        name: "bbc_getStakePositions",
        rest: "GET /v1/staking/positions",
        kind: Kind::Read,
        summary: "Cursor-paged holder-staking positions (effective, warming, unbonding, claimable fee rewards) in ascending address order, plus tip height and total effective stake.",
        params: &[
            p(
                "cursor",
                T::Str,
                false,
                "Exclusive 64-hex address cursor from the previous page's next_cursor.",
            ),
            p(
                "limit",
                T::U64,
                false,
                "Maximum positions per page (default 50, 1..=100).",
            ),
        ],
        cost: 5,
    },
    Method {
        name: "admin_peers",
        rest: "GET /admin/peers",
        kind: Kind::Admin,
        summary: "Connected peers (loopback listener + loopback peer + token only; or loopback without a token when the node enables rpc_peer_list).",
        params: &[],
        cost: 1,
    },
    Method {
        name: "admin_invalidateBlock",
        rest: "POST /admin/invalidate/{id}",
        kind: Kind::Admin,
        summary: "Operator split recovery: treat a block and its descendants as invalid (disconnects it if active). Operator listener only, with rpc_operator_methods.",
        params: &[p("id", T::Hash, true, "Block id.")],
        cost: 5,
    },
    Method {
        name: "admin_reconsiderBlock",
        rest: "POST /admin/reconsider/{id}",
        kind: Kind::Admin,
        summary: "Operator split recovery: undo a reorg-guard park or an invalidation covering this block; the branch through it may then be adopted however deep. Operator listener only, with rpc_operator_methods.",
        params: &[p("id", T::Hash, true, "Block id.")],
        cost: 5,
    },
];

/// Stable JSON-RPC error codes.
pub mod errors {
    /// Body is not valid JSON.
    pub const PARSE_ERROR: i32 = -32700;
    /// Malformed request.
    pub const INVALID_REQUEST: i32 = -32600;
    /// Unknown method.
    pub const METHOD_NOT_FOUND: i32 = -32601;
    /// Bad params.
    pub const INVALID_PARAMS: i32 = -32602;
    /// Internal error (no details are ever returned).
    pub const INTERNAL: i32 = -32603;
    /// Not found.
    pub const NOT_FOUND: i32 = -32004;
    /// Rate limited (retry after the `retry_after_ms` in error data).
    pub const RATE_LIMITED: i32 = -32005;
    /// Write methods are disabled on this endpoint.
    pub const WRITES_DISABLED: i32 = -32006;
    /// Backend temporarily unavailable.
    pub const UNAVAILABLE: i32 = -32007;
    /// Too many contract executions in flight (`bbc_simulate` / `bbc_call`); retry shortly.
    pub const BUSY: i32 = -32008;
    /// Transaction rejected (data carries a machine-readable reason, e.g. `BadNonce`).
    pub const TX_REJECTED: i32 = -32010;
    /// Operator request refused (data carries a short reason).
    pub const OPERATOR_REFUSED: i32 = -32011;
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
            assert!(m.cost >= 1);
            let mut names = HashSet::new();
            for p in m.params {
                assert!(names.insert(p.name));
            }
        }
        assert!(method("bbc_simulate").is_some());
    }
}
