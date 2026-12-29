//! Transport-independent dispatcher: `(method, params) -> result`. JSON-RPC, REST and MCP
//! all end up here, so validation and limits are identical on every transport.

use crate::backend::{
    BackendError, BlockRef, DEFAULT_LOGS_PER_PAGE, LogPos, LogQuery, MAX_LOG_BLOCK_RANGE,
    MAX_LOGS_PER_PAGE, StateBackend,
};
use crate::{Kind, Method, Param, ParamType, errors, fees, method};
use bbc_types::encode::Canonical;
use bbc_types::tx::{MAX_ARGS_BYTES, MAX_ENTRY_BYTES, MAX_TX_BYTES};
use bbc_types::{Address, Hash32, Network, SignedTx};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A JSON-RPC error object. Messages are static: no internal details ever leak.
#[derive(Clone, Debug, PartialEq)]
pub struct RpcError {
    /// Stable code (see [`crate::errors`]).
    pub code: i32,
    /// Static message.
    pub message: &'static str,
    /// Machine-readable data.
    pub data: Option<Value>,
}

impl RpcError {
    /// New error without data.
    pub fn new(code: i32, message: &'static str) -> Self {
        RpcError {
            code,
            message,
            data: None,
        }
    }
    /// Invalid params, naming the parameter.
    pub fn param(name: &str, why: &'static str) -> Self {
        RpcError {
            code: errors::INVALID_PARAMS,
            message: "invalid params",
            data: Some(json!({ "param": name, "reason": why })),
        }
    }
    /// JSON form.
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("code".into(), json!(self.code));
        m.insert("message".into(), json!(self.message));
        if let Some(d) = &self.data {
            m.insert("data".into(), d.clone());
        }
        Value::Object(m)
    }
}

/// Dispatcher configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApiConfig {
    /// Accept `Kind::Write` methods (relaying signed txs / work).
    /// Off by default, same as MCP write tools: operators must opt in.
    pub allow_writes: bool,
    /// Max contract-executing calls (`bbc_simulate`, `bbc_call`) running at once across all
    /// transports sharing one [`Api`]. When full, further calls fail at once with
    /// [`errors::BUSY`] (never queued): VM memory is bounded per execution, so this bounds
    /// the node's total simulation memory (default 8 × 32 MiB budget = 256 MiB worst case).
    pub max_concurrent_simulations: usize,
    /// Serve the read-only `admin_peers` to [`Caller::loopback`] callers without the admin
    /// token (node config `rpc_peer_list`). Remote callers never see it. Off by default.
    pub peer_list: bool,
    /// Serve the operator chain-control methods ([`OPERATOR_METHODS`]) to
    /// [`Caller::loopback`] callers. The node sets it only on its operator listener
    /// (`rpc_operator_bind` with `rpc_operator_methods`); never on a proxied listener,
    /// never over MCP. Off by default.
    pub operator_methods: bool,
    /// Allow `bbc_simulatePlan` for non-loopback callers. Off by default: unsigned
    /// dry-runs skip signatures and must not be offered to untrusted remote clients
    /// unless the operator opts in (`rpc_simulate_plan_remote`).
    pub simulate_plan_remote: bool,
}

/// Operator chain-control methods (split recovery, docs/RUNBOOK-51.md).
pub const OPERATOR_METHODS: &[&str] = &["admin_invalidateBlock", "admin_reconsiderBlock"];

/// Default for [`ApiConfig::max_concurrent_simulations`].
pub const DEFAULT_MAX_CONCURRENT_SIMULATIONS: usize = 8;

impl Default for ApiConfig {
    fn default() -> Self {
        ApiConfig {
            allow_writes: false,
            max_concurrent_simulations: DEFAULT_MAX_CONCURRENT_SIMULATIONS,
            peer_list: false,
            operator_methods: false,
            simulate_plan_remote: false,
        }
    }
}

/// Non-blocking counting limiter: `try_acquire` either takes a slot or fails immediately.
#[derive(Debug)]
struct SlotLimiter {
    in_flight: AtomicUsize,
    max: usize,
}

struct Slot<'a>(&'a SlotLimiter);

impl SlotLimiter {
    fn try_acquire(&self) -> Option<Slot<'_>> {
        let mut cur = self.in_flight.load(Ordering::Acquire);
        loop {
            if cur >= self.max {
                return None;
            }
            match self.in_flight.compare_exchange_weak(
                cur,
                cur.saturating_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Slot(self)),
                Err(now) => cur = now,
            }
        }
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Who is calling (decided by the transport).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Caller {
    /// Admin methods allowed (loopback listener + loopback peer + valid token).
    pub admin: bool,
    /// Loopback listener and loopback peer (or a local transport such as MCP stdio).
    /// Mining methods (`bbc_getWork`, `bbc_submitWork`) require it: plain-HTTP work could
    /// be rewritten on the path (docs/MINING-RPC.md).
    pub loopback: bool,
    /// The request carried a forwarding header (`X-Forwarded-For`, …). Operator methods
    /// are refused when this is set, even with an admin token (the operator listener
    /// must not be proxied).
    pub forwarded: bool,
}

/// Methods only served to [`Caller::loopback`] callers.
pub const LOOPBACK_ONLY: &[&str] = &["bbc_getWork", "bbc_submitWork"];

/// The dispatcher.
#[derive(Clone)]
pub struct Api {
    backend: Arc<dyn StateBackend>,
    cfg: ApiConfig,
    network: Network,
    block_gas_limit: u64,
    sims: Arc<SlotLimiter>,
}

impl std::fmt::Debug for Api {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Api").field("cfg", &self.cfg).finish()
    }
}

fn to_json<T: Serialize>(v: &T) -> Result<Value, RpcError> {
    serde_json::to_value(v).map_err(|_| RpcError::new(errors::INTERNAL, "internal error"))
}

fn backend_err(e: BackendError) -> RpcError {
    match e {
        BackendError::NotFound => RpcError::new(errors::NOT_FOUND, "not found"),
        BackendError::Unavailable => RpcError::new(errors::UNAVAILABLE, "unavailable"),
        BackendError::Busy => RpcError::new(errors::BUSY, "busy"),
        BackendError::Refused(why) => RpcError {
            code: errors::OPERATOR_REFUSED,
            message: "refused",
            data: Some(json!({ "reason": why })),
        },
        BackendError::Rejected(r) => RpcError {
            code: errors::TX_REJECTED,
            message: "transaction rejected",
            data: serde_json::to_value(r).ok(),
        },
    }
}

/// Rate-limit cost of one call (review W3R3-b). Normally the method's weight; a
/// `bbc_estimateFee` that carries a `tx` runs the same dry run as `bbc_simulate`
/// (chain lock, up to `rpc_simulate_gas_cap`), so it is charged what `bbc_simulate` is.
pub fn call_cost(name: &str, params: &Value) -> Option<u32> {
    let m = crate::method(name)?;
    let has_tx = name == "bbc_estimateFee"
        && Params::parse(m, params)
            .ok()
            .is_some_and(|p| p.get("tx").is_some());
    if has_tx || name == "bbc_simulatePlan" {
        let sim = crate::method("bbc_simulate").map_or(m.cost, |s| s.cost);
        return Some(m.cost.max(sim));
    }
    Some(m.cost)
}

/// Resolved parameters of one call.
struct Params<'a> {
    method: &'static Method,
    values: Vec<Option<&'a Value>>,
}

impl<'a> Params<'a> {
    fn parse(method: &'static Method, params: &'a Value) -> Result<Self, RpcError> {
        let mut values: Vec<Option<&Value>> = vec![None; method.params.len()];
        match params {
            Value::Null => {}
            Value::Array(a) => {
                if a.len() > method.params.len() {
                    return Err(RpcError::new(errors::INVALID_PARAMS, "too many params"));
                }
                for (slot, v) in values.iter_mut().zip(a) {
                    *slot = (!v.is_null()).then_some(v);
                }
            }
            Value::Object(o) => {
                for (k, v) in o {
                    let i = method
                        .params
                        .iter()
                        .position(|p| p.name == k)
                        .ok_or(RpcError::new(errors::INVALID_PARAMS, "unknown param"))?;
                    if let Some(slot) = values.get_mut(i) {
                        *slot = (!v.is_null()).then_some(v);
                    }
                }
            }
            _ => {
                return Err(RpcError::new(
                    errors::INVALID_PARAMS,
                    "params must be an array or object",
                ));
            }
        }
        for (p, v) in method.params.iter().zip(&values) {
            if p.required && v.is_none() {
                return Err(RpcError::param(p.name, "required"));
            }
        }
        Ok(Params { method, values })
    }

    fn get(&self, name: &str) -> Option<(&'static Param, &'a Value)> {
        let i = self.method.params.iter().position(|p| p.name == name)?;
        let p = self.method.params.get(i)?;
        self.values.get(i).copied().flatten().map(|v| (p, v))
    }
}

fn parse_hex(name: &str, v: &Value, max_bytes: usize) -> Result<Vec<u8>, RpcError> {
    let s = v
        .as_str()
        .ok_or(RpcError::param(name, "expected a hex string"))?;
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.len() > max_bytes.saturating_mul(2) {
        return Err(RpcError::param(name, "too long"));
    }
    hex::decode(s).map_err(|_| RpcError::param(name, "invalid hex"))
}

fn parse_hash(name: &str, v: &Value) -> Result<Hash32, RpcError> {
    let b = parse_hex(name, v, 32)?;
    let a: [u8; 32] = b
        .try_into()
        .map_err(|_| RpcError::param(name, "expected 32 bytes"))?;
    Ok(Hash32(a))
}

fn parse_u64(name: &str, v: &Value) -> Result<u64, RpcError> {
    match v {
        Value::Number(n) => n
            .as_u64()
            .ok_or(RpcError::param(name, "expected a non-negative integer")),
        // Query strings arrive as text.
        Value::String(s)
            if s.len() <= 20 && !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) =>
        {
            s.parse()
                .map_err(|_| RpcError::param(name, "integer out of range"))
        }
        _ => Err(RpcError::param(name, "expected a non-negative integer")),
    }
}

impl Api {
    /// New dispatcher over `backend`.
    pub fn new(backend: Arc<dyn StateBackend>, cfg: ApiConfig) -> Self {
        let params = backend.params();
        Api {
            backend,
            cfg,
            network: params.network,
            block_gas_limit: params.block_gas_limit,
            sims: Arc::new(SlotLimiter {
                in_flight: AtomicUsize::new(0),
                max: cfg.max_concurrent_simulations,
            }),
        }
    }

    /// Take a simulation slot or fail with [`errors::BUSY`].
    fn sim_slot(&self) -> Result<Slot<'_>, RpcError> {
        self.sims.try_acquire().ok_or(RpcError::new(
            errors::BUSY,
            "simulation capacity reached; retry shortly",
        ))
    }

    /// Configuration.
    pub fn config(&self) -> ApiConfig {
        self.cfg
    }

    /// Backend (used by the SSE stream).
    pub fn backend(&self) -> &Arc<dyn StateBackend> {
        &self.backend
    }

    fn address(&self, name: &str, v: &Value) -> Result<Address, RpcError> {
        let s = v
            .as_str()
            .ok_or(RpcError::param(name, "expected an address string"))?;
        if s.len() > 128 {
            return Err(RpcError::param(name, "too long"));
        }
        Address::decode(s, self.network)
            .map_err(|_| RpcError::param(name, "invalid address for this network"))
    }

    fn tx(&self, p: &Params<'_>) -> Result<SignedTx, RpcError> {
        let (_, v) = p.get("tx").ok_or(RpcError::param("tx", "required"))?;
        let bytes = parse_hex("tx", v, MAX_TX_BYTES)?;
        SignedTx::decode_untrusted(&bytes)
            .map_err(|_| RpcError::param("tx", "not a canonical signed transaction"))
    }

    fn req_address(&self, p: &Params<'_>, name: &str) -> Result<Address, RpcError> {
        let (_, v) = p.get(name).ok_or(RpcError::param(name, "required"))?;
        self.address(name, v)
    }

    /// Validate `bbc_getLogs` params: bounded range, bounded page, cursor inside range.
    fn log_query(&self, p: &Params<'_>) -> Result<LogQuery, RpcError> {
        let (_, v) = p
            .get("from_height")
            .ok_or(RpcError::param("from_height", "required"))?;
        let from = parse_u64("from_height", v)?;
        let span = MAX_LOG_BLOCK_RANGE.saturating_sub(1);
        let to = match p.get("to_height") {
            Some((_, v)) => parse_u64("to_height", v)?,
            None => from.saturating_add(99),
        };
        if to < from {
            return Err(RpcError::param("to_height", "must be >= from_height"));
        }
        if to.saturating_sub(from) > span {
            return Err(RpcError::param("to_height", "range above 1000 blocks"));
        }
        let contract = match p.get("contract") {
            Some((_, v)) => Some(self.address("contract", v)?),
            None => None,
        };
        let topic = match p.get("topic") {
            Some((_, v)) => Some(parse_hash("topic", v)?),
            None => None,
        };
        let limit = match p.get("limit") {
            Some((_, v)) => parse_u64("limit", v)?,
            None => DEFAULT_LOGS_PER_PAGE as u64,
        };
        if !(1..=MAX_LOGS_PER_PAGE as u64).contains(&limit) {
            return Err(RpcError::param("limit", "must be 1..=256"));
        }
        let start = match p.get("cursor") {
            Some((_, v)) => {
                let s = v
                    .as_str()
                    .ok_or(RpcError::param("cursor", "expected a string"))?;
                let pos =
                    LogPos::parse_cursor(s).ok_or(RpcError::param("cursor", "invalid cursor"))?;
                if pos.height < from || pos.height > to {
                    return Err(RpcError::param("cursor", "outside the requested range"));
                }
                pos
            }
            None => LogPos {
                height: from,
                tx: 0,
                log: 0,
            },
        };
        Ok(LogQuery {
            from_height: from,
            to_height: to,
            contract,
            topic,
            limit: usize::try_from(limit).unwrap_or(DEFAULT_LOGS_PER_PAGE),
            start,
        })
    }

    /// Dispatch one call.
    pub fn call(&self, name: &str, params: &Value, caller: Caller) -> Result<Value, RpcError> {
        let m = method(name).ok_or(RpcError::new(errors::METHOD_NOT_FOUND, "method not found"))?;
        match m.kind {
            Kind::Admin
                if !caller.admin
                    && !(m.name == "admin_peers" && self.cfg.peer_list && caller.loopback)
                    && !(OPERATOR_METHODS.contains(&m.name)
                        && self.cfg.operator_methods
                        && caller.loopback
                        && !caller.forwarded) =>
            {
                // Indistinguishable from an unknown method to non-admin callers.
                return Err(RpcError::new(errors::METHOD_NOT_FOUND, "method not found"));
            }
            Kind::Write if !self.cfg.allow_writes => {
                return Err(RpcError::new(
                    errors::WRITES_DISABLED,
                    "write methods are disabled",
                ));
            }
            _ => {}
        }
        if OPERATOR_METHODS.contains(&m.name) && caller.forwarded {
            // Even an admin token on a proxied operator port is refused (RG-4).
            return Err(RpcError::new(errors::METHOD_NOT_FOUND, "method not found"));
        }
        if LOOPBACK_ONLY.contains(&m.name) && !caller.loopback {
            // Same answer as an unknown method: remote callers learn nothing.
            return Err(RpcError::new(errors::METHOD_NOT_FOUND, "method not found"));
        }
        if m.name == "bbc_simulatePlan" && !caller.loopback && !self.cfg.simulate_plan_remote {
            // Unsigned dry-runs skip signatures: hidden from remote callers unless
            // the operator opted in. Same answer as an unknown method.
            return Err(RpcError::new(errors::METHOD_NOT_FOUND, "method not found"));
        }
        let p = Params::parse(m, params)?;
        let b = &self.backend;
        match m.name {
            "bbc_chainInfo" => to_json(&b.chain_info()),
            "bbc_getBlock" => {
                let (_, v) = p
                    .get("id_or_height")
                    .ok_or(RpcError::param("id_or_height", "required"))?;
                let r = match v {
                    Value::Number(_) => BlockRef::Height(parse_u64("id_or_height", v)?),
                    Value::String(s) if s.len() == 64 || s.len() == 66 => {
                        BlockRef::Id(parse_hash("id_or_height", v)?)
                    }
                    Value::String(_) => BlockRef::Height(parse_u64("id_or_height", v)?),
                    _ => {
                        return Err(RpcError::param(
                            "id_or_height",
                            "expected a block id or height",
                        ));
                    }
                };
                to_json(&b.block(r).map_err(backend_err)?)
            }
            "bbc_getTransaction" | "bbc_getReceipt" => {
                let (_, v) = p.get("txid").ok_or(RpcError::param("txid", "required"))?;
                let id = parse_hash("txid", v)?;
                if m.name == "bbc_getTransaction" {
                    to_json(&b.transaction(&id).map_err(backend_err)?)
                } else {
                    to_json(&b.receipt(&id).map_err(backend_err)?)
                }
            }
            "bbc_getLogs" => to_json(&b.logs(&self.log_query(&p)?).map_err(backend_err)?),
            "bbc_getAccount" => to_json(&b.account(&self.req_address(&p, "address")?)),
            "bbc_getBalance" => {
                let a = b.account(&self.req_address(&p, "address")?);
                let units: u128 = a.balance.parse().unwrap_or(0);
                let spendable: u128 = a.spendable.parse().unwrap_or(0);
                Ok(json!({
                    "address": a.address,
                    "base_units": a.balance,
                    "bbc": format_bbc(units),
                    "locked_base_units": a.locked,
                    "spendable_base_units": a.spendable,
                    "spendable_bbc": format_bbc(spendable),
                    "ticker": bbc_types::TICKER,
                }))
            }
            "bbc_getTokenBalances" => {
                let addr = self.req_address(&p, "address")?;
                let cursor = match p.get("cursor") {
                    Some((_, v)) => {
                        let s = v
                            .as_str()
                            .ok_or(RpcError::param("cursor", "expected a string"))?;
                        // Node cursors are `<module>-<key suffix hex>` (≤ 82 chars).
                        if s.len() > 96 {
                            return Err(RpcError::param("cursor", "too long"));
                        }
                        Some(s)
                    }
                    None => None,
                };
                let limit = match p.get("limit") {
                    Some((_, v)) => parse_u64("limit", v)?,
                    None => 50,
                };
                if !(1..=100).contains(&limit) {
                    return Err(RpcError::param("limit", "must be 1..=100"));
                }
                let limit = usize::try_from(limit).unwrap_or(100);
                to_json(&b.holdings(&addr, cursor, limit).map_err(backend_err)?)
            }
            "bbc_estimateFee" => {
                let gas = match p.get("gas_limit") {
                    Some((_, v)) => Some(parse_u64("gas_limit", v)?),
                    None => None,
                };
                let tx = match p.get("tx") {
                    Some(_) => Some(self.tx(&p)?),
                    None => None,
                };
                let gas = gas.or(tx.as_ref().map(|t| t.body.gas_limit));
                let mut est = fees::estimate(&b.params(), &b.head(), gas);
                if let Some(tx) = tx {
                    let _slot = self.sim_slot()?;
                    let sim = b.simulate(&tx);
                    // Review W3R3-c / W3R4-b: a refused/invalid dry run carries
                    // `storage_deposit_error` and no figure. A successful run
                    // reports `storage_deposit_needed` (including `"0"` when
                    // nothing is locked). A run that starts and then fails
                    // copies `status`; the figure is reported only when it is
                    // non-zero (e.g. `storage_deposit_limit` still tells the
                    // wallet what to sign). A `"0"` on a failed run is
                    // runtime's `unwrap_or(0)` and must not be trusted.
                    est.status = sim.status.clone();
                    match sim.error {
                        Some(e) => est.storage_deposit_error = Some(e),
                        None if sim.ok && sim.status.as_deref() == Some("success") => {
                            est.storage_deposit_needed = Some(sim.storage_deposit_needed);
                        }
                        None if sim.storage_deposit_needed != "0" => {
                            est.storage_deposit_needed = Some(sim.storage_deposit_needed);
                        }
                        None => {}
                    }
                }
                to_json(&est)
            }
            "bbc_simulate" => {
                let tx = self.tx(&p)?;
                let _slot = self.sim_slot()?;
                to_json(&b.simulate(&tx))
            }
            "bbc_simulatePlan" => {
                let (_, v) = p.get("body").ok_or(RpcError::param("body", "required"))?;
                let bytes = parse_hex("body", v, MAX_TX_BYTES)?;
                let body = bbc_types::TxBody::from_canonical_bytes(&bytes).map_err(|_| {
                    RpcError::param("body", "not a canonical unsigned transaction body")
                })?;
                let _slot = self.sim_slot()?;
                to_json(&b.simulate_unsigned(&body))
            }
            "bbc_getContractMetadata" => {
                let addr = self.req_address(&p, "address")?;
                to_json(&b.contract_metadata(&addr).map_err(backend_err)?)
            }
            "bbc_call" => {
                let addr = self.req_address(&p, "address")?;
                let (_, e) = p.get("entry").ok_or(RpcError::param("entry", "required"))?;
                let entry = e
                    .as_str()
                    .ok_or(RpcError::param("entry", "expected a string"))?;
                if entry.is_empty()
                    || entry.len() > MAX_ENTRY_BYTES
                    || !entry
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'_')
                {
                    return Err(RpcError::param(
                        "entry",
                        "must be 1-64 chars of [A-Za-z0-9_]",
                    ));
                }
                let args = match p.get("args") {
                    Some((_, v)) => parse_hex("args", v, MAX_ARGS_BYTES)?,
                    None => Vec::new(),
                };
                let gas = match p.get("gas_limit") {
                    Some((_, v)) => parse_u64("gas_limit", v)?.min(self.block_gas_limit),
                    None => self.block_gas_limit,
                };
                let _slot = self.sim_slot()?;
                to_json(&b.call(&addr, entry, &args, gas).map_err(backend_err)?)
            }
            "bbc_sendRawTransaction" => {
                let tx = self.tx(&p)?;
                let id = b.submit(&tx).map_err(backend_err)?;
                Ok(json!({ "txid": id.to_hex() }))
            }
            "bbc_getWork" => {
                let info = b.chain_info();
                if let Some((_, v)) = p.get("network")
                    && v.as_str() != Some(info.network.as_str())
                {
                    return Err(RpcError::param(
                        "network",
                        "differs from the node's network",
                    ));
                }
                if let Some((_, v)) = p.get("chain_id")
                    && parse_u64("chain_id", v)? != u64::from(info.chain_id)
                {
                    return Err(RpcError::param(
                        "chain_id",
                        "differs from the node's chain id",
                    ));
                }
                if let Some((_, v)) = p.get("genesis_hash")
                    && parse_hash("genesis_hash", v)?.to_hex() != info.genesis_id
                {
                    return Err(RpcError::param(
                        "genesis_hash",
                        "differs from the node's genesis",
                    ));
                }
                to_json(
                    &b.work(&self.req_address(&p, "address")?)
                        .map_err(backend_err)?,
                )
            }
            "bbc_submitWork" => {
                let (_, t) = p
                    .get("template")
                    .ok_or(RpcError::param("template", "required"))?;
                let (_, n) = p.get("nonce").ok_or(RpcError::param("nonce", "required"))?;
                let (_, mx) = p.get("mix").ok_or(RpcError::param("mix", "required"))?;
                let r = b
                    .submit_work(
                        &parse_hash("template", t)?,
                        parse_u64("nonce", n)?,
                        &parse_hash("mix", mx)?,
                    )
                    .map_err(backend_err)?;
                to_json(&r)
            }
            "bbc_subscribe" => Err(RpcError {
                code: errors::INVALID_REQUEST,
                message: "use the SSE endpoint",
                data: Some(json!({ "sse": "/v1/events" })),
            }),
            "admin_peers" => Ok(json!({ "peers": b.peers() })),
            "bbc_getReorgAlerts" => match b.reorg_status() {
                Some(st) => to_json(&st),
                None => Err(RpcError::new(errors::UNAVAILABLE, "unavailable")),
            },
            "bbc_getEconomicsMonitor" => {
                let window = match p.get("window") {
                    Some((_, v)) => parse_u64("window", v)?,
                    None => ECONOMICS_DEFAULT_WINDOW,
                };
                if window == 0 || window > ECONOMICS_MAX_WINDOW {
                    return Err(RpcError::param("window", "must be 1..=1000"));
                }
                match b.economics_monitor(window) {
                    Some(m) => to_json(&m),
                    None => Err(RpcError::new(errors::UNAVAILABLE, "unavailable")),
                }
            }
            "bbc_getStakePositions" => {
                let cursor = match p.get("cursor") {
                    Some((_, v)) => Some(Address(parse_hash("cursor", v)?.0)),
                    None => None,
                };
                let limit = match p.get("limit") {
                    Some((_, v)) => parse_u64("limit", v)?,
                    None => 50,
                };
                if !(1..=100).contains(&limit) {
                    return Err(RpcError::param("limit", "must be 1..=100"));
                }
                let limit = usize::try_from(limit).unwrap_or(100);
                match b.stake_positions(cursor.as_ref(), limit) {
                    Some(page) => to_json(&page),
                    None => Err(RpcError::new(errors::UNAVAILABLE, "unavailable")),
                }
            }
            "admin_invalidateBlock" | "admin_reconsiderBlock" => {
                // Operator methods need the explicit opt-in even with an admin token.
                if !self.cfg.operator_methods {
                    return Err(RpcError::new(errors::METHOD_NOT_FOUND, "method not found"));
                }
                let (_, v) = p.get("id").ok_or(RpcError::param("id", "required"))?;
                let id = parse_hash("id", v)?;
                let r = if m.name == "admin_invalidateBlock" {
                    b.invalidate_block(&id)
                } else {
                    b.reconsider_block(&id)
                };
                to_json(&r.map_err(backend_err)?)
            }
            _ => Err(RpcError::new(errors::METHOD_NOT_FOUND, "method not found")),
        }
    }
}

/// `bbc_getEconomicsMonitor` default window (144 blocks: 72 minutes at the 30-second
/// target spacing).
pub const ECONOMICS_DEFAULT_WINDOW: u64 = 144;
/// `bbc_getEconomicsMonitor` maximum window (bounds the per-call block reads).
pub const ECONOMICS_MAX_WINDOW: u64 = 1000;

/// Base units as a decimal BBC string (exact, no floats): `1500000000000000000` -> `1.5`.
pub fn format_bbc(units: u128) -> String {
    let one = bbc_types::BASE_UNITS_PER_BBC;
    let whole = units.checked_div(one).unwrap_or(0);
    let frac = units.checked_rem(one).unwrap_or(0);
    if frac == 0 {
        return whole.to_string();
    }
    let s = format!("{frac:018}");
    format!("{whole}.{}", s.trim_end_matches('0'))
}

/// JSON Schema for a parameter type (shared by OpenAPI, OpenRPC and MCP).
pub fn schema(t: ParamType) -> Value {
    match t {
        ParamType::Address => {
            json!({ "type": "string", "maxLength": 128, "description": "bech32m address" })
        }
        ParamType::Hash => json!({ "type": "string", "pattern": "^(0x)?[0-9a-fA-F]{64}$" }),
        ParamType::Hex => json!({ "type": "string", "pattern": "^(0x)?([0-9a-fA-F]{2})*$" }),
        ParamType::BlockRef => json!({ "oneOf": [
            { "type": "integer", "minimum": 0 },
            { "type": "string", "pattern": "^(0x)?[0-9a-fA-F]{64}$" }
        ] }),
        ParamType::U64 => json!({ "type": "integer", "minimum": 0 }),
        ParamType::Str => json!({ "type": "string", "maxLength": 64 }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bbc_formatting_is_exact() {
        assert_eq!(format_bbc(0), "0");
        assert_eq!(format_bbc(1_500_000_000_000_000_000), "1.5");
        assert_eq!(format_bbc(1), "0.000000000000000001");
        assert_eq!(
            format_bbc(u128::MAX),
            "340282366920938463463.374607431768211455"
        );
    }

    #[test]
    fn stake_positions_rpc_paging_and_validation() {
        let mock = std::sync::Arc::new(
            crate::mock::MockBackend::new(bbc_types::ChainParams::regtest()).unwrap(),
        );
        let api = Api::new(mock, ApiConfig::default());
        let caller = Caller {
            loopback: true,
            admin: false,
            forwarded: false,
        };

        // Empty vault returns empty items and null next_cursor.
        let r = api
            .call("bbc_getStakePositions", &json!({}), caller)
            .unwrap();
        assert_eq!(r["items"].as_array().unwrap().len(), 0);
        assert!(r["next_cursor"].is_null());
        assert_eq!(r["total_effective"], "0");

        // Limit bounds rejected.
        assert!(
            api.call("bbc_getStakePositions", &json!({"limit": 0}), caller)
                .is_err()
        );
        assert!(
            api.call("bbc_getStakePositions", &json!({"limit": 101}), caller)
                .is_err()
        );

        // Malformed cursor rejected.
        assert!(
            api.call(
                "bbc_getStakePositions",
                &json!({"cursor": "not-hex"}),
                caller
            )
            .is_err()
        );
        assert!(
            api.call("bbc_getStakePositions", &json!({"cursor": "abcd"}), caller)
                .is_err()
        );
    }
}
