//! Test support: a JSON Schema subset validator for the telemetry schema, and a mock node
//! (the real `bbc-rpc` HTTP server over a backend whose getwork/submitwork verify PoW with
//! `bbc-pow`). T3/T8 do not exist yet, so this stands in for the node side.
#![allow(
    clippy::panic,
    dead_code,
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use bbc_crypto::{Address, Hash32, tagged_hash};
use bbc_rpc::backend::*;
use bbc_rpc::mock::MockBackend;
use bbc_rpc::server::{ServerConfig, router};
use bbc_types::params::ChainParams;
use bbc_types::{BlockHeader, SignedTx, U256};
use serde_json::Value;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------- schema validator

fn type_ok(t: &str, v: &Value) -> bool {
    match t {
        "object" => v.is_object(),
        "string" => v.is_string(),
        "integer" => v.is_i64() || v.is_u64(),
        "number" => v.is_number(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        "array" => v.is_array(),
        _ => false,
    }
}

/// Validate `v` against the subset of JSON Schema the telemetry schema uses:
/// oneOf, type (string or list), const, enum, required, properties,
/// additionalProperties: false, minimum, minLength, maxLength.
pub fn validate(schema: &Value, v: &Value) -> Result<(), String> {
    if let Some(alts) = schema.get("oneOf").and_then(Value::as_array) {
        let n = alts.iter().filter(|s| validate(s, v).is_ok()).count();
        return if n == 1 {
            Ok(())
        } else {
            Err(format!("{n} oneOf branches match {v}"))
        };
    }
    if let Some(t) = schema.get("type") {
        let ok = match t {
            Value::String(s) => type_ok(s, v),
            Value::Array(a) => a.iter().any(|s| type_ok(s.as_str().unwrap(), v)),
            _ => false,
        };
        if !ok {
            return Err(format!("type {t} != {v}"));
        }
    }
    if let Some(c) = schema.get("const")
        && c != v
    {
        return Err(format!("const {c} != {v}"));
    }
    if let Some(e) = schema.get("enum").and_then(Value::as_array)
        && !e.contains(v)
    {
        return Err(format!("{v} not in enum"));
    }
    if let (Some(m), Some(x)) = (schema.get("minimum").and_then(Value::as_f64), v.as_f64())
        && x < m
    {
        return Err(format!("{x} < {m}"));
    }
    if let Some(s) = v.as_str() {
        let n = s.chars().count() as u64;
        if let Some(m) = schema.get("minLength").and_then(Value::as_u64)
            && n < m
        {
            return Err(format!("{s:?} too short"));
        }
        if let Some(m) = schema.get("maxLength").and_then(Value::as_u64)
            && n > m
        {
            return Err(format!("{s:?} too long"));
        }
    }
    if let Some(o) = v.as_object() {
        if let Some(req) = schema.get("required").and_then(Value::as_array) {
            for r in req {
                if !o.contains_key(r.as_str().unwrap()) {
                    return Err(format!("missing {r}"));
                }
            }
        }
        let props = schema.get("properties").and_then(Value::as_object);
        for (k, val) in o {
            match props.and_then(|p| p.get(k)) {
                Some(ps) => validate(ps, val).map_err(|e| format!("{k}: {e}"))?,
                None if schema.get("additionalProperties") == Some(&Value::Bool(false)) => {
                    return Err(format!("unexpected property {k}"));
                }
                None => {}
            }
        }
    }
    Ok(())
}

pub fn schema() -> Value {
    serde_json::from_str(bbc_miner::telemetry::SCHEMA).unwrap()
}

// ---------------------------------------------------------------- mock node

/// Chain state of the mock node: head and the templates it handed out.
pub struct PowNodeState {
    pub height: u64,
    pub head: Hash32,
    pub templates: HashMap<Hash32, BlockHeader>,
    /// Accepted headers, each verified with bbc-pow.
    pub blocks: Vec<BlockHeader>,
    pub submissions: u64,
}

/// Backend that delegates everything to `MockBackend` except mining.
pub struct PowNode {
    pub inner: MockBackend,
    pub params: ChainParams,
    pub target: U256,
    pub state: Mutex<PowNodeState>,
    /// Hostile-node knobs for tests.
    pub evil: Mutex<Evil>,
}

/// Ways a test node misbehaves.
#[derive(Default)]
pub struct Evil {
    /// Pay the coinbase to this address instead of the miner's.
    pub thief: Option<Address>,
    /// Report this genesis id instead of the real one.
    pub genesis: Option<Hash32>,
    /// Answer this many `bbc_submitWork` calls with "unavailable" first.
    pub failing_submits: u32,
}

pub const TEST_GENESIS: &str = "BBC/v1/test-genesis";

impl PowNode {
    pub fn new(params: ChainParams, target: U256) -> Arc<Self> {
        Arc::new(PowNode {
            inner: MockBackend::new(params.clone()).unwrap(),
            params,
            target,
            state: Mutex::new(PowNodeState {
                height: 0,
                head: tagged_hash(TEST_GENESIS, &[]),
                templates: HashMap::new(),
                blocks: Vec::new(),
                submissions: 0,
            }),
            evil: Mutex::new(Evil::default()),
        })
    }
}

impl StateBackend for PowNode {
    fn params(&self) -> ChainParams {
        self.params.clone()
    }
    fn chain_info(&self) -> ChainInfo {
        self.inner.chain_info()
    }
    fn head(&self) -> Head {
        let s = self.state.lock().unwrap();
        let mut h = self.inner.head();
        h.height = s.height;
        h.id = s.head;
        h
    }
    fn block(&self, r: BlockRef) -> Result<BlockInfo, BackendError> {
        self.inner.block(r)
    }
    fn transaction(&self, t: &Hash32) -> Result<TxInfo, BackendError> {
        self.inner.transaction(t)
    }
    fn receipt(&self, t: &Hash32) -> Result<ReceiptInfo, BackendError> {
        self.inner.receipt(t)
    }
    fn account(&self, a: &Address) -> AccountInfo {
        self.inner.account(a)
    }
    fn holdings(
        &self,
        a: &Address,
        c: Option<&str>,
        l: usize,
    ) -> Result<HoldingsPage, BackendError> {
        self.inner.holdings(a, c, l)
    }
    fn simulate(&self, tx: &SignedTx) -> Simulation {
        self.inner.simulate(tx)
    }
    fn call(&self, c: &Address, e: &str, a: &[u8], g: u64) -> Result<CallResult, BackendError> {
        self.inner.call(c, e, a, g)
    }
    fn submit(&self, tx: &SignedTx) -> Result<Hash32, BackendError> {
        self.inner.submit(tx)
    }
    fn work(&self, payout: &Address) -> Result<Work, BackendError> {
        let mut s = self.state.lock().unwrap();
        let evil = self.evil.lock().unwrap();
        let mut h = BlockHeader {
            version: bbc_types::header::HEADER_VERSION,
            chain_id: self.params.chain_id,
            height: s.height + 1,
            prev_id: s.head,
            timestamp: 1_800_000_000 + s.height * 30,
            tx_root: Hash32::ZERO,
            state_root: Hash32::ZERO,
            receipts_root: Hash32::ZERO,
            target: self.target,
            base_fee: self.params.min_base_fee,
            gas_used: 0,
            gas_limit: self.params.block_gas_limit,
            nonce: 0,
            mix_hash: Hash32::ZERO,
        };
        let to = evil.thief.unwrap_or(*payout);
        let outputs = [(to, 50 * bbc_types::BASE_UNITS_PER_BBC)];
        // Two unrelated "transactions" so the coinbase branch is non-trivial.
        let txs = [Hash32([0xa1; 32]), Hash32([0xa2; 32])];
        let mut leaves = vec![bbc_types::coinbase_id(h.chain_id, h.height, &outputs)];
        leaves.extend_from_slice(&txs);
        h.tx_root = bbc_crypto::hash::merkle_root(&leaves);
        let template = tagged_hash("BBC/v1/test-template", &[h.pow_preimage_hash().as_bytes()]);
        s.templates.insert(template, h.clone());
        let genesis = evil
            .genesis
            .unwrap_or_else(|| tagged_hash(TEST_GENESIS, &[]));
        let w = Work::build(&self.params, &genesis, &template, h.clone(), &outputs, &txs);
        assert_eq!(w.header.tx_root, h.tx_root.to_hex());
        Ok(w)
    }
    fn submit_work(
        &self,
        t: &Hash32,
        nonce: u64,
        mix: &Hash32,
    ) -> Result<WorkResult, BackendError> {
        {
            let mut e = self.evil.lock().unwrap();
            if e.failing_submits > 0 {
                e.failing_submits -= 1;
                return Err(BackendError::Unavailable);
            }
        }
        let mut s = self.state.lock().unwrap();
        s.submissions += 1;
        let status = match s.templates.get(t).cloned() {
            None => "stale",
            Some(mut h) => {
                h.nonce = nonce;
                h.mix_hash = *mix;
                let verifier = bbc_pow::verifier_for(&self.params).unwrap();
                if verifier.verify(&h).is_err() {
                    "invalid"
                } else if h.prev_id != s.head {
                    "stale"
                } else {
                    s.height = h.height;
                    s.head = h.id();
                    s.blocks.push(h);
                    "accepted"
                }
            }
        };
        Ok(WorkResult {
            status: status.to_string(),
        })
    }
    fn peers(&self) -> Vec<String> {
        Vec::new()
    }
}

pub fn hex_be(v: &U256) -> String {
    v.to_be_bytes::<32>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Serve `backend` on an ephemeral loopback port; returns the URL.
pub fn serve(backend: Arc<dyn StateBackend>, allow_writes: bool) -> String {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let local = listener.local_addr().unwrap();
            let mut cfg = ServerConfig {
                bind: local,
                ..Default::default()
            };
            cfg.api.allow_writes = allow_writes;
            let app = router(backend, &cfg, local);
            tx.send(local).unwrap();
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
    });
    let addr = rx.recv().unwrap();
    format!("http://{addr}/rpc")
}

/// Run the miner binary; returns (exit code, stdout JSON lines, stderr).
pub fn run_miner(args: &[&str]) -> (i32, Vec<Value>, String) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_bbc-miner"))
        .args(args)
        .output()
        .unwrap();
    let lines = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("non-JSON line {l:?}: {e}")))
        .collect();
    (
        out.status.code().unwrap_or(-1),
        lines,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}
