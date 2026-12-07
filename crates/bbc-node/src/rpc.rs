//! `StateBackend` over a live [`Node`].

use crate::node::{Node, lock};
use bbc_rpc::backend::*;
use bbc_rpc::fees::TxFees;
use bbc_rpc::mock::rejection;
use bbc_state::StateView;
use bbc_types::encode::Canonical;
use bbc_types::params::ChainParams;
use bbc_types::{Address, Hash32, SignedTx};
use std::sync::Arc;

/// RPC server settings from the node config: bind, writes, the peer-list flag, the
/// general rate limit, and (only with writes on, i.e. mining enabled) the separate
/// loopback mining budget.
pub fn server_config(cfg: &crate::NodeConfig) -> bbc_rpc::server::ServerConfig {
    let mut sc = bbc_rpc::server::ServerConfig {
        bind: cfg.rpc_bind,
        rate: cfg.rpc_limits.general(),
        mining_rate: cfg.rpc_allow_writes.then(|| cfg.rpc_limits.mining()),
        max_concurrency: cfg.rpc_limits.max_concurrency,
        ..bbc_rpc::server::ServerConfig::default()
    };
    sc.api.allow_writes = cfg.rpc_allow_writes;
    sc.api.peer_list = cfg.rpc_peer_list;
    sc.trust_loopback = cfg.rpc_trust_loopback;
    sc.proxy_client_header =
        bbc_rpc::server::parse_proxy_client_header(&cfg.rpc_proxy_client_header)
            .unwrap_or(bbc_rpc::server::DEFAULT_PROXY_CLIENT_HEADER)
            .to_string();
    sc
}

/// Operator listener (`rpc_operator_bind`, HoS E2R-a): the same API with loopback
/// privileges, on its own address, rate limiter and mining budget. `None` when off.
pub fn operator_server_config(cfg: &crate::NodeConfig) -> Option<bbc_rpc::server::ServerConfig> {
    let bind = cfg.rpc_operator_bind?;
    let mut sc = server_config(cfg);
    sc.bind = bind;
    sc.trust_loopback = true;
    Some(sc)
}

/// Max bytes of events files one `bbc_getLogs` call reads (review W3-A).
pub const LOGS_EVENT_BYTES_BUDGET: usize = 64 << 20;
/// Max wall time one `bbc_getLogs` call spends scanning (review W3-A).
pub const LOGS_TIME_BUDGET: std::time::Duration = std::time::Duration::from_millis(100);

/// Backend wrapping a node.
pub struct NodeBackend {
    node: Arc<Node>,
    logs_bytes: usize,
    logs_time: std::time::Duration,
}

impl NodeBackend {
    /// Wrap.
    pub fn new(node: Arc<Node>) -> Self {
        NodeBackend {
            node,
            logs_bytes: LOGS_EVENT_BYTES_BUDGET,
            logs_time: LOGS_TIME_BUDGET,
        }
    }
    /// Override the per-call `bbc_getLogs` budgets (tests, tuning).
    pub fn with_logs_budget(mut self, bytes: usize, time: std::time::Duration) -> Self {
        self.logs_bytes = bytes;
        self.logs_time = time;
        self
    }
}

impl StateBackend for NodeBackend {
    fn params(&self) -> ChainParams {
        lock(&self.node.chain).params().clone()
    }

    fn chain_info(&self) -> ChainInfo {
        let c = lock(&self.node.chain);
        ChainInfo {
            chain_id: c.params().chain_id,
            network: network_name(c.params().network).to_string(),
            genesis_id: c.genesis_id().to_hex(),
            best_height: c.tip_height(),
            best_id: c.tip_id().to_hex(),
            ticker: bbc_types::TICKER.to_string(),
            decimals: bbc_types::DECIMALS,
            block_gas_limit: c.params().block_gas_limit,
            target_block_time_secs: c.params().target_block_time_secs,
        }
    }

    fn head(&self) -> Head {
        let c = lock(&self.node.chain);
        let h = c.tip_header();
        Head {
            height: h.height,
            id: h.id(),
            base_fee: h.base_fee,
            gas_used: h.gas_used,
            timestamp: h.timestamp,
        }
    }

    fn block(&self, r: BlockRef) -> Result<BlockInfo, BackendError> {
        let c = lock(&self.node.chain);
        let id = match r {
            BlockRef::Id(id) => id,
            BlockRef::Height(h) => c.active_at(h).ok_or(BackendError::NotFound)?,
        };
        // Genesis has no stored block body (no transactions); serve it from its header so
        // height 0 / the genesis id resolve like any other block (e2e BUG-4).
        if id == c.genesis_id() {
            let g = c.genesis();
            return Ok(BlockInfo {
                id: id.to_hex(),
                height: g.height,
                prev_id: g.prev_id.to_hex(),
                timestamp: g.timestamp,
                base_fee: g.base_fee.to_string(),
                gas_used: g.gas_used,
                tx_ids: Vec::new(),
            });
        }
        let b = c.store().get_block(&id).ok_or(BackendError::NotFound)?;
        Ok(BlockInfo {
            id: id.to_hex(),
            height: b.header.height,
            prev_id: b.header.prev_id.to_hex(),
            timestamp: b.header.timestamp,
            base_fee: b.header.base_fee.to_string(),
            gas_used: b.header.gas_used,
            tx_ids: b.txs.iter().map(|t| t.body.txid().to_hex()).collect(),
        })
    }

    fn transaction(&self, txid: &Hash32) -> Result<TxInfo, BackendError> {
        let c = lock(&self.node.chain);
        if let Some(loc) = c.tx(txid) {
            // Raw bytes come from the stored block (the index keeps only the location).
            let raw = c
                .store()
                .get_block(&loc.block)
                .and_then(|b| {
                    b.txs
                        .get(usize::try_from(loc.index).ok()?)
                        .filter(|t| t.body.txid() == *txid)
                        .map(|t| t.to_canonical_bytes())
                })
                .ok_or(BackendError::NotFound)?;
            return Ok(TxInfo {
                txid: txid.to_hex(),
                height: Some(loc.height),
                confirmations: c.tip_height().saturating_sub(loc.height).saturating_add(1),
                raw: hex::encode(raw),
            });
        }
        if let Some(t) = c.mempool.get_by_txid(txid) {
            return Ok(TxInfo {
                txid: txid.to_hex(),
                height: None,
                confirmations: 0,
                raw: hex::encode(t.to_canonical_bytes()),
            });
        }
        Err(BackendError::NotFound)
    }

    fn receipt(&self, txid: &Hash32) -> Result<ReceiptInfo, BackendError> {
        let c = lock(&self.node.chain);
        let loc = c.tx(txid).ok_or(BackendError::NotFound)?;
        let network = c.params().network;
        // Events come from the block's events file, authenticated against the header's
        // receipts root (`ChainManager::block_events`); the txid must sit at the indexed
        // position of that block (HoS N6).
        let events = c.block_events(&loc.block).and_then(|per_tx| {
            let i = usize::try_from(loc.index).ok()?;
            let b = c.store().get_block(&loc.block)?;
            (b.txs.get(i)?.body.txid() == *txid).then(|| per_tx.into_iter().nth(i))?
        });
        Ok(ReceiptInfo {
            txid: txid.to_hex(),
            status: loc.receipt.status.as_str().to_string(),
            gas_used: loc.receipt.gas_used,
            fees: TxFees::from_receipt(&loc.receipt.to_receipt(*txid), network),
            events_available: events.is_some(),
            events: events
                .unwrap_or_default()
                .iter()
                .enumerate()
                .map(|(i, e)| EventInfo::from_event(i, e, network))
                .collect(),
        })
    }

    /// `bbc_getLogs` (review W3-A): the chain lock is held only to snapshot the active
    /// block ids and, per block, to copy its receipts (in-memory). Block and events reads,
    /// decoding and receipts-root authentication run without the lock. Each call stops
    /// after [`LOGS_EVENT_BYTES_BUDGET`] bytes of events files or [`LOGS_TIME_BUDGET`]
    /// (whichever first, at least one block) and returns a cursor at the next block.
    fn logs(&self, q: &LogQuery) -> Result<LogsPage, BackendError> {
        let (best, network, store, ids) = {
            let c = lock(&self.node.chain);
            let best = c.tip_height();
            let first = q.start.height.max(1);
            let last = q.to_height.min(best);
            let ids: Vec<(u64, Hash32)> = (first..=last)
                .map(|h| c.active_at(h).map(|id| (h, id)))
                .collect::<Option<_>>()
                .ok_or(BackendError::Unavailable)?;
            (best, c.params().network, c.store().clone(), ids)
        };
        let mut col = LogCollector::new(q.clone(), network);
        let mut scanned = q.from_height.min(best);
        let started = std::time::Instant::now();
        let mut bytes: usize = 0;
        for (i, (h, id)) in ids.iter().enumerate() {
            if i > 0 && (bytes >= self.logs_bytes || started.elapsed() >= self.logs_time) {
                col.resume_at(*h);
                break;
            }
            let b = store.get_block(id).ok_or(BackendError::Unavailable)?;
            let txids: Vec<Hash32> = b.txs.iter().map(|t| t.body.txid()).collect();
            // Re-checks that the block is still active (a reorg mid-scan fails the call).
            let receipts = lock(&self.node.chain)
                .block_receipts(id, *h, &txids)
                .ok_or(BackendError::Unavailable)?;
            let raw = store.get_events(id);
            bytes = bytes.saturating_add(raw.as_ref().map_or(0, Vec::len));
            // Never serve unauthenticated or partial logs: a block whose events cannot
            // be verified fails the whole call.
            let per_tx = crate::chain::verify_block_events(&b, receipts, raw.as_deref())
                .ok_or(BackendError::Unavailable)?;
            let view: Vec<(Hash32, &[bbc_runtime::Event])> = txids
                .iter()
                .zip(&per_tx)
                .map(|(t, e)| (*t, e.as_slice()))
                .collect();
            scanned = *h;
            if !col.push_block(*h, id, &view) {
                break;
            }
        }
        Ok(col.finish(scanned))
    }

    fn account(&self, addr: &Address) -> AccountInfo {
        let c = lock(&self.node.chain);
        let a = c.state().account(addr);
        let locked =
            bbc_runtime::maturity::locked_at(c.state(), addr, c.tip_height().saturating_add(1))
                .min(a.balance.0);
        AccountInfo {
            address: addr.encode(c.params().network),
            balance: a.balance.0.to_string(),
            nonce: a.nonce,
            next_nonce: a
                .nonce
                .saturating_add(u64::try_from(c.mempool.sender_len(addr)).unwrap_or(u64::MAX)),
            key_scheme: a.auth_key.as_ref().map(|(s, _)| *s),
            storage_deposit: a.storage_deposit.0.to_string(),
            locked: locked.to_string(),
            spendable: a.balance.0.saturating_sub(locked).to_string(),
        }
    }

    fn holdings(
        &self,
        addr: &Address,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<HoldingsPage, BackendError> {
        use bbc_runtime::native::holdings as h;
        let after = match cursor {
            None => None,
            Some(c) => Some(h::parse_cursor(addr, c).ok_or(BackendError::NotFound)?),
        };
        let c = lock(&self.node.chain);
        let (items, next) = h::holdings(c.state(), addr, after.as_ref(), limit)
            .map_err(|_| BackendError::Unavailable)?;
        Ok(HoldingsPage {
            items: items
                .into_iter()
                .map(|x| Holding {
                    module: x.module,
                    asset: x.asset,
                    amount: x.amount.to_string(),
                    symbol: x.symbol,
                })
                .collect(),
            next_cursor: next.as_ref().map(h::encode_cursor),
        })
    }

    fn simulate(&self, tx: &SignedTx) -> Simulation {
        let mut c = lock(&self.node.chain);
        let (env, r, needed) = c.simulate(tx);
        let txid = tx.body.txid().to_hex();
        match r {
            Ok(rc) => Simulation {
                ok: true,
                txid,
                gas_used: rc.gas_used,
                fees: TxFees::from_receipt(&rc, c.params().network),
                height: env.height,
                storage_deposit_needed: needed.to_string(),
                error: None,
                status: Some(bbc_rpc::mock::receipt_status(&rc.status).to_string()),
                revert_data: bbc_rpc::mock::revert_data_hex(&rc.status),
                state_diff: Vec::new(),
            },
            Err(e) => Simulation {
                ok: false,
                txid,
                gas_used: 0,
                fees: TxFees::zero(c.params().network),
                height: env.height,
                storage_deposit_needed: "0".to_string(),
                error: Some(rejection(&e)),
                status: None,
                revert_data: None,
                state_diff: Vec::new(),
            },
        }
    }

    fn call(
        &self,
        contract: &Address,
        entry: &str,
        args: &[u8],
        gas_limit: u64,
    ) -> Result<CallResult, BackendError> {
        // Same execution path as a transaction's contract call against the active tip,
        // rolled back (bbc_runtime::view_call); the API caps gas at the block gas limit,
        // the node further at `rpc_call_gas_cap` (W3-C), and concurrency is bounded
        // (max_concurrent_simulations).
        let gas_limit = gas_limit.min(self.node.cfg.rpc_call_gas_cap);
        let mut c = lock(&self.node.chain);
        let o = c
            .view_call(contract, entry, args, gas_limit)
            .map_err(|e| match e {
                bbc_runtime::TxError::NoContract => BackendError::NotFound,
                _ => BackendError::Unavailable,
            })?;
        Ok(match o.result {
            Ok(out) => CallResult {
                ok: true,
                output: hex::encode(out),
                gas_used: o.gas_used,
                error: None,
            },
            Err(bbc_vm::VmError::Revert(d)) => CallResult {
                ok: false,
                output: hex::encode(d),
                gas_used: o.gas_used,
                error: Some("Reverted".to_string()),
            },
            Err(e) => CallResult {
                ok: false,
                output: String::new(),
                gas_used: o.gas_used,
                error: Some(bbc_rpc::mock::vm_error_name(&e).to_string()),
            },
        })
    }

    fn submit(&self, tx: &SignedTx) -> Result<Hash32, BackendError> {
        // The API returns the txid (signature-independent), the id that bbc_getTransaction
        // and bbc_getReceipt look up; `submit_tx` returns the wtxid (e2e BUG-2).
        let txid = tx.body.txid();
        match self.node.submit_tx(tx.clone(), None) {
            Ok(_) => Ok(txid),
            // Idempotent like the backend contract says: the same tx again (pending or
            // included) answers its txid; a cached rejection stays unavailable.
            Err(crate::chain::AdmitError::Known) => {
                let c = lock(&self.node.chain);
                if c.tx(&txid).is_some() || c.mempool.get_by_txid(&txid).is_some() {
                    Ok(txid)
                } else {
                    // The same wtxid failed a permanent check recently (reject cache).
                    Err(BackendError::Rejected(Rejection {
                        reason: "RecentlyRejected".into(),
                        detail: None,
                    }))
                }
            }
            Err(crate::chain::AdmitError::Invalid(te)) => {
                Err(BackendError::Rejected(rejection(&te)))
            }
            Err(crate::chain::AdmitError::GasAboveBlockLimit {
                gas_limit,
                block_gas_limit,
            }) => Err(BackendError::Rejected(Rejection {
                reason: "GasLimitAboveBlockLimit".into(),
                detail: Some(serde_json::json!({
                    "gas_limit": gas_limit,
                    "block_gas_limit": block_gas_limit,
                })),
            })),
            Err(crate::chain::AdmitError::SenderPendingGas { max_pending_gas }) => {
                Err(BackendError::Rejected(Rejection {
                    reason: "SenderPendingGasLimit".into(),
                    detail: Some(serde_json::json!({
                        "max_pending_gas": max_pending_gas,
                        "hint": "this sender's pending txs already reserve the most gas a sender may have pending; wait for some to be mined",
                    })),
                }))
            }
            Err(crate::chain::AdmitError::Pool(bbc_mempool::PoolError::Duplicate)) => {
                // Same body pending under another witness: idempotent.
                let c = lock(&self.node.chain);
                if c.mempool.get_by_txid(&txid).is_some() {
                    Ok(txid)
                } else {
                    Err(BackendError::Rejected(pool_rejection(
                        &bbc_mempool::PoolError::Duplicate,
                    )))
                }
            }
            Err(crate::chain::AdmitError::Pool(pe)) => {
                Err(BackendError::Rejected(pool_rejection(&pe)))
            }
        }
    }

    fn work(&self, payout: &Address) -> Result<Work, BackendError> {
        let (id, t) = self
            .node
            .work(*payout)
            .map_err(|_| BackendError::Unavailable)?;
        let c = lock(&self.node.chain);
        let w = Work::build(
            c.params(),
            &c.genesis_id(),
            &id,
            t.block.header.clone(),
            &t.block.coinbase_pairs(),
            t.leaves.get(1..).unwrap_or(&[]),
        );
        // Work::build recomputes tx_root from the coinbase and tx leaves; it must equal
        // the template block's own root, or the miner would mine a header we never accept.
        if w.header.tx_root != t.block.header.tx_root.to_hex() {
            return Err(BackendError::Unavailable);
        }
        Ok(w)
    }

    fn submit_work(
        &self,
        template: &Hash32,
        nonce: u64,
        mix: &Hash32,
    ) -> Result<WorkResult, BackendError> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let node = self.node.clone();
        let t = *template;
        let m = *mix;
        let handle =
            tokio::runtime::Handle::try_current().map_err(|_| BackendError::Unavailable)?;
        handle.spawn(async move {
            let s = node.submit_work(&t, nonce, &m).await;
            let _ = tx.send(s);
        });
        let status = rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .unwrap_or("stale");
        Ok(WorkResult {
            status: status.to_string(),
        })
    }

    fn peers(&self) -> Vec<String> {
        crate::net::peer_list(&self.node)
    }
}

/// Mempool policy refusals as stable RPC reasons (BUG-5). Only public policy goes into
/// `detail` (the replacement bump); never pool sizes, other senders or fee levels.
pub fn pool_rejection(e: &bbc_mempool::PoolError) -> Rejection {
    use bbc_mempool::PoolError as P;
    let (reason, detail) = match e {
        P::ReplacementUnderpriced => (
            "ReplacementUnderpriced",
            Some(serde_json::json!({
                "min_bump_percent": bbc_mempool::MIN_BUMP_PERCENT,
                "hint": "a pending tx with this sender and nonce exists; raise max_fee_per_gas and max_priority_fee_per_gas by at least min_bump_percent to replace it",
            })),
        ),
        P::SenderLimit => (
            "SenderLimit",
            Some(serde_json::json!({
                "hint": "this sender has too many pending txs; wait for some to be mined",
            })),
        ),
        P::PoolFull => (
            "PoolFull",
            Some(serde_json::json!({
                "hint": "the mempool is full and this tx's fee rate is too low to enter; raise max_priority_fee_per_gas or retry later",
            })),
        ),
        P::TooLarge => ("TooLargeForPool", None),
        P::Duplicate => ("AlreadyPending", None),
    };
    Rejection {
        reason: reason.into(),
        detail,
    }
}
