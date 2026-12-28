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
    // Never on `rpc_bind` (it may sit behind a proxy): see `operator_server_config`.
    sc.api.operator_methods = false;
    sc
}

/// Operator listener (`rpc_operator_bind`, HoS E2R-a): the same API with loopback
/// privileges, on its own address, rate limiter and mining budget. `None` when off.
pub fn operator_server_config(cfg: &crate::NodeConfig) -> Option<bbc_rpc::server::ServerConfig> {
    let bind = cfg.rpc_operator_bind?;
    let mut sc = server_config(cfg);
    sc.bind = bind;
    sc.trust_loopback = true;
    // Chain control (split recovery) only here, and only when the operator opted in.
    sc.api.operator_methods = cfg.rpc_operator_methods;
    Some(sc)
}

fn operator_result(
    r: Result<crate::chain::OperatorOutcome, crate::chain::OperatorError>,
) -> Result<OperatorResult, BackendError> {
    use crate::chain::OperatorError as E;
    match r {
        Ok(o) => Ok(OperatorResult {
            block: o.block.to_hex(),
            height: o.height,
            disconnected: o.disconnected,
            connected: o.connected,
            headers: o.headers,
            tip_height: o.tip_height,
            tip: o.tip.to_hex(),
        }),
        Err(E::NotFound) => Err(BackendError::NotFound),
        Err(e @ (E::Genesis | E::Checkpoint | E::TooMany | E::ReplayFailed)) => {
            Err(BackendError::Refused(match e {
                E::Genesis => "genesis cannot be invalidated",
                E::Checkpoint => "block is at or below the checkpoint",
                E::TooMany => "too many operator invalidations in force",
                _ => "could not rebuild the parent state",
            }))
        }
    }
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
            finality: Some({
                let st = c.reorg_status();
                FinalityInfo {
                    max_reorg_depth: st.max_reorg_depth,
                    recommended_confirmations: st.recommended_confirmations,
                    reorg_guard_enforced: st.enforced,
                    reorg_guard_reason: st.reason.to_string(),
                    reorgs_refused: st.refused_total,
                }
            }),
            storage: Some(bbc_rpc::backend::StorageInfo {
                prune: !c.archive_mode(),
                keep_blocks: c.keep_blocks(),
                bodies_from_height: c.bodies_from_height(),
            }),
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
                header: Some(header_info(g)),
                coinbase: None,
            });
        }
        let b = c.store().get_block(&id).ok_or(BackendError::NotFound)?;
        let network = c.params().network;
        let txids: Vec<Hash32> = b.txs.iter().map(|t| t.body.txid()).collect();
        // Fee totals from the block's receipts (in memory; `None` if they are missing,
        // which never happens for an active block).
        let coinbase = c.block_receipts(&id, b.header.height, &txids).map(|rs| {
            let sum = |f: fn(&bbc_runtime::Receipt) -> u128| {
                rs.iter().fold(0u128, |a, r| a.saturating_add(f(r)))
            };
            let tips = sum(|r| r.tip);
            let paid = b
                .coinbase
                .iter()
                .fold(0u128, |a, o| a.saturating_add(o.amount));
            let tips_paid = paid.min(tips);
            CoinbaseInfo {
                outputs: b
                    .coinbase
                    .iter()
                    .map(|o| WorkOutput {
                        address: o.address.encode(network),
                        amount: o.amount.to_string(),
                    })
                    .collect(),
                paid: paid.to_string(),
                subsidy: bbc_consensus::emission::block_reward(c.params(), b.header.height)
                    .to_string(),
                tips: tips.to_string(),
                tips_paid: tips_paid.to_string(),
                paid_from_pool_and_subsidy: paid.saturating_sub(tips_paid).to_string(),
                base_fee_to_miner_pool: sum(|r| r.base_fee_to_miner_pool).to_string(),
                base_fee_to_vault: sum(|r| r.base_fee_to_vault).to_string(),
            }
        });
        Ok(BlockInfo {
            id: id.to_hex(),
            height: b.header.height,
            prev_id: b.header.prev_id.to_hex(),
            timestamp: b.header.timestamp,
            base_fee: b.header.base_fee.to_string(),
            gas_used: b.header.gas_used,
            tx_ids: txids.iter().map(Hash32::to_hex).collect(),
            header: Some(header_info(&b.header)),
            coinbase,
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
            contract_address: loc.receipt.contract_address.map(|a| a.encode(network)),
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
            let Some(b) = store.get_block(id) else {
                // Pruned (or otherwise missing) body: skip the block, never fail the
                // whole range and never panic.
                col.mark_unavailable(*h);
                scanned = *h;
                continue;
            };
            let txids: Vec<Hash32> = b.txs.iter().map(|t| t.body.txid()).collect();
            // Re-checks that the block is still active (a reorg mid-scan fails the call).
            let receipts = lock(&self.node.chain)
                .block_receipts(id, *h, &txids)
                .ok_or(BackendError::Unavailable)?;
            let raw = store.get_events(id);
            bytes = bytes.saturating_add(raw.as_ref().map_or(0, Vec::len));
            // Never serve unauthenticated or partial logs: a block whose events cannot
            // be verified contributes none and is listed in `unavailable_blocks`; the
            // rest of the range is still served (HoS W3-F).
            let Some(per_tx) = crate::chain::verify_block_events(&b, receipts, raw.as_deref())
            else {
                col.mark_unavailable(*h);
                scanned = *h;
                continue;
            };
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
            code_hash: a.code_hash.as_ref().map(|h| h.to_hex()),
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

    fn simulate_unsigned(&self, body: &bbc_types::TxBody) -> Simulation {
        let tx = bbc_runtime::unsigned_signed_tx(body.clone());
        let mut c = lock(&self.node.chain);
        let cap = self.node.cfg.rpc_simulate_gas_cap;
        if tx.body.gas_limit > cap {
            return Simulation {
                ok: false,
                txid: tx.body.txid().to_hex(),
                gas_used: 0,
                fees: TxFees::zero(c.params().network),
                height: c.tip_header().height.saturating_add(1),
                storage_deposit_needed: "0".to_string(),
                error: Some(Rejection {
                    reason: "GasAboveSimulateCap".to_string(),
                    detail: Some(serde_json::json!({
                        "gas_limit": tx.body.gas_limit,
                        "rpc_simulate_gas_cap": cap,
                    })),
                }),
                status: None,
                revert_data: None,
                state_diff: Vec::new(),
            };
        }
        if !self.node.view_gas.take(tx.body.gas_limit) {
            return Simulation {
                ok: false,
                txid: tx.body.txid().to_hex(),
                gas_used: 0,
                fees: TxFees::zero(c.params().network),
                height: c.tip_header().height.saturating_add(1),
                storage_deposit_needed: "0".to_string(),
                error: Some(Rejection {
                    reason: "ViewGasBudgetExhausted".to_string(),
                    detail: Some(serde_json::json!({
                        "rpc_view_gas_per_sec": self.node.cfg.rpc_view_gas_per_sec,
                        "retry_after_ms": 1_000,
                    })),
                }),
                status: None,
                revert_data: None,
                state_diff: Vec::new(),
            };
        }
        let (env, r, needed) = c.simulate_unsigned(body);
        let used = r.as_ref().map_or(0, |rc| rc.gas_used);
        self.node
            .view_gas
            .refund(tx.body.gas_limit.saturating_sub(used));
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

    fn contract_metadata(
        &self,
        addr: &Address,
    ) -> Result<bbc_rpc::backend::ContractMetadata, BackendError> {
        let c = lock(&self.node.chain);
        let acct = c.state().account(addr);
        let Some(hash) = acct.code_hash else {
            return Err(BackendError::NotFound);
        };
        let code = c.state().code(&hash).ok_or(BackendError::NotFound)?;
        Ok(bbc_rpc::backend::parse_contract_metadata(
            &addr.encode(c.params().network),
            &hash.to_hex(),
            &code,
        ))
    }

    fn simulate(&self, tx: &SignedTx) -> Simulation {
        let mut c = lock(&self.node.chain);
        // Review R2-4: the dry run holds the chain lock, so its gas is capped well below
        // the block gas limit. The tx is signed, so it is refused rather than clamped.
        let cap = self.node.cfg.rpc_simulate_gas_cap;
        if tx.body.gas_limit > cap {
            return Simulation {
                ok: false,
                txid: tx.body.txid().to_hex(),
                gas_used: 0,
                fees: TxFees::zero(c.params().network),
                height: c.tip_header().height.saturating_add(1),
                storage_deposit_needed: "0".to_string(),
                error: Some(Rejection {
                    reason: "GasAboveSimulateCap".to_string(),
                    detail: Some(serde_json::json!({
                        "gas_limit": tx.body.gas_limit,
                        "rpc_simulate_gas_cap": cap,
                    })),
                }),
                status: None,
                revert_data: None,
                state_diff: Vec::new(),
            };
        }
        // HoS W3-C: node-wide view gas budget, reserved before taking the lock's time.
        if !self.node.view_gas.take(tx.body.gas_limit) {
            return Simulation {
                ok: false,
                txid: tx.body.txid().to_hex(),
                gas_used: 0,
                fees: TxFees::zero(c.params().network),
                height: c.tip_header().height.saturating_add(1),
                storage_deposit_needed: "0".to_string(),
                error: Some(Rejection {
                    reason: "ViewGasBudgetExhausted".to_string(),
                    detail: Some(serde_json::json!({
                        "rpc_view_gas_per_sec": self.node.cfg.rpc_view_gas_per_sec,
                        "retry_after_ms": 1_000,
                    })),
                }),
                status: None,
                revert_data: None,
                state_diff: Vec::new(),
            };
        }
        let (env, r, needed) = c.simulate(tx);
        let used = r.as_ref().map_or(0, |rc| rc.gas_used);
        self.node
            .view_gas
            .refund(tx.body.gas_limit.saturating_sub(used));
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
        // HoS W3-C: node-wide view gas budget (all callers, RPC and MCP), reserved before
        // the chain lock is taken; the unused part is refunded.
        if !self.node.view_gas.take(gas_limit) {
            return Err(BackendError::Busy);
        }
        let mut c = lock(&self.node.chain);
        let o = c.view_call(contract, entry, args, gas_limit);
        drop(c);
        let used = o.as_ref().map_or(0, |o| o.gas_used);
        self.node.view_gas.refund(gas_limit.saturating_sub(used));
        let o = o.map_err(|e| match e {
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

    fn reorg_status(&self) -> Option<ReorgStatusInfo> {
        let st = self.node.reorg_status();
        let u = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        let anchor = {
            let c = lock(&self.node.chain);
            c.tip_height()
                .checked_sub(st.recommended_confirmations)
                .filter(|h| *h > 0)
                .and_then(|h| {
                    let id = c.active_at(h)?;
                    let w = c.index().work_of(&id)?;
                    Some(AnchorInfo {
                        height: h,
                        id: id.to_hex(),
                        chain_work: hex::encode(w.to_be_bytes::<32>()),
                    })
                })
        };
        Some(ReorgStatusInfo {
            anchor,
            max_reorg_depth: st.max_reorg_depth,
            recommended_confirmations: st.recommended_confirmations,
            enforced: st.enforced,
            reason: st.reason.to_string(),
            refused_total: st.refused_total,
            deep_headers_refused: st.deep_headers_refused,
            last_refused_unix: st.last_refused_unix,
            parked_branches: u(st.parked_branches),
            operator_invalidated: u(st.operator_invalidated),
            alerts: st
                .alerts
                .iter()
                .map(|a| ReorgAlertInfo {
                    seq: a.seq,
                    unix_time: a.unix_time,
                    kind: a.kind.as_str().to_string(),
                    fork_height: a.fork_height,
                    depth: a.depth,
                    max_reorg_depth: a.max_reorg_depth,
                    active_height: a.active_height,
                    active_tip: a.active_tip.to_hex(),
                    branch_root: a.branch_root.to_hex(),
                    branch_tip: a.branch_tip.to_hex(),
                    branch_height: a.branch_height,
                    headers: a.headers,
                })
                .collect(),
        })
    }

    fn economics_monitor(&self, window: u64) -> Option<EconomicsMonitorInfo> {
        // Stakes and the window bounds from one snapshot; each block is then read under its
        // own short lock so a 1,000-block scan never stalls block processing (a reorg
        // during the scan only blurs a monitoring figure).
        let (tip, elasticity, network, stakes) = {
            let c = lock(&self.node.chain);
            let stakes: Vec<(Address, u128)> = bbc_runtime::vault::positions(c.state())
                .into_iter()
                .map(|(a, p)| (a, p.effective))
                .collect();
            (
                c.tip_height(),
                c.params().gas_elasticity,
                c.params().network,
                stakes,
            )
        };
        let from = tip.saturating_sub(window.saturating_sub(1)).max(1);
        let mut samples = Vec::new();
        for h in from..=tip {
            let c = lock(&self.node.chain);
            let Some(b) = c.active_at(h).and_then(|id| c.store().get_block(&id)) else {
                continue;
            };
            let miner = b
                .coinbase
                .iter()
                .max_by(|x, y| x.amount.cmp(&y.amount).then(y.address.cmp(&x.address)))
                .map(|o| o.address);
            samples.push(crate::monitor::BlockSample {
                height: h,
                gas_used: b.header.gas_used,
                gas_limit: b.header.gas_limit,
                base_fee: b.header.base_fee,
                miner,
            });
        }
        Some(crate::monitor::report(
            &samples, elasticity, &stakes, network,
        ))
    }

    fn invalidate_block(&self, id: &Hash32) -> Result<OperatorResult, BackendError> {
        operator_result(self.node.invalidate_block(id))
    }

    fn reconsider_block(&self, id: &Hash32) -> Result<OperatorResult, BackendError> {
        operator_result(self.node.reconsider_block(id))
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

/// Every header field, the PoW pre-image hash and the canonical bytes (`id` is
/// `tagged_hash("BBC/v1/header", raw)`).
fn header_info(h: &bbc_types::BlockHeader) -> HeaderInfo {
    HeaderInfo {
        version: h.version,
        chain_id: h.chain_id,
        height: h.height,
        prev_id: h.prev_id.to_hex(),
        timestamp: h.timestamp,
        tx_root: h.tx_root.to_hex(),
        state_root: h.state_root.to_hex(),
        receipts_root: h.receipts_root.to_hex(),
        target: hex::encode(h.target.to_be_bytes::<32>()),
        base_fee: h.base_fee.to_string(),
        gas_used: h.gas_used,
        gas_limit: h.gas_limit,
        nonce: h.nonce,
        mix_hash: h.mix_hash.to_hex(),
        pow_preimage: h.pow_preimage_hash().to_hex(),
        raw: hex::encode(h.to_canonical_bytes()),
    }
}
