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
    sc
}

/// Backend wrapping a node.
pub struct NodeBackend {
    node: Arc<Node>,
}

impl NodeBackend {
    /// Wrap.
    pub fn new(node: Arc<Node>) -> Self {
        NodeBackend { node }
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
        Ok(ReceiptInfo {
            txid: txid.to_hex(),
            status: loc.receipt.status.as_str().to_string(),
            gas_used: loc.receipt.gas_used,
            fees: TxFees::from_receipt(&loc.receipt.to_receipt(*txid), c.params().network),
            events: Vec::new(),
        })
    }

    fn account(&self, addr: &Address) -> AccountInfo {
        let c = lock(&self.node.chain);
        let a = c.state().account(addr);
        let locked = bbc_runtime::maturity::locked_at(
            c.state(),
            addr,
            c.tip_height().saturating_add(1),
        )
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
        _addr: &Address,
        _cursor: Option<&str>,
        _limit: usize,
    ) -> Result<HoldingsPage, BackendError> {
        Ok(HoldingsPage {
            items: Vec::new(),
            next_cursor: None,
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
        _contract: &Address,
        _entry: &str,
        _args: &[u8],
        _gas_limit: u64,
    ) -> Result<CallResult, BackendError> {
        Err(BackendError::Unavailable)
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
