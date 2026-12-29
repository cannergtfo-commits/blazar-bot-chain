//! In-memory [`StateBackend`] for tests, fuzzing and the dev MCP server.
//!
//! It is not a node: there is no p2p and no PoW. But simulation uses the real runtime
//! (`bbc_runtime::apply_tx` on a sandbox copy), blocks are executed with the real block
//! executor (`bbc_runtime::apply_block`: per-tx fee split, coinbase settlement through the
//! miner pool, vault hook) on top of `apply_genesis`, and view calls use the real VM
//! (`bbc_vm::WasmiVm`), so "simulate and execute agree" is a meaningful test here.

use crate::backend::*;
use crate::fees::TxFees;
use bbc_consensus::coinbase::COINBASE_DUST_FLOOR;
use bbc_consensus::emission::block_reward;
use bbc_consensus::fees::next_base_fee;
use bbc_consensus::{miner_pool_address, vault_address};
use bbc_crypto::hash::tagged_hash;
use bbc_runtime::block::load_pool;
use bbc_runtime::genesis::apply_genesis;
use bbc_runtime::{BlockEnv, ExecFailure, TxError, TxStatus, apply_block, apply_tx};
use bbc_state::{MemoryState, StateView, StateWrite};
use bbc_types::encode::Canonical;
use bbc_types::params::ChainParams;
use bbc_types::{Action, Address, Amount, Hash32, Network, SignedTx};
use bbc_vm::memory_host::MemoryHost;
use bbc_vm::{CallContext, CallRequest, GasMeter, Vm, VmError, VmLimits, WasmiVm};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

/// Max pending txs in the mock mempool.
pub const MEMPOOL_CAP: usize = 10_000;

#[derive(Debug)]
struct Included {
    height: u64,
    receipt: ReceiptInfo,
}

/// One mock block's id and per-tx `(txid, events)`.
type BlockLogs = (Hash32, Vec<(Hash32, Vec<bbc_runtime::Event>)>);

#[derive(Debug)]
struct Inner {
    state: MemoryState,
    head: Head,
    blocks: Vec<BlockInfo>,
    mempool: Vec<(Hash32, SignedTx)>,
    included: BTreeMap<Hash32, Included>,
    raw: BTreeMap<Hash32, Vec<u8>>,
    contracts: MemoryHost,
    holdings: BTreeMap<Address, Vec<Holding>>,
    /// Per block (index = height - 1): id and per-tx `(txid, events)`.
    logs: Vec<BlockLogs>,
}

/// The mock backend.
#[derive(Debug)]
pub struct MockBackend {
    params: ChainParams,
    genesis: Hash32,
    vm: WasmiVm,
    inner: Mutex<Inner>,
}

fn network_name(n: Network) -> &'static str {
    match n {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Regtest => "regtest",
    }
}

/// Revert data of a reverted receipt (hex), else `None`.
pub fn revert_data_hex(s: &TxStatus) -> Option<String> {
    match s {
        TxStatus::Failed(ExecFailure::Revert(d)) => Some(hex::encode(d)),
        _ => None,
    }
}

/// Stable receipt status name.
pub fn receipt_status(s: &TxStatus) -> &'static str {
    match s {
        TxStatus::Success => "success",
        TxStatus::Failed(ExecFailure::Revert(_)) => "reverted",
        TxStatus::Failed(ExecFailure::OutOfGas) => "out_of_gas",
        TxStatus::Failed(ExecFailure::Failed(_)) => "failed",
        TxStatus::Failed(ExecFailure::StorageDepositLimit) => "storage_deposit_limit",
        TxStatus::Failed(ExecFailure::Vault(_)) => "vault_failed",
    }
}

/// Map a runtime error to a typed, stable rejection.
pub fn rejection(e: &TxError) -> Rejection {
    let (reason, detail) = match e {
        TxError::TooLarge => ("TooLarge", None),
        TxError::WrongChain => ("WrongChain", None),
        TxError::Expired => ("Expired", None),
        TxError::BadNonce { expected, got } => (
            "BadNonce",
            Some(json!({ "expected": expected, "got": got })),
        ),
        TxError::MissingKey => ("MissingKey", None),
        TxError::KeyMismatch => ("KeyMismatch", None),
        TxError::Auth(_) => ("BadSignature", None),
        TxError::FeeTooLow => ("FeeTooLow", None),
        TxError::GasLimitTooLow => ("GasLimitTooLow", None),
        TxError::InsufficientFunds => ("InsufficientFunds", None),
        TxError::ImmatureCoinbase {
            locked,
            spendable_from,
        } => (
            "ImmatureCoinbase",
            Some(json!({
                "locked": locked.to_string(),
                // null: never with the current balance.
                "spendable_from_height": (*spendable_from != u64::MAX).then_some(*spendable_from),
            })),
        ),
        TxError::Overflow => ("Overflow", None),
        TxError::Unsupported => ("Unsupported", None),
        TxError::ReservedAddress => (
            "ReservedAddress",
            Some(
                "the keyless miner pool, vault and native-module addresses cannot send, receive, be called or mine"
                    .into(),
            ),
        ),
        TxError::NoContract => ("NoContract", None),
        TxError::BadEntry => ("BadEntry", None),
        TxError::Vault(v) => ("VaultRejected", Some(json!(v.to_string()))),
        TxError::Native(n) => ("NativeRejected", Some(json!(n.to_string()))),
        TxError::Session(e) => ("SessionRejected", Some(json!(e.to_string()))),
        TxError::Internal => ("Internal", None),
    };
    Rejection {
        reason: reason.to_string(),
        detail,
    }
}

impl MockBackend {
    /// Empty chain at height 0.
    pub fn new(params: ChainParams) -> Result<Self, VmError> {
        let genesis = tagged_hash("BBC/v1/mock-genesis", &[&params.chain_id.to_le_bytes()]);
        let head = Head {
            height: 0,
            id: genesis,
            base_fee: params.min_base_fee,
            gas_used: 0,
            timestamp: 0,
        };
        let g = BlockInfo {
            id: genesis.to_hex(),
            height: 0,
            prev_id: Hash32::ZERO.to_hex(),
            timestamp: 0,
            base_fee: params.min_base_fee.to_string(),
            gas_used: 0,
            tx_ids: Vec::new(),
            header: None,
            coinbase: None,
        };
        let vm = WasmiVm::new(VmLimits::default())?;
        // Real genesis records (miner pool, vault); no allocations (test setup uses `fund`).
        let mut state = MemoryState::default();
        apply_genesis(&mut state, &params, &[]).map_err(|_| VmError::Host)?;
        Ok(MockBackend {
            params,
            genesis,
            vm,
            inner: Mutex::new(Inner {
                state,
                head,
                blocks: vec![g],
                mempool: Vec::new(),
                included: BTreeMap::new(),
                raw: BTreeMap::new(),
                contracts: MemoryHost::new(),
                holdings: BTreeMap::new(),
                logs: Vec::new(),
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Genesis id (bound into signatures).
    pub fn genesis_id(&self) -> Hash32 {
        self.genesis
    }

    /// Credit `amount` to `addr` (test setup).
    pub fn fund(&self, addr: Address, amount: u128) {
        let mut g = self.lock();
        let mut a = g.state.account(&addr);
        a.balance = Amount(amount);
        g.state.set_account(addr, a);
    }

    /// Deploy contract code at `addr` (test setup; validated first).
    pub fn deploy(&self, addr: Address, code: Vec<u8>) -> Result<(), VmError> {
        bbc_vm::validate(&code, &VmLimits::default())?;
        self.lock().contracts.deploy(addr, code);
        Ok(())
    }

    /// Add a holding (test setup).
    pub fn add_holding(&self, addr: Address, h: Holding) {
        self.lock().holdings.entry(addr).or_default().push(h);
    }

    /// Number of pending txs.
    pub fn mempool_len(&self) -> usize {
        self.lock().mempool.len()
    }

    fn env(&self, head: &Head) -> BlockEnv {
        BlockEnv {
            chain_id: self.params.chain_id,
            genesis_id: self.genesis,
            height: head.height.saturating_add(1),
            timestamp: head
                .timestamp
                .saturating_add(self.params.target_block_time_secs),
            base_fee: next_base_fee(&self.params, head.base_fee, head.gas_used),
            miner: Address([0; 32]),
            vault_warmup_blocks: self.params.vault_warmup_blocks,
            vault_unbonding_blocks: self.params.vault_unbonding_blocks,
        }
    }

    fn addr(&self, a: &Address) -> String {
        a.encode(self.params.network)
    }

    /// Include every pending tx that still applies in a new block; returns the block.
    ///
    /// Template building: dry-run the mempool to pick the txs that apply and learn their
    /// tips, then execute the block with `apply_block` and a coinbase claiming the full
    /// `subsidy + pool release + tips` for the mock miner.
    pub fn mine(&self) -> BlockInfo {
        let mut g = self.lock();
        let env = self.env(&g.head);
        let pending = std::mem::take(&mut g.mempool);
        let mut probe = g.state.clone();
        let mut chosen = Vec::new();
        let mut tips = 0u128;
        let mut block_gas = 0u64;
        for (txid, tx) in pending {
            if tx.body.gas_limit > self.params.block_gas_limit.saturating_sub(block_gas) {
                continue;
            }
            if let Ok(r) = apply_tx(&mut probe, &env, &tx) {
                tips = tips.saturating_add(r.tip);
                block_gas = block_gas.saturating_add(r.gas_used);
                chosen.push((txid, tx));
            }
        }
        let claim = load_pool(&g.state)
            .ok()
            .and_then(|p| p.next_release(&self.params))
            .unwrap_or(0)
            .saturating_add(block_reward(&self.params, env.height))
            .saturating_add(tips);
        let coinbase: Vec<(Address, u128)> = if claim >= COINBASE_DUST_FLOOR {
            vec![(env.miner, claim)]
        } else {
            Vec::new()
        };
        let txs: Vec<SignedTx> = chosen.iter().map(|(_, t)| t.clone()).collect();
        let outcome = match apply_block(&mut g.state, &self.params, &env, &coinbase, &txs) {
            Ok(o) => Some((o, chosen)),
            // Unreachable with a consistent template; fall back to an empty block.
            Err(_) => apply_block(&mut g.state, &self.params, &env, &coinbase, &[])
                .ok()
                .map(|o| (o, Vec::new())),
        };
        let mut tx_ids = Vec::new();
        let mut gas_used = 0u64;
        let mut block_logs = Vec::new();
        if let Some((out, chosen)) = outcome {
            gas_used = out.gas_used;
            for ((txid, _), r) in chosen.into_iter().zip(out.receipts) {
                tx_ids.push(txid.to_hex());
                let receipt = ReceiptInfo {
                    txid: txid.to_hex(),
                    status: receipt_status(&r.status).to_string(),
                    gas_used: r.gas_used,
                    fees: TxFees::from_receipt(&r, self.params.network),
                    events: r
                        .events
                        .iter()
                        .enumerate()
                        .map(|(i, e)| EventInfo::from_event(i, e, self.params.network))
                        .collect(),
                    events_available: true,
                    contract_address: r.contract_address.map(|a| a.encode(self.params.network)),
                };
                block_logs.push((txid, r.events));
                g.included.insert(
                    txid,
                    Included {
                        height: env.height,
                        receipt,
                    },
                );
            }
        }
        let id = tagged_hash(
            "BBC/v1/mock-block",
            &[&env.height.to_le_bytes(), g.head.id.as_bytes()],
        );
        let block = BlockInfo {
            id: id.to_hex(),
            height: env.height,
            prev_id: g.head.id.to_hex(),
            timestamp: g
                .head
                .timestamp
                .saturating_add(self.params.target_block_time_secs),
            base_fee: env.base_fee.to_string(),
            gas_used,
            tx_ids,
            header: None,
            coinbase: None,
        };
        g.head = Head {
            height: env.height,
            id,
            base_fee: env.base_fee,
            gas_used,
            timestamp: block.timestamp,
        };
        g.blocks.push(block.clone());
        g.logs.push((id, block_logs));
        block
    }

    fn simulate_locked(&self, g: &Inner, tx: &SignedTx) -> Simulation {
        self.simulate_locked_mode(g, tx, false)
    }

    fn simulate_locked_mode(&self, g: &Inner, tx: &SignedTx, unsigned: bool) -> Simulation {
        let env = self.env(&g.head);
        let mut sandbox = g.state.clone();
        let txid = tx.body.txid();
        let mut touched = vec![
            tx.body.sender,
            env.miner,
            miner_pool_address(),
            vault_address(),
        ];
        if let Action::Transfer { to, .. } = &tx.body.action {
            touched.push(*to);
        }
        touched.sort();
        touched.dedup();
        let before: Vec<_> = touched.iter().map(|a| sandbox.account(a)).collect();
        let needed = if unsigned {
            bbc_runtime::storage_deposit_needed_unsigned(&mut sandbox, &env, tx).unwrap_or(0)
        } else {
            bbc_runtime::storage_deposit_needed(&mut sandbox, &env, tx).unwrap_or(0)
        };
        let applied = if unsigned {
            bbc_runtime::apply_tx_unsigned(&mut sandbox, &env, tx)
        } else {
            apply_tx(&mut sandbox, &env, tx)
        };
        match applied {
            Ok(r) => {
                let state_diff = touched
                    .iter()
                    .zip(before)
                    .filter_map(|(a, b)| {
                        let after = sandbox.account(a);
                        (after != b).then(|| AccountDiff {
                            address: self.addr(a),
                            balance_before: b.balance.0.to_string(),
                            balance_after: after.balance.0.to_string(),
                            nonce_before: b.nonce,
                            nonce_after: after.nonce,
                        })
                    })
                    .collect();
                Simulation {
                    ok: true,
                    txid: txid.to_hex(),
                    gas_used: r.gas_used,
                    fees: TxFees::from_receipt(&r, self.params.network),
                    height: env.height,
                    storage_deposit_needed: needed.to_string(),
                    error: None,
                    status: Some(receipt_status(&r.status).to_string()),
                    revert_data: revert_data_hex(&r.status),
                    state_diff,
                }
            }
            Err(e) => Simulation {
                ok: false,
                txid: txid.to_hex(),
                gas_used: 0,
                fees: TxFees::zero(self.params.network),
                height: env.height,
                storage_deposit_needed: "0".to_string(),
                error: Some(rejection(&e)),
                status: None,
                revert_data: None,
                state_diff: Vec::new(),
            },
        }
    }
}

impl StateBackend for MockBackend {
    fn params(&self) -> ChainParams {
        self.params.clone()
    }

    fn chain_info(&self) -> ChainInfo {
        let g = self.lock();
        ChainInfo {
            chain_id: self.params.chain_id,
            network: network_name(self.params.network).to_string(),
            genesis_id: self.genesis.to_hex(),
            best_height: g.head.height,
            best_id: g.head.id.to_hex(),
            ticker: bbc_types::TICKER.to_string(),
            decimals: bbc_types::DECIMALS,
            block_gas_limit: self.params.block_gas_limit,
            target_block_time_secs: self.params.target_block_time_secs,
            finality: None,
            storage: None,
        }
    }

    fn head(&self) -> Head {
        self.lock().head
    }

    fn block(&self, r: BlockRef) -> Result<BlockInfo, BackendError> {
        let g = self.lock();
        let found = match r {
            BlockRef::Height(h) => usize::try_from(h).ok().and_then(|i| g.blocks.get(i)),
            BlockRef::Id(id) => {
                let hex = id.to_hex();
                g.blocks.iter().find(|b| b.id == hex)
            }
        };
        found.cloned().ok_or(BackendError::NotFound)
    }

    fn transaction(&self, txid: &Hash32) -> Result<TxInfo, BackendError> {
        let g = self.lock();
        let raw = g.raw.get(txid).ok_or(BackendError::NotFound)?;
        let height = g.included.get(txid).map(|i| i.height);
        let confirmations = height
            .map(|h| g.head.height.saturating_sub(h).saturating_add(1))
            .unwrap_or(0);
        Ok(TxInfo {
            txid: txid.to_hex(),
            height,
            confirmations,
            raw: hex::encode(raw),
        })
    }

    fn receipt(&self, txid: &Hash32) -> Result<ReceiptInfo, BackendError> {
        self.lock()
            .included
            .get(txid)
            .map(|i| i.receipt.clone())
            .ok_or(BackendError::NotFound)
    }

    fn account(&self, addr: &Address) -> AccountInfo {
        let g = self.lock();
        let a = g.state.account(addr);
        let pending = g
            .mempool
            .iter()
            .filter(|(_, t)| t.body.sender == *addr)
            .count();
        AccountInfo {
            address: self.addr(addr),
            balance: a.balance.0.to_string(),
            nonce: a.nonce,
            next_nonce: a
                .nonce
                .saturating_add(u64::try_from(pending).unwrap_or(u64::MAX)),
            key_scheme: a.auth_key.as_ref().map(|(s, _)| *s),
            storage_deposit: a.storage_deposit.0.to_string(),
            // The mock never pays a coinbase, so nothing is ever locked.
            locked: "0".into(),
            spendable: a.balance.0.to_string(),
            code_hash: a.code_hash.as_ref().map(|h| h.to_hex()),
        }
    }

    fn holdings(
        &self,
        addr: &Address,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<HoldingsPage, BackendError> {
        let g = self.lock();
        let all = g.holdings.get(addr).map(Vec::as_slice).unwrap_or(&[]);
        let start = match cursor {
            None => 0,
            Some(c) => c.parse::<usize>().map_err(|_| BackendError::NotFound)?,
        };
        let end = start.saturating_add(limit).min(all.len());
        let items = all
            .get(start..end)
            .map(<[Holding]>::to_vec)
            .unwrap_or_default();
        let next_cursor = (end < all.len()).then(|| end.to_string());
        Ok(HoldingsPage { items, next_cursor })
    }

    fn logs(&self, q: &LogQuery) -> Result<LogsPage, BackendError> {
        let g = self.lock();
        let best = g.head.height;
        let mut c = LogCollector::new(q.clone(), self.params.network);
        let mut scanned = q.from_height.saturating_sub(1);
        let mut h = q.start.height.max(1);
        while h <= q.to_height.min(best) {
            let Some((id, txs)) = usize::try_from(h.saturating_sub(1))
                .ok()
                .and_then(|i| g.logs.get(i))
            else {
                break;
            };
            let view: Vec<(Hash32, &[bbc_runtime::Event])> =
                txs.iter().map(|(t, e)| (*t, e.as_slice())).collect();
            scanned = h;
            if !c.push_block(h, id, &view) {
                break;
            }
            h = h.saturating_add(1);
        }
        Ok(c.finish(scanned.max(q.from_height.min(best))))
    }

    fn simulate(&self, tx: &SignedTx) -> Simulation {
        let g = self.lock();
        self.simulate_locked(&g, tx)
    }

    fn simulate_unsigned(&self, body: &bbc_types::TxBody) -> Simulation {
        let g = self.lock();
        let tx = bbc_runtime::unsigned_signed_tx(body.clone());
        // Same gas cap class as signed simulate: refuse oversized plans.
        if body.gas_limit > self.params.block_gas_limit {
            return Simulation {
                ok: false,
                txid: body.txid().to_hex(),
                gas_used: 0,
                fees: TxFees::zero(self.params.network),
                height: g.head.height.saturating_add(1),
                storage_deposit_needed: "0".to_string(),
                error: Some(Rejection {
                    reason: "GasAboveSimulateCap".to_string(),
                    detail: None,
                }),
                status: None,
                revert_data: None,
                state_diff: Vec::new(),
            };
        }
        self.simulate_locked_mode(&g, &tx, true)
    }

    fn contract_metadata(&self, addr: &Address) -> Result<ContractMetadata, BackendError> {
        let g = self.lock();
        let acct = g.state.account(addr);
        let Some(hash) = acct.code_hash else {
            return Err(BackendError::NotFound);
        };
        let code = g.state.code(&hash).ok_or(BackendError::NotFound)?;
        Ok(parse_contract_metadata(
            &self.addr(addr),
            &hash.to_hex(),
            &code,
        ))
    }

    fn call(
        &self,
        contract: &Address,
        entry: &str,
        args: &[u8],
        gas_limit: u64,
    ) -> Result<CallResult, BackendError> {
        let mut sandbox = {
            let g = self.lock();
            if !g.contracts.contracts.contains_key(contract) {
                return Err(BackendError::NotFound);
            }
            g.contracts.clone()
        };
        let head = self.head();
        let code = sandbox.contracts.get(contract).cloned().unwrap_or_default();
        let ctx = CallContext {
            caller: Address([0; 32]),
            contract: *contract,
            value: Amount(0),
            height: head.height,
            timestamp: head.timestamp,
            depth: 0,
        };
        let mut gas = GasMeter::new(gas_limit);
        let r = self.vm.call(
            &CallRequest {
                code: &code,
                entry,
                args,
            },
            &ctx,
            &mut sandbox,
            &mut gas,
            &VmLimits::default(),
        );
        Ok(match r {
            Ok(o) => CallResult {
                ok: true,
                output: hex::encode(o.output),
                gas_used: o.gas_used,
                error: None,
            },
            Err(VmError::Revert(d)) => CallResult {
                ok: false,
                output: hex::encode(d),
                gas_used: gas.used(),
                error: Some("Reverted".to_string()),
            },
            Err(e) => CallResult {
                ok: false,
                output: String::new(),
                gas_used: gas.used(),
                error: Some(vm_error_name(&e).to_string()),
            },
        })
    }

    fn submit(&self, tx: &SignedTx) -> Result<Hash32, BackendError> {
        let mut g = self.lock();
        let txid = tx.body.txid();
        // Idempotent: a known txid (pending or included) is returned as-is, whatever the
        // witness bytes; it can never be included twice.
        if g.included.contains_key(&txid) || g.mempool.iter().any(|(id, _)| *id == txid) {
            return Ok(txid);
        }
        if g.mempool.len() >= MEMPOOL_CAP {
            // Same stable reason as the node's mempool (no pool internals).
            return Err(BackendError::Rejected(Rejection {
                reason: "PoolFull".to_string(),
                detail: Some(json!({
                    "hint": "the mempool is full and this tx's fee rate is too low to enter; raise max_priority_fee_per_gas or retry later",
                })),
            }));
        }
        // Admission = simulation against head state plus already-pending txs of the sender.
        let mut sandbox = g.state.clone();
        let env = self.env(&g.head);
        for (_, p) in &g.mempool {
            let _ = apply_tx(&mut sandbox, &env, p);
        }
        apply_tx(&mut sandbox, &env, tx).map_err(|e| BackendError::Rejected(rejection(&e)))?;
        g.raw.insert(txid, tx.to_canonical_bytes());
        g.mempool.push((txid, tx.clone()));
        Ok(txid)
    }

    fn work(&self, payout: &Address) -> Result<Work, BackendError> {
        // A self-consistent v2 template (the mock has no PoW, so submissions are refused).
        if bbc_consensus::miner_pool::is_reserved_address(payout) {
            return Err(BackendError::Rejected(Rejection {
                reason: "ReservedAddress".to_string(),
                detail: None,
            }));
        }
        let head = self.head();
        let height = head.height.saturating_add(1);
        let outputs = [(
            *payout,
            bbc_consensus::emission::block_reward(&self.params, height),
        )];
        let leaves = [bbc_types::coinbase_id(
            self.params.chain_id,
            height,
            &outputs,
        )];
        let header = bbc_types::BlockHeader {
            version: bbc_types::header::HEADER_VERSION,
            chain_id: self.params.chain_id,
            height,
            prev_id: head.id,
            timestamp: head
                .timestamp
                .saturating_add(self.params.target_block_time_secs),
            tx_root: bbc_crypto::hash::merkle_root(&leaves),
            state_root: Hash32::ZERO,
            receipts_root: bbc_crypto::hash::merkle_root(&[]),
            target: self.params.pow_limit,
            base_fee: next_base_fee(&self.params, head.base_fee, head.gas_used),
            gas_used: 0,
            gas_limit: self.params.block_gas_limit,
            nonce: 0,
            mix_hash: Hash32::ZERO,
        };
        let template = tagged_hash("BBC/v1/mock-template", &[header.id().as_bytes()]);
        Ok(Work::build(
            &self.params,
            &self.genesis_id(),
            &template,
            header,
            &outputs,
            &[],
        ))
    }

    fn submit_work(&self, _t: &Hash32, _n: u64, _m: &Hash32) -> Result<WorkResult, BackendError> {
        // No PoW in the mock: every submission is reported invalid (T2/T8 implement this).
        Ok(WorkResult {
            status: "invalid".to_string(),
        })
    }

    fn peers(&self) -> Vec<String> {
        Vec::new()
    }

    fn stake_positions(
        &self,
        cursor: Option<&Address>,
        limit: usize,
    ) -> Option<crate::backend::StakePositionsPage> {
        let g = self.lock();
        let vs = bbc_runtime::vault::load_state(&g.state).ok()?;
        let acc = vs.acc.acc_per_share;
        let network = self.params.network;
        let height = g.head.height;
        let (rows, next) = bbc_runtime::vault::positions_page(&g.state, cursor, limit);
        let items = rows
            .into_iter()
            .map(|(a, p)| {
                let fresh = bbc_consensus::vault::pending(p.effective, acc, p.debt_scaled)?;
                Some(crate::backend::StakePositionInfo {
                    address: a.encode(network),
                    address_hex: Hash32(a.0).to_hex(),
                    effective: p.effective.to_string(),
                    warming: p.warming.to_string(),
                    warm_at: p.warm_at,
                    unbonding: p.unbonding.to_string(),
                    unbond_at: p.unbond_at,
                    claimable: p.owed.checked_add(fresh)?.to_string(),
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(crate::backend::StakePositionsPage {
            height,
            total_effective: vs.acc.total_effective.to_string(),
            items,
            next_cursor: next.map(|a| Hash32(a.0).to_hex()),
        })
    }
}

/// Stable names for VM errors in API responses.
pub fn vm_error_name(e: &VmError) -> &'static str {
    match e {
        VmError::OutOfGas => "OutOfGas",
        VmError::InvalidModule(_) => "InvalidModule",
        VmError::BadEntry => "BadEntry",
        VmError::Trap => "Trap",
        VmError::Revert(_) => "Reverted",
        VmError::ReentrancyDenied => "ReentrancyDenied",
        VmError::CallDepth => "CallDepth",
        VmError::LimitExceeded(_) => "LimitExceeded",
        VmError::InsufficientFunds => "InsufficientFunds",
        VmError::NoContract => "NoContract",
        VmError::NativeFailed => "NativeFailed",
        VmError::ReservedAddress => "ReservedAddress",
        VmError::Host | VmError::NotImplemented => "Internal",
    }
}
