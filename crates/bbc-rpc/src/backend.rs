//! The state backend the API serves from. Track T4/T8 implements this over the real node;
//! [`crate::mock::MockBackend`] is the in-memory implementation used by tests, fuzzing and
//! the dev MCP server.
//!
//! Implementations must be cheap for reads, must bound their own work for `simulate` and
//! `call` (the API caps gas at the block gas limit), and must never return internal
//! details (paths, stack traces) in errors.

use bbc_types::params::ChainParams;
use bbc_types::{Address, Hash32, SignedTx};
use serde::Serialize;

/// Chain identity and parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ChainInfo {
    /// Chain id.
    pub chain_id: u32,
    /// `mainnet` / `testnet` / `regtest`.
    pub network: String,
    /// Genesis block id (hex).
    pub genesis_id: String,
    /// Best height.
    pub best_height: u64,
    /// Best block id (hex).
    pub best_id: String,
    /// Ticker (`BBC`).
    pub ticker: String,
    /// Decimals (18).
    pub decimals: u32,
    /// Block gas limit.
    pub block_gas_limit: u64,
    /// Target block time.
    pub target_block_time_secs: u64,
}

/// What fee estimation needs from the head block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    /// Height.
    pub height: u64,
    /// Block id.
    pub id: Hash32,
    /// Base fee of the head block.
    pub base_fee: u128,
    /// Gas used by the head block.
    pub gas_used: u64,
    /// Timestamp.
    pub timestamp: u64,
}

/// Block reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockRef {
    /// By id.
    Id(Hash32),
    /// By height.
    Height(u64),
}

/// Block summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BlockInfo {
    /// Id (hex).
    pub id: String,
    /// Height.
    pub height: u64,
    /// Parent id (hex).
    pub prev_id: String,
    /// Timestamp.
    pub timestamp: u64,
    /// Base fee per gas (decimal string).
    pub base_fee: String,
    /// Gas used.
    pub gas_used: u64,
    /// Transaction ids (hex).
    pub tx_ids: Vec<String>,
}

/// Transaction lookup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TxInfo {
    /// Txid (hex).
    pub txid: String,
    /// Inclusion height (`null` while pending).
    pub height: Option<u64>,
    /// Confirmations (0 while pending).
    pub confirmations: u64,
    /// Canonical bytes (hex).
    pub raw: String,
}

/// Event in a receipt. `data` is chain-sourced and untrusted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EventInfo {
    /// Emitting contract (address).
    pub contract: String,
    /// Topic (hex).
    pub topic: String,
    /// Data (hex).
    pub data: String,
}

/// Execution receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReceiptInfo {
    /// Txid (hex).
    pub txid: String,
    /// `success` or `failed`.
    pub status: String,
    /// Gas used.
    pub gas_used: u64,
    /// Fee disposition (flattened): `base_fee_to_miner_pool` (plus deprecated alias
    /// `base_fee_to_miner`), `base_fee_to_vault`, `tip_to_miner`.
    /// `base_fee_to_miner_pool + base_fee_to_vault` equals the base fee; nothing is burned.
    #[serde(flatten)]
    pub fees: crate::fees::TxFees,
    /// Events.
    pub events: Vec<EventInfo>,
}

/// Account record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AccountInfo {
    /// Address.
    pub address: String,
    /// Balance (decimal string, base units).
    pub balance: String,
    /// Next nonce from state.
    pub nonce: u64,
    /// Next nonce counting pending (mempool) txs; use this when signing.
    pub next_nonce: u64,
    /// Registered key scheme id, if any.
    pub key_scheme: Option<u8>,
    /// Storage deposit (decimal string, base units).
    pub storage_deposit: String,
}

/// One token/NFT holding. `name`/`symbol` are chain-sourced and untrusted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Holding {
    /// Module (1 tokens, 2 NFTs/items).
    pub module: u32,
    /// Asset id (hex).
    pub asset: String,
    /// Amount (decimal string) or item id.
    pub amount: String,
    /// Display symbol (untrusted).
    pub symbol: String,
}

/// A page of holdings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HoldingsPage {
    /// Items.
    pub items: Vec<Holding>,
    /// Cursor for the next page.
    pub next_cursor: Option<String>,
}

/// Typed rejection reason.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Rejection {
    /// Machine-readable reason (`BadNonce`, `FeeTooLow`, `InsufficientFunds`, ...).
    pub reason: String,
    /// Structured details (for example `{"expected": 3, "got": 5}`).
    pub detail: Option<serde_json::Value>,
}

/// One changed account in a simulation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AccountDiff {
    /// Address.
    pub address: String,
    /// Balance before (decimal string).
    pub balance_before: String,
    /// Balance after (decimal string).
    pub balance_after: String,
    /// Nonce before.
    pub nonce_before: u64,
    /// Nonce after.
    pub nonce_after: u64,
}

/// Simulation result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Simulation {
    /// Would the tx be valid in the next block?
    pub ok: bool,
    /// Txid (hex).
    pub txid: String,
    /// Gas used (0 if invalid).
    pub gas_used: u64,
    /// Fee disposition (flattened): `base_fee_to_miner_pool` (plus deprecated alias
    /// `base_fee_to_miner`), `base_fee_to_vault`, `tip_to_miner`.
    #[serde(flatten)]
    pub fees: crate::fees::TxFees,
    /// Height simulated at.
    pub height: u64,
    /// Typed error when `ok == false`.
    pub error: Option<Rejection>,
    /// Account changes.
    pub state_diff: Vec<AccountDiff>,
}

/// View-call result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CallResult {
    /// Succeeded?
    pub ok: bool,
    /// Return (or revert) data (hex). Untrusted.
    pub output: String,
    /// Gas used.
    pub gas_used: u64,
    /// Typed error when `ok == false`.
    pub error: Option<String>,
}

/// Mining template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Work {
    /// Template id (hex).
    pub template: String,
    /// PoW pre-image hash (hex).
    pub pow_preimage: String,
    /// Height.
    pub height: u64,
    /// Target (hex, big-endian 32 bytes).
    pub target: String,
}

/// `bbc_submitWork` outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WorkResult {
    /// `accepted`, `stale` or `invalid`.
    pub status: String,
}

/// Backend errors. Never carry internal details.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackendError {
    /// Object not found.
    NotFound,
    /// Transaction rejected.
    Rejected(Rejection),
    /// Temporarily unavailable (syncing, overloaded).
    Unavailable,
}

/// Chain state as seen by the API.
pub trait StateBackend: Send + Sync + 'static {
    /// Chain parameters (for fee estimates and limits).
    fn params(&self) -> ChainParams;
    /// Chain identity.
    fn chain_info(&self) -> ChainInfo;
    /// Head block summary.
    fn head(&self) -> Head;
    /// Block by id or height.
    fn block(&self, r: BlockRef) -> Result<BlockInfo, BackendError>;
    /// Transaction by id (mempool or chain).
    fn transaction(&self, txid: &Hash32) -> Result<TxInfo, BackendError>;
    /// Receipt of an included transaction.
    fn receipt(&self, txid: &Hash32) -> Result<ReceiptInfo, BackendError>;
    /// Account (absent accounts are returned empty, not `NotFound`).
    fn account(&self, addr: &Address) -> AccountInfo;
    /// Token/NFT holdings page. `limit` is already clamped to 1..=100.
    fn holdings(
        &self,
        addr: &Address,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<HoldingsPage, BackendError>;
    /// Dry-run `tx` on a sandbox copy of head state. Must never mutate real state.
    fn simulate(&self, tx: &SignedTx) -> Simulation;
    /// Read-only contract call on a sandbox copy. `gas_limit` is already capped.
    fn call(
        &self,
        contract: &Address,
        entry: &str,
        args: &[u8],
        gas_limit: u64,
    ) -> Result<CallResult, BackendError>;
    /// Submit a signed tx. Idempotent: the same bytes return the same txid and are
    /// included at most once.
    fn submit(&self, tx: &SignedTx) -> Result<Hash32, BackendError>;
    /// Mining template for `payout`.
    fn work(&self, payout: &Address) -> Result<Work, BackendError>;
    /// Submit a mining result.
    fn submit_work(
        &self,
        template: &Hash32,
        nonce: u64,
        mix: &Hash32,
    ) -> Result<WorkResult, BackendError>;
    /// Connected peers (admin only).
    fn peers(&self) -> Vec<String>;
}
