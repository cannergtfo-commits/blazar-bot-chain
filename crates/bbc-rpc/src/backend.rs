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
    /// Reorg guard and confirmation guidance of this node (`None` on the mock).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finality: Option<FinalityInfo>,
    /// Archive vs pruned storage (`None` on the mock).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage: Option<StorageInfo>,
}

/// How this node stores block bodies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StorageInfo {
    /// `true`: old bodies and events are dropped; headers and snapshots stay.
    pub prune: bool,
    /// Newest bodies kept (`0` in archive mode).
    pub keep_blocks: u64,
    /// Lowest height whose body is still stored (`0` = from genesis).
    pub bodies_from_height: u64,
}

/// The node's reorg guard (node policy, DECISIONS W3-15) and the confirmation count it
/// implies. Wallets, exchanges and swap bots wait for `recommended_confirmations`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FinalityInfo {
    /// The node refuses reorgs that would disconnect more active blocks than this.
    pub max_reorg_depth: u64,
    /// Confirmations to wait before treating a payment as final on this node
    /// (`max_reorg_depth + 20`; always more than `max_reorg_depth`).
    pub recommended_confirmations: u64,
    /// Whether the guard is enforced now (off during initial sync, when unanchored, …).
    pub reorg_guard_enforced: bool,
    /// Why it is on or off: `enforced`, `recovering`, `ibd`, `below_min_chain_work`,
    /// `checkpoint_pending`, or `unanchored` (neither `min_chain_work` nor a checkpoint).
    pub reorg_guard_reason: String,
    /// Deep reorgs refused since the node started (non-zero: see `bbc_getReorgAlerts`).
    pub reorgs_refused: u64,
}

/// One reorg-guard alert (`bbc_getReorgAlerts`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReorgAlertInfo {
    /// Sequence number (monotonic since start; poll with it to see new alerts).
    pub seq: u64,
    /// Unix seconds (node clock).
    pub unix_time: u64,
    /// `deep_reorg_refused`, `operator_invalidate` or `operator_reconsider`.
    pub kind: String,
    /// Last block shared by the active chain and the branch.
    pub fork_height: u64,
    /// Active blocks the switch would disconnect (refused) or did disconnect (operator).
    pub depth: u64,
    /// Guard depth at the time.
    pub max_reorg_depth: u64,
    /// Active tip height at the time.
    pub active_height: u64,
    /// Active tip id (hex).
    pub active_tip: String,
    /// First block of the branch (hex).
    pub branch_root: String,
    /// Tip of the refused branch (hex).
    pub branch_tip: String,
    /// Height of `branch_tip`.
    pub branch_height: u64,
    /// Headers removed from / restored to the header tree.
    pub headers: u64,
}

/// Fee-market / concentration monitor (`bbc_getEconomicsMonitor`, R-FM-M1, SPEC §4.8.2).
/// Shares are basis points (1/10,000). Amounts are decimal base-unit strings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct EconomicsMonitorInfo {
    /// First and last height of the window (active chain, genesis excluded).
    pub from_height: u64,
    /// Last height (the tip).
    pub to_height: u64,
    /// Blocks in the window.
    pub blocks: u64,
    /// Blocks with `gas_used > gas_limit / gas_elasticity` (above the base-fee target).
    pub above_target_blocks: u64,
    /// Blocks with `gas_used >= 95%` of `gas_limit`.
    pub full_blocks: u64,
    /// Mean utilisation of the target (`gas_used / target`, bps; 10,000 = at target).
    pub mean_target_utilisation_bps: u64,
    /// Base fee of the first and the last block of the window.
    pub base_fee_first: String,
    /// See `base_fee_first`.
    pub base_fee_last: String,
    /// Up to 10 miners (coinbase payout of the largest output), most blocks first.
    pub miners: Vec<MinerShareInfo>,
    /// Effective vault stake (warmed up, earning).
    pub stake_total_effective: String,
    /// Addresses with effective stake.
    pub stakers: u64,
    /// Share of effective stake held by the top 1 / 5 / 10 addresses (bps).
    pub stake_top1_bps: u64,
    /// See `stake_top1_bps`.
    pub stake_top5_bps: u64,
    /// See `stake_top1_bps`.
    pub stake_top10_bps: u64,
    /// Up to 10 largest stakers.
    pub top_stakers: Vec<StakerShareInfo>,
    /// Addresses that are both a top-10 miner payout and a top-10 staker (a lower bound
    /// on miner/staker correlation: one entity may use different addresses).
    pub miner_staker_overlap: Vec<String>,
    /// Alert codes, empty when nothing crosses a threshold: `stake_top1_over_25pct`,
    /// `miner_over_25pct`, `miner_over_50pct`, `full_blocks_one_miner`,
    /// `base_fee_pressure_one_miner`, `miner_staker_overlap`.
    pub alerts: Vec<String>,
}

/// One miner's share of the window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MinerShareInfo {
    /// Payout address.
    pub address: String,
    /// Blocks mined.
    pub blocks: u64,
    /// Share of the window (bps).
    pub share_bps: u64,
    /// Of which above the base-fee target.
    pub above_target_blocks: u64,
    /// Of which full.
    pub full_blocks: u64,
}

/// One holder-staking position (`bbc_getStakePositions`). Amounts are base-unit decimal strings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StakePositionInfo {
    /// Staker address (bech32m).
    pub address: String,
    /// The same address as 64 lowercase hex characters.
    pub address_hex: String,
    /// Earning stake (warmed up).
    pub effective: String,
    /// Stake still warming up.
    pub warming: String,
    /// Height at which warming stake becomes effective.
    pub warm_at: u64,
    /// Stake in its unbonding delay.
    pub unbonding: String,
    /// Height from which unbonding stake can be withdrawn.
    pub unbond_at: u64,
    /// Native fee rewards claimable now.
    pub claimable: String,
}

/// One cursor-paged slice of holder-staking positions (`bbc_getStakePositions`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StakePositionsPage {
    /// Chain tip height at which this page was read.
    pub height: u64,
    /// Total effective vault stake across all stakers (base units).
    pub total_effective: String,
    /// Positions in ascending raw-address order.
    pub items: Vec<StakePositionInfo>,
    /// Opaque cursor (64-hex address) to pass as `cursor` for the next page, or `null`.
    pub next_cursor: Option<String>,
}

/// One staker's share of effective stake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StakerShareInfo {
    /// Staker address.
    pub address: String,
    /// Effective stake (base units).
    pub effective: String,
    /// Share of total effective stake (bps).
    pub share_bps: u64,
}

/// Reorg guard status (`bbc_getReorgAlerts`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReorgStatusInfo {
    /// Guard depth.
    pub max_reorg_depth: u64,
    /// `max_reorg_depth + 20`.
    pub recommended_confirmations: u64,
    /// Enforced now.
    pub enforced: bool,
    /// Why it is on or off (same strings as `FinalityInfo::reorg_guard_reason`).
    pub reason: String,
    /// Deep reorgs refused since start.
    pub refused_total: u64,
    /// Unverified deep-fork headers refused before PoW since start (no alert).
    pub deep_headers_refused: u64,
    /// Unix time of the last refused reorg.
    pub last_refused_unix: Option<u64>,
    /// Parked branches remembered.
    pub parked_branches: u64,
    /// Operator invalidations in force.
    pub operator_invalidated: u64,
    /// Alerts, newest first (at most 64).
    pub alerts: Vec<ReorgAlertInfo>,
    /// Anchor candidate for a release / config pin (pre-beta): the active block
    /// `recommended_confirmations` below the tip, its id and cumulative chain work. An
    /// operator who trusts this node's chain pins it as `checkpoint = [height, "id"]` and
    /// `min_chain_work = "chain_work"` (or in the release tables), so fresh nodes are
    /// anchored and the reorg guard protects them. `None` while the chain is shorter.
    pub anchor: Option<AnchorInfo>,
}

/// See [`ReorgStatusInfo::anchor`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AnchorInfo {
    /// Height of the candidate block.
    pub height: u64,
    /// Its id (hex).
    pub id: String,
    /// Cumulative chain work up to and including it (64 hex digits, big-endian).
    pub chain_work: String,
}

/// Result of `admin_invalidateBlock` / `admin_reconsiderBlock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OperatorResult {
    /// Block acted on (hex): the record root for a reconsider.
    pub block: String,
    /// Its height.
    pub height: u64,
    /// Active blocks disconnected.
    pub disconnected: u64,
    /// Active blocks connected afterwards.
    pub connected: u64,
    /// Headers removed (invalidate) or restored from local block files (reconsider).
    pub headers: u64,
    /// Active tip height afterwards.
    pub tip_height: u64,
    /// Active tip afterwards (hex).
    pub tip: String,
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
    /// Every header field (enough to recompute the block id and re-check the PoW).
    /// `None` only on backends without real headers (the mock).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<HeaderInfo>,
    /// Coinbase payouts and the fee totals they are checked against (`None` for genesis
    /// and on the mock).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coinbase: Option<CoinbaseInfo>,
}

/// A full block header. `id = tagged_hash("BBC/v1/header", raw)`; the PoW pre-image is
/// `pow_preimage = tagged_hash("BBC/v1/pow-header", raw without nonce and mix_hash)`
/// (docs/ENCODING.md). Chain-sourced: verify, don't trust.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HeaderInfo {
    /// Header format version.
    pub version: u32,
    /// Chain id.
    pub chain_id: u32,
    /// Height.
    pub height: u64,
    /// Parent id (hex).
    pub prev_id: String,
    /// Unix seconds.
    pub timestamp: u64,
    /// `merkle_root([coinbase_id, wtxid...])` (hex).
    pub tx_root: String,
    /// Post-state root (hex).
    pub state_root: String,
    /// Receipts root (hex).
    pub receipts_root: String,
    /// PoW target (hex, big-endian 32 bytes): valid iff `pow_value <= target`.
    pub target: String,
    /// Base fee per gas (decimal string).
    pub base_fee: String,
    /// Gas used.
    pub gas_used: u64,
    /// Gas limit.
    pub gas_limit: u64,
    /// PoW nonce.
    pub nonce: u64,
    /// PoW mix digest (hex).
    pub mix_hash: String,
    /// PoW pre-image hash (hex), what the miner hashed with `nonce`.
    pub pow_preimage: String,
    /// Canonical header bytes (hex); the block id is the tagged hash of these.
    pub raw: String,
}

/// Coinbase of a block. Consensus (`settle_coinbase`) checks
/// `paid <= subsidy + pool_release + tips` and claims in the order tips, then the pool
/// release, then new subsidy. `pool_release` depends on the parent's pool balance, which
/// the node does not keep per block, so the release/subsidy split of
/// `paid_from_pool_and_subsidy` is not served.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CoinbaseInfo {
    /// Payout outputs in block order (address, decimal base units).
    pub outputs: Vec<WorkOutput>,
    /// Sum of the outputs.
    pub paid: String,
    /// Block subsidy this height is entitled to (`block_reward(height)`).
    pub subsidy: String,
    /// Sum of the block's tx tips (claimable only by this coinbase; unclaimed go to the
    /// vault).
    pub tips: String,
    /// Part of `paid` that claimed tips (`min(paid, tips)`).
    pub tips_paid: String,
    /// The rest of `paid`: pool release first, then new subsidy.
    pub paid_from_pool_and_subsidy: String,
    /// Miner half of the block's base fees, credited to the miner pool.
    pub base_fee_to_miner_pool: String,
    /// Vault half of the block's base fees.
    pub base_fee_to_vault: String,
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
    /// Position of the event in its transaction (emission order, 0-based).
    pub index: u32,
    /// Emitting contract (address).
    pub contract: String,
    /// Topic (hex).
    pub topic: String,
    /// Data (hex).
    pub data: String,
}

impl EventInfo {
    /// API form of a runtime event.
    pub fn from_event(index: usize, e: &bbc_runtime::Event, network: bbc_types::Network) -> Self {
        EventInfo {
            index: u32::try_from(index).unwrap_or(u32::MAX),
            contract: e.contract.encode(network),
            topic: e.topic.to_hex(),
            data: hex::encode(&e.data),
        }
    }
}

/// Max blocks one `bbc_getLogs` call may scan (`to_height - from_height + 1`).
pub const MAX_LOG_BLOCK_RANGE: u64 = 1_000;
/// Max logs per `bbc_getLogs` page (each at most 4 KiB of data, so ≤ ~2.2 MiB of JSON).
pub const MAX_LOGS_PER_PAGE: usize = 256;
/// Default `bbc_getLogs` page size.
pub const DEFAULT_LOGS_PER_PAGE: usize = 100;

/// Position of a log in the chain: block height, transaction index, event index.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct LogPos {
    /// Block height.
    pub height: u64,
    /// Transaction index in the block.
    pub tx: u32,
    /// Event index in the transaction.
    pub log: u32,
}

impl LogPos {
    /// Opaque cursor text: `<height>-<tx>-<log>`.
    pub fn to_cursor(self) -> String {
        format!("{}-{}-{}", self.height, self.tx, self.log)
    }
    /// Parse a cursor produced by [`Self::to_cursor`] (strict decimal, no signs/spaces).
    pub fn parse_cursor(s: &str) -> Option<LogPos> {
        if s.len() > 64 {
            return None;
        }
        let mut it = s.split('-');
        let mut num = |max: u64| -> Option<u64> {
            let p = it.next()?;
            if p.is_empty() || p.len() > 20 || !p.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            p.parse::<u64>().ok().filter(|v| *v <= max)
        };
        let height = num(u64::MAX)?;
        let tx = u32::try_from(num(u64::from(u32::MAX))?).ok()?;
        let log = u32::try_from(num(u64::from(u32::MAX))?).ok()?;
        if it.next().is_some() {
            return None;
        }
        Some(LogPos { height, tx, log })
    }
}

/// A validated `bbc_getLogs` query (the API enforces the range and page caps).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogQuery {
    /// First block height (inclusive).
    pub from_height: u64,
    /// Last block height (inclusive); `to_height - from_height < MAX_LOG_BLOCK_RANGE`.
    pub to_height: u64,
    /// Only events emitted by this contract.
    pub contract: Option<Address>,
    /// Only events with this topic.
    pub topic: Option<Hash32>,
    /// Page size, 1..=[`MAX_LOGS_PER_PAGE`].
    pub limit: usize,
    /// Resume position (from a previous page's `next_cursor`); within the range.
    pub start: LogPos,
}

/// One log returned by `bbc_getLogs`. `data` is chain-sourced and untrusted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LogInfo {
    /// Block height.
    pub height: u64,
    /// Block id (hex).
    pub block_id: String,
    /// Transaction id (hex).
    pub txid: String,
    /// Transaction index in the block.
    pub tx_index: u32,
    /// The event itself (`index` = position in the transaction).
    #[serde(flatten)]
    pub event: EventInfo,
}

/// A page of logs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LogsPage {
    /// Matching logs in chain order.
    pub items: Vec<LogInfo>,
    /// Pass back as `cursor` (same range and filters) for the next page; `null` when the
    /// range is exhausted.
    pub next_cursor: Option<String>,
    /// Scanned range (inclusive), clamped to the best height.
    pub from_height: u64,
    /// Last height scanned.
    pub to_height: u64,
    /// Heights in the scanned range whose events this node cannot serve (the stored
    /// events file is missing or failed the receipts-root check; HoS W3-F). Their logs
    /// are **not** in `items` and their absence is not evidence that none were emitted.
    /// Omitted when empty. Never contains unauthenticated data.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unavailable_blocks: Vec<u64>,
}

/// Shared pagination/filter logic for `bbc_getLogs`, so every backend pages identically.
/// Feed blocks in increasing height order with [`Self::push_block`] until it returns
/// `false`, then call [`Self::finish`].
#[derive(Debug)]
pub struct LogCollector {
    q: LogQuery,
    network: bbc_types::Network,
    items: Vec<LogInfo>,
    next: Option<LogPos>,
    unavailable: Vec<u64>,
}

impl LogCollector {
    /// Collector for `q`.
    pub fn new(q: LogQuery, network: bbc_types::Network) -> Self {
        LogCollector {
            q,
            network,
            items: Vec::new(),
            next: None,
            unavailable: Vec::new(),
        }
    }

    /// Record that block `height` was scanned but its events cannot be served (W3-F).
    /// The rest of the range is still served.
    pub fn mark_unavailable(&mut self, height: u64) {
        self.unavailable.push(height);
    }

    /// Add one block's events (per transaction, in block order). Returns `false` once the
    /// page is full (the position of the next match is remembered as the cursor).
    pub fn push_block(
        &mut self,
        height: u64,
        block_id: &Hash32,
        txs: &[(Hash32, &[bbc_runtime::Event])],
    ) -> bool {
        for (ti, (txid, evs)) in txs.iter().enumerate() {
            let tx = u32::try_from(ti).unwrap_or(u32::MAX);
            for (li, e) in evs.iter().enumerate() {
                let pos = LogPos {
                    height,
                    tx,
                    log: u32::try_from(li).unwrap_or(u32::MAX),
                };
                if pos < self.q.start
                    || self.q.contract.is_some_and(|c| c != e.contract)
                    || self.q.topic.is_some_and(|t| t != e.topic)
                {
                    continue;
                }
                if self.items.len() >= self.q.limit {
                    self.next = Some(pos);
                    return false;
                }
                self.items.push(LogInfo {
                    height,
                    block_id: block_id.to_hex(),
                    txid: txid.to_hex(),
                    tx_index: tx,
                    event: EventInfo::from_event(li, e, self.network),
                });
            }
        }
        true
    }

    /// Stop early on a backend budget (bytes / time): unless the page already ended, the
    /// cursor resumes at the start of block `height` (the first block not scanned).
    pub fn resume_at(&mut self, height: u64) {
        if self.next.is_none() {
            let pos = LogPos {
                height,
                tx: 0,
                log: 0,
            };
            if pos > self.q.start {
                self.next = Some(pos);
            }
        }
    }

    /// The page; `scanned_to` is the last height actually examined.
    pub fn finish(self, scanned_to: u64) -> LogsPage {
        LogsPage {
            items: self.items,
            next_cursor: self.next.map(LogPos::to_cursor),
            from_height: self.q.from_height,
            to_height: scanned_to,
            unavailable_blocks: self.unavailable,
        }
    }

    /// The query.
    pub fn query(&self) -> &LogQuery {
        &self.q
    }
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
    /// Contract events in emission order (empty on failure). Chain-sourced, untrusted.
    pub events: Vec<EventInfo>,
    /// `false` when this node cannot serve the events (they were not stored, or the
    /// stored copy failed the receipts-root check); `events` is then empty and is **not**
    /// evidence that none were emitted.
    pub events_available: bool,
    /// Address of the contract a successful deploy created (bech32m), else `null`.
    pub contract_address: Option<String>,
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
    /// Part of `balance` that is immature coinbase at the next block (SPEC §4.6): it
    /// cannot pay fees or value yet (decimal string, base units).
    pub locked: String,
    /// `balance - locked`: what a tx sent now may spend (decimal string, base units).
    pub spendable: String,
    /// Code hash of a contract account (`H("BBC/v1/contract-code", wasm)`, hex), else `null`.
    /// The contract's address commits to it (`contract_address(deployer, salt,
    /// code_hash)`) and contract code is immutable, so a client can check "this address
    /// runs exactly that wasm" by comparing it with the hash of the reviewed build
    /// (review HT-a).
    pub code_hash: Option<String>,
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
    /// Module 1 token decimals (fixed at creation). Omitted for NFTs/items.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decimals: Option<u8>,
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
    /// Storage deposit (decimal base units) the tx would lock with an unlimited
    /// `max_storage_deposit`: sign at least this much (T3). `"0"` when invalid.
    pub storage_deposit_needed: String,
    /// Typed error when `ok == false`.
    pub error: Option<Rejection>,
    /// Receipt status the tx would get when `ok` (`success`, `reverted`, `out_of_gas`,
    /// `failed`, `storage_deposit_limit`, `vault_failed`); `null` when invalid.
    pub status: Option<String>,
    /// Revert data (hex) when `status == "reverted"`. Untrusted contract output.
    pub revert_data: Option<String>,
    /// Account changes.
    pub state_diff: Vec<AccountDiff>,
}

/// Wasm custom section name for advisory contract metadata.
pub const ABI_SECTION: &str = "bbc.abi";
/// Max `bbc.abi` section bytes parsed by RPC.
pub const MAX_ABI_BYTES: usize = 16 * 1024;
/// Max JSON object keys accepted in `bbc.abi`.
pub const MAX_ABI_KEYS: usize = 32;
/// Max UTF-8 bytes of any string value nested in `bbc.abi`.
pub const MAX_ABI_STRING: usize = 1024;
/// Max JSON nesting depth in `bbc.abi`.
pub const MAX_ABI_DEPTH: usize = 6;

/// Advisory contract metadata from the `bbc.abi` custom section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ContractMetadata {
    /// Contract address.
    pub address: String,
    /// Code hash (`H("BBC/v1/contract-code", wasm)`).
    pub code_hash: String,
    /// Whether a `bbc.abi` section was present.
    pub present: bool,
    /// Parsed JSON object when the section is valid and within limits.
    pub abi: Option<serde_json::Value>,
    /// Optional source hash from the ABI (`source_hash` field), 64 lowercase hex.
    pub source_hash: Option<String>,
    /// Parse error if the section is present but not usable. Untrusted contract data.
    pub parse_error: Option<String>,
}

fn abi_value_ok(v: &serde_json::Value, depth: usize) -> bool {
    if depth > MAX_ABI_DEPTH {
        return false;
    }
    match v {
        serde_json::Value::String(s) => s.len() <= MAX_ABI_STRING,
        serde_json::Value::Array(a) => {
            a.len() <= 64 && a.iter().all(|x| abi_value_ok(x, depth.saturating_add(1)))
        }
        serde_json::Value::Object(m) => {
            m.len() <= MAX_ABI_KEYS
                && m.iter()
                    .all(|(k, x)| k.len() <= 64 && abi_value_ok(x, depth.saturating_add(1)))
        }
        _ => true,
    }
}

fn valid_source_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Parse `bbc.abi` from stored wasm. Never fails the contract; a bad section is
/// reported in `parse_error`. Strings are untrusted chain data.
pub fn parse_contract_metadata(address: &str, code_hash: &str, code: &[u8]) -> ContractMetadata {
    let sections = bbc_vm::custom_sections(code, ABI_SECTION);
    let fail = |why: &str| ContractMetadata {
        address: address.to_string(),
        code_hash: code_hash.to_string(),
        present: true,
        abi: None,
        source_hash: None,
        parse_error: Some(why.to_string()),
    };
    match sections.as_slice() {
        [] => ContractMetadata {
            address: address.to_string(),
            code_hash: code_hash.to_string(),
            present: false,
            abi: None,
            source_hash: None,
            parse_error: None,
        },
        [data] => {
            if data.len() > MAX_ABI_BYTES {
                return fail("bbc.abi too large");
            }
            match serde_json::from_slice::<serde_json::Value>(data) {
                Ok(v) if v.is_object() && abi_value_ok(&v, 0) => {
                    let source_hash = match v.get("source_hash") {
                        None => None,
                        Some(serde_json::Value::String(s)) if valid_source_hash(s) => {
                            Some(s.clone())
                        }
                        Some(_) => return fail("source_hash must be 64 lowercase hex"),
                    };
                    ContractMetadata {
                        address: address.to_string(),
                        code_hash: code_hash.to_string(),
                        present: true,
                        abi: Some(v),
                        source_hash,
                        parse_error: None,
                    }
                }
                Ok(_) => fail("bbc.abi must be a bounded JSON object"),
                Err(_) => fail("bbc.abi is not valid JSON"),
            }
        }
        _ => fail("duplicate bbc.abi section"),
    }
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

/// getwork wire version served by this crate (docs/MINING-RPC.md v2).
pub const WORK_VERSION: u32 = 2;

/// Header fields that feed the PoW pre-image (everything but `nonce` / `mix_hash`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WorkHeader {
    /// Header version.
    pub version: u32,
    /// Chain id (equals [`Work::chain_id`]).
    pub chain_id: u32,
    /// Height.
    pub height: u64,
    /// Parent id (hex).
    pub prev_id: String,
    /// Unix seconds.
    pub timestamp: u64,
    /// Body commitment (hex): `merkle_root([coinbase_id, wtxid...])`.
    pub tx_root: String,
    /// Post-state root (hex).
    pub state_root: String,
    /// Receipts root (hex).
    pub receipts_root: String,
    /// Target (hex, big-endian 32 bytes).
    pub target: String,
    /// Base fee per gas (decimal string).
    pub base_fee: String,
    /// Gas used.
    pub gas_used: u64,
    /// Gas limit.
    pub gas_limit: u64,
}

/// One coinbase payout in a template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WorkOutput {
    /// Recipient (bech32m).
    pub address: String,
    /// Amount (decimal base units).
    pub amount: String,
}

/// Coinbase of a template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WorkCoinbase {
    /// Outputs (all pay the requested payout address).
    pub outputs: Vec<WorkOutput>,
}

/// Mining template (getwork v2, docs/MINING-RPC.md). Every field is mandatory: a miner
/// checks network, chain id, genesis, algorithm, that the pre-image matches `header`, and
/// that the coinbase (paying only its address) is leaf 0 of `header.tx_root`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Work {
    /// [`WORK_VERSION`].
    pub version: u32,
    /// `mainnet` / `testnet` / `regtest`.
    pub network: String,
    /// Chain id.
    pub chain_id: u32,
    /// Genesis block id (hex).
    pub genesis_hash: String,
    /// `progpow-0.9.4-bbc` or `dev-sha3`.
    pub algo: String,
    /// `height / epoch_length`.
    pub epoch: u64,
    /// Template id (hex).
    pub template: String,
    /// PoW pre-image hash (hex) = `BlockHeader::pow_preimage_hash()` of `header`.
    pub pow_preimage: String,
    /// Height.
    pub height: u64,
    /// Target (hex, big-endian 32 bytes).
    pub target: String,
    /// Header fields.
    pub header: WorkHeader,
    /// Coinbase outputs.
    pub coinbase: WorkCoinbase,
    /// Merkle branch from the coinbase leaf to `header.tx_root`.
    pub coinbase_branch: Vec<String>,
    /// Number of `tx_root` leaves (coinbase included).
    pub tx_count: u64,
}

/// Name of the network as served by the API.
pub fn network_name(n: bbc_types::Network) -> &'static str {
    match n {
        bbc_types::Network::Mainnet => "mainnet",
        bbc_types::Network::Testnet => "testnet",
        bbc_types::Network::Regtest => "regtest",
    }
}

/// getwork `algo` string for `params`.
pub fn algo_name(params: &ChainParams) -> &'static str {
    params.pow.algo_name()
}

impl Work {
    /// Build a v2 template (same signature as the T6 proposal, so the miner's tests and
    /// fuzz targets call it unchanged). Sets `header.tx_root` to the Merkle root of
    /// `[coinbase_id(chain_id, height, outputs), tx_ids...]`, where `tx_ids` are the
    /// block's transaction leaves (wtxids, see `bbc_types::block`), zeroes nonce/mix and
    /// derives `pow_preimage` from the result, so the served branch always folds to the
    /// served `tx_root`. A caller holding a real block body must check that the returned
    /// `header.tx_root` equals its own (the node does).
    pub fn build(
        params: &ChainParams,
        genesis: &Hash32,
        template: &Hash32,
        header: bbc_types::BlockHeader,
        outputs: &[(Address, u128)],
        tx_ids: &[Hash32],
    ) -> Work {
        let mut leaves = Vec::with_capacity(tx_ids.len().saturating_add(1));
        leaves.push(bbc_types::coinbase_id(
            header.chain_id,
            header.height,
            outputs,
        ));
        leaves.extend_from_slice(tx_ids);
        let mut h = header;
        h.tx_root = bbc_crypto::hash::merkle_root(&leaves);
        h.nonce = 0;
        h.mix_hash = Hash32::ZERO;
        let target = hex::encode(h.target.to_be_bytes::<32>());
        Work {
            version: WORK_VERSION,
            network: network_name(params.network).to_string(),
            chain_id: params.chain_id,
            genesis_hash: genesis.to_hex(),
            algo: algo_name(params).to_string(),
            epoch: h
                .height
                .checked_div(params.progpow.epoch_length)
                .unwrap_or(0),
            template: template.to_hex(),
            pow_preimage: h.pow_preimage_hash().to_hex(),
            height: h.height,
            target: target.clone(),
            header: WorkHeader {
                version: h.version,
                chain_id: h.chain_id,
                height: h.height,
                prev_id: h.prev_id.to_hex(),
                timestamp: h.timestamp,
                tx_root: h.tx_root.to_hex(),
                state_root: h.state_root.to_hex(),
                receipts_root: h.receipts_root.to_hex(),
                target,
                base_fee: h.base_fee.to_string(),
                gas_used: h.gas_used,
                gas_limit: h.gas_limit,
            },
            coinbase: WorkCoinbase {
                outputs: outputs
                    .iter()
                    .map(|(a, v)| WorkOutput {
                        address: a.encode(params.network),
                        amount: v.to_string(),
                    })
                    .collect(),
            },
            coinbase_branch: bbc_crypto::hash::merkle_branch_first(&leaves)
                .iter()
                .map(Hash32::to_hex)
                .collect(),
            tx_count: u64::try_from(leaves.len()).unwrap_or(u64::MAX),
        }
    }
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
    /// An operator request the node refused (short, fixed reason; no internals).
    Refused(&'static str),
    /// A node-wide execution budget is spent right now (retry shortly; HoS W3-C).
    Busy,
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
    /// Dry-run an unsigned body. Never mutates state and is never broadcastable.
    fn simulate_unsigned(&self, body: &bbc_types::TxBody) -> Simulation {
        let _ = body;
        Simulation {
            ok: false,
            txid: String::new(),
            gas_used: 0,
            fees: crate::fees::TxFees::zero(self.params().network),
            height: 0,
            storage_deposit_needed: "0".to_string(),
            error: Some(Rejection {
                reason: "Unavailable".to_string(),
                detail: None,
            }),
            status: None,
            revert_data: None,
            state_diff: Vec::new(),
        }
    }
    /// Parsed `bbc.abi` metadata of a deployed contract, if any.
    fn contract_metadata(&self, addr: &Address) -> Result<ContractMetadata, BackendError> {
        let _ = addr;
        Err(BackendError::NotFound)
    }
    /// Contract logs matching `q` (range and page size already validated by the API).
    /// Backends without an event index answer `Unavailable`.
    fn logs(&self, q: &LogQuery) -> Result<LogsPage, BackendError> {
        let _ = q;
        Err(BackendError::Unavailable)
    }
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
    /// Reorg guard status and alerts (`None`: this backend has no guard).
    fn reorg_status(&self) -> Option<ReorgStatusInfo> {
        None
    }
    /// Fee-market / concentration monitor over the last `window` blocks (R-FM-M1;
    /// `None`: not available on this backend).
    fn economics_monitor(&self, _window: u64) -> Option<EconomicsMonitorInfo> {
        None
    }
    /// Cursor-paged holder-staking positions (`bbc_getStakePositions`).
    fn stake_positions(
        &self,
        _cursor: Option<&Address>,
        _limit: usize,
    ) -> Option<StakePositionsPage> {
        None
    }
    /// Operator: invalidate a block (operator listener only; see `ApiConfig`).
    fn invalidate_block(&self, _id: &Hash32) -> Result<OperatorResult, BackendError> {
        Err(BackendError::Unavailable)
    }
    /// Operator: reconsider a parked or invalidated block.
    fn reconsider_block(&self, _id: &Hash32) -> Result<OperatorResult, BackendError> {
        Err(BackendError::Unavailable)
    }
}
