//! Chain manager: header tree, active (executed) chain, state, mempool (T3/T8).
//!
//! * Headers first: every header goes through [`ChainManager::precheck_header`] (all cheap
//!   consensus checks with [`DeferPow`], the checkpoint floor, the max reorg depth and the
//!   [`PowGate`]), then full PoW off-lock ([`crate::powgate::HeaderVerifier`]), then
//!   [`ChainManager::insert_verified`] ([`PreVerified`]).
//! * Bodies are only accepted for known headers. A body that does not match its header's
//!   `tx_root` blames the **peer**, not the header (the header may still be valid with
//!   the right body). A body that matches but fails execution makes the header invalid:
//!   its subtree is removed.
//! * The active chain follows the most-work header chain whose bodies are all present and
//!   valid. Reorgs restore a bounded snapshot and replay; depth is capped.
//! * Reorg guard (node policy, DECISIONS W3-15): a more-work branch whose adoption would
//!   disconnect more than `max_reorg_depth` active blocks is parked (taken out of the
//!   header tree, its ids refused, an ERROR alert raised) instead of adopted. Operators
//!   recover from splits with [`ChainManager::invalidate_block`] /
//!   [`ChainManager::reconsider_block`] (docs/RUNBOOK-51.md).
//! * State is in memory (see [`crate::store`] for the persistence plan). Every
//!   `limits.state_snapshot_interval` blocks a persistent snapshot is written
//!   ([`crate::snapshot`]); start-up loads the newest valid one and replays only the
//!   tail ([`ChainManager::recover`]).

use crate::config::Limits;
use crate::powgate::{Decision, DeferPow, PowGate, PreVerified, Refusal};
use crate::reorg_guard::{AlertKind, Record, RecordKind, ReorgAlert, ReorgGuard, ReorgStatus};
pub use crate::snapshot::{ReceiptSummary, TxLoc};
use crate::store::ChainStore;
use bbc_consensus::chain::{ChainError, ChainIndex, InsertOutcome};
use bbc_consensus::coinbase::COINBASE_DUST_FLOOR;
use bbc_consensus::validate::median_time_past;
use bbc_consensus::{block_reward, try_next_base_fee, try_next_target};
use bbc_mempool::{Mempool, PoolError, PoolLimits, RejectCache};
use bbc_pow::PowAlgorithm;
use bbc_runtime::block::{check_header_commitments, load_pool};
use bbc_runtime::genesis::apply_genesis;
use bbc_runtime::{BlockEnv, Receipt, TxError, apply_block, apply_tx};
use bbc_state::{Journaled, MemoryState, StateView, StateWrite};
use bbc_types::block::{CoinbaseOutput, tx_root_leaves};
use bbc_types::encode::Canonical;
use bbc_types::params::ChainParams;
use bbc_types::{Address, Block, BlockHeader, Hash32, SignedTx};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Max bodies of one activation attempt (bounds work per call; the rest follows).
const MAX_CONNECT_PER_CALL: usize = 512;
/// Invalid block ids remembered.
const MAX_INVALID: usize = 10_000;

/// Genesis header for `params` with `state` already initialised by [`apply_genesis`].
pub fn genesis_header(params: &ChainParams, timestamp: u64, state: &MemoryState) -> BlockHeader {
    let mut h = BlockHeader {
        version: bbc_types::header::HEADER_VERSION,
        chain_id: params.chain_id,
        height: 0,
        prev_id: Hash32::ZERO,
        timestamp,
        tx_root: Hash32::ZERO,
        state_root: state.state_root(),
        receipts_root: bbc_crypto::hash::merkle_root(&[]),
        target: params.pow_limit,
        base_fee: params.min_base_fee,
        gas_used: 0,
        gas_limit: params.block_gas_limit,
        nonce: 0,
        mix_hash: Hash32::ZERO,
    };
    h.tx_root = bbc_crypto::hash::merkle_root(&tx_root_leaves(params.chain_id, 0, &[], &[]));
    // Mainnet only: the launch headline is committed in the genesis `mix_hash` (the genesis
    // has no PoW, so the field is free). Testnet / regtest keep ZERO (ids unchanged).
    if params.network == bbc_types::Network::Mainnet
        && let Some(m) = bbc_types::params::MAINNET_GENESIS_MESSAGE
    {
        h.mix_hash = bbc_types::params::genesis_message_commitment(m);
    }
    h
}

/// Why a header was not accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeaderReject {
    /// Parent unknown (ask the peer for headers).
    UnknownParent,
    /// Consensus-invalid (provable; ban).
    Invalid(String),
    /// Fork point deeper than the header depth bound ([`Limits::header_depth`]) below the
    /// best header tip (refused before PoW).
    TooDeep,
    /// The header is (or extends) a branch the reorg guard parked or the operator
    /// invalidated. Not provable: an honest peer on the other side of a split sends these.
    Parked,
    /// This header completed a more-work branch whose adoption would disconnect more than
    /// `max_reorg_depth` active blocks: the branch was parked (reorg guard). Not provable.
    ReorgRefused,
    /// Fork point below the checkpoint floor, or wrong id at the checkpoint height.
    Checkpoint,
    /// The PoW gate refused (no score: it may be honest, but we will not pay for it now).
    Gate(Refusal),
    /// Previously found invalid (or descends from one).
    KnownInvalid,
}

impl HeaderReject {
    /// Whether this proves the sender misbehaved.
    pub fn provable(&self) -> bool {
        matches!(
            self,
            HeaderReject::Invalid(_) | HeaderReject::Checkpoint | HeaderReject::KnownInvalid
        )
    }
}

/// Result of a precheck.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderPlan {
    /// Already stored.
    Known,
    /// Verify PoW, then [`ChainManager::insert_verified`].
    Verify(Decision),
}

/// Why a body was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockReject {
    /// Header not stored (send headers first).
    UnknownHeader,
    /// Body does not match the header (`tx_root`) or exceeds size caps: the sender lied.
    Mismatch,
    /// Body matches the header but is consensus-invalid: header subtree removed.
    Invalid(String),
    /// Storage failure.
    Store,
}

/// What start-up recovery did (logged by the node).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recovery {
    /// Active tip height afterwards.
    pub height: u64,
    /// Height of the persistent snapshot the state was loaded from (`None`: genesis).
    pub snapshot: Option<u64>,
    /// Blocks executed (the tail above the snapshot, or everything on a full replay).
    pub replayed: u64,
    /// Headers read from the header log.
    pub headers_from_log: u64,
    /// Headers read from block files (log missing, torn or behind).
    pub headers_from_blocks: u64,
    /// Header-log records near the tip ignored because their body is not stored (PB2-01:
    /// a withheld header never comes back from the log).
    pub headers_ignored: u64,
    /// Headers whose PoW was re-verified.
    pub pow_verified: u64,
    /// Snapshots rejected, newest first: (height, reason).
    pub rejected_snapshots: Vec<(u64, String)>,
    /// The stored tip could not be fully restored (missing or invalid block).
    pub truncated: bool,
    /// Older persistent snapshots on the stored chain also installed as in-memory reorg
    /// bases (N2), so a reorg below the loaded snapshot does not replay from genesis.
    pub extra_reorg_bases: usize,
}

/// Change of the active tip.
#[derive(Clone, Debug, Default)]
pub struct Activation {
    /// Blocks connected, oldest first.
    pub connected: Vec<Hash32>,
    /// Blocks disconnected, tip first.
    pub disconnected: Vec<Hash32>,
    /// Blocks found invalid (subtrees removed).
    pub invalid: Vec<Hash32>,
}

/// Operator chain-control failures (`admin_invalidateBlock` / `admin_reconsiderBlock`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperatorError {
    /// Unknown block (not in the header tree, or not a refused one for a reconsider).
    NotFound,
    /// Genesis cannot be invalidated.
    Genesis,
    /// The block is at or below the configured checkpoint on the active chain.
    Checkpoint,
    /// Too many operator invalidations in force (reconsider some first).
    TooMany,
    /// The state at the parent could not be rebuilt (nothing changed).
    ReplayFailed,
}

impl std::fmt::Display for OperatorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            OperatorError::NotFound => "unknown block (or not refused)",
            OperatorError::Genesis => "genesis cannot be invalidated",
            OperatorError::Checkpoint => "block is at or below the checkpoint",
            OperatorError::TooMany => "too many operator invalidations in force",
            OperatorError::ReplayFailed => "could not rebuild the parent state",
        })
    }
}

/// What an operator action did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperatorOutcome {
    /// The block acted on.
    pub block: Hash32,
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
    /// Active tip afterwards.
    pub tip: Hash32,
}

/// Admission failures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmitError {
    /// Already pending or known bad.
    Known,
    /// Pool policy refused it.
    Pool(PoolError),
    /// Invalid against head state.
    Invalid(TxError),
    /// `gas_limit` above the block gas limit: valid on its own but can never be mined, so
    /// it would sit in the pool and block the sender's later nonces until it expires
    /// (e2e BUG-3). Policy, not provable misbehaviour (peers are not penalised).
    GasAboveBlockLimit {
        /// The tx's gas limit.
        gas_limit: u64,
        /// The block gas limit.
        block_gas_limit: u64,
    },
    /// The sender's pending txs would carry more than [`MAX_PENDING_GAS_BLOCKS`] blocks'
    /// worth of `gas_limit` (HoS F1: bounds the admission dry runs and the pool's
    /// claim on future blocks per sender). Policy, not misbehaviour.
    SenderPendingGas {
        /// Σ `gas_limit` the sender may have pending.
        max_pending_gas: u64,
    },
}

/// Σ `gas_limit` of one sender's pending txs is capped at this many block gas limits.
pub const MAX_PENDING_GAS_BLOCKS: u64 = 2;

/// Re-admission of reorged-out txs (HoS E2R-d): dry-run gas spent per chain-lock hold
/// at the end of a reorg, in block gas limits. The rest waits in a backlog that later
/// admissions, templates and block connections drain [`READMIT_CHUNK_BLOCKS`] at a time.
pub const READMIT_GAS_BLOCKS: u64 = 2;
/// Backlog drained per later chain-lock hold (admission, template), in block gas limits.
pub const READMIT_CHUNK_BLOCKS: u64 = 1;
/// Wall-clock cap per re-admission step, whatever the gas estimate says.
pub const READMIT_TIME: Duration = Duration::from_millis(100);
/// Most reorged-out txs kept waiting for re-admission. When the cap is exceeded the
/// backlog is truncated by `(sender, nonce)` address order (the highest addresses are
/// dropped, not “older” entries; HoS E3-d). Their senders rebroadcast.
pub const MAX_READMIT_BACKLOG: usize = 65_536;

/// Most a tx can take from its sender's spendable balance: `gas_limit × max_fee_per_gas`
/// plus [`bbc_runtime::max_bbc_outflow`] (value, native-module amounts such as vault
/// stakes, channel escrow and BBC swap legs, and the signed `max_storage_deposit`; a
/// session `EXECUTE` counts its inner action). Policy for the pending chain (HoS F1,
/// E2R-f); stricter than the runtime's up-front `max fee + value`. `None` on overflow.
pub fn max_cost<S: StateView>(state: &S, tx: &SignedTx) -> Option<u128> {
    u128::from(tx.body.gas_limit)
        .checked_mul(tx.body.max_fee_per_gas)?
        .checked_add(bbc_runtime::max_bbc_outflow(state, tx)?)
}

/// A block template for mining.
#[derive(Clone, Debug)]
pub struct Template {
    /// The block (nonce/mix zero).
    pub block: Block,
    /// `tx_root` leaves.
    pub leaves: Vec<Hash32>,
}

/// The chain manager.
pub struct ChainManager {
    params: ChainParams,
    genesis: BlockHeader,
    genesis_id: Hash32,
    genesis_state: MemoryState,
    index: ChainIndex,
    store: Arc<dyn ChainStore>,
    limits: Limits,
    checkpoint: Option<(u64, Hash32)>,
    pow: Arc<dyn PowAlgorithm>,
    /// Release-pinned minimum chain work; below it the node is in IBD (see `presync`).
    min_chain_work: bbc_types::U256,
    /// Active chain ids by height (`active[0]` = genesis).
    active: Vec<Hash32>,
    state: MemoryState,
    snapshots: BTreeMap<u64, (Hash32, MemoryState)>,
    invalid: BTreeSet<Hash32>,
    txs: HashMap<Hash32, TxLoc>,
    /// Start-up recovery in progress (headers are not re-appended to the log).
    recovering: bool,
    /// Re-verify PoW of every stored header at start-up (no snapshot trust).
    recovery_full_pow: bool,
    /// Snapshot ancestry: PoW may be skipped only for these ids (B3-5 / N5).
    recovery_skip_pow: BTreeSet<Hash32>,
    /// Last tip / sync progress log line and blocks connected since (rate limit).
    progress_log: (Option<Instant>, u64),
    /// Mempool (wtxid-keyed).
    pub mempool: Mempool,
    /// Recently rejected wtxids (never witness failures).
    pub rejects: RejectCache,
    /// Reorged-out txs waiting for re-admission, in (sender, nonce) order (E2R-d/e).
    readmit: VecDeque<SignedTx>,
    /// Reorg guard bookkeeping (parked branches, operator records, alerts).
    guard: ReorgGuard,
    /// `data_dir/reorg-operator` when the node has a persistent store.
    persist_path: Option<std::path::PathBuf>,
    /// Stored bodies that are not (or no longer) on the active chain, by (height, id):
    /// the candidates [`Self::activate`] falls back to when the best HEADER chain cannot be
    /// connected because a body on it is withheld (PB2-01). Bounded; cleaned lazily.
    side_bodies: BTreeSet<(u64, Hash32)>,
    /// Pruned mode: drop bodies older than [`Self::keep_blocks`]. Archive when false.
    prune: bool,
    /// Retention window in pruned mode (`0` = archive).
    keep_blocks: u64,
    /// First [`Self::maintain_storage`] after start-up sweeps the whole chain.
    storage_swept: bool,
    /// Pruned bodies since the last pack compaction.
    pruned_since_compact: u64,
}

/// Bound on [`ChainManager::side_bodies`] (lowest heights dropped first).
const MAX_SIDE_BODIES: usize = 4_096;

/// Tx errors that prove the relaying peer sent garbage whatever the state or timing
/// (scored). Stateful ones (nonce, funds, fee vs base fee, expiry at the boundary, key
/// registration races, signatures checked against a stored key) can hit honest relays in
/// a race with a new block, so they are never scored.
pub fn tx_error_is_provable(e: &TxError) -> bool {
    matches!(
        e,
        TxError::TooLarge
            | TxError::WrongChain
            | TxError::GasLimitTooLow
            | TxError::Overflow
            | TxError::Unsupported
            | TxError::ReservedAddress
    )
}

fn tx_error_is_permanent(e: &TxError) -> bool {
    matches!(
        e,
        TxError::TooLarge
            | TxError::WrongChain
            | TxError::Expired
            | TxError::GasLimitTooLow
            | TxError::Overflow
            | TxError::Unsupported
            | TxError::ReservedAddress
    )
}

/// Authenticate a block's events file against its header: decode `raw` (absent = no
/// events), attach each transaction's events to its stored receipt and recompute the
/// receipts root. Pure (no chain state), so callers can run it without the chain lock.
pub fn verify_block_events(
    b: &bbc_types::Block,
    receipts: Vec<bbc_runtime::Receipt>,
    raw: Option<&[u8]>,
) -> Option<Vec<Vec<bbc_runtime::Event>>> {
    let mut per_tx = match raw {
        Some(raw) => crate::events::decode(raw)?,
        None => vec![Vec::new(); b.txs.len()],
    };
    if per_tx.len() != b.txs.len() || receipts.len() != b.txs.len() {
        return None;
    }
    let mut leaves = Vec::with_capacity(b.txs.len());
    for (mut r, evs) in receipts.into_iter().zip(per_tx.iter_mut()) {
        r.events = core::mem::take(evs);
        leaves.push(bbc_runtime::block::receipt_leaf(&r));
        *evs = r.events;
    }
    (bbc_crypto::hash::merkle_root(&leaves) == b.header.receipts_root).then_some(per_tx)
}

impl ChainManager {
    /// New chain at genesis (allocations regtest-only, enforced by config).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        params: ChainParams,
        genesis_timestamp: u64,
        allocations: &[(Address, u128)],
        store: Arc<dyn ChainStore>,
        limits: Limits,
        checkpoint: Option<(u64, Hash32)>,
        pow: Arc<dyn PowAlgorithm>,
    ) -> Result<ChainManager, String> {
        let mut gstate = MemoryState::default();
        apply_genesis(&mut gstate, &params, allocations).map_err(|e| e.to_string())?;
        let genesis = genesis_header(&params, genesis_timestamp, &gstate);
        let genesis_id = genesis.id();
        let index = ChainIndex::new(params.clone(), genesis.clone()).map_err(|e| e.to_string())?;
        let mempool = Mempool::new(PoolLimits {
            max_txs: limits.mempool_txs,
            max_bytes: limits.mempool_bytes,
            max_per_sender: limits.mempool_per_sender,
        });
        let rejects = RejectCache::new(limits.reject_cache);
        Ok(ChainManager {
            params,
            genesis,
            genesis_id,
            state: gstate.clone(),
            genesis_state: gstate,
            index,
            store,
            limits,
            checkpoint,
            pow,
            min_chain_work: bbc_types::U256::ZERO,
            active: vec![genesis_id],
            snapshots: BTreeMap::new(),
            invalid: BTreeSet::new(),
            txs: HashMap::new(),
            recovering: false,
            recovery_full_pow: false,
            recovery_skip_pow: BTreeSet::new(),
            progress_log: (None, 0),
            mempool,
            rejects,
            readmit: VecDeque::new(),
            guard: ReorgGuard::default(),
            persist_path: None,
            side_bodies: BTreeSet::new(),
            prune: false,
            keep_blocks: 0,
            storage_swept: false,
            pruned_since_compact: 0,
        })
    }

    /// Archive (`prune = false`) or pruned retention. Call before [`Self::recover`].
    pub fn set_storage_policy(&mut self, prune: bool, keep_blocks: u64) {
        self.prune = prune;
        self.keep_blocks = keep_blocks;
    }

    /// Whether this node keeps every body from genesis.
    pub fn archive_mode(&self) -> bool {
        !self.prune || self.keep_blocks == 0
    }

    /// Retention window (`0` in archive mode).
    pub fn keep_blocks(&self) -> u64 {
        if self.archive_mode() {
            0
        } else {
            self.keep_blocks
        }
    }

    /// Lowest height whose body is kept (`0` in archive mode, or before the chain is
    /// longer than the window).
    pub fn bodies_from_height(&self) -> u64 {
        if self.archive_mode() {
            return 0;
        }
        let tip = self.tip_height();
        if tip <= self.keep_blocks {
            0
        } else {
            tip.saturating_sub(self.keep_blocks).saturating_add(1)
        }
    }

    /// Pack newly finalized bodies and, in pruned mode, drop bodies covered by a
    /// persisted snapshot and older than the retention window. Never panics: a store
    /// error is logged and the node keeps serving what it still has.
    pub fn maintain_storage(&mut self) {
        let tip = self.tip_height();
        let pack_depth = self.limits.recommended_confirmations();
        let pack_upto = tip.saturating_sub(pack_depth);
        let swept = self.storage_swept;
        let from = if swept { pack_upto } else { 1 };
        if pack_upto >= 1 {
            if swept {
                if let Some(id) = self.active_at(pack_upto)
                    && let Err(e) = self.store.pack_block(&id)
                {
                    tracing::warn!(
                        target: "bbc_node::store",
                        height = pack_upto,
                        error = %e,
                        "could not pack finalized block"
                    );
                }
            } else {
                let ids: Vec<Hash32> = (from..=pack_upto)
                    .filter_map(|h| self.active_at(h))
                    .collect();
                if let Err(e) = self.store.pack_blocks(&ids) {
                    tracing::warn!(
                        target: "bbc_node::store",
                        from,
                        to = pack_upto,
                        error = %e,
                        "could not pack finalized blocks"
                    );
                }
            }
        }
        if !self.archive_mode() {
            let snap = self
                .store
                .snapshots()
                .into_iter()
                .find(|(h, id)| self.active_at(*h) == Some(*id))
                .map(|(h, _)| h)
                .unwrap_or(0);
            // Only prune heights covered by a persisted snapshot, and never the replay
            // tail above that snapshot.
            if snap > 0 && tip > self.keep_blocks {
                let prune_upto = tip.saturating_sub(self.keep_blocks).min(snap);
                let prune_from = if swept { prune_upto } else { 1 };
                let mut pruned = 0u64;
                if prune_upto >= 1 {
                    for h in prune_from..=prune_upto {
                        if let Some(id) = self.active_at(h)
                            && self.store.has_block(&id)
                        {
                            if let Err(e) = self.store.prune_body(&id) {
                                tracing::warn!(
                                    target: "bbc_node::store",
                                    height = h,
                                    error = %e,
                                    "could not prune block body"
                                );
                            } else {
                                pruned = pruned.saturating_add(1);
                            }
                        }
                    }
                }
                if pruned > 0 {
                    self.pruned_since_compact = self.pruned_since_compact.saturating_add(pruned);
                    let _ = self.store.sync_headers();
                    // Compacting every block would rewrite the packs continuously; do it
                    // on the start-up sweep and then every 256 pruned bodies.
                    if !swept || self.pruned_since_compact >= 256 {
                        let _ = self.store.compact_packs();
                        self.pruned_since_compact = 0;
                    }
                    tracing::info!(
                        target: "bbc_node::store",
                        pruned,
                        keep_blocks = self.keep_blocks,
                        bodies_from = self.bodies_from_height(),
                        snapshot = snap,
                        "pruned old block bodies and events"
                    );
                }
            }
        }
        self.storage_swept = true;
    }

    /// Chain parameters.
    pub fn params(&self) -> &ChainParams {
        &self.params
    }
    /// Genesis id.
    pub fn genesis_id(&self) -> Hash32 {
        self.genesis_id
    }
    /// Genesis header.
    pub fn genesis(&self) -> &BlockHeader {
        &self.genesis
    }
    /// Header tree.
    pub fn index(&self) -> &ChainIndex {
        &self.index
    }
    /// Store.
    pub fn store(&self) -> &Arc<dyn ChainStore> {
        &self.store
    }
    /// Active tip id.
    pub fn tip_id(&self) -> Hash32 {
        self.active.last().copied().unwrap_or(self.genesis_id)
    }
    /// Active tip height.
    pub fn tip_height(&self) -> u64 {
        u64::try_from(self.active.len().saturating_sub(1)).unwrap_or(u64::MAX)
    }
    /// Active tip header.
    pub fn tip_header(&self) -> BlockHeader {
        self.index
            .header(&self.tip_id())
            .cloned()
            .unwrap_or_else(|| self.genesis.clone())
    }
    /// Active chain id at a height.
    pub fn active_at(&self, h: u64) -> Option<Hash32> {
        self.active.get(usize::try_from(h).ok()?).copied()
    }
    /// State at the active tip.
    pub fn state(&self) -> &MemoryState {
        &self.state
    }
    /// Included-tx lookup.
    pub fn tx(&self, txid: &Hash32) -> Option<&TxLoc> {
        self.txs.get(txid)
    }
    /// Contract events of the **active** block `id`, per transaction in block order.
    ///
    /// Authenticated, never trusted from disk: each receipt leaf is recomputed from the
    /// transaction index plus the stored events and the Merkle root must equal the
    /// header's `receipts_root` (consensus data). `None` if the block is not on the active
    /// chain or its events are missing, corrupt or do not match.
    pub fn block_events(&self, id: &Hash32) -> Option<Vec<Vec<bbc_runtime::Event>>> {
        let b = self.store.get_block(id)?;
        let txids: Vec<Hash32> = b.txs.iter().map(|t| t.body.txid()).collect();
        let receipts = self.block_receipts(id, b.header.height, &txids)?;
        verify_block_events(&b, receipts, self.store.get_events(id).as_deref())
    }

    /// The stored receipts (without events) of the active block `id` at `height`, in the
    /// order of `txids`. `None` if the block is not active or the index disagrees. Cheap
    /// (in-memory); used to authenticate events outside the chain lock.
    pub fn block_receipts(
        &self,
        id: &Hash32,
        height: u64,
        txids: &[Hash32],
    ) -> Option<Vec<bbc_runtime::Receipt>> {
        if self.active_at(height) != Some(*id) {
            return None;
        }
        txids
            .iter()
            .map(|txid| {
                let loc = self.txs.get(txid)?;
                (loc.block == *id).then(|| loc.receipt.to_receipt(*txid))
            })
            .collect()
    }

    /// Best header tip height.
    pub fn header_tip_height(&self) -> u64 {
        self.index.best_tip().map(|t| t.height).unwrap_or(0)
    }
    /// Set the release-pinned minimum chain work (0 = never in IBD; regtest default).
    pub fn set_min_chain_work(&mut self, w: bbc_types::U256) {
        self.min_chain_work = w;
    }

    /// Re-verify the PoW of every stored header at start-up instead of trusting headers at
    /// or below a verified persistent snapshot (see [`Self::recover`]).
    pub fn set_recovery_full_pow(&mut self, on: bool) {
        self.recovery_full_pow = on;
    }

    /// Load persisted operator records (and the reconsider override) from `path` and
    /// write later changes there. Must be called before [`Self::recover`]. A present but
    /// unreadable file is an error so a restart cannot silently drop an invalidation.
    pub fn set_guard_file(&mut self, path: std::path::PathBuf) -> Result<(), String> {
        let tmp = path.with_extension("tmp");
        let _ = std::fs::remove_file(&tmp);
        // Regular file, O_NOFOLLOW, cap 32 MiB. Missing is fine; anything else
        // (symlink, FIFO, huge, corrupt) is fail-closed (RG2-1).
        match crate::reorg_guard::read_persist_file(&path) {
            Ok(None) => {}
            Ok(Some(bytes)) => {
                self.guard.load_persist(&bytes).map_err(|e| {
                    format!(
                        "reorg-operator: {e} (delete the file to start without persisted invalidations)"
                    )
                })?;
                tracing::info!(
                    target: "bbc_node::chain",
                    path = %path.display(),
                    operator_records = self.guard.count(RecordKind::Operator),
                    allow = self.guard.allow.is_some(),
                    "loaded persisted operator reorg records"
                );
            }
            Err(e) => {
                return Err(format!(
                    "reorg-operator: {e} (delete the file to start without persisted invalidations)"
                ));
            }
        }
        self.persist_path = Some(path);
        Ok(())
    }

    fn persist_operator(&self) {
        let Some(path) = &self.persist_path else {
            return;
        };
        if !self.guard.has_persistable() {
            let _ = std::fs::remove_file(path);
            return;
        }
        match self.guard.persist_bytes() {
            Ok(bytes) => {
                if let Err(e) = crate::reorg_guard::write_atomic(path, &bytes) {
                    tracing::error!(
                        target: "bbc_node::chain",
                        path = %path.display(),
                        error = %e,
                        "failed to persist operator reorg records"
                    );
                }
            }
            Err(e) => tracing::error!(
                target: "bbc_node::chain",
                error = e,
                "failed to encode operator reorg records"
            ),
        }
    }

    /// The configured minimum chain work.
    pub fn min_chain_work(&self) -> bbc_types::U256 {
        self.min_chain_work
    }

    /// Cumulative work of the best header chain.
    pub fn best_work(&self) -> bbc_types::U256 {
        self.index
            .best_tip()
            .map(|t| t.cumulative_work)
            .unwrap_or(bbc_types::U256::ZERO)
    }

    /// Initial block download: the best header chain has less than `min_chain_work`.
    /// Headers from peers are then presynced (`crate::presync`) before being stored.
    pub fn in_ibd(&self) -> bool {
        self.best_work() < self.min_chain_work
    }

    /// Rolling-context seed for a presync starting after stored header `prev_id`:
    /// (header, MTP window oldest first, cumulative work).
    pub fn presync_seed(
        &self,
        prev_id: &Hash32,
    ) -> Option<(BlockHeader, Vec<u64>, bbc_types::U256)> {
        let h = self.index.header(prev_id)?.clone();
        let recent = self.index.recent_times(prev_id)?;
        let w = self.index.work_of(prev_id)?;
        Some((h, recent, w))
    }

    /// Every check short of full PoW for a presync header against its rolling context
    /// (nothing is stored). The PoW gate's window follows the presynced chain itself.
    #[allow(clippy::too_many_arguments)]
    pub fn presync_precheck(
        &self,
        parent: &BlockHeader,
        recent: &[u64],
        h: &BlockHeader,
        now: u64,
        gate: &PowGate,
        peer: u64,
    ) -> Result<Decision, HeaderReject> {
        let id = h.id();
        if self.invalid.contains(&id) || self.invalid.contains(&h.prev_id) {
            return Err(HeaderReject::KnownInvalid);
        }
        if let Some((ch, cid)) = self.checkpoint
            && h.height == ch
            && id != cid
        {
            return Err(HeaderReject::Checkpoint);
        }
        bbc_consensus::validate::validate_header(
            &self.params,
            self.index.anchor(),
            parent,
            h,
            recent,
            now,
            &DeferPow(self.pow.as_ref()),
        )
        .map_err(|e| HeaderReject::Invalid(e.to_string()))?;
        match gate.decide(peer, h.height, parent.height, Instant::now()) {
            Decision::Refuse(r) => Err(HeaderReject::Gate(r)),
            d => Ok(d),
        }
    }

    /// Snapshots held (bounded).
    pub fn snapshot_count(&self) -> usize {
        self.snapshots.len()
    }

    // ------------------------------------------------------------------ headers

    /// All checks short of the full PoW evaluation. `peer` keys the off-window budget.
    pub fn precheck_header(
        &self,
        h: &BlockHeader,
        now: u64,
        gate: &PowGate,
        peer: u64,
    ) -> Result<HeaderPlan, HeaderReject> {
        let id = h.id();
        if self.index.contains(&id) {
            return Ok(HeaderPlan::Known);
        }
        if self.invalid.contains(&id) || self.invalid.contains(&h.prev_id) {
            return Err(HeaderReject::KnownInvalid);
        }
        if self.guard.is_refused(&id) || self.guard.is_refused(&h.prev_id) {
            return Err(HeaderReject::Parked);
        }
        if !self.index.contains(&h.prev_id) {
            return Err(HeaderReject::UnknownParent);
        }
        // Checkpoint: the header at the checkpoint height must be the checkpoint.
        if let Some((ch, cid)) = self.checkpoint
            && h.height == ch
            && id != cid
        {
            return Err(HeaderReject::Checkpoint);
        }
        // Fork depth and checkpoint floor, before any PoW work. During IBD the depth rule
        // is off: headers are only stored after presync proved `min_chain_work`, and a
        // long low-work chain must never make the honest chain look "too deep".
        // A live reconsider override also skips TooDeep so the operator can re-download
        // a parked branch after the active tip has grown past `header_depth` (RG-3).
        let tip_h = self.header_tip_height();
        let depth = self.limits.header_depth();
        // Bounded fork_point first (cheap). Only walk the allow subtree when the
        // header would otherwise be TooDeep (RG2-2).
        let fp_h = if self.in_ibd() {
            let fp = self
                .index
                .fork_point(&h.prev_id, u64::MAX)
                .ok_or(HeaderReject::UnknownParent)?;
            self.index
                .height_of(&fp)
                .ok_or(HeaderReject::UnknownParent)?
        } else if let Some(fp_h) = self
            .index
            .fork_point(&h.prev_id, depth.saturating_add(1))
            .and_then(|fp| self.index.height_of(&fp))
            .filter(|fp_h| tip_h.saturating_sub(*fp_h) <= depth)
        {
            fp_h
        } else if self.header_under_allow(h, now) {
            let fp = self
                .index
                .fork_point(&h.prev_id, u64::MAX)
                .ok_or(HeaderReject::UnknownParent)?;
            self.index
                .height_of(&fp)
                .ok_or(HeaderReject::UnknownParent)?
        } else {
            self.guard.note_deep_header();
            return Err(HeaderReject::TooDeep);
        };
        // Once the best chain has passed the checkpoint, no fork may start below it.
        if let Some((ch, _)) = self.checkpoint
            && tip_h >= ch
            && fp_h < ch
        {
            return Err(HeaderReject::Checkpoint);
        }
        // Cheap consensus checks (expected target and base fee from the parent first).
        match self.index.check(h, now, &DeferPow(self.pow.as_ref())) {
            Ok(()) => {}
            Err(ChainError::UnknownParent) => return Err(HeaderReject::UnknownParent),
            Err(e) => return Err(HeaderReject::Invalid(e.to_string())),
        }
        let d = gate.decide(peer, h.height, tip_h, Instant::now());
        if let Decision::Refuse(r) = d {
            return Err(HeaderReject::Gate(r));
        }
        Ok(HeaderPlan::Verify(d))
    }

    /// Insert a header whose PoW was verified. Re-runs the cheap checks (state may have
    /// changed while unlocked). Pins the tip epoch window on every best-tip change.
    pub fn insert_verified(
        &mut self,
        h: BlockHeader,
        now: u64,
        gate: &PowGate,
    ) -> Result<InsertOutcome, HeaderReject> {
        let id = h.id();
        let pv = PreVerified {
            inner: self.pow.as_ref(),
            id,
        };
        let out = match self.index.insert(h, now, &pv) {
            Ok(o) => o,
            Err(ChainError::UnknownParent) => return Err(HeaderReject::UnknownParent),
            Err(e) => return Err(HeaderReject::Invalid(e.to_string())),
        };
        // Reorg guard: a header that makes a too-deep branch the best one parks that
        // branch at once (headers only: no body of it is ever requested).
        let parked = matches!(out, InsertOutcome::Reorg { .. })
            && !self.recovering
            && self.settle_guard(now) > 0;
        if parked || matches!(out, InsertOutcome::Extended | InsertOutcome::Reorg { .. }) {
            gate.on_tip(self.header_tip_height());
        }
        if parked && !self.index.contains(&id) {
            return Err(HeaderReject::ReorgRefused);
        }
        let cap = self
            .index
            .best_tip()
            .map(|t| t.height)
            .and_then(|h| usize::try_from(h).ok())
            .unwrap_or(0)
            .saturating_add(1)
            .saturating_add(self.limits.max_side_headers);
        // Hysteresis: pruning scans the index, so run it once per `slack` excess headers
        // (amortised O(index / slack) per header) and evict down to `cap` by least work.
        let slack = (self.limits.max_side_headers / 4).max(16);
        if self.index.len() > cap.saturating_add(slack) {
            self.index.prune_side_leaves(cap);
        }
        Ok(out)
    }

    /// Ids on the best header chain above the active tip whose bodies are missing
    /// (oldest first, at most `max`, skipping `exclude`).
    pub fn missing_bodies(&self, max: usize, exclude: &dyn Fn(&Hash32) -> bool) -> Vec<Hash32> {
        let mut out = Vec::new();
        let start = self.fork_with_best().saturating_add(1);
        let best = self.header_tip_height();
        let mut h = start;
        // Bounded scan: bodies are fetched roughly in order, so the gap is near the start.
        let end = best.min(
            start
                .saturating_add(u64::try_from(max).unwrap_or(0))
                .saturating_add(1_024),
        );
        while h <= end && out.len() < max {
            if let Some(id) = self.index.best_at(h)
                && !self.store.has_block(&id)
                && !exclude(&id)
            {
                out.push(id);
            }
            h = h.saturating_add(1);
        }
        out
    }

    /// Height of the last block shared by the active chain and the best header chain.
    fn fork_with_best(&self) -> u64 {
        let mut h = self.tip_height();
        loop {
            if self.active_at(h).is_some() && self.active_at(h) == self.index.best_at(h) {
                return h;
            }
            if h == 0 {
                return 0;
            }
            h = h.saturating_sub(1);
        }
    }

    // ------------------------------------------------------------------ bodies

    /// Accept a body for a known header, then advance the active chain.
    pub fn accept_block(&mut self, b: Block) -> Result<Activation, BlockReject> {
        let id = b.id();
        if self.invalid.contains(&id) {
            return Err(BlockReject::Invalid("known invalid".into()));
        }
        if !self.index.contains(&id) {
            return Err(BlockReject::UnknownHeader);
        }
        if b.to_canonical_bytes().len() > self.params.max_block_bytes
            || b.computed_tx_root() != b.header.tx_root
        {
            return Err(BlockReject::Mismatch);
        }
        if !self.store.has_block(&id) {
            self.store.put_block(&b).map_err(|_| BlockReject::Store)?;
        }
        self.note_side_body(b.header.height, id);
        let a = self.activate();
        if a.invalid.contains(&id) {
            return Err(BlockReject::Invalid("block failed execution".into()));
        }
        Ok(a)
    }

    fn mark_invalid(&mut self, id: &Hash32) {
        for r in self.index.remove_subtree(id) {
            let _ = self.store.remove_block(&r);
            if self.invalid.len() >= MAX_INVALID
                && let Some(first) = self.invalid.iter().next().copied()
            {
                self.invalid.remove(&first);
            }
            self.invalid.insert(r);
        }
        self.invalid.insert(*id);
    }

    /// Execute `b` on the current state (on success the state advances).
    fn execute(&mut self, b: &Block) -> Result<Vec<Receipt>, String> {
        let parent = self
            .index
            .header(&b.header.prev_id)
            .cloned()
            .ok_or("unknown parent")?;
        let env =
            BlockEnv::from_header(&self.params, self.genesis_id, &parent, &b.header, b.miner())
                .map_err(|e| e.to_string())?;
        let coinbase = b.coinbase_pairs();
        let mut j = Journaled::new(&mut self.state);
        let mark = j.checkpoint();
        let out = match apply_block(&mut j, &self.params, &env, &coinbase, &b.txs) {
            Ok(o) => o,
            Err(e) => return Err(e.to_string()),
        };
        if let Err(e) = check_header_commitments(&out, &b.header) {
            j.rollback(mark);
            return Err(e.to_string());
        }
        Ok(out.receipts)
    }

    /// State after the active block at `height` (snapshot + replay of active blocks).
    fn state_at(&self, height: u64) -> Option<MemoryState> {
        let (mut h, mut st) = self
            .snapshots
            .range(..=height)
            .rev()
            .find(|(sh, (sid, _))| self.active_at(**sh) == Some(*sid))
            .map(|(sh, (_, s))| (*sh, s.clone()))
            .unwrap_or((0, self.genesis_state.clone()));
        while h < height {
            h = h.saturating_add(1);
            let id = self.active_at(h)?;
            let b = self.store.get_block(&id)?;
            let parent = self.index.header(&b.header.prev_id)?.clone();
            let env =
                BlockEnv::from_header(&self.params, self.genesis_id, &parent, &b.header, b.miner())
                    .ok()?;
            apply_block(&mut st, &self.params, &env, &b.coinbase_pairs(), &b.txs).ok()?;
        }
        Some(st)
    }

    /// Disconnect to `height`; the disconnected blocks' txs go to `back`.
    fn disconnect_to(&mut self, height: u64, act: &mut Activation, back: &mut Vec<SignedTx>) {
        let Some(st) = self.state_at(height) else {
            return;
        };
        while self.tip_height() > height {
            let Some(id) = self.active.pop() else { break };
            let dh = u64::try_from(self.active.len()).unwrap_or(u64::MAX);
            self.note_side_body(dh, id);
            if let Some(b) = self.store.get_block(&id) {
                for t in &b.txs {
                    self.txs.remove(&t.body.txid());
                }
                back.extend(b.txs);
            }
            act.disconnected.push(id);
        }
        self.state = st;
        self.snapshots.retain(|h, _| *h <= height);
    }

    fn after_connect(&mut self, b: &Block, mut receipts: Vec<Receipt>) {
        let id = b.id();
        let h = b.header.height;
        // Contract events go to a per-block file (not the in-memory index); blocks
        // without any event need no file (the reader verifies "all empty" instead).
        let per_tx: Vec<Vec<bbc_runtime::Event>> = receipts
            .iter_mut()
            .map(|r| core::mem::take(&mut r.events))
            .collect();
        if per_tx.iter().any(|e| !e.is_empty())
            && let Err(e) = self.store.put_events(&id, &crate::events::encode(&per_tx))
        {
            tracing::warn!(height = h, error = %e, "could not store block events");
        }
        for (i, (t, r)) in b.txs.iter().zip(receipts).enumerate() {
            let txid = t.body.txid();
            self.mempool.remove(&txid);
            self.txs.insert(
                txid,
                TxLoc {
                    block: id,
                    height: h,
                    index: u32::try_from(i).unwrap_or(u32::MAX),
                    receipt: ReceiptSummary::from_receipt(&r),
                },
            );
        }
        if !self.recovering {
            // A cache: a failed append only costs block-file reads at the next start.
            let _ = self.store.append_headers(std::slice::from_ref(&b.header));
        }
        let senders: BTreeSet<Address> = b.txs.iter().map(|t| t.body.sender).collect();
        let mut stale = 0usize;
        for s in senders {
            let n = self.state.account(&s).nonce;
            stale = stale.saturating_add(self.mempool.remove_stale(&s, n));
        }
        let expired = self.mempool.expire(h);
        if stale > 0 || expired > 0 {
            tracing::debug!(
                height = h,
                stale,
                expired,
                "mempool entries dropped after block"
            );
        }
        self.active.push(id);
        let iv = self.limits.snapshot_interval.max(1);
        if h.is_multiple_of(iv) {
            self.snapshots.insert(h, (id, self.state.clone()));
            let keep_from = h.saturating_sub(self.limits.header_depth().saturating_add(iv));
            // Keep the newest snapshot at or below keep_from so replay stays short.
            let floor = self
                .snapshots
                .range(..=keep_from)
                .next_back()
                .map(|(k, _)| *k);
            self.snapshots
                .retain(|k, _| *k > keep_from || Some(*k) == floor);
        }
        let piv = self.limits.state_snapshot_interval.max(1);
        if h.is_multiple_of(piv) {
            self.persist_snapshot(h, id);
        }
        if !self.recovering {
            // Catch-up / IBD: defer per-block fsync; flush when the gap closes.
            let catching = self.header_tip_height() > self.tip_height().saturating_add(2);
            self.store.set_bulk(catching);
            if !catching {
                let _ = self.store.flush();
            }
            self.maintain_storage();
        }
    }

    /// Persist a snapshot of the current tip (export / operator fast-sync).
    pub fn persist_tip_snapshot(&mut self) {
        self.persist_snapshot(self.tip_height(), self.tip_id());
    }

    /// Write the persistent snapshot of the current state (after block `id` at `height`)
    /// and prune old ones: keep the newest `state_snapshots_kept` on the active chain.
    fn persist_snapshot(&mut self, height: u64, id: Hash32) {
        let listed = self.store.snapshots();
        if !listed.contains(&(height, id)) {
            let (cid, gid) = (self.params.chain_id, self.genesis_id);
            let (state, txs) = (&self.state, &self.txs);
            let mut bytes = 0u64;
            let t = Instant::now();
            let r = self.store.put_snapshot(height, &id, &mut |w| {
                bytes = crate::snapshot::write(w, cid, &gid, height, &id, state, txs)?;
                Ok(())
            });
            let ms = u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX);
            match r {
                Ok(()) => tracing::info!(
                    target: "bbc_node::snapshot",
                    height,
                    block = %id.to_hex(),
                    bytes,
                    ms,
                    "state snapshot saved"
                ),
                Err(e) => tracing::warn!(
                    target: "bbc_node::snapshot",
                    height,
                    error = %e,
                    "state snapshot save failed"
                ),
            }
        }
        let keep = self.limits.state_snapshots_kept.max(1);
        let mut kept = 0usize;
        for (sh, sid) in self.store.snapshots() {
            let on_chain = self.active_at(sh) == Some(sid);
            if on_chain && kept < keep {
                kept = kept.saturating_add(1);
                continue;
            }
            if sh <= height {
                let _ = self.store.remove_snapshot(sh, &sid);
            }
        }
    }

    /// Move the active chain to the most-work header chain with all bodies present.
    pub fn activate(&mut self) -> Activation {
        let (old_tip, old_height) = (self.tip_id(), self.tip_height());
        let mut act = Activation::default();
        let mut back = Vec::new();
        let now = crate::node::unix_now();
        for _round in 0..8 {
            // Backstop for the guard in `insert_verified` (the active tip may have moved
            // since): never disconnect more than `max_reorg_depth` blocks.
            self.settle_guard(now);
            if self.guard_blocks_switch(now) {
                break;
            }
            let fork = self.fork_with_best();
            // Candidate: furthest best-chain block above the fork with contiguous bodies.
            let best = self.header_tip_height();
            let mut cand = fork;
            while cand < best {
                match self.index.best_at(cand.saturating_add(1)) {
                    Some(id) if self.store.has_block(&id) => cand = cand.saturating_add(1),
                    _ => break,
                }
            }
            let cand_id = self.index.best_at(cand).unwrap_or(self.genesis_id);
            let cand_work = self.index.work_of(&cand_id);
            let tip_work = self.index.work_of(&self.tip_id());
            let switch = match (cand_work, tip_work) {
                (Some(c), Some(t)) => c > t,
                (Some(_), None) => true,
                _ => false,
            };
            if !switch || cand <= fork {
                break;
            }
            if self.tip_height() > fork {
                self.disconnect_to(fork, &mut act, &mut back);
                if self.tip_height() != fork {
                    break; // replay failed: keep what we have
                }
            }
            let mut h = fork;
            let mut failed = false;
            let mut n = 0usize;
            while h < cand && n < MAX_CONNECT_PER_CALL {
                h = h.saturating_add(1);
                n = n.saturating_add(1);
                let Some(id) = self.index.best_at(h) else {
                    break;
                };
                let Some(b) = self.store.get_block(&id) else {
                    break;
                };
                match self.execute(&b) {
                    Ok(r) => {
                        self.after_connect(&b, r);
                        act.connected.push(id);
                    }
                    Err(e) => {
                        tracing::warn!(
                            height = h,
                            block = %id.to_hex(),
                            error = ?e,
                            "block failed execution; header subtree marked invalid"
                        );
                        self.mark_invalid(&id);
                        act.invalid.push(id);
                        failed = true;
                        break;
                    }
                }
            }
            if !failed {
                break;
            }
        }
        // PB2-01: the best HEADER chain may be stuck on a body nobody serves. Then connect
        // the most-work chain whose bodies are all here, if it beats the active tip.
        self.activate_available(&mut act, &mut back);
        if !act.connected.is_empty() || !act.disconnected.is_empty() {
            let _ = self.store.put_tip(&self.tip_id());
            self.log_activation(&act, old_tip, old_height);
        }
        // A reconsidered branch is active again: back to the normal policy.
        if self.guard.expire_allow(now) {
            tracing::warn!(
                target: "bbc_node::chain",
                "reconsider override expired unused; back to the normal reorg policy"
            );
            self.persist_operator();
        }
        if let Some(a) = self.guard.allow
            && self.active_at(a.height) == Some(a.id)
        {
            self.guard.clear_allow();
            self.persist_operator();
        }
        // Re-admit transactions of disconnected blocks (best effort, bounded by the pool),
        // lowest nonce first per sender so chains spanning several disconnected blocks
        // survive (E2R-e), under a dry-run gas budget per chain-lock hold (E2R-d).
        if !back.is_empty() {
            self.queue_readmit(back);
            let budget = self
                .params
                .block_gas_limit
                .saturating_mul(READMIT_GAS_BLOCKS);
            self.readmit_step(budget);
        }
        // Pending txs may no longer be valid on the new branch (nonce taken, funds gone,
        // or a coinbase they spend is immature again). The check is arithmetic only (no
        // execution, HoS F1), so it covers every sender with pending txs, including
        // accounts credited by contract transfers or vault payouts in the disconnected
        // blocks (HoS F3), not just the ones visible in block bodies.
        if !act.disconnected.is_empty() {
            let all: BTreeSet<Address> = self.mempool.senders().into_iter().collect();
            let evicted = self.revalidate_senders(&all);
            if evicted > 0 {
                tracing::info!(evicted, "mempool: evicted txs invalid after reorg");
            }
        }
        act
    }

    /// Remember a stored body that may end up off the active chain (PB2-01 candidates).
    fn note_side_body(&mut self, height: u64, id: Hash32) {
        if id == self.genesis_id {
            return;
        }
        self.side_bodies.insert((height, id));
        while self.side_bodies.len() > MAX_SIDE_BODIES {
            self.side_bodies.pop_first();
        }
    }

    /// The most-work candidate in [`Self::side_bodies`] that beats the active tip and whose
    /// whole branch down to the active chain has bodies: `(fork height, branch ids oldest
    /// first)`. A branch must fork at most `max_reorg_depth` below the tip (always, even
    /// when the reorg guard is not enforced: this path exists for availability only) and
    /// must not leave the checkpoint. Drops stale entries on the way.
    fn best_available_branch(&mut self) -> Option<(u64, Vec<Hash32>)> {
        let tip_h = self.tip_height();
        let tip_work = self.index.work_of(&self.tip_id())?;
        let max = self.limits.max_reorg_depth;
        let floor = tip_h.saturating_sub(max);
        // Drop entries that are connected, forgotten by the index, or too deep to matter.
        let stale: Vec<(u64, Hash32)> = self
            .side_bodies
            .iter()
            .filter(|(h, id)| {
                *h <= floor || !self.index.contains(id) || self.active_at(*h) == Some(*id)
            })
            .copied()
            .collect();
        for k in stale {
            self.side_bodies.remove(&k);
        }
        let mut best: Option<(bbc_types::U256, u64, Vec<Hash32>)> = None;
        for &(_, id) in &self.side_bodies {
            let Some(work) = self.index.work_of(&id) else {
                continue;
            };
            if work <= tip_work || best.as_ref().is_some_and(|(w, _, _)| work <= *w) {
                continue;
            }
            // Walk down to the active chain; every block on the way needs its body.
            let mut path = Vec::new();
            let mut cur = id;
            let fork = loop {
                let Some(h) = self.index.header(&cur) else {
                    break None;
                };
                if self.active_at(h.height) == Some(cur) {
                    break Some(h.height);
                }
                if h.height <= floor || !self.store.has_block(&cur) {
                    break None;
                }
                path.push(cur);
                cur = h.prev_id;
            };
            let Some(fork) = fork else { continue };
            if tip_h.saturating_sub(fork) > max {
                continue;
            }
            if let Some((ch, _)) = self.checkpoint
                && fork < ch
                && tip_h >= ch
            {
                continue;
            }
            path.reverse();
            best = Some((work, fork, path));
        }
        best.map(|(_, f, p)| (f, p))
    }

    /// PB2-01 fallback of [`Self::activate`]: switch to [`Self::best_available_branch`]
    /// (bounded rounds; a branch that fails execution is marked invalid like any other).
    fn activate_available(&mut self, act: &mut Activation, back: &mut Vec<SignedTx>) {
        for _round in 0..8 {
            let Some((fork, path)) = self.best_available_branch() else {
                return;
            };
            if self.tip_height() > fork {
                self.disconnect_to(fork, act, back);
                if self.tip_height() != fork {
                    return; // replay failed: keep what we have
                }
            }
            let mut failed = false;
            for id in path.iter().take(MAX_CONNECT_PER_CALL) {
                let Some(b) = self.store.get_block(id) else {
                    break;
                };
                match self.execute(&b) {
                    Ok(r) => {
                        self.after_connect(&b, r);
                        act.connected.push(*id);
                    }
                    Err(e) => {
                        tracing::warn!(
                            height = b.header.height,
                            block = %id.to_hex(),
                            error = ?e,
                            "block failed execution; header subtree marked invalid"
                        );
                        self.mark_invalid(id);
                        act.invalid.push(*id);
                        failed = true;
                        break;
                    }
                }
            }
            if !failed {
                tracing::info!(
                    target: "bbc_node::chain",
                    fork_height = fork,
                    height = self.tip_height(),
                    best_header_height = self.header_tip_height(),
                    "connected the most-work chain with all bodies present (a body on the best header chain is missing)"
                );
                return;
            }
        }
    }

    /// PB2-03: delete every stored state snapshot, so the next [`Self::recover`] replays all
    /// blocks from genesis (used when adopting a dir written under older consensus rules).
    /// Returns how many were removed.
    pub fn forget_snapshots(&mut self) -> usize {
        let mut n = 0usize;
        for (h, id) in self.store.snapshots() {
            if self.store.remove_snapshot(h, &id).is_ok() {
                n = n.saturating_add(1);
            }
        }
        n
    }

    /// PB2-01: forget header `id` (and its subtree) because no peer served its body after
    /// repeated stall timeouts. Not provable misbehaviour, so the ids are NOT marked
    /// invalid: a peer may announce them again later (and then has to serve them). Never
    /// touches a header whose body is stored or that is active. Returns the removed ids.
    pub fn drop_unavailable(&mut self, id: &Hash32) -> Vec<Hash32> {
        if *id == self.genesis_id
            || self.store.has_block(id)
            || self
                .index
                .height_of(id)
                .is_some_and(|h| self.active_at(h) == Some(*id))
        {
            return Vec::new();
        }
        let removed = self.index.remove_subtree(id);
        for r in &removed {
            // Descendant bodies cannot connect without the missing parent.
            if self.store.has_block(r) {
                let _ = self.store.remove_block(r);
            }
        }
        if !removed.is_empty() {
            tracing::warn!(
                target: "bbc_node::chain",
                header = %id.to_hex(),
                headers = removed.len(),
                best_header_height = self.header_tip_height(),
                "dropped headers whose body no peer serves (withheld)"
            );
            let _ = self.activate();
        }
        removed
    }

    /// Add reorged-out txs to the re-admission backlog, sorted by (sender, nonce) and
    /// de-duplicated; bounded by [`MAX_READMIT_BACKLOG`] (truncated in that address
    /// order, E3-d).
    fn queue_readmit(&mut self, back: Vec<SignedTx>) {
        let mut all: Vec<SignedTx> = self.readmit.drain(..).chain(back).collect();
        all.sort_by_key(|t| (t.body.sender, t.body.nonce));
        all.dedup_by_key(|t| t.body.txid());
        if all.len() > MAX_READMIT_BACKLOG {
            tracing::info!(
                dropped = all.len().saturating_sub(MAX_READMIT_BACKLOG),
                "mempool: re-admission backlog full, dropping reorged-out txs"
            );
            all.truncate(MAX_READMIT_BACKLOG);
        }
        self.readmit = all.into();
    }

    /// Reorged-out txs still waiting for re-admission.
    pub fn readmit_backlog(&self) -> usize {
        self.readmit.len()
    }

    /// Re-admit queued reorged-out txs until about `gas_budget` gas of dry runs (each tx
    /// costs its sender's pending lower-nonce gas plus its own `gas_limit`) or
    /// [`READMIT_TIME`] is spent; at least one tx per call. Returns the txs re-admitted.
    pub fn readmit_step(&mut self, gas_budget: u64) -> usize {
        let start = Instant::now();
        let (mut spent, mut admitted) = (0u64, 0usize);
        while let Some(t) = self.readmit.pop_front() {
            let lower: u64 = self
                .mempool
                .sender_txs(&t.body.sender)
                .into_iter()
                .filter(|p| p.body.nonce < t.body.nonce)
                .fold(0u64, |a, p| a.saturating_add(p.body.gas_limit));
            let cost = lower.saturating_add(t.body.gas_limit);
            if spent > 0
                && (spent.saturating_add(cost) > gas_budget || start.elapsed() >= READMIT_TIME)
            {
                self.readmit.push_front(t);
                break;
            }
            spent = spent.saturating_add(cost);
            if self.admit_now(t).is_ok() {
                admitted = admitted.saturating_add(1);
            }
        }
        if !self.readmit.is_empty() {
            tracing::debug!(
                admitted,
                backlog = self.readmit.len(),
                "mempool: re-admission budget spent, continuing later"
            );
        }
        admitted
    }

    /// Drain one chunk of the re-admission backlog (no-op when empty).
    fn readmit_chunk(&mut self) {
        if !self.readmit.is_empty() {
            let budget = self
                .params
                .block_gas_limit
                .saturating_mul(READMIT_CHUNK_BLOCKS);
            self.readmit_step(budget);
        }
    }

    /// Cheap per-sender admission budget, the same rule [`Self::revalidate_senders`]
    /// re-checks after a reorg (HoS F1): Σ pending `gas_limit` (the tx it would replace
    /// excluded) stays within [`MAX_PENDING_GAS_BLOCKS`] block gas limits, and the sender's
    /// pending chain up to `tx` is funded at its [`max_cost`] by `balance - locked`.
    fn check_pending_budget(
        &self,
        tx: &SignedTx,
        lower: &[SignedTx],
        height: u64,
    ) -> Result<(), AdmitError> {
        let sender = &tx.body.sender;
        let max_pending_gas = self
            .params
            .block_gas_limit
            .saturating_mul(MAX_PENDING_GAS_BLOCKS);
        let pending_gas = self
            .mempool
            .sender_txs(sender)
            .into_iter()
            .filter(|p| p.body.nonce != tx.body.nonce)
            .fold(0u64, |acc, p| acc.saturating_add(p.body.gas_limit));
        if pending_gas.saturating_add(tx.body.gas_limit) > max_pending_gas {
            return Err(AdmitError::SenderPendingGas { max_pending_gas });
        }
        let need = lower
            .iter()
            .chain(std::iter::once(tx))
            .try_fold(0u128, |acc, p| acc.checked_add(max_cost(&self.state, p)?))
            .ok_or(AdmitError::Invalid(TxError::Overflow))?;
        let balance = self.state.account(sender).balance.0;
        if need > balance {
            return Err(AdmitError::Invalid(TxError::InsufficientFunds));
        }
        let locked = bbc_runtime::maturity::locked_at(&self.state, sender, height);
        if need > balance.saturating_sub(locked) {
            return Err(AdmitError::Invalid(TxError::ImmatureCoinbase {
                locked,
                spendable_from: bbc_runtime::maturity::spendable_from(
                    &self.state,
                    sender,
                    balance,
                    need,
                ),
            }));
        }
        Ok(())
    }

    /// Re-check the pending txs of `senders` against the active state at the next height,
    /// without executing anything (HoS F1): in nonce order, each tx must carry the next
    /// nonce and the running sum of [`max_cost`] must fit in `balance - locked` (immature
    /// coinbase, SPEC §4.6). The first tx that fails and its higher-nonce successors are
    /// evicted. Cost: a few arithmetic ops and two state reads per sender, no signature
    /// checks or VM runs. Returns the evictions.
    pub fn revalidate_senders(&mut self, senders: &BTreeSet<Address>) -> usize {
        let height = self.tip_height().saturating_add(1);
        let mut evicted = 0usize;
        for s in senders {
            let mut pending: Vec<SignedTx> =
                self.mempool.sender_txs(s).into_iter().cloned().collect();
            if pending.is_empty() {
                continue;
            }
            pending.sort_by_key(|p| p.body.nonce);
            let acct = self.state.account(s);
            let locked = bbc_runtime::maturity::locked_at(&self.state, s, height);
            let mut avail = acct.balance.0.saturating_sub(locked);
            let mut next = acct.nonce;
            let mut first_bad = None;
            for (i, p) in pending.iter().enumerate() {
                let fits = p.body.nonce == next
                    && max_cost(&self.state, p)
                        .and_then(|c| avail.checked_sub(c))
                        .is_some_and(|r| {
                            avail = r;
                            true
                        });
                if !fits {
                    tracing::debug!(
                        txid = %p.body.txid().to_hex(),
                        nonce = p.body.nonce,
                        expected_nonce = next,
                        "mempool: pending tx no longer valid after reorg"
                    );
                    first_bad = Some(i);
                    break;
                }
                next = next.saturating_add(1);
            }
            if let Some(i) = first_bad {
                for p in pending.get(i..).unwrap_or_default() {
                    if self.mempool.remove(&p.body.txid()).is_some() {
                        evicted = evicted.saturating_add(1);
                    }
                }
            }
        }
        evicted
    }

    /// Reorg lines (always) and tip / sync progress (at most one line per 10 s, or at
    /// once when the node catches up with its best header).
    fn log_activation(&mut self, act: &Activation, old_tip: Hash32, old_height: u64) {
        let (height, tip) = (self.tip_height(), self.tip_id());
        if !act.disconnected.is_empty() {
            let depth = act.disconnected.len();
            let fork = old_height.saturating_sub(u64::try_from(depth).unwrap_or(u64::MAX));
            tracing::info!(
                depth,
                fork_height = fork,
                old_height,
                old_tip = %old_tip.to_hex(),
                new_height = height,
                new_tip = %tip.to_hex(),
                connected = act.connected.len(),
                "chain reorganized"
            );
        }
        let n = u64::try_from(act.connected.len()).unwrap_or(u64::MAX);
        self.progress_log.1 = self.progress_log.1.saturating_add(n);
        let best = self.header_tip_height();
        let behind = best.saturating_sub(height);
        let now = Instant::now();
        let due = self
            .progress_log
            .0
            .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(10));
        // Catching up (behind -> 0) is reported at once; steady state is rate limited.
        let caught_up = behind == 0 && n > 1;
        if due || caught_up {
            let blocks = self.progress_log.1;
            if behind > 0 {
                tracing::info!(height, best_header = best, behind, blocks, "sync progress");
            } else {
                tracing::info!(height, tip = %tip.to_hex(), blocks, "new tip");
            }
            self.progress_log = (Some(now), 0);
        }
        // Rate-limit the debug line: during IBD it used to fire once per connected
        // block and flood journald (NYC seed, 2026-12-27).
        if due || caught_up {
            tracing::debug!(height, tip = %tip.to_hex(), connected = n, "tip updated");
        }
    }

    /// Ids on the snapshot block's `prev_id` chain, including the snapshot itself.
    fn snapshot_ancestors(&self, snap: Hash32) -> BTreeSet<Hash32> {
        let mut out = BTreeSet::new();
        let mut cur = snap;
        for _ in 0..10_000_000 {
            if !out.insert(cur) {
                break;
            }
            let Some(h) = self.store.get_header(&cur) else {
                break;
            };
            if h.height == 0 {
                break;
            }
            cur = h.prev_id;
        }
        out
    }

    // ------------------------------------------------------------------ reorg guard

    /// Whether the reorg guard is enforced now: not during start-up recovery or IBD, and
    /// only once the active chain has `min_chain_work` and contains the configured
    /// checkpoint (a node still syncing toward a known-good chain must be able to leave
    /// a low-work or wrong-side chain however deep the switch). Off when neither
    /// `min_chain_work` nor a checkpoint is set (RG-1: a fresh node must still follow
    /// the most-work chain it later sees).
    pub fn guard_enforced(&self) -> bool {
        self.guard_reason().enforced()
    }

    /// Why the guard is on or off.
    pub fn guard_reason(&self) -> crate::reorg_guard::GuardReason {
        use crate::reorg_guard::GuardReason;
        if self.recovering {
            return GuardReason::Recovering;
        }
        if self.in_ibd() {
            return GuardReason::Ibd;
        }
        let anchored = self.min_chain_work != bbc_types::U256::ZERO || self.checkpoint.is_some();
        if !anchored {
            return GuardReason::Unanchored;
        }
        let active_work = self
            .index
            .work_of(&self.tip_id())
            .unwrap_or(bbc_types::U256::ZERO);
        if active_work < self.min_chain_work {
            return GuardReason::BelowMinWork;
        }
        if let Some((ch, cid)) = self.checkpoint
            && self.active_at(ch) != Some(cid)
        {
            return GuardReason::CheckpointPending;
        }
        GuardReason::Enforced
    }

    /// `h` is the live reconsider root, or a descendant of it already linking through
    /// headers in the index.
    fn header_under_allow(&self, h: &bbc_types::BlockHeader, now: u64) -> bool {
        let Some(a) = self.guard.live_allow(now) else {
            return false;
        };
        let id = h.id();
        if id == a.id || h.prev_id == a.id {
            return true;
        }
        self.is_descendant_of(&h.prev_id, &a.id, a.height)
    }

    fn is_descendant_of(&self, id: &Hash32, ancestor: &Hash32, ancestor_height: u64) -> bool {
        if id == ancestor {
            return true;
        }
        // Fast path when the ancestor is on the best header chain: one bounded
        // fork_point walk (RG2-2). A parked reconsider root is usually not on
        // the best chain; then we walk parents.
        if self.index.on_best_chain(ancestor) {
            let steps = self
                .index
                .height_of(id)
                .map(|h| h.saturating_sub(ancestor_height).saturating_add(1))
                .unwrap_or(0);
            return self
                .index
                .fork_point(id, steps)
                .and_then(|fp| self.index.height_of(&fp))
                .is_some_and(|h| h >= ancestor_height);
        }
        let mut cur = *id;
        // Bounded: cannot walk past the ancestor's height.
        for _ in 0..1_000_000u32 {
            let Some(h) = self.index.header(&cur) else {
                return false;
            };
            if h.height < ancestor_height {
                return false;
            }
            if cur == *ancestor {
                return true;
            }
            if h.height == ancestor_height {
                return false;
            }
            cur = h.prev_id;
        }
        false
    }

    /// Active blocks a switch to the best header chain would disconnect.
    fn switch_depth(&self) -> (u64, u64) {
        let fork = self.fork_with_best();
        (fork, self.tip_height().saturating_sub(fork))
    }

    /// The best header chain is still too deep to adopt (guard enforced, no override):
    /// only possible if [`Self::settle_guard`] hit its round limit.
    fn guard_blocks_switch(&self, now: u64) -> bool {
        if !self.guard_enforced() {
            return false;
        }
        let (fork, depth) = self.switch_depth();
        depth > self.limits.max_reorg_depth && !self.allowed(fork, now)
    }

    /// Operator override (reconsider): the best chain contains the reconsidered block.
    fn allowed(&self, fork: u64, now: u64) -> bool {
        self.guard
            .live_allow(now)
            .is_some_and(|a| a.height > fork && self.index.best_at(a.height) == Some(a.id))
    }

    /// Park branches until adopting the best header chain disconnects at most
    /// `max_reorg_depth` active blocks (bounded rounds). Returns how many were parked.
    fn settle_guard(&mut self, now: u64) -> usize {
        let mut n = 0usize;
        for _ in 0..crate::reorg_guard::MAX_PARKED {
            if self.park_too_deep(now).is_none() {
                break;
            }
            n = n.saturating_add(1);
        }
        n
    }

    /// If adopting the best header chain would disconnect more than `max_reorg_depth`
    /// active blocks, park it: remove the branch above the fork from the header tree,
    /// delete any of its stored bodies, refuse its ids, raise the alert. Returns the
    /// parked root.
    fn park_too_deep(&mut self, now: u64) -> Option<Hash32> {
        if !self.guard_enforced() {
            return None;
        }
        let (fork, depth) = self.switch_depth();
        let max = self.limits.max_reorg_depth;
        if self.guard.expire_allow(now) {
            tracing::warn!(
                target: "bbc_node::chain",
                "reconsider override expired unused; back to the normal reorg policy"
            );
            self.persist_operator();
        }
        if depth <= max || self.allowed(fork, now) {
            return None;
        }
        let root_height = fork.saturating_add(1);
        let root = self.index.best_at(root_height)?;
        let branch_tip = self.index.best();
        let branch_height = self.header_tip_height();
        let removed = self.index.remove_subtree(&root);
        if removed.is_empty() {
            return None;
        }
        for r in &removed {
            if self.store.has_block(r) {
                let _ = self.store.remove_block(r);
            }
        }
        let headers = u64::try_from(removed.len()).unwrap_or(u64::MAX);
        self.guard.add(Record {
            root,
            root_height,
            ids: removed,
            kind: RecordKind::Parked,
        });
        let alert = ReorgAlert {
            seq: 0,
            unix_time: now,
            kind: AlertKind::DeepReorgRefused,
            fork_height: fork,
            depth,
            max_reorg_depth: max,
            active_height: self.tip_height(),
            active_tip: self.tip_id(),
            branch_root: root,
            branch_tip,
            branch_height,
            headers,
        };
        let seq = self.guard.push_alert(alert);
        if let Some(suppressed) = crate::reorg_guard::ALERT_LOG.allow() {
            tracing::error!(
                target: "bbc_node::chain",
                alert = "deep_reorg_refused",
                seq,
                fork_height = fork,
                depth,
                max_reorg_depth = max,
                active_height = self.tip_height(),
                active_tip = %self.tip_id().to_hex(),
                branch_root = %root.to_hex(),
                branch_tip = %branch_tip.to_hex(),
                branch_height,
                suppressed,
                "REORG REFUSED: a branch with more work would disconnect more than max_reorg_depth blocks (possible 51% attack or network split; see docs/RUNBOOK-51.md)"
            );
        }
        Some(root)
    }

    /// Guard status for `bbc_getReorgAlerts` / `bbc_chainInfo`.
    pub fn reorg_status(&self) -> ReorgStatus {
        ReorgStatus {
            max_reorg_depth: self.limits.max_reorg_depth,
            recommended_confirmations: self.limits.recommended_confirmations(),
            enforced: self.guard_enforced(),
            reason: self.guard_reason().as_str(),
            refused_total: self.guard.refused_total,
            deep_headers_refused: self.guard.deep_headers(),
            last_refused_unix: self.guard.last_refused_unix,
            parked_branches: self.guard.count(RecordKind::Parked),
            operator_invalidated: self.guard.count(RecordKind::Operator),
            alerts: self.guard.alerts(),
        }
    }

    /// Operator: treat block `id` and its descendants as invalid (split recovery). If it
    /// is active, the chain is disconnected to its parent first; the node then follows
    /// the best remaining branch (still under the guard). Bodies are kept on disk so
    /// [`Self::reconsider_block`] can restore them. Persisted under `data_dir/reorg-operator`
    /// when the node has a store (RG-2); a checkpoint still pins the choice for new nodes.
    pub fn invalidate_block(
        &mut self,
        id: &Hash32,
        now: u64,
    ) -> Result<OperatorOutcome, OperatorError> {
        if *id == self.genesis_id {
            return Err(OperatorError::Genesis);
        }
        let h = self.index.height_of(id).ok_or(OperatorError::NotFound)?;
        if self.guard.operator_full() {
            return Err(OperatorError::TooMany);
        }
        let active = self.active_at(h) == Some(*id);
        if let Some((ch, cid)) = self.checkpoint
            && active
            && h <= ch
            && self.active_at(ch) == Some(cid)
        {
            return Err(OperatorError::Checkpoint);
        }
        let (old_tip, old_height) = (self.tip_id(), self.tip_height());
        let mut act = Activation::default();
        let mut back = Vec::new();
        if active {
            let parent = h.saturating_sub(1);
            self.disconnect_to(parent, &mut act, &mut back);
            if self.tip_height() != parent {
                return Err(OperatorError::ReplayFailed);
            }
            let _ = self.store.put_tip(&self.tip_id());
            self.log_activation(&act, old_tip, old_height);
        }
        let removed = self.index.remove_subtree(id);
        let headers = u64::try_from(removed.len()).unwrap_or(u64::MAX);
        if let Some(a) = self.guard.allow
            && removed.contains(&a.id)
        {
            self.guard.clear_allow();
        }
        self.guard.add(Record {
            root: *id,
            root_height: h,
            ids: removed,
            kind: RecordKind::Operator,
        });
        self.persist_operator();
        let more = self.activate();
        if !back.is_empty() {
            self.queue_readmit(back);
            let budget = self
                .params
                .block_gas_limit
                .saturating_mul(READMIT_GAS_BLOCKS);
            self.readmit_step(budget);
        }
        if !act.disconnected.is_empty() {
            let all: BTreeSet<Address> = self.mempool.senders().into_iter().collect();
            self.revalidate_senders(&all);
        }
        let disconnected = u64::try_from(
            act.disconnected
                .len()
                .saturating_add(more.disconnected.len()),
        )
        .unwrap_or(u64::MAX);
        let out = OperatorOutcome {
            block: *id,
            height: h,
            disconnected,
            connected: u64::try_from(more.connected.len()).unwrap_or(u64::MAX),
            headers,
            tip_height: self.tip_height(),
            tip: self.tip_id(),
        };
        self.operator_alert(
            AlertKind::OperatorInvalidate,
            &out,
            h.saturating_sub(1),
            now,
        );
        Ok(out)
    }

    /// Operator: undo a park or an invalidation covering `id` (the record's root or any
    /// block in it). Headers whose bodies are still on disk (operator invalidations) go
    /// back into the tree at once (PoW re-verified); a parked branch (headers only) is
    /// re-sent by peers. The branch through the record's root may then be adopted
    /// however deep the switch (one-shot override, cleared once it is active).
    pub fn reconsider_block(
        &mut self,
        id: &Hash32,
        now: u64,
    ) -> Result<OperatorOutcome, OperatorError> {
        let rec = self.guard.take(id).ok_or(OperatorError::NotFound)?;
        self.guard
            .set_allow(rec.root_height, rec.root, now, self.tip_height());
        self.persist_operator();
        let mut hs: Vec<BlockHeader> = rec
            .ids
            .iter()
            .filter_map(|i| self.store.get_header(i))
            .collect();
        hs.sort_by_key(|h| h.height);
        let mut restored = 0u64;
        for h in hs {
            if self.index.contains(&h.prev_id)
                && self.index.insert(h, now, self.pow.as_ref()).is_ok()
            {
                restored = restored.saturating_add(1);
            }
        }
        let a = self.activate();
        let out = OperatorOutcome {
            block: rec.root,
            height: rec.root_height,
            disconnected: u64::try_from(a.disconnected.len()).unwrap_or(u64::MAX),
            connected: u64::try_from(a.connected.len()).unwrap_or(u64::MAX),
            headers: restored,
            tip_height: self.tip_height(),
            tip: self.tip_id(),
        };
        self.operator_alert(
            AlertKind::OperatorReconsider,
            &out,
            rec.root_height.saturating_sub(1),
            now,
        );
        Ok(out)
    }

    fn operator_alert(&mut self, kind: AlertKind, o: &OperatorOutcome, fork: u64, now: u64) {
        let alert = ReorgAlert {
            seq: 0,
            unix_time: now,
            kind,
            fork_height: fork,
            depth: o.disconnected,
            max_reorg_depth: self.limits.max_reorg_depth,
            active_height: o.tip_height,
            active_tip: o.tip,
            branch_root: o.block,
            branch_tip: o.block,
            branch_height: o.height,
            headers: o.headers,
        };
        let seq = self.guard.push_alert(alert);
        tracing::warn!(
            target: "bbc_node::chain",
            alert = kind.as_str(),
            seq,
            block = %o.block.to_hex(),
            height = o.height,
            disconnected = o.disconnected,
            connected = o.connected,
            headers = o.headers,
            tip_height = o.tip_height,
            "operator chain control"
        );
    }

    // ------------------------------------------------------------------ transactions

    fn next_env(&self, timestamp: u64, miner: Address) -> Option<BlockEnv> {
        bbc_runtime::block::next_env(&self.state, &self.params, self.genesis_id, timestamp, miner)
            .ok()
    }

    /// Admit a transaction to the mempool: pool pre-checks, then a dry run against the
    /// active state after the sender's pending lower-nonce txs. Returns the wtxid. Drains
    /// one chunk of the reorg re-admission backlog first (E2R-d).
    pub fn admit(&mut self, tx: SignedTx) -> Result<Hash32, AdmitError> {
        self.readmit_chunk();
        self.admit_now(tx)
    }

    fn admit_now(&mut self, tx: SignedTx) -> Result<Hash32, AdmitError> {
        let wtxid = tx.wtxid();
        if self.rejects.contains(&wtxid) || self.mempool.contains_wtxid(&wtxid) {
            return Err(AdmitError::Known);
        }
        if self.txs.contains_key(&tx.body.txid()) {
            return Err(AdmitError::Known);
        }
        if tx.body.gas_limit > self.params.block_gas_limit {
            return Err(AdmitError::GasAboveBlockLimit {
                gas_limit: tx.body.gas_limit,
                block_gas_limit: self.params.block_gas_limit,
            });
        }
        self.mempool.precheck(&tx).map_err(AdmitError::Pool)?;
        let ts = self.tip_header().timestamp.saturating_add(1);
        let env = self
            .next_env(ts, Address([0; 32]))
            .ok_or(AdmitError::Invalid(TxError::Internal))?;
        let mut pending: Vec<SignedTx> = self
            .mempool
            .sender_txs(&tx.body.sender)
            .into_iter()
            .filter(|p| p.body.nonce < tx.body.nonce)
            .cloned()
            .collect();
        pending.sort_by_key(|p| p.body.nonce);
        self.check_pending_budget(&tx, &pending, env.height)?;
        let result = {
            let mut j = Journaled::new(&mut self.state);
            let mark = j.checkpoint();
            for p in &pending {
                let _ = apply_tx(&mut j, &env, p);
            }
            let r = apply_tx(&mut j, &env, &tx);
            j.rollback(mark);
            r
        };
        if let Err(e) = result {
            // R27-M2: never cache witness failures (the same body may arrive with a good
            // witness under a different wtxid, and a bad witness must not block it).
            if tx_error_is_permanent(&e) {
                self.rejects.insert(wtxid);
            }
            return Err(AdmitError::Invalid(e));
        }
        let ins = self.mempool.insert_detailed(tx).map_err(AdmitError::Pool)?;
        if !ins.evicted.is_empty()
            && let Some(suppressed) = crate::logging::EVICT_BUDGET.allow()
        {
            tracing::info!(
                evicted = ins.evicted.len(),
                pool = self.mempool.len(),
                suppressed,
                "mempool full: evicted lower-fee transactions"
            );
        }
        if ins.replaced.is_some() {
            tracing::debug!(wtxid = %ins.wtxid.to_hex(), "mempool replacement");
        }
        Ok(ins.wtxid)
    }

    /// Read-only contract call (`bbc_call`) against the active tip in the next block's
    /// environment; every write is rolled back. Caller is the zero address.
    pub fn view_call(
        &mut self,
        contract: &Address,
        entry: &str,
        args: &[u8],
        gas_limit: u64,
    ) -> Result<bbc_runtime::ViewOutcome, TxError> {
        let env = self.sim_env();
        bbc_runtime::view_call(
            &mut self.state,
            &env,
            &Address([0; 32]),
            contract,
            entry,
            args,
            gas_limit,
        )
    }

    fn sim_env(&self) -> BlockEnv {
        let ts = self.tip_header().timestamp.saturating_add(1);
        self.next_env(ts, Address([0; 32]))
            .unwrap_or_else(|| BlockEnv {
                chain_id: self.params.chain_id,
                genesis_id: self.genesis_id,
                height: self.tip_height().saturating_add(1),
                timestamp: ts,
                base_fee: self.params.min_base_fee,
                miner: Address([0; 32]),
                vault_warmup_blocks: self.params.vault_warmup_blocks,
                vault_unbonding_blocks: self.params.vault_unbonding_blocks,
            })
    }

    /// Dry-run `tx` on the active state (never mutates).
    pub fn simulate(&mut self, tx: &SignedTx) -> (BlockEnv, Result<Receipt, TxError>, u128) {
        self.simulate_mode(tx, false)
    }

    /// Dry-run an unsigned body (never mutates, never admitted).
    pub fn simulate_unsigned(
        &mut self,
        body: &bbc_types::TxBody,
    ) -> (BlockEnv, Result<Receipt, TxError>, u128) {
        let tx = bbc_runtime::unsigned_signed_tx(body.clone());
        self.simulate_mode(&tx, true)
    }

    fn simulate_mode(
        &mut self,
        tx: &SignedTx,
        unsigned: bool,
    ) -> (BlockEnv, Result<Receipt, TxError>, u128) {
        let env = self.sim_env();
        let needed = if unsigned {
            bbc_runtime::storage_deposit_needed_unsigned(&mut self.state, &env, tx).unwrap_or(0)
        } else {
            bbc_runtime::storage_deposit_needed(&mut self.state, &env, tx).unwrap_or(0)
        };
        let mut j = Journaled::new(&mut self.state);
        let mark = j.checkpoint();
        let r = if unsigned {
            bbc_runtime::apply_tx_unsigned(&mut j, &env, tx)
        } else {
            apply_tx(&mut j, &env, tx)
        };
        j.rollback(mark);
        (env, r, needed)
    }

    // ------------------------------------------------------------------ mining

    /// Build a template on the active tip paying everything to `payout`.
    pub fn template(&mut self, payout: Address, now: u64) -> Result<Template, String> {
        if bbc_consensus::is_reserved_address(&payout) {
            return Err("reserved payout".into());
        }
        self.readmit_chunk();
        let parent = self.tip_header();
        let pid = parent.id();
        let recent = self.index.recent_times(&pid).ok_or("no recent times")?;
        let mtp = median_time_past(&recent).ok_or("mtp")?;
        let timestamp = now.max(mtp.saturating_add(1)).max(parent.timestamp);
        let target = try_next_target(
            self.index.anchor(),
            parent.height,
            parent.timestamp,
            self.params.target_block_time_secs,
            self.params.asert_half_life_secs,
            self.params.pow_limit,
        )
        .ok_or("target")?;
        let base_fee =
            try_next_base_fee(&self.params, parent.base_fee, parent.gas_used).ok_or("base fee")?;
        let height = parent.height.saturating_add(1);
        let env = BlockEnv {
            chain_id: self.params.chain_id,
            genesis_id: self.genesis_id,
            height,
            timestamp,
            base_fee,
            miner: payout,
            vault_warmup_blocks: self.params.vault_warmup_blocks,
            vault_unbonding_blocks: self.params.vault_unbonding_blocks,
        };
        let candidates = self.mempool.select(4_096);
        let params = self.params.clone();
        let mut j = Journaled::new(&mut self.state);
        let mark = j.checkpoint();
        // Pick txs that apply in order, within gas and size budgets.
        let mut chosen = Vec::new();
        let mut gas = 0u64;
        let mut bytes = 0usize;
        let mut tips = 0u128;
        for t in candidates {
            let len = t.to_canonical_bytes().len();
            if t.body.gas_limit > params.block_gas_limit.saturating_sub(gas)
                || bytes.saturating_add(len).saturating_add(64 * 1024) > params.max_block_bytes
            {
                continue;
            }
            if let Ok(r) = apply_tx(&mut j, &env, &t) {
                gas = gas.saturating_add(r.gas_used);
                bytes = bytes.saturating_add(len);
                tips = tips.saturating_add(r.tip);
                chosen.push(t);
            }
        }
        j.rollback(mark);
        let release = load_pool(&j)
            .ok()
            .and_then(|p| p.next_release(&params))
            .unwrap_or(0);
        let claim = block_reward(&params, height)
            .saturating_add(release)
            .saturating_add(tips);
        // When the claim is below the dust floor, emit an empty coinbase rather than
        // failing: subsidy is left unminted, unclaimed tips go to the vault, and
        // unclaimed release stays in the pool. Consensus `settle_coinbase` already
        // accepts this; returning an error here made testnet getwork report -32007
        // for the first slow-start blocks (subsidy itself is below dust).
        let (coinbase, outputs) = if claim < COINBASE_DUST_FLOOR {
            (Vec::new(), Vec::new())
        } else {
            (
                vec![(payout, claim)],
                vec![CoinbaseOutput {
                    address: payout,
                    amount: claim,
                }],
            )
        };
        // `Block::miner` is the first coinbase output, or the all-zero address when
        // the coinbase is empty. The env used to compute `state_root` must match
        // what `accept_block` will derive from the body.
        let env = BlockEnv {
            miner: outputs
                .first()
                .map(|o| o.address)
                .unwrap_or(Address([0; 32])),
            ..env
        };
        let out = apply_block(&mut j, &params, &env, &coinbase, &chosen);
        j.rollback(mark);
        let out = out.map_err(|e| e.to_string())?;
        let leaves = tx_root_leaves(params.chain_id, height, &outputs, &chosen);
        let header = BlockHeader {
            version: bbc_types::header::HEADER_VERSION,
            chain_id: params.chain_id,
            height,
            prev_id: pid,
            timestamp,
            tx_root: bbc_crypto::hash::merkle_root(&leaves),
            state_root: out.state_root,
            receipts_root: out.receipts_root,
            target,
            base_fee,
            gas_used: out.gas_used,
            gas_limit: params.block_gas_limit,
            nonce: 0,
            mix_hash: Hash32::ZERO,
        };
        Ok(Template {
            block: Block {
                header,
                coinbase: outputs,
                txs: chosen,
            },
            leaves,
        })
    }

    /// Back to the genesis-only chain (recovery restarts).
    fn reset_to_genesis(&mut self) -> Result<(), String> {
        self.index = ChainIndex::new(self.params.clone(), self.genesis.clone())
            .map_err(|e| e.to_string())?;
        self.state = self.genesis_state.clone();
        self.active = vec![self.genesis_id];
        self.snapshots.clear();
        self.txs.clear();
        Ok(())
    }

    /// Insert one stored header during recovery. Its PoW is re-verified unless it is at
    /// or below `trusted` (the verified snapshot height). `false`: not inserted.
    fn recover_header(
        &mut self,
        h: BlockHeader,
        trusted: u64,
        gate: &PowGate,
        now: u64,
        rep: &mut Recovery,
    ) -> bool {
        let id = h.id();
        if self.index.contains(&id) {
            return true;
        }
        if self.invalid.contains(&id) || !self.index.contains(&h.prev_id) {
            return false;
        }
        // Persisted operator invalidations (RG-2): do not rebuild the branch, or start-up
        // `activate()` would re-adopt it when the switch is within N.
        if self.guard.is_refused(&id) || self.guard.is_refused(&h.prev_id) {
            return false;
        }
        // A checkpoint added to the config (split recovery, docs/RUNBOOK-51.md) also
        // applies to stored headers: the other side of the split is not rebuilt.
        if let Some((ch, cid)) = self.checkpoint
            && h.height == ch
            && id != cid
        {
            return false;
        }
        // B3-5: skip PoW only for ancestors of the verified snapshot, not for every
        // header at or below that height (a side branch is not covered by the snapshot).
        let skip_pow = !self.recovery_full_pow
            && trusted > 0
            && h.height <= trusted
            && self.recovery_skip_pow.contains(&id);
        if !skip_pow {
            if self.pow.verify(&h).is_err() {
                return false;
            }
            rep.pow_verified = rep.pow_verified.saturating_add(1);
        }
        self.insert_verified(h, now, gate).is_ok()
    }

    /// Rebuild the header tree up to the stored tip: the header log first (sequential),
    /// then block files for whatever the log is missing. Returns the deepest restorable
    /// tip (the stored tip unless a header on its chain is missing or invalid).
    fn rebuild_headers(
        &mut self,
        tip: Hash32,
        trusted: u64,
        gate: &PowGate,
        now: u64,
        rep: &mut Recovery,
    ) -> Hash32 {
        let store = self.store.clone();
        let mut from_log = 0u64;
        // PB2-01: the log is a cache of CONNECTED headers, but never trust it to bring back
        // a header without a body near the tip (a withheld header must not survive a
        // restart and halt the node again). Only headers above `floor` are checked (one
        // file stat each); deeper ones cannot beat the active chain anyway.
        let tip_h = store.get_header(&tip).map(|h| h.height);
        let floor = tip_h.map_or(u64::MAX, |t| t.saturating_sub(self.limits.max_reorg_depth));
        let mut skipped = 0u64;
        store.for_each_header(&mut |h| {
            from_log = from_log.saturating_add(1);
            if h.height > floor && !store.has_block(&h.id()) {
                skipped = skipped.saturating_add(1);
                return true;
            }
            let _ = self.recover_header(h, trusted, gate, now, rep);
            true
        });
        if skipped > 0 {
            tracing::warn!(
                target: "bbc_node::chain",
                skipped,
                "header log: ignored headers near the tip whose block body is not stored"
            );
        }
        rep.headers_ignored = skipped;
        rep.headers_from_log = from_log;
        if self.index.contains(&tip) {
            return tip;
        }
        // Walk back from the tip through the block files to a header we have (ids only:
        // 32 bytes per block, never the blocks themselves).
        let mut missing = Vec::new();
        let mut cur = tip;
        while !self.index.contains(&cur) {
            let Some(h) = store.get_header(&cur) else {
                break;
            };
            missing.push(cur);
            cur = h.prev_id;
            if missing.len() > 100_000_000 {
                break;
            }
        }
        let mut reached = if self.index.contains(&cur) {
            cur
        } else {
            self.genesis_id
        };
        if !self.index.contains(&cur) {
            return reached;
        }
        for id in missing.iter().rev() {
            let Some(h) = store.get_header(id) else {
                break;
            };
            if !self.recover_header(h, trusted, gate, now, rep) {
                break;
            }
            rep.headers_from_blocks = rep.headers_from_blocks.saturating_add(1);
            reached = *id;
        }
        reached
    }

    /// Active chain ids genesis..=`tip` from the header tree.
    fn chain_ids(&self, tip: Hash32) -> Vec<Hash32> {
        let mut ids = Vec::new();
        let mut cur = tip;
        while let Some(h) = self.index.header(&cur) {
            ids.push(cur);
            if h.height == 0 {
                break;
            }
            cur = h.prev_id;
        }
        ids.reverse();
        if ids.first() != Some(&self.genesis_id) {
            return vec![self.genesis_id];
        }
        ids
    }

    /// Newest stored snapshot that reads cleanly (integrity, network, listing, recomputed
    /// root) and whose root equals the `state_root` of its block's header. Rejected ones
    /// are recorded in `rep`; candidates are consumed from `cands` (newest first).
    fn next_snapshot(
        &self,
        cands: &mut std::collections::VecDeque<(u64, Hash32)>,
        tip_height_hint: u64,
        rep: &mut Recovery,
    ) -> Option<crate::snapshot::Loaded> {
        while let Some((h, id)) = cands.pop_front() {
            if h == 0 || h > tip_height_hint {
                rep.rejected_snapshots
                    .push((h, "above the stored tip".into()));
                continue;
            }
            let Some(mut r) = self.store.open_snapshot(h, &id) else {
                rep.rejected_snapshots.push((h, "unreadable".into()));
                continue;
            };
            match crate::snapshot::read(&mut r, self.params.chain_id, &self.genesis_id, h, &id) {
                Ok(l) => match self.store.get_header(&id) {
                    Some(hd) if hd.height == h && hd.state_root == l.meta.state_root => {
                        return Some(l);
                    }
                    Some(_) => rep
                        .rejected_snapshots
                        .push((h, "state root differs from the block header".into())),
                    None => rep
                        .rejected_snapshots
                        .push((h, "block header not stored".into())),
                },
                Err(e) => rep.rejected_snapshots.push((h, e.to_string())),
            }
        }
        None
    }

    /// N2: install the remaining (older) persistent snapshots that lie on the recovered
    /// chain and within reach of a reorg as in-memory reorg bases. Each one passes the same
    /// checks as the loaded snapshot (integrity, network, recomputed root == its block's
    /// `state_root`) and must be the active block at its height. Bounded by
    /// `state_snapshots_kept` (the store keeps no more).
    fn seed_reorg_bases(
        &mut self,
        cands: &mut std::collections::VecDeque<(u64, Hash32)>,
        ids: &[Hash32],
        loaded: u64,
        rep: &mut Recovery,
    ) {
        let top = u64::try_from(ids.len().saturating_sub(1)).unwrap_or(0);
        let reach = self
            .limits
            .header_depth()
            .saturating_add(self.limits.snapshot_interval.max(1));
        let floor = top.saturating_sub(reach);
        let mut scratch = Recovery::default();
        let mut rest: std::collections::VecDeque<(u64, Hash32)> = cands
            .iter()
            .filter(|(h, id)| {
                *h < loaded
                    && *h >= floor
                    && usize::try_from(*h).ok().and_then(|i| ids.get(i)) == Some(id)
            })
            .copied()
            .collect();
        while let Some(l) = self.next_snapshot(&mut rest, loaded, &mut scratch) {
            self.snapshots
                .insert(l.meta.height, (l.meta.block_id, l.state));
            rep.extra_reorg_bases = rep.extra_reorg_bases.saturating_add(1);
        }
        rep.rejected_snapshots.extend(scratch.rejected_snapshots);
    }

    /// Read-only: does the stored tip's chain link back to this chain's genesis?
    ///
    /// Used before [`Self::recover`] to decide whether an unmarked (pre-F6) data dir is ours
    /// (PB-01): `recover()` rewrites the tip pointer and compacts the header log, so a
    /// refusal that needs `recover()` first would damage the "kept for rollback" copy of
    /// another chain. Follows `prev_id` links through the block files (header only, no
    /// writes); a link missing there is looked up in the header log (the only mutation is
    /// cutting a torn tail off that cache). `true` when there is no stored tip.
    #[must_use]
    pub fn stored_chain_links_to_genesis(&self) -> bool {
        let Some(tip) = self.store.tip() else {
            return true;
        };
        let genesis = self.genesis_id;
        let mut log: Option<std::collections::HashMap<Hash32, Hash32>> = None;
        let mut cur = tip;
        for _ in 0..100_000_000u32 {
            if cur == genesis {
                return true;
            }
            let prev = match self.store.get_header(&cur) {
                Some(h) => h.prev_id,
                None => {
                    let map = log.get_or_insert_with(|| {
                        let mut m = std::collections::HashMap::new();
                        self.store.for_each_header(&mut |h| {
                            m.insert(h.id(), h.prev_id);
                            true
                        });
                        m
                    });
                    match map.get(&cur) {
                        Some(p) => *p,
                        None => return false,
                    }
                }
            };
            cur = prev;
        }
        false
    }

    /// Recover the active chain from the store (start-up).
    ///
    /// 1. Pick the newest persistent snapshot that passes every check in
    ///    [`crate::snapshot`] (integrity hash, network, recomputed root == the root in its
    ///    block's header).
    /// 2. Rebuild the header tree by streaming the header log (and block files for any
    ///    gap). Every header goes through the cheap consensus checks again; its ProgPoW is
    ///    re-evaluated only above the snapshot height (trust model: local data is trusted
    ///    only where hashes match: header ids link every header below the snapshot to the
    ///    snapshot's block id, whose `state_root` the loaded state must reproduce; set
    ///    `recovery_full_pow` to re-verify everything).
    /// 3. Require the snapshot block to be on the stored tip's chain; otherwise restart
    ///    with the next older snapshot, and finally a full replay from genesis.
    /// 4. Install the snapshot state and replay only the blocks above it, one block in
    ///    memory at a time (never the whole chain: HoS L5).
    pub fn recover(&mut self, gate: &PowGate, now: u64) -> Recovery {
        let mut rep = Recovery::default();
        let Some(tip) = self.store.tip() else {
            return rep;
        };
        let tip_hint = self.store.get_header(&tip).map_or(u64::MAX, |h| h.height);
        let mut cands: std::collections::VecDeque<(u64, Hash32)> =
            self.store.snapshots().into_iter().collect();
        let mut log_records;
        let (ids, start) = loop {
            let loaded = self.next_snapshot(&mut cands, tip_hint, &mut rep);
            let trusted = loaded.as_ref().map_or(0, |l| l.meta.height);
            self.recovery_skip_pow = loaded
                .as_ref()
                .map(|l| self.snapshot_ancestors(l.meta.block_id))
                .unwrap_or_default();
            if self.reset_to_genesis().is_err() {
                return rep;
            }
            let reached = self.rebuild_headers(tip, trusted, gate, now, &mut rep);
            log_records = rep.headers_from_log;
            rep.truncated = reached != tip;
            let ids = self.chain_ids(reached);
            match loaded {
                Some(l) => {
                    let h = l.meta.height;
                    let on_chain = usize::try_from(h)
                        .ok()
                        .and_then(|i| ids.get(i))
                        .is_some_and(|x| *x == l.meta.block_id);
                    if !on_chain {
                        rep.rejected_snapshots
                            .push((h, "not on the stored chain".into()));
                        rep.pow_verified = 0;
                        rep.headers_from_blocks = 0;
                        continue;
                    }
                    self.state = l.state;
                    self.txs = l.txs;
                    let n = usize::try_from(h).unwrap_or(usize::MAX).saturating_add(1);
                    self.active = ids.get(..n).map(<[Hash32]>::to_vec).unwrap_or_default();
                    self.snapshots
                        .insert(h, (l.meta.block_id, self.state.clone()));
                    rep.snapshot = Some(h);
                    self.seed_reorg_bases(&mut cands, &ids, h, &mut rep);
                    break (ids, h);
                }
                None => break (ids, 0),
            }
        };
        // Replay the tail, streaming one block at a time.
        self.recovering = true;
        let mut h = start;
        let top = u64::try_from(ids.len().saturating_sub(1)).unwrap_or(0);
        while h < top {
            h = h.saturating_add(1);
            let Some(id) = usize::try_from(h).ok().and_then(|i| ids.get(i)).copied() else {
                break;
            };
            let Some(b) = self.store.get_block(&id) else {
                rep.truncated = true;
                break;
            };
            match self.execute(&b) {
                Ok(r) => {
                    self.after_connect(&b, r);
                    rep.replayed = rep.replayed.saturating_add(1);
                }
                Err(_) => {
                    self.mark_invalid(&id);
                    rep.truncated = true;
                    break;
                }
            }
        }
        self.recovering = false;
        if self.tip_id() != tip {
            let _ = self.store.put_tip(&self.tip_id());
        }
        // Settle fork choice (a stored side branch may carry more work).
        let _ = self.activate();
        // Compact the header log when it was incomplete or has grown well past the chain.
        let active_len = u64::try_from(self.active.len()).unwrap_or(u64::MAX);
        if rep.headers_from_blocks > 0
            || rep.headers_ignored > 0
            || log_records > active_len.saturating_mul(2).saturating_add(1_024)
        {
            let headers: Vec<Hash32> = self.active.iter().skip(1).copied().collect();
            let index = &self.index;
            let mut it = headers.iter().filter_map(|id| index.header(id).cloned());
            let _ = self.store.rewrite_headers(&mut it);
        }
        rep.height = self.tip_height();
        self.storage_swept = false;
        self.maintain_storage();
        let _ = self.store.flush();
        rep
    }
}
