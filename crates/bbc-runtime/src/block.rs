//! Block execution (track T4): transactions, coinbase settlement, miner pool, vault.
//!
//! Per block, in this order (TRACKS T4 "miner smoothing pool wiring"):
//! 1. Load the **parent** miner-pool record (`MinerPool::from_bytes`, validated restore)
//!    and check it equals the pool account balance (T4-4). The release the coinbase may
//!    claim is computed from this parent value only.
//! 2. Execute every transaction ([`crate::apply_tx`]): base-fee halves go to the pool and
//!    vault accounts per tx, tips are held for the coinbase; accumulate `BlockFees`.
//! 3. `MinerPool::settle(params, height, coinbase, &fees)`: the only settlement entry
//!    point (consecutive-height guard, cap `subsidy + release + tips`, reserved outputs
//!    refused). A coinbase that claims its own block's base fee is over the cap.
//! 4. Pay the coinbase outputs, debit the claimed release from the pool account, credit
//!    unclaimed tips to the vault account, and check the pool account equals the child
//!    `MinerPool` balance; then run the vault `on_block` exactly once with the block's
//!    vault inflow, and store the child records.
//!
//! Any failure rejects the whole block and leaves the state exactly as it was.
//!
//! **Binding the environment (security review of 9e31795, M-3).** The base fee is not the
//! caller's choice. State carries a [`ParentRecord`] (height, base fee, gas used,
//! timestamp of the last executed block; genesis writes height 0 with
//! `params.min_base_fee`), and `apply_block` rejects an env whose height is not
//! `parent + 1` or whose base fee is not `next_base_fee(parent.base_fee,
//! parent.gas_used)` computed from the gas the parent **actually** used, or whose vault
//! delays differ from the chain parameters. Nodes build the env with
//! [`BlockEnv::from_header`] (header base fee == parent-derived, height, parent link,
//! gas limit) and check the outcome with [`check_header_commitments`]; a producer that
//! lowers the base fee to move value into tips is rejected either way.

use crate::vault::{self, VaultError};
use crate::{BlockEnv, Receipt, TxError, TxStatus, apply_tx};
use bbc_consensus::coinbase::{BlockFees, CoinbaseError, CoinbaseSettlement};
use bbc_consensus::fees::try_next_base_fee;
use bbc_consensus::miner_pool::{MinerPool, is_reserved_address, miner_pool_address};
use bbc_consensus::vault::vault_address;
use bbc_crypto::hash::{merkle_root, tagged_hash, tags};
use bbc_state::{Journaled, StateView, StateWrite};
use bbc_types::BlockHeader;
use bbc_types::params::ChainParams;
use bbc_types::{Address, Amount, Hash32, SignedTx};

/// Storage key of the miner-pool record inside the pool account.
pub const POOL_RECORD_KEY: &[u8] = b"pool";
/// Storage key (inside the pool account's protocol storage) of the [`ParentRecord`].
pub const PARENT_RECORD_KEY: &[u8] = b"parent";

/// What the next block's environment must be derived from: the last executed block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParentRecord {
    /// Height of the last executed block (0 = genesis).
    pub height: u64,
    /// Its base fee.
    pub base_fee: u128,
    /// Gas its transactions actually used.
    pub gas_used: u64,
    /// Its timestamp.
    pub timestamp: u64,
}

impl ParentRecord {
    const LEN: usize = 40;
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(Self::LEN);
        v.extend_from_slice(&self.height.to_le_bytes());
        v.extend_from_slice(&self.base_fee.to_le_bytes());
        v.extend_from_slice(&self.gas_used.to_le_bytes());
        v.extend_from_slice(&self.timestamp.to_le_bytes());
        v
    }
    fn decode(b: &[u8]) -> Option<ParentRecord> {
        let mut r = crate::codec::Rd::new(b);
        let p = ParentRecord {
            height: r.u64()?,
            base_fee: r.u128()?,
            gas_used: r.u64()?,
            timestamp: r.u64()?,
        };
        r.done().then_some(p)
    }
}

/// Read the stored parent record (written at genesis and by every block).
pub fn load_parent<S: StateView>(s: &S) -> Result<ParentRecord, BlockError> {
    let b = s
        .storage(&miner_pool_address(), PARENT_RECORD_KEY)
        .ok_or(BlockError::BadParentRecord)?;
    ParentRecord::decode(&b).ok_or(BlockError::BadParentRecord)
}

pub(crate) fn save_parent<S: StateWrite>(s: &mut S, p: &ParentRecord) {
    s.set_storage(
        miner_pool_address(),
        PARENT_RECORD_KEY.to_vec(),
        Some(p.encode()),
    );
}

/// The only valid environment for the next block on top of `s` (base fee derived from
/// the parent record). For block producers/templates and tests.
pub fn next_env<S: StateView>(
    s: &S,
    params: &ChainParams,
    genesis_id: Hash32,
    timestamp: u64,
    miner: Address,
) -> Result<BlockEnv, BlockError> {
    let parent = load_parent(s)?;
    Ok(BlockEnv {
        chain_id: params.chain_id,
        genesis_id,
        height: parent.height.checked_add(1).ok_or(BlockError::Overflow)?,
        timestamp,
        base_fee: try_next_base_fee(params, parent.base_fee, parent.gas_used)
            .ok_or(BlockError::Overflow)?,
        miner,
        vault_warmup_blocks: params.vault_warmup_blocks,
        vault_unbonding_blocks: params.vault_unbonding_blocks,
    })
}

impl BlockEnv {
    /// Environment for executing `header` on top of `parent` (both already checked by
    /// `bbc_consensus::validate_header`). Re-checks the fields execution depends on:
    /// chain id, height and parent link, gas limit, and
    /// `header.base_fee == next_base_fee(parent.base_fee, parent.gas_used)` (M-3).
    pub fn from_header(
        params: &ChainParams,
        genesis_id: Hash32,
        parent: &BlockHeader,
        header: &BlockHeader,
        miner: Address,
    ) -> Result<BlockEnv, BlockError> {
        if header.chain_id != params.chain_id || parent.chain_id != params.chain_id {
            return Err(BlockError::WrongChain);
        }
        if Some(header.height) != parent.height.checked_add(1) || header.prev_id != parent.id() {
            return Err(BlockError::HeaderMismatch("height or parent link"));
        }
        if header.gas_limit != params.block_gas_limit {
            return Err(BlockError::HeaderMismatch("gas limit"));
        }
        let expected = try_next_base_fee(params, parent.base_fee, parent.gas_used)
            .ok_or(BlockError::Overflow)?;
        if header.base_fee != expected {
            return Err(BlockError::BaseFeeMismatch {
                expected,
                got: header.base_fee,
            });
        }
        Ok(BlockEnv {
            chain_id: params.chain_id,
            genesis_id,
            height: header.height,
            timestamp: header.timestamp,
            base_fee: header.base_fee,
            miner,
            vault_warmup_blocks: params.vault_warmup_blocks,
            vault_unbonding_blocks: params.vault_unbonding_blocks,
        })
    }
}

/// The header must commit to exactly what execution produced: gas used, receipts root
/// and post-state root.
pub fn check_header_commitments(
    out: &BlockOutcome,
    header: &BlockHeader,
) -> Result<(), BlockError> {
    if header.gas_used != out.gas_used {
        return Err(BlockError::HeaderMismatch("gas used"));
    }
    if header.receipts_root != out.receipts_root {
        return Err(BlockError::HeaderMismatch("receipts root"));
    }
    if header.state_root != out.state_root {
        return Err(BlockError::HeaderMismatch("state root"));
    }
    Ok(())
}

/// Everything a valid block produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockOutcome {
    /// One receipt per transaction, in block order.
    pub receipts: Vec<Receipt>,
    /// Merkle root of the receipts (header `receipts_root`).
    pub receipts_root: Hash32,
    /// Fees the block's transactions paid.
    pub fees: BlockFees,
    /// Coinbase settlement (minted, released, vault inflow, ...).
    pub settlement: CoinbaseSettlement,
    /// Child miner-pool state stored with the block.
    pub pool: MinerPool,
    /// Gas used by all transactions.
    pub gas_used: u64,
    /// State root after the block (header `state_root`).
    pub state_root: Hash32,
}

/// Why a block is invalid. The state is unchanged whenever this is returned.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BlockError {
    /// Chain parameters fail `ChainParams::validate`.
    #[error("bad chain parameters: {0}")]
    BadParams(&'static str),
    /// `env.chain_id` differs from the parameters.
    #[error("wrong chain id")]
    WrongChain,
    /// Height 0 is genesis, not an executable block.
    #[error("height 0 is genesis")]
    ZeroHeight,
    /// The block's miner is a reserved keyless address.
    #[error("block miner is a reserved address")]
    ReservedMiner,
    /// A transaction is invalid.
    #[error("tx {index}: {error}")]
    Tx {
        /// Position in the block.
        index: usize,
        /// Why.
        error: TxError,
    },
    /// Transactions use more than the block gas limit.
    #[error("block gas limit exceeded")]
    GasLimit,
    /// Coinbase invalid (over the cap, dust, reserved output, wrong height, ...).
    #[error("coinbase: {0}")]
    Coinbase(#[from] CoinbaseError),
    /// The miner-pool record is missing or invalid.
    #[error("missing or invalid miner-pool record")]
    BadPoolRecord,
    /// Pool account balance differs from the `MinerPool` record (T4-4).
    #[error("miner pool account {account} != pool record {record}")]
    PoolMismatch {
        /// Balance of the pool account.
        account: u128,
        /// `MinerPool::balance()`.
        record: u128,
    },
    /// Vault hook failed (out-of-order height, bad record, overflow).
    #[error("vault: {0}")]
    Vault(#[from] VaultError),
    /// The parent record is missing or invalid.
    #[error("missing or invalid parent record")]
    BadParentRecord,
    /// `env.base_fee` (or the header's) is not derived from the parent (review M-3).
    #[error("base fee {got} != parent-derived {expected}")]
    BaseFeeMismatch {
        /// `next_base_fee(parent.base_fee, parent.gas_used)`.
        expected: u128,
        /// Supplied.
        got: u128,
    },
    /// `env.height` is not the parent record's height + 1.
    #[error("height {got} does not follow parent {parent}")]
    HeightMismatch {
        /// Parent record height.
        parent: u64,
        /// Supplied.
        got: u64,
    },
    /// Environment or header disagrees with the chain or with execution.
    #[error("header/env mismatch: {0}")]
    HeaderMismatch(&'static str),
    /// Arithmetic overflow (fail closed).
    #[error("overflow")]
    Overflow,
}

/// Read and validate the stored miner-pool record (written at genesis).
pub fn load_pool<S: StateView>(s: &S) -> Result<MinerPool, BlockError> {
    let b = s
        .storage(&miner_pool_address(), POOL_RECORD_KEY)
        .ok_or(BlockError::BadPoolRecord)?;
    MinerPool::from_bytes(&b).map_err(|_| BlockError::BadPoolRecord)
}

pub(crate) fn save_pool<S: StateWrite>(s: &mut S, p: &MinerPool) {
    s.set_storage(
        miner_pool_address(),
        POOL_RECORD_KEY.to_vec(),
        Some(p.to_bytes().to_vec()),
    );
}

/// T4-4: the pool account must hold exactly the record's balance.
fn check_pool<S: StateView>(s: &S, p: &MinerPool) -> Result<(), BlockError> {
    let account = s.account(&miner_pool_address()).balance.0;
    if account != p.balance() {
        return Err(BlockError::PoolMismatch {
            account,
            record: p.balance(),
        });
    }
    Ok(())
}

/// Leaf of one contract event: `H("BBC/v1/event", contract ‖ topic ‖ len u32 LE ‖ data)`.
/// Event data is at most `abi::MAX_EVENT_DATA_BYTES` (4 KiB), so the length always fits.
pub fn event_leaf(e: &crate::Event) -> Hash32 {
    let len = u32::try_from(e.data.len()).unwrap_or(u32::MAX);
    tagged_hash(
        tags::EVENT,
        &[&e.contract.0, &e.topic.0, &len.to_le_bytes(), &e.data],
    )
}

/// Merkle root of a receipt's events, in emission order (wave 3). Committed by
/// [`receipt_leaf`], so a node's stored logs can be checked against the header's
/// `receipts_root` and light clients can prove a single event.
pub fn events_root(events: &[crate::Event]) -> Hash32 {
    let leaves: Vec<Hash32> = events.iter().map(event_leaf).collect();
    merkle_root(&leaves)
}

/// Receipt leaf: every field that moved value or changed status is committed, plus the
/// events (count and [`events_root`]; consensus-critical since wave 3).
pub fn receipt_leaf(r: &Receipt) -> Hash32 {
    let status: u8 = match r.status {
        TxStatus::Success => 0,
        TxStatus::Failed(_) => 1,
    };
    let (has_c, c) = match r.contract_address {
        Some(a) => (1u8, a.0),
        None => (0u8, [0u8; 32]),
    };
    let n_events = u32::try_from(r.events.len()).unwrap_or(u32::MAX);
    let ev_root = events_root(&r.events);
    tagged_hash(
        tags::RECEIPT,
        &[
            &r.txid.0,
            &[status],
            &r.gas_used.to_le_bytes(),
            &r.base_fee.to_le_bytes(),
            &r.base_fee_to_miner_pool.to_le_bytes(),
            &r.base_fee_to_vault.to_le_bytes(),
            &r.tip.to_le_bytes(),
            &r.storage_deposit_charged.to_le_bytes(),
            &r.storage_deposit_refunded.to_le_bytes(),
            &[has_c],
            &c,
            &n_events.to_le_bytes(),
            &ev_root.0,
        ],
    )
}

fn credit<S: StateWrite>(s: &mut S, a: Address, amount: u128) -> Result<(), BlockError> {
    if amount == 0 {
        return Ok(());
    }
    let mut acct = s.account(&a);
    acct.balance = acct
        .balance
        .checked_add(Amount(amount))
        .ok_or(BlockError::Overflow)?;
    s.set_account(a, acct);
    Ok(())
}

/// Execute a block on top of its parent's state. On `Err` the state is unchanged.
pub fn apply_block<S: StateWrite>(
    state: &mut S,
    params: &ChainParams,
    env: &BlockEnv,
    coinbase: &[(Address, u128)],
    txs: &[SignedTx],
) -> Result<BlockOutcome, BlockError> {
    let mut j = Journaled::new(state);
    let mark = j.checkpoint();
    let r = apply_block_inner(&mut j, params, env, coinbase, txs);
    if r.is_err() {
        j.rollback(mark);
    }
    let mut out = r?;
    out.state_root = j.state_root();
    Ok(out)
}

fn apply_block_inner<S: StateWrite>(
    j: &mut Journaled<'_, S>,
    params: &ChainParams,
    env: &BlockEnv,
    coinbase: &[(Address, u128)],
    txs: &[SignedTx],
) -> Result<BlockOutcome, BlockError> {
    params.validate().map_err(|e| BlockError::BadParams(e.0))?;
    if env.chain_id != params.chain_id {
        return Err(BlockError::WrongChain);
    }
    if env.height == 0 {
        return Err(BlockError::ZeroHeight);
    }
    if is_reserved_address(&env.miner) {
        return Err(BlockError::ReservedMiner);
    }
    // (0) M-3: the env must be the one derived from the parent record and the params.
    let parent_rec = load_parent(j)?;
    if Some(env.height) != parent_rec.height.checked_add(1) {
        return Err(BlockError::HeightMismatch {
            parent: parent_rec.height,
            got: env.height,
        });
    }
    let expected = try_next_base_fee(params, parent_rec.base_fee, parent_rec.gas_used)
        .ok_or(BlockError::Overflow)?;
    if env.base_fee != expected {
        return Err(BlockError::BaseFeeMismatch {
            expected,
            got: env.base_fee,
        });
    }
    if env.vault_warmup_blocks != params.vault_warmup_blocks
        || env.vault_unbonding_blocks != params.vault_unbonding_blocks
    {
        return Err(BlockError::HeaderMismatch(
            "vault delays differ from chain params",
        ));
    }
    // (0b) coinbase outputs maturing at this height become spendable (SPEC §4.6).
    crate::maturity::mature(j, env.height);

    // (1) parent pool state, validated against the pool account.
    let parent = load_pool(j)?;
    check_pool(j, &parent)?;

    // (2) transactions.
    let mut fees = BlockFees::ZERO;
    let mut receipts = Vec::with_capacity(txs.len());
    let mut gas_used: u64 = 0;
    for (index, tx) in txs.iter().enumerate() {
        // A tx may only run if its whole gas limit fits in the block's remaining gas, so
        // no tx can burn node CPU beyond the block budget before the block is rejected.
        if tx.body.gas_limit > params.block_gas_limit.saturating_sub(gas_used) {
            return Err(BlockError::GasLimit);
        }
        let r = apply_tx(j, env, tx).map_err(|error| BlockError::Tx { index, error })?;
        gas_used = gas_used
            .checked_add(r.gas_used)
            .ok_or(BlockError::Overflow)?;
        if gas_used > params.block_gas_limit {
            return Err(BlockError::GasLimit);
        }
        fees.add_tx(r.base_fee, r.tip).ok_or(BlockError::Overflow)?;
        receipts.push(r);
    }

    // (3) settlement through the guarded entry point only.
    let (settlement, child) = parent.settle(params, env.height, coinbase, &fees)?;

    // (4) pay outputs, move the release out of the pool, unclaimed tips to the vault.
    for (a, v) in coinbase {
        credit(j, *a, *v)?;
    }
    // Locked until block `height + coinbase_maturity` (SPEC §4.6). Recorded once per
    // block, linear in the number of outputs (HoS F5).
    if params.coinbase_maturity > 0 {
        let unlock = env
            .height
            .checked_add(params.coinbase_maturity)
            .ok_or(BlockError::Overflow)?;
        crate::maturity::record_block(j, coinbase, unlock);
    }
    let pool_addr = miner_pool_address();
    let mut pool_acct = j.account(&pool_addr);
    pool_acct.balance = pool_acct
        .balance
        .checked_sub(Amount(settlement.pool_released))
        .ok_or(BlockError::PoolMismatch {
            account: pool_acct.balance.0,
            record: child.balance(),
        })?;
    j.set_account(pool_addr, pool_acct);
    let tips_unclaimed = settlement
        .vault_inflow
        .checked_sub(fees.vault_half())
        .ok_or(BlockError::Overflow)?;
    credit(j, vault_address(), tips_unclaimed)?;
    check_pool(j, &child)?;
    save_pool(j, &child);
    // The vault runs before the parent record moves to this block, so any helper that
    // derives the executing height from the parent (`maturity::current_height`) still
    // sees `env.height` here (HoS F4). The parent record is written last.
    vault::on_block(j, settlement.vault_inflow, env.height)?;
    save_parent(
        j,
        &ParentRecord {
            height: env.height,
            base_fee: env.base_fee,
            gas_used,
            timestamp: env.timestamp,
        },
    );

    let leaves: Vec<Hash32> = receipts.iter().map(receipt_leaf).collect();
    Ok(BlockOutcome {
        receipts_root: merkle_root(&leaves),
        receipts,
        fees,
        settlement,
        pool: child,
        gas_used,
        state_root: Hash32::ZERO,
    })
}
