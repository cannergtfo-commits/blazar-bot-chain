//! # bbc-runtime
//!
//! Applies transactions and blocks to state (track T4).
//!
//! * [`apply_tx`]: authorization, replay protection, fees, and the action: native
//!   `Transfer`, `RotateKey` (with the new key's proof of possession), contract
//!   `DeployContract`/`CallContract` on the wasmi VM with storage deposits, and the
//!   holder-vault native module ([`vault`]) and native modules 1-4 ([`native`]).
//! * [`block::apply_block`]: executes a block's transactions, settles the coinbase through
//!   `MinerPool::settle` (the only settlement entry point), runs the vault `on_block`
//!   exactly once, and keeps the miner-pool record equal to the pool account.
//!
//! **Fees (SPEC §4.8; nothing is burned).** Per transaction, `base = gas_used ·
//! base_fee` is split by `split_base_fee`: the miner half (`floor(base/2)`) is credited to
//! the keyless miner pool account and the vault half to the keyless vault account,
//! immediately and exactly as the receipt reports (R-81-L1, T4-2). The **tip** is debited
//! from the sender and paid **only through the coinbase** (T4-1): `apply_tx` never
//! credits the block's miner; the block's coinbase may claim `subsidy + pool release +
//! tips`, and unclaimed tips go to the vault. So for every applied transaction
//! `total_native_before == total_native_after + tip`, and for every block
//! `total_native_after == total_native_before + minted` with `minted <= subsidy`.
//!
//! **Reserved addresses (T4-3).** The miner pool and the vault are keyless. A transaction
//! may not be sent from them, transfer to them, call them, or name one as the block's
//! miner; contract transfers and call values to or from them fail; the coinbase may not
//! pay them; genesis may not allocate to them; a derived contract address may not equal
//! them. Only the pool release and the vault module move their funds.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod block;
mod codec;
pub mod deposit;
pub mod genesis;
pub mod host;
pub mod maturity;
pub mod native;
pub mod session;
pub mod vault;

use bbc_consensus::fees::{effective_tip, split_base_fee};
use bbc_consensus::miner_pool::{is_reserved_address, miner_pool_address};
use bbc_consensus::vault::vault_address;
use bbc_crypto::hash::{tagged_hash, tags};
use bbc_crypto::keys::{AccountKey, PublicKey};
use bbc_crypto::sig::{SigScheme, contexts, verify_signature};
use bbc_state::{Account, Journaled, StateView, StateWrite};
use bbc_types::encode::Canonical;
use bbc_types::tx::{AuthError, MAX_TX_BYTES};
use bbc_types::{Action, Address, Amount, Hash32, SignedTx};
use bbc_vm::{CallContext, CallRequest, GasMeter, Vm, VmError, VmLimits, WasmiVm};

pub use block::{BlockError, BlockOutcome, apply_block, check_header_commitments, next_env};
pub use host::Event;

/// Native module ids (consensus-critical).
pub mod modules {
    /// Fungible tokens ([`crate::native::tokens`]).
    pub const TOKENS: u32 = 1;
    /// NFTs / multi-tokens / game items ([`crate::native::nfts`]).
    pub const NFTS: u32 = 2;
    /// Session channels ([`crate::native::channels`]).
    pub const CHANNELS: u32 = 3;
    /// Agents registry ([`crate::native::agents`]; self-asserted, untrusted metadata).
    pub const AGENTS: u32 = 4;
    /// Holder-staking vault ([`crate::vault`]). Transactions only; not callable from
    /// contracts.
    pub const VAULT: u32 = 5;
    /// Native auth / session keys ([`crate::session`]). Transactions only; not callable
    /// from contracts.
    pub const AUTH: u32 = 6;
}

/// Upper bound of the BBC a transaction can move out of its sender's balance besides gas
/// fees: the transferred / attached `value`, native-module amounts (vault stake, channel
/// escrow, BBC swap legs; see [`native::bbc_outflow_bound`]) and the signed
/// `max_storage_deposit`. A session `EXECUTE` counts its inner action. Mempool policy only
/// (the node's pending-chain funding rule, HoS E2R-f); consensus checks `max fee + value`
/// up front and the rest during execution. `None` on overflow.
pub fn max_bbc_outflow<S: StateView>(s: &S, tx: &SignedTx) -> Option<u128> {
    let body = &tx.body;
    let inner;
    let action: &Action = match &body.action {
        Action::Native {
            module: modules::AUTH,
            method,
            args,
        } => match session::parse(*method, args) {
            Ok(session::Call::Execute(_, a)) => {
                inner = a;
                &inner
            }
            _ => &body.action,
        },
        a => a,
    };
    let action = unwrap_wrappers(action);
    let out = match action {
        Action::Transfer { amount, .. } | Action::CallContract { value: amount, .. } => amount.0,
        Action::Batch { actions } => {
            let mut sum = 0u128;
            for inner in actions {
                let part = match inner {
                    Action::Transfer { amount, .. }
                    | Action::CallContract { value: amount, .. } => amount.0,
                    Action::Native {
                        module: modules::VAULT,
                        method,
                        args,
                    } => vault::bbc_outflow_bound(*method, args),
                    Action::Native {
                        module,
                        method,
                        args,
                    } => native::bbc_outflow_bound(s, &body.sender, *module, *method, args),
                    _ => 0,
                };
                sum = sum.checked_add(part)?;
            }
            sum
        }
        Action::Native {
            module: modules::VAULT,
            method,
            args,
        } => vault::bbc_outflow_bound(*method, args),
        Action::Native {
            module,
            method,
            args,
        } => native::bbc_outflow_bound(s, &body.sender, *module, *method, args),
        _ => 0,
    };
    out.checked_add(body.max_storage_deposit)
}

/// Gas schedule (Phase-1 proposal; tuned by benchmarks on the real backend).
pub mod gas {
    /// Base cost of any transaction.
    pub const TX_BASE: u64 = 21_000;
    /// Per encoded byte (bandwidth + storage of history). PQ signatures make this matter.
    pub const PER_BYTE: u64 = 16;
    /// Signature verification (ML-DSA-65 verify ~0.1-0.3 ms).
    pub const SIG_VERIFY: u64 = 30_000;
    /// Key registration / rotation (state growth of ~2 KB).
    pub const KEY_WRITE: u64 = 40_000;
    /// Extra signature verification for a rotation's proof of possession.
    pub const ROTATION_POP: u64 = SIG_VERIFY;
    /// One vault operation (a few fixed-size protocol records).
    pub const VAULT_OP: u64 = 40_000;
    /// Contract deploy: account creation and code store.
    pub const DEPLOY_BASE: u64 = 32_000;
    /// Per byte of deployed code (permanent write; on top of `PER_BYTE` and validation).
    pub const DEPLOY_PER_BYTE: u64 = 40;
}

/// Block-level environment for execution.
///
/// For blocks, build it with [`BlockEnv::from_header`] from the validated header and its
/// parent; [`block::apply_block`] additionally checks it against the parent record in
/// state (review M-3), so a caller cannot choose the base fee or the vault delays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockEnv {
    /// Chain id.
    pub chain_id: u32,
    /// Genesis block id (bound into signatures).
    pub genesis_id: Hash32,
    /// Height of the block being built.
    pub height: u64,
    /// Header timestamp (seconds), visible to contracts.
    pub timestamp: u64,
    /// Base fee of the block.
    pub base_fee: u128,
    /// Miner reward address.
    pub miner: Address,
    /// Vault warm-up delay (`ChainParams::vault_warmup_blocks`, review L-2).
    pub vault_warmup_blocks: u64,
    /// Vault unbonding delay (`ChainParams::vault_unbonding_blocks`, review L-2).
    pub vault_unbonding_blocks: u64,
}

/// Why an included transaction's action failed (its fee is still charged and its nonce
/// still advances; the action's writes are rolled back).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecFailure {
    /// The contract reverted (with its revert data).
    Revert(Vec<u8>),
    /// Out of gas.
    OutOfGas,
    /// Trap, invalid module, bad entry, limits, insufficient funds or any other VM error.
    Failed(String),
    /// Storage deposits would exceed the signed `max_storage_deposit` (review M-1).
    StorageDepositLimit,
    /// A state-dependent vault error (nothing to claim, not matured, ...; review L-1).
    Vault(vault::VaultError),
}

/// Outcome of an included transaction's action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TxStatus {
    /// The action took effect.
    Success,
    /// The action failed and was rolled back; fees were charged.
    Failed(ExecFailure),
}

/// Outcome of an included transaction. Every amount here is exactly what moved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// Transaction id.
    pub txid: Hash32,
    /// Success or failure of the action.
    pub status: TxStatus,
    /// Gas used.
    pub gas_used: u64,
    /// `gas_used · base_fee`, debited from the sender.
    pub base_fee: u128,
    /// Miner half of `base_fee` (`floor(base_fee / 2)`), credited to the keyless miner
    /// pool and released to future miners over ~2,880 blocks.
    pub base_fee_to_miner_pool: u128,
    /// Vault half of `base_fee` (the remainder), credited to the holder vault.
    pub base_fee_to_vault: u128,
    /// `gas_used · effective_tip`, debited from the sender and claimable only by this
    /// block's coinbase (unclaimed tips go to the vault).
    pub tip: u128,
    /// Storage deposits locked from the sender by this tx (gross; ≤ its signed
    /// `max_storage_deposit`; 0 if the action failed).
    pub storage_deposit_charged: u128,
    /// Storage deposits this tx's freed bytes refunded, to their recorded payers (0 if the
    /// action failed).
    pub storage_deposit_refunded: u128,
    /// Address of a successfully deployed contract.
    pub contract_address: Option<Address>,
    /// Events emitted by contracts (empty on failure).
    pub events: Vec<Event>,
}

/// Reasons a transaction is invalid (it cannot be included in a block).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TxError {
    /// Encoded transaction too large.
    #[error("too large")]
    TooLarge,
    /// Wrong chain.
    #[error("wrong chain id")]
    WrongChain,
    /// Past `valid_until`.
    #[error("expired")]
    Expired,
    /// Nonce mismatch.
    #[error("bad nonce: expected {expected}, got {got}")]
    BadNonce {
        /// Expected nonce.
        expected: u64,
        /// Provided nonce.
        got: u64,
    },
    /// First transaction of an account must carry the public key.
    #[error("missing public key")]
    MissingKey,
    /// Witness key does not hash to the sender, or key sent when already registered.
    #[error("key mismatch")]
    KeyMismatch,
    /// Signature / scheme failure (including a bad rotation proof of possession).
    #[error("auth: {0}")]
    Auth(#[from] AuthError),
    /// `max_fee_per_gas` below the block base fee.
    #[error("fee below base fee")]
    FeeTooLow,
    /// Gas limit below intrinsic gas (or below a fixed-cost action).
    #[error("gas limit too low")]
    GasLimitTooLow,
    /// Balance cannot cover max fee + value.
    #[error("insufficient funds")]
    InsufficientFunds,
    /// The balance covers max fee + value only by spending coinbase outputs that are not
    /// mature yet (SPEC §4.6, `coinbase_maturity`). Not permanent: the same tx becomes
    /// valid at `spendable_from` if nothing else changes.
    #[error("immature coinbase: {locked} locked, enough spendable from height {spendable_from}")]
    ImmatureCoinbase {
        /// Amount of the balance still locked at this height.
        locked: u128,
        /// Earliest height at which the balance minus the locked amount covers the tx
        /// (`u64::MAX` if never).
        spendable_from: u64,
    },
    /// Arithmetic overflow (should be unreachable with capped supply; fail closed).
    #[error("overflow")]
    Overflow,
    /// Action not supported (a native module id with no transaction entry point).
    #[error("unsupported action")]
    Unsupported,
    /// Sender, recipient, call target or block miner is a protocol-reserved keyless
    /// address (miner pool or vault). Only consensus may move those funds.
    #[error("reserved protocol address")]
    ReservedAddress,
    /// `CallContract` target has no code.
    #[error("no contract at target")]
    NoContract,
    /// `CallContract` entry is not valid UTF-8.
    #[error("bad entry point")]
    BadEntry,
    /// Vault module rejected the operation.
    #[error("vault: {0}")]
    Vault(#[from] vault::VaultError),
    /// A native module (1-4) rejected the call statelessly (malformed arguments, unknown
    /// method) or found its records inconsistent (fail closed).
    #[error("native module: {0}")]
    Native(native::NativeError),
    /// A session-key transaction is not authorized (or a GRANT/REVOKE is malformed).
    #[error("session key: {0}")]
    Session(session::SessionError),
    /// Agent-fork action or session method used before activation.
    #[error("agent fork not active")]
    AgentForkInactive,
    /// `DelayUntil` and `height < valid_after`. Not permanent: resubmit later.
    #[error("not yet valid: height {height} < valid_after {valid_after}")]
    NotYetValid {
        /// Current execution height.
        height: u64,
        /// First height at which the tx may be included.
        valid_after: u64,
    },
    /// Sponsor authorization or funding failed.
    #[error("sponsor: {0}")]
    Sponsor(&'static str),
    /// The state is inconsistent (a protocol invariant failed); fail closed.
    #[error("internal state error")]
    Internal,
}

/// Gas charged before execution.
pub fn intrinsic_gas(tx: &SignedTx, encoded_len: usize) -> Result<u64, TxError> {
    let bytes = u64::try_from(encoded_len).map_err(|_| TxError::TooLarge)?;
    let mut g = gas::TX_BASE
        .checked_add(gas::PER_BYTE.checked_mul(bytes).ok_or(TxError::Overflow)?)
        .and_then(|g| g.checked_add(gas::SIG_VERIFY))
        .ok_or(TxError::Overflow)?;
    if tx.witness.public_key.is_some() || action_has_rotate(tx.body.action.executed()) {
        g = g.checked_add(gas::KEY_WRITE).ok_or(TxError::Overflow)?;
    }
    if action_has_rotate(tx.body.action.executed()) {
        g = g.checked_add(gas::ROTATION_POP).ok_or(TxError::Overflow)?;
    }
    if let Action::Sponsored {
        sponsor_public_key, ..
    } = &tx.body.action
    {
        g = g.checked_add(gas::SIG_VERIFY).ok_or(TxError::Overflow)?;
        if sponsor_public_key.is_some() {
            g = g.checked_add(gas::KEY_WRITE).ok_or(TxError::Overflow)?;
        }
    }
    Ok(g)
}

fn action_has_rotate(a: &Action) -> bool {
    match a {
        Action::RotateKey { .. } => true,
        Action::Batch { actions } => actions.iter().any(action_has_rotate),
        Action::Sponsored { inner, .. } | Action::DelayUntil { inner, .. } => {
            action_has_rotate(inner)
        }
        _ => false,
    }
}

fn agent_fork(env: &BlockEnv) -> bool {
    bbc_types::params::agent_fork_active_for_chain(env.chain_id, env.height)
}

/// Unwrap `DelayUntil` / `Sponsored` wrappers. Depth is bounded by decode rules.
fn unwrap_wrappers(a: &Action) -> &Action {
    a.executed()
}

fn sponsor_of(a: &Action) -> Option<&Action> {
    match a {
        Action::Sponsored { .. } => Some(a),
        Action::DelayUntil { inner, .. } => sponsor_of(inner),
        _ => None,
    }
}

fn delay_of(a: &Action) -> Option<u64> {
    match a {
        Action::DelayUntil { valid_after, .. } => Some(*valid_after),
        Action::Sponsored { inner, .. } => delay_of(inner),
        _ => None,
    }
}

fn action_value(a: &Action) -> Option<u128> {
    match a {
        Action::Transfer { amount, .. } | Action::CallContract { value: amount, .. } => {
            Some(amount.0)
        }
        Action::Batch { actions } => {
            let mut sum = 0u128;
            for inner in actions {
                sum = sum.checked_add(action_value(inner)?)?;
            }
            Some(sum)
        }
        Action::Sponsored { inner, .. } | Action::DelayUntil { inner, .. } => action_value(inner),
        _ => Some(0),
    }
}

/// `H("BBC/v1/contract-address", deployer ‖ salt ‖ code_hash)` (SPEC §5.6). Its own
/// domain tag, so it can never equal an account address or a reserved address (and the
/// runtime re-checks).
pub fn contract_address(deployer: &Address, salt: &[u8; 32], code_hash: &Hash32) -> Address {
    Address(tagged_hash(tags::CONTRACT_ADDRESS, &[&deployer.0, salt, &code_hash.0]).0)
}

fn credit<S: StateWrite>(s: &mut S, a: Address, amount: u128) -> Result<(), TxError> {
    if amount == 0 {
        return Ok(());
    }
    let mut acct = s.account(&a);
    acct.balance = acct
        .balance
        .checked_add(Amount(amount))
        .ok_or(TxError::Overflow)?;
    s.set_account(a, acct);
    Ok(())
}

fn debit<S: StateWrite>(s: &mut S, a: Address, amount: u128) -> Result<(), TxError> {
    if amount == 0 {
        return Ok(());
    }
    let mut acct = s.account(&a);
    acct.balance = acct
        .balance
        .checked_sub(Amount(amount))
        .ok_or(TxError::InsufficientFunds)?;
    s.set_account(a, acct);
    Ok(())
}

/// Validate and apply one transaction. On `Err`, state is unchanged.
pub fn apply_tx<S: StateWrite>(
    state: &mut S,
    env: &BlockEnv,
    tx: &SignedTx,
) -> Result<Receipt, TxError> {
    apply_tx_mode(state, env, tx, false)
}

/// Dry-run a transaction **without** checking signatures. Used only by
/// `bbc_simulatePlan`. Never call this from block execution or admission.
pub fn apply_tx_unsigned<S: StateWrite>(
    state: &mut S,
    env: &BlockEnv,
    tx: &SignedTx,
) -> Result<Receipt, TxError> {
    apply_tx_mode(state, env, tx, true)
}

fn apply_tx_mode<S: StateWrite>(
    state: &mut S,
    env: &BlockEnv,
    tx: &SignedTx,
    skip_auth: bool,
) -> Result<Receipt, TxError> {
    let mut j = Journaled::new(state);
    let mark = j.checkpoint();
    let r = apply_tx_inner(&mut j, env, tx, tx.body.max_storage_deposit, skip_auth);
    if r.is_err() {
        j.rollback(mark);
    }
    r
}

/// Build a dummy-witness tx for unsigned simulation. The witness is not valid
/// and [`apply_tx`] will reject it; only [`apply_tx_unsigned`] accepts it.
pub fn unsigned_signed_tx(body: bbc_types::TxBody) -> SignedTx {
    SignedTx {
        body,
        witness: bbc_types::Witness {
            scheme: bbc_crypto::sig::SigScheme::MlDsa65.id(),
            public_key: None,
            signature: Vec::new(),
        },
    }
}

/// Dry run for `bbc_simulate` / `bbc_estimateFee` (T3): how much storage deposit `tx`
/// would lock if its signed `max_storage_deposit` were unlimited, so a client can sign a
/// cap that is high enough. Everything else (signature, nonce, fees, gas) is checked as
/// in [`apply_tx`]; the signed cap itself is not changed, only ignored for this count.
/// **`state` is always left unchanged** (every write is rolled back). Returns 0 when the
/// action fails for another reason (revert, out of gas), since nothing is then locked.
pub fn storage_deposit_needed<S: StateWrite>(
    state: &mut S,
    env: &BlockEnv,
    tx: &SignedTx,
) -> Result<u128, TxError> {
    let mut j = Journaled::new(state);
    let mark = j.checkpoint();
    let r = apply_tx_inner(&mut j, env, tx, u128::MAX, false);
    j.rollback(mark);
    r.map(|r| r.storage_deposit_charged)
}

/// Same as [`storage_deposit_needed`] but skips signatures (unsigned simulation).
pub fn storage_deposit_needed_unsigned<S: StateWrite>(
    state: &mut S,
    env: &BlockEnv,
    tx: &SignedTx,
) -> Result<u128, TxError> {
    let mut j = Journaled::new(state);
    let mark = j.checkpoint();
    let r = apply_tx_inner(&mut j, env, tx, u128::MAX, true);
    j.rollback(mark);
    r.map(|r| r.storage_deposit_charged)
}

fn apply_tx_inner<S: StateWrite>(
    j: &mut Journaled<'_, S>,
    env: &BlockEnv,
    tx: &SignedTx,
    deposit_cap: u128,
    skip_auth: bool,
) -> Result<Receipt, TxError> {
    let encoded_len = tx.to_canonical_bytes().len();
    if encoded_len > MAX_TX_BYTES {
        return Err(TxError::TooLarge);
    }
    let body = &tx.body;
    if is_reserved_address(&body.sender) || is_reserved_address(&env.miner) {
        return Err(TxError::ReservedAddress);
    }
    if body.action.requires_agent_fork() && !agent_fork(env) {
        return Err(TxError::AgentForkInactive);
    }
    if let Some(valid_after) = delay_of(&body.action)
        && env.height < valid_after
    {
        return Err(TxError::NotYetValid {
            height: env.height,
            valid_after,
        });
    }
    let top = unwrap_wrappers(&body.action);
    // Auth module (session keys): an EXECUTE runs its inner action under the session key.
    let session_call = match top {
        Action::Native {
            module: modules::AUTH,
            method,
            args,
        } => Some(session::parse(*method, args).map_err(TxError::Session)?),
        Action::Batch { actions } => {
            // A batch may GRANT/REVOKE; EXECUTE stays a top-level session tx.
            for inner in actions {
                if let Action::Native {
                    module: modules::AUTH,
                    method,
                    args,
                } = inner
                {
                    let call = session::parse(*method, args).map_err(TxError::Session)?;
                    if matches!(call, session::Call::Execute(..)) {
                        return Err(TxError::Unsupported);
                    }
                    if matches!(call, session::Call::Grant(_))
                        && *method == session::methods::GRANT_EXT
                        && !agent_fork(env)
                    {
                        return Err(TxError::AgentForkInactive);
                    }
                }
            }
            None
        }
        _ => None,
    };
    if let Some(session::Call::Grant(_)) = &session_call
        && matches!(
            top,
            Action::Native {
                method: session::methods::GRANT_EXT,
                ..
            }
        )
        && !agent_fork(env)
    {
        return Err(TxError::AgentForkInactive);
    }
    let action: &Action = match &session_call {
        Some(session::Call::Execute(_, inner)) => inner,
        _ => top,
    };
    if action.requires_agent_fork() && !agent_fork(env) {
        return Err(TxError::AgentForkInactive);
    }
    check_action_static(j, action)?;
    if body.chain_id != env.chain_id {
        return Err(TxError::WrongChain);
    }
    if env.height > body.valid_until {
        return Err(TxError::Expired);
    }
    let mut sender = j.account(&body.sender);
    if body.nonce != sender.nonce {
        return Err(TxError::BadNonce {
            expected: sender.nonce,
            got: body.nonce,
        });
    }

    // --- authorization ---
    // Session txs: the record is loaded here and checked (signature, expiry, uses, scope,
    // worst-case spend) once the fee is known, before any write.
    let mut session_rec = None;
    let scheme = SigScheme::from_id(tx.witness.scheme).map_err(AuthError::from)?;
    if let Some(session::Call::Execute(id, _)) = &session_call {
        if sender.auth_key.is_none() {
            return Err(TxError::Session(session::SessionError::BadWitness));
        }
        let rec = session::load(j, &body.sender, id)
            .map_err(TxError::Session)?
            .ok_or(TxError::Session(session::SessionError::NotFound))?;
        session_rec = Some((*id, rec));
    } else if skip_auth {
        // Unsigned simulation: bind the stored key if present; never register a new one.
        if sender.auth_key.is_none() && tx.witness.public_key.is_none() {
            // First-spend planning: KEY_WRITE is charged below when the account has no key.
        }
    } else {
        match (&sender.auth_key, &tx.witness.public_key) {
            (Some((s, pk)), None) => {
                let stored = SigScheme::from_id(*s).map_err(AuthError::from)?;
                tx.verify_with_key(env.chain_id, &env.genesis_id, stored, pk)?;
            }
            (Some(_), Some(_)) => return Err(TxError::KeyMismatch),
            (None, Some(pk)) => {
                if Address::from_public_key(scheme, pk) != body.sender {
                    return Err(TxError::KeyMismatch);
                }
                tx.verify_with_key(env.chain_id, &env.genesis_id, scheme, pk)?;
                sender.auth_key = Some((scheme.id(), pk.clone()));
            }
            (None, None) => return Err(TxError::MissingKey),
        }
    }

    // --- fees ---
    let tip_per_gas = effective_tip(
        env.base_fee,
        body.max_fee_per_gas,
        body.max_priority_fee_per_gas,
    )
    .ok_or(TxError::FeeTooLow)?;
    let price = env
        .base_fee
        .checked_add(tip_per_gas)
        .ok_or(TxError::Overflow)?;
    let intrinsic = intrinsic_gas(tx, encoded_len)?;
    if body.gas_limit < intrinsic {
        return Err(TxError::GasLimitTooLow);
    }
    let max_fee = u128::from(body.gas_limit)
        .checked_mul(body.max_fee_per_gas)
        .ok_or(TxError::Overflow)?;
    let value = Amount(action_value(action).ok_or(TxError::Overflow)?);
    let sponsored = sponsor_of(&body.action);
    let fee_payer = match sponsored {
        Some(Action::Sponsored { fee_payer, .. }) => *fee_payer,
        _ => body.sender,
    };
    if let Some(sp) = sponsored {
        authorize_sponsor(j, env, tx, sp, max_fee, skip_auth)?;
    }
    // Sender covers value (and, when not sponsored, fees). Sponsor covers fees.
    let sender_need = if sponsored.is_some() {
        value.0
    } else {
        max_fee.checked_add(value.0).ok_or(TxError::Overflow)?
    };
    if sender.balance.0 < sender_need {
        return Err(TxError::InsufficientFunds);
    }
    let locked = maturity::locked_at(j, &body.sender, env.height);
    if sender.balance.0.saturating_sub(locked) < sender_need {
        return Err(TxError::ImmatureCoinbase {
            locked,
            spendable_from: maturity::spendable_from(
                j,
                &body.sender,
                sender.balance.0,
                sender_need,
            ),
        });
    }
    if sponsored.is_some() {
        let sponsor_acct = j.account(&fee_payer);
        if sponsor_acct.balance.0 < max_fee {
            return Err(TxError::Sponsor("insufficient funds"));
        }
        let slocked = maturity::locked_at(j, &fee_payer, env.height);
        if sponsor_acct.balance.0.saturating_sub(slocked) < max_fee {
            return Err(TxError::Sponsor("immature coinbase"));
        }
    }
    let session_update = match &session_rec {
        None => None,
        Some((id, rec)) => {
            let spend = max_fee
                .checked_add(value.0)
                .and_then(|v| v.checked_add(body.max_storage_deposit))
                .ok_or(TxError::Overflow)?;
            let updated = session::authorize_mode(
                rec,
                tx,
                env.chain_id,
                &env.genesis_id,
                env.height,
                action,
                spend,
                skip_auth,
            )
            .map_err(TxError::Session)?;
            Some((*id, updated))
        }
    };

    // --- key rotation (authorized by the current key above + the new key's PoP) ---
    if let Action::RotateKey {
        scheme: new_s,
        public_key,
        pop,
    } = action
    {
        apply_rotation(
            env,
            &mut sender,
            body.sender,
            *new_s,
            public_key,
            pop,
            skip_auth,
        )?;
    }

    // --- prepay the whole gas limit at the effective price; refund the rest below ---
    let prepay = u128::from(body.gas_limit)
        .checked_mul(price)
        .ok_or(TxError::Overflow)?;
    sender.nonce = sender.nonce.checked_add(1).ok_or(TxError::Overflow)?;
    if sponsored.is_none() {
        sender.balance = sender
            .balance
            .checked_sub(Amount(prepay))
            .ok_or(TxError::InsufficientFunds)?;
    }
    j.set_account(body.sender, sender);
    if sponsored.is_some() {
        debit(j, fee_payer, prepay)?;
    }
    // An included session tx consumes its use and spend even if the action fails.
    if let Some((id, rec)) = &session_update {
        session::store_same_size(j, &body.sender, id, rec).map_err(|_| TxError::Internal)?;
    }

    // --- execute the action ---
    let exec_limit = body.gas_limit.saturating_sub(intrinsic);
    let mut meter = GasMeter::new(exec_limit);
    if session_update.is_some() {
        meter
            .charge(native::gas::writes(1))
            .map_err(|_| TxError::GasLimitTooLow)?;
    }
    let exec_mark = j.checkpoint();
    let mut deposits = deposit::DepositMeter::new(deposit_cap);
    let mut contract_address_out = None;
    let mut events = Vec::new();
    let status = match action {
        Action::Native {
            module: modules::AUTH,
            ..
        } => {
            let call = session_call.as_ref().ok_or(TxError::Internal)?;
            meter
                .charge(native::gas::writes(1))
                .map_err(|_| TxError::GasLimitTooLow)?;
            match session::exec(j, &mut deposits, &body.sender, env.height, call) {
                Ok(_) => TxStatus::Success,
                Err(_) if deposits.exceeded => {
                    j.rollback(exec_mark);
                    TxStatus::Failed(ExecFailure::StorageDepositLimit)
                }
                Err(e) if e.is_state_dependent() => {
                    j.rollback(exec_mark);
                    TxStatus::Failed(ExecFailure::Failed(format!("native 6: {e}")))
                }
                Err(e) => return Err(TxError::Native(e)),
            }
        }
        Action::Transfer { to, amount } => {
            debit(j, body.sender, amount.0)?;
            credit(j, *to, amount.0)?;
            TxStatus::Success
        }
        Action::RotateKey { .. } => TxStatus::Success,
        Action::Native {
            module,
            method,
            args,
        } => {
            if matches!(
                *module,
                modules::TOKENS | modules::NFTS | modules::CHANNELS | modules::AGENTS
            ) {
                let op = native::Op::parse(*module, *method, args).map_err(TxError::Native)?;
                meter
                    .charge(op.gas())
                    .map_err(|_| TxError::GasLimitTooLow)?;
                let mut ctx = native::Ctx {
                    state: &mut *j,
                    deposits: &mut deposits,
                    payer: body.sender,
                    caller: body.sender,
                    env,
                };
                let r = op.exec(&mut ctx);
                match r {
                    Ok(_) => TxStatus::Success,
                    Err(_) if deposits.exceeded => {
                        j.rollback(exec_mark);
                        TxStatus::Failed(ExecFailure::StorageDepositLimit)
                    }
                    Err(e) if e.is_state_dependent() => {
                        j.rollback(exec_mark);
                        TxStatus::Failed(ExecFailure::Failed(format!("native {module}: {e}")))
                    }
                    Err(e) => return Err(TxError::Native(e)),
                }
            } else {
                if *module != modules::VAULT {
                    return Err(TxError::Unsupported);
                }
                meter
                    .charge(gas::VAULT_OP)
                    .map_err(|_| TxError::GasLimitTooLow)?;
                match vault::call(
                    j,
                    &body.sender,
                    *method,
                    args,
                    env.height,
                    env.vault_warmup_blocks,
                    env.vault_unbonding_blocks,
                ) {
                    Ok(()) => TxStatus::Success,
                    // L-1: state-dependent failures are included and pay the fee.
                    Err(e) if e.is_state_dependent() => {
                        j.rollback(exec_mark);
                        TxStatus::Failed(ExecFailure::Vault(e))
                    }
                    Err(e) => return Err(TxError::Vault(e)),
                }
            }
        }
        Action::DeployContract {
            code,
            init_args,
            salt,
        } => {
            let r = deploy(
                j,
                env,
                &body.sender,
                code,
                init_args,
                salt,
                &mut meter,
                &mut deposits,
            );
            match r {
                _ if deposits.exceeded => {
                    j.rollback(exec_mark);
                    TxStatus::Failed(ExecFailure::StorageDepositLimit)
                }
                Ok((addr, ev)) => {
                    contract_address_out = Some(addr);
                    events = ev;
                    TxStatus::Success
                }
                Err(e) => {
                    j.rollback(exec_mark);
                    TxStatus::Failed(failure(e))
                }
            }
        }
        Action::CallContract {
            contract,
            value,
            entry,
            args,
        } => {
            let code_hash = j.account(contract).code_hash.ok_or(TxError::NoContract)?;
            let entry = core::str::from_utf8(entry).map_err(|_| TxError::BadEntry)?;
            let code = j.code(&code_hash).ok_or(TxError::Internal)?;
            let r = call_contract(
                j,
                env,
                &body.sender,
                contract,
                *value,
                &code,
                entry,
                args,
                &mut meter,
                &mut deposits,
            );
            match r {
                _ if deposits.exceeded => {
                    j.rollback(exec_mark);
                    TxStatus::Failed(ExecFailure::StorageDepositLimit)
                }
                Ok((ev, _)) => {
                    events = ev;
                    TxStatus::Success
                }
                Err(e) => {
                    j.rollback(exec_mark);
                    TxStatus::Failed(failure(e))
                }
            }
        }
        Action::Batch { actions } => {
            let mut batch_status = TxStatus::Success;
            for inner in actions {
                match exec_leaf(
                    j,
                    env,
                    body.sender,
                    inner,
                    &mut meter,
                    &mut deposits,
                    &mut contract_address_out,
                    &mut events,
                    skip_auth,
                ) {
                    Ok(TxStatus::Success) => {}
                    Ok(failed) => {
                        j.rollback(exec_mark);
                        events.clear();
                        contract_address_out = None;
                        batch_status = failed;
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
            batch_status
        }
        Action::Sponsored { .. } | Action::DelayUntil { .. } => {
            return Err(TxError::Internal);
        }
    };

    // Defence in depth: whatever path moved funds, no account debited by this tx (the
    // sender, an offer maker, a contract) may end below its immature coinbase outputs
    // (every debit site checks this already; review W3M-1).
    let status = if matches!(status, TxStatus::Success)
        && (j.account(&body.sender).balance.0 < maturity::locked_at(j, &body.sender, env.height)
            || j.accounts_since(exec_mark).iter().any(|(a, before)| {
                let now = j.account(a).balance;
                now < before.balance && now.0 < maturity::locked_at(j, a, env.height)
            })) {
        j.rollback(exec_mark);
        events = Vec::new();
        contract_address_out = None;
        TxStatus::Failed(ExecFailure::Failed("immature coinbase".into()))
    } else {
        status
    };

    // --- settle gas: refund the unused prepay, split the base fee, hold the tip ---
    let gas_used = intrinsic
        .checked_add(meter.used())
        .ok_or(TxError::Overflow)?;
    if gas_used > body.gas_limit {
        return Err(TxError::Internal);
    }
    let refund = u128::from(body.gas_limit.saturating_sub(gas_used))
        .checked_mul(price)
        .ok_or(TxError::Overflow)?;
    credit(j, fee_payer, refund)?;
    let base_fee = u128::from(gas_used)
        .checked_mul(env.base_fee)
        .ok_or(TxError::Overflow)?;
    let tip = u128::from(gas_used)
        .checked_mul(tip_per_gas)
        .ok_or(TxError::Overflow)?;
    let (storage_deposit_charged, storage_deposit_refunded) = match status {
        TxStatus::Success => (deposits.charged, deposits.refunded),
        TxStatus::Failed(_) => (0, 0),
    };
    let split = split_base_fee(base_fee);
    credit(j, miner_pool_address(), split.miner)?;
    credit(j, vault_address(), split.vault)?;
    Ok(Receipt {
        txid: body.txid(),
        status,
        gas_used,
        base_fee,
        base_fee_to_miner_pool: split.miner,
        base_fee_to_vault: split.vault,
        tip,
        storage_deposit_charged,
        storage_deposit_refunded,
        contract_address: contract_address_out,
        events,
    })
}

fn failure(e: VmError) -> ExecFailure {
    match e {
        VmError::Revert(d) => ExecFailure::Revert(d),
        VmError::OutOfGas => ExecFailure::OutOfGas,
        other => ExecFailure::Failed(other.to_string()),
    }
}

fn check_action_static<S: StateView>(j: &S, action: &Action) -> Result<(), TxError> {
    let _ = j;
    match action {
        Action::Transfer { to, .. } | Action::CallContract { contract: to, .. }
            if is_reserved_address(to) =>
        {
            Err(TxError::ReservedAddress)
        }
        Action::Batch { actions } => {
            for inner in actions {
                check_action_static(j, inner)?;
            }
            Ok(())
        }
        Action::Native {
            module: modules::VAULT,
            method,
            args,
        } => vault::check_static(*method, args).map_err(TxError::from),
        Action::Native {
            module: module @ (modules::TOKENS | modules::NFTS | modules::CHANNELS | modules::AGENTS),
            method,
            args,
        } => native::Op::parse(*module, *method, args)
            .map(|_| ())
            .map_err(TxError::Native),
        Action::Native {
            module: modules::AUTH,
            method,
            args,
        } => session::parse(*method, args)
            .map(|_| ())
            .map_err(TxError::Session),
        Action::Sponsored { inner, .. } | Action::DelayUntil { inner, .. } => {
            check_action_static(j, inner)
        }
        _ => Ok(()),
    }
}

fn authorize_sponsor<S: StateWrite>(
    j: &mut Journaled<'_, S>,
    env: &BlockEnv,
    tx: &SignedTx,
    sponsored: &Action,
    max_fee: u128,
    skip_auth: bool,
) -> Result<(), TxError> {
    let Action::Sponsored {
        fee_payer,
        max_sponsor_fee,
        sponsor_scheme,
        sponsor_public_key,
        sponsor_signature,
        inner,
    } = sponsored
    else {
        return Err(TxError::Internal);
    };
    if is_reserved_address(fee_payer) {
        return Err(TxError::ReservedAddress);
    }
    if *fee_payer == tx.body.sender {
        return Err(TxError::Sponsor("fee payer is the sender"));
    }
    if max_fee > *max_sponsor_fee {
        return Err(TxError::Sponsor("max fee above sponsor cap"));
    }
    let _ = inner;
    if skip_auth {
        return Ok(());
    }
    let scheme = SigScheme::from_id(*sponsor_scheme).map_err(AuthError::from)?;
    let mut acct = j.account(fee_payer);
    let pk = match (&acct.auth_key, sponsor_public_key) {
        (Some((s, pk)), None) => {
            if *s != *sponsor_scheme {
                return Err(TxError::Sponsor("scheme mismatch"));
            }
            pk.clone()
        }
        (Some(_), Some(_)) => return Err(TxError::Sponsor("key already registered")),
        (None, Some(pk)) => {
            if Address::from_public_key(scheme, pk) != *fee_payer {
                return Err(TxError::Sponsor("key mismatch"));
            }
            acct.auth_key = Some((scheme.id(), pk.clone()));
            j.set_account(*fee_payer, acct);
            pk.clone()
        }
        (None, None) => return Err(TxError::Sponsor("missing public key")),
    };
    let msg = tx
        .body
        .sponsor_signing_message(&env.genesis_id, scheme.id())
        .ok_or(TxError::Internal)?;
    verify_signature(
        scheme,
        &pk,
        msg.as_bytes(),
        contexts::SPONSOR_TX,
        sponsor_signature,
    )
    .map_err(|_| TxError::Sponsor("bad signature"))?;
    Ok(())
}

fn apply_rotation(
    env: &BlockEnv,
    sender: &mut Account,
    sender_addr: Address,
    new_s: u8,
    public_key: &[u8],
    pop: &[u8],
    skip_auth: bool,
) -> Result<(), TxError> {
    let (cur_s, cur_pk) = sender.auth_key.clone().ok_or(TxError::MissingKey)?;
    let current = PublicKey::from_wire(cur_s, cur_pk).map_err(AuthError::from)?;
    let new_key = PublicKey::from_wire(new_s, public_key.to_vec()).map_err(AuthError::from)?;
    let key = AccountKey::from_parts(sender_addr, current, sender.key_epoch);
    let rot = key.propose_rotation(new_key).map_err(AuthError::from)?;
    if !skip_auth {
        rot.verify_pop(env.chain_id, &env.genesis_id, pop)
            .map_err(AuthError::from)?;
    }
    sender.auth_key = Some((rot.new_key.scheme().id(), rot.new_key.as_bytes().to_vec()));
    sender.key_epoch = rot.new_key_epoch;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn exec_leaf<S: StateWrite>(
    j: &mut Journaled<'_, S>,
    env: &BlockEnv,
    sender: Address,
    action: &Action,
    meter: &mut GasMeter,
    deposits: &mut deposit::DepositMeter,
    contract_address_out: &mut Option<Address>,
    events: &mut Vec<Event>,
    skip_auth: bool,
) -> Result<TxStatus, TxError> {
    match action {
        Action::Transfer { to, amount } => {
            debit(j, sender, amount.0)?;
            credit(j, *to, amount.0)?;
            Ok(TxStatus::Success)
        }
        Action::RotateKey {
            scheme,
            public_key,
            pop,
        } => {
            let mut acct = j.account(&sender);
            apply_rotation(env, &mut acct, sender, *scheme, public_key, pop, skip_auth)?;
            j.set_account(sender, acct);
            Ok(TxStatus::Success)
        }
        Action::Native {
            module: modules::AUTH,
            method,
            args,
        } => {
            let call = session::parse(*method, args).map_err(TxError::Session)?;
            if matches!(call, session::Call::Execute(..)) {
                return Err(TxError::Unsupported);
            }
            meter
                .charge(native::gas::writes(1))
                .map_err(|_| TxError::GasLimitTooLow)?;
            match session::exec(j, deposits, &sender, env.height, &call) {
                Ok(_) => Ok(TxStatus::Success),
                Err(_) if deposits.exceeded => {
                    Ok(TxStatus::Failed(ExecFailure::StorageDepositLimit))
                }
                Err(e) if e.is_state_dependent() => Ok(TxStatus::Failed(ExecFailure::Failed(
                    format!("native 6: {e}"),
                ))),
                Err(e) => Err(TxError::Native(e)),
            }
        }
        Action::Native {
            module,
            method,
            args,
        } => {
            if matches!(
                *module,
                modules::TOKENS | modules::NFTS | modules::CHANNELS | modules::AGENTS
            ) {
                let op = native::Op::parse(*module, *method, args).map_err(TxError::Native)?;
                meter
                    .charge(op.gas())
                    .map_err(|_| TxError::GasLimitTooLow)?;
                let mut ctx = native::Ctx {
                    state: &mut *j,
                    deposits,
                    payer: sender,
                    caller: sender,
                    env,
                };
                match op.exec(&mut ctx) {
                    Ok(_) => Ok(TxStatus::Success),
                    Err(_) if deposits.exceeded => {
                        Ok(TxStatus::Failed(ExecFailure::StorageDepositLimit))
                    }
                    Err(e) if e.is_state_dependent() => Ok(TxStatus::Failed(ExecFailure::Failed(
                        format!("native {module}: {e}"),
                    ))),
                    Err(e) => Err(TxError::Native(e)),
                }
            } else {
                if *module != modules::VAULT {
                    return Err(TxError::Unsupported);
                }
                meter
                    .charge(gas::VAULT_OP)
                    .map_err(|_| TxError::GasLimitTooLow)?;
                match vault::call(
                    j,
                    &sender,
                    *method,
                    args,
                    env.height,
                    env.vault_warmup_blocks,
                    env.vault_unbonding_blocks,
                ) {
                    Ok(()) => Ok(TxStatus::Success),
                    Err(e) if e.is_state_dependent() => Ok(TxStatus::Failed(ExecFailure::Vault(e))),
                    Err(e) => Err(TxError::Vault(e)),
                }
            }
        }
        Action::DeployContract {
            code,
            init_args,
            salt,
        } => match deploy(j, env, &sender, code, init_args, salt, meter, deposits) {
            _ if deposits.exceeded => Ok(TxStatus::Failed(ExecFailure::StorageDepositLimit)),
            Ok((addr, ev)) => {
                *contract_address_out = Some(addr);
                events.extend(ev);
                Ok(TxStatus::Success)
            }
            Err(e) => Ok(TxStatus::Failed(failure(e))),
        },
        Action::CallContract {
            contract,
            value,
            entry,
            args,
        } => {
            let code_hash = j.account(contract).code_hash.ok_or(TxError::NoContract)?;
            let entry = core::str::from_utf8(entry).map_err(|_| TxError::BadEntry)?;
            let code = j.code(&code_hash).ok_or(TxError::Internal)?;
            match call_contract(
                j, env, &sender, contract, *value, &code, entry, args, meter, deposits,
            ) {
                _ if deposits.exceeded => Ok(TxStatus::Failed(ExecFailure::StorageDepositLimit)),
                Ok((ev, _)) => {
                    events.extend(ev);
                    Ok(TxStatus::Success)
                }
                Err(e) => Ok(TxStatus::Failed(failure(e))),
            }
        }
        _ => Err(TxError::Unsupported),
    }
}

fn new_vm() -> Result<WasmiVm, VmError> {
    WasmiVm::new(VmLimits::default())
}

/// Deploy: validate, derive the address, lock the code deposit from the deployer, store
/// the code, then run an exported `init` entry (if any) with `init_args`.
#[allow(clippy::too_many_arguments)]
fn deploy<S: StateWrite>(
    j: &mut Journaled<'_, S>,
    env: &BlockEnv,
    deployer: &Address,
    code: &[u8],
    init_args: &[u8],
    salt: &[u8; 32],
    meter: &mut GasMeter,
    deposits: &mut deposit::DepositMeter,
) -> Result<(Address, Vec<Event>), VmError> {
    meter.charge(bbc_vm::gas::cost(
        gas::DEPLOY_BASE,
        gas::DEPLOY_PER_BYTE,
        code.len(),
    ))?;
    meter.charge(bbc_vm::gas::cost(
        bbc_vm::gas::INSTANTIATE_BASE,
        bbc_vm::gas::PER_CODE_BYTE,
        code.len(),
    ))?;
    let limits = VmLimits::default();
    let info = bbc_vm::validate(code, &limits)?;
    let addr = contract_address(deployer, salt, &info.code_hash);
    if is_reserved_address(&addr) {
        return Err(VmError::ReservedAddress);
    }
    let mut acct = j.account(&addr);
    if acct.code_hash.is_some() || acct.auth_key.is_some() || acct.nonce != 0 {
        return Err(VmError::InvalidModule("contract address in use"));
    }
    deposit::lock_code(j, deposits, deployer, &addr, code.len())?;
    acct = j.account(&addr);
    acct.code_hash = Some(info.code_hash);
    j.set_account(addr, acct);
    if j.code(&info.code_hash).is_none() {
        j.set_code(info.code_hash, Some(code.to_vec()));
    }
    let mut events = Vec::new();
    if info.entries.iter().any(|e| e == "init") {
        events = call_contract(
            j,
            env,
            deployer,
            &addr,
            Amount::ZERO,
            code,
            "init",
            init_args,
            meter,
            deposits,
        )?
        .0;
    } else if !init_args.is_empty() {
        return Err(VmError::BadEntry);
    }
    Ok((addr, events))
}

/// Result of a read-only [`view_call`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewOutcome {
    /// `Ok(return data)` or the VM error (`VmError::Revert` carries its revert data).
    pub result: Result<Vec<u8>, VmError>,
    /// Gas used (all of `gas_limit` on out-of-gas).
    pub gas_used: u64,
}

/// Read-only contract call for `bbc_call` (e2e C5): run `entry` of `contract` as
/// `caller` with no value on the **same code path** as a transaction's contract call,
/// then roll back every write. **`state` is always left unchanged.**
///
/// Writes are allowed but discarded. Storage growth is charged to `caller` like in a
/// transaction (cap: unlimited), so a view that grows storage from an unfunded caller
/// fails with insufficient funds; views should not write. Native-module calls behave as
/// in a transaction and are rolled back too.
pub fn view_call<S: StateWrite>(
    state: &mut S,
    env: &BlockEnv,
    caller: &Address,
    contract: &Address,
    entry: &str,
    args: &[u8],
    gas_limit: u64,
) -> Result<ViewOutcome, TxError> {
    let mut j = Journaled::new(state);
    let mark = j.checkpoint();
    let r = (|| {
        let code_hash = j.account(contract).code_hash.ok_or(TxError::NoContract)?;
        let code = j.code(&code_hash).ok_or(TxError::Internal)?;
        let mut meter = GasMeter::new(gas_limit);
        let mut deposits = deposit::DepositMeter::new(u128::MAX);
        let out = call_contract(
            &mut j,
            env,
            caller,
            contract,
            Amount::ZERO,
            &code,
            entry,
            args,
            &mut meter,
            &mut deposits,
        );
        Ok(ViewOutcome {
            result: out.map(|(_, o)| o),
            gas_used: meter.used(),
        })
    })();
    j.rollback(mark);
    r
}

/// Top-level contract call: move `value` from the caller, then run `entry`.
#[allow(clippy::too_many_arguments)]
fn call_contract<S: StateWrite>(
    j: &mut Journaled<'_, S>,
    env: &BlockEnv,
    caller: &Address,
    contract: &Address,
    value: Amount,
    code: &[u8],
    entry: &str,
    args: &[u8],
    meter: &mut GasMeter,
    deposits: &mut deposit::DepositMeter,
) -> Result<(Vec<Event>, Vec<u8>), VmError> {
    let vm = new_vm()?;
    if value != Amount::ZERO {
        meter.charge(bbc_vm::gas::TRANSFER)?;
        // Reserved source/target are refused here too (T4-3: `CallContract.value`).
        host::move_balance(j, caller, contract, value.0)?;
    }
    let mut host = host::StateHost::new(j, *caller, *deposits, env.clone());
    let ctx = CallContext {
        caller: *caller,
        contract: *contract,
        value,
        height: env.height,
        timestamp: env.timestamp,
        depth: 0,
    };
    let req = CallRequest { code, entry, args };
    let r = vm.call(&req, &ctx, &mut host, meter, &VmLimits::default());
    *deposits = host.deposits;
    let out = r?;
    Ok((host.events, out.output))
}

#[cfg(test)]
mod tests;
