//! Protocol-native modules 1-4 (SPEC §5.2, §6.1, §7.2, §7.4; wave 3): [`tokens`] (1),
//! [`nfts`] NFTs / game items (2), [`channels`] session channels (3) and the [`agents`]
//! registry (4). The vault (5) is [`crate::vault`].
//!
//! Shared rules (docs/DECISIONS.md W3-5):
//! * **Records** are protocol storage slots of the module's keyless, reserved account
//!   ([`module_address`]), so they are inside the state root and follow reorgs. Every
//!   write goes through [`crate::deposit::set_slot`]: the **transaction sender** pays the
//!   storage deposit for growth (capped by the signed `max_storage_deposit`) and freed
//!   bytes refund the recorded payer.
//! * **Determinism:** integer-only, fixed-layout little-endian records, no iteration
//!   over unbounded sets; every method touches a bounded number of slots.
//! * **Gas** for each method is fixed by the parsed operation ([`Op::gas`]) and charged
//!   **before** any state is read.
//! * **Errors:** arguments are parsed in full before anything runs. A transaction whose
//!   arguments do not parse is invalid (never included); a state-dependent failure
//!   ([`NativeError::is_state_dependent`]) is an included, fee-paying failed transaction
//!   with every module effect rolled back. From a contract, a failure returns
//!   `NATIVE_FAILED` (or `INSUFFICIENT_FUNDS`) to the caller, its effects rolled back;
//!   integrity errors abort the call.
//! * **Caller:** the transaction sender, or the calling contract for `native` host calls.

pub mod agents;
pub mod channels;
pub mod holdings;
pub mod nfts;
pub mod tokens;

use crate::BlockEnv;
use crate::codec::Rd;
use crate::deposit::{self, DepositMeter};
use bbc_consensus::miner_pool::{is_reserved_address, native_module_address};
use bbc_state::{StateView, StateWrite};
use bbc_types::{Address, Amount};
use bbc_vm::VmError;

/// Fungible tokens.
pub const TOKENS: u32 = 1;
/// NFTs, multi-tokens and game items.
pub const NFTS: u32 = 2;
/// Session channels.
pub const CHANNELS: u32 = 3;
/// Agents registry.
pub const AGENTS: u32 = 4;

/// Keyless, reserved account of native module `module`.
pub fn module_address(module: u32) -> Address {
    native_module_address(module)
}

/// A native-module failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NativeError {
    /// Malformed arguments (stateless).
    #[error("bad arguments")]
    BadArgs,
    /// Unknown method id (stateless).
    #[error("unknown method")]
    UnknownMethod,
    /// Unknown or non-callable module (stateless).
    #[error("unknown module")]
    UnknownModule,
    /// Record not found.
    #[error("not found")]
    NotFound,
    /// Record already exists.
    #[error("already exists")]
    Exists,
    /// Caller lacks the role or ownership.
    #[error("not authorized")]
    Unauthorized,
    /// Token / item balance too low.
    #[error("insufficient balance")]
    InsufficientBalance,
    /// Allowance missing or too low.
    #[error("insufficient allowance")]
    InsufficientAllowance,
    /// Not enough BBC (escrow, swap leg or storage deposit).
    #[error("insufficient funds")]
    InsufficientFunds,
    /// Supply cap, period mint cap or unique-item supply exceeded.
    #[error("cap exceeded")]
    CapExceeded,
    /// Account or metadata frozen.
    #[error("frozen")]
    Frozen,
    /// Past an expiry height.
    #[error("expired")]
    Expired,
    /// Item locked.
    #[error("locked")]
    Locked,
    /// Soulbound items cannot be transferred.
    #[error("soulbound")]
    Soulbound,
    /// A channel state signature or key does not verify.
    #[error("bad signature")]
    BadSignature,
    /// Wrong phase / status for this method (channel phase, revoked profile, ...).
    #[error("wrong state")]
    WrongState,
    /// A deadline has not passed yet.
    #[error("too early")]
    TooEarly,
    /// Channel state sequence not higher than the stored one.
    #[error("stale state")]
    Stale,
    /// Storage deposit above the signed `max_storage_deposit`.
    #[error("storage deposit limit")]
    DepositLimit,
    /// A stored record is malformed (integrity; fail closed).
    #[error("invalid native state")]
    BadState,
    /// Arithmetic overflow (integrity; fail closed).
    #[error("overflow")]
    Overflow,
}

impl NativeError {
    /// Errors that depend on current state: the tx is included as failed and pays.
    pub fn is_state_dependent(&self) -> bool {
        !matches!(
            self,
            NativeError::BadArgs
                | NativeError::UnknownMethod
                | NativeError::UnknownModule
                | NativeError::BadState
                | NativeError::Overflow
        )
    }

    /// Map to the VM error a contract's `native` call sees.
    pub fn to_vm(&self) -> VmError {
        match self {
            NativeError::InsufficientFunds => VmError::InsufficientFunds,
            NativeError::DepositLimit => {
                VmError::LimitExceeded("storage deposit above max_storage_deposit")
            }
            NativeError::BadState | NativeError::Overflow => VmError::Host,
            _ => VmError::NativeFailed,
        }
    }
}

fn from_vm(e: VmError) -> NativeError {
    match e {
        VmError::InsufficientFunds => NativeError::InsufficientFunds,
        VmError::LimitExceeded(_) => NativeError::DepositLimit,
        _ => NativeError::BadState,
    }
}

/// Execution context of one native call.
pub struct Ctx<'c, S: StateWrite> {
    /// Journaled state (rolled back by the caller on failure).
    pub state: &'c mut S,
    /// The transaction's storage-deposit meter.
    pub deposits: &'c mut DepositMeter,
    /// Storage-deposit payer: the transaction sender.
    pub payer: Address,
    /// Caller: the transaction sender or the calling contract.
    pub caller: Address,
    /// Block environment.
    pub env: &'c BlockEnv,
}

impl<S: StateWrite> Ctx<'_, S> {
    pub(crate) fn get(&self, module: u32, key: &[u8]) -> Option<Vec<u8>> {
        self.state.storage(&module_address(module), key)
    }
    pub(crate) fn put(
        &mut self,
        module: u32,
        key: &[u8],
        value: Option<&[u8]>,
    ) -> Result<(), NativeError> {
        deposit::set_slot(
            self.state,
            self.deposits,
            &self.payer,
            &module_address(module),
            key,
            value,
        )
        .map_err(from_vm)
    }
    /// Move BBC between accounts (escrow and swap legs). `from` must be the caller, an
    /// offer maker, or a module account; callers guarantee that. Never dips into `from`'s
    /// immature coinbase outputs.
    pub(crate) fn move_bbc(
        &mut self,
        from: &Address,
        to: &Address,
        amount: u128,
    ) -> Result<(), NativeError> {
        if amount == 0 || from == to {
            return Ok(());
        }
        let mut f = self.state.account(from);
        f.balance = f
            .balance
            .checked_sub(Amount(amount))
            .ok_or(NativeError::InsufficientFunds)?;
        // Immature coinbase outputs cannot be moved (SPEC §4.6; review W3M-1: an NFT swap's
        // BBC leg debits the maker inside the taker's transaction).
        if f.balance.0 < crate::maturity::locked_at(self.state, from, self.env.height) {
            return Err(NativeError::InsufficientFunds);
        }
        self.state.set_account(*from, f);
        let mut t = self.state.account(to);
        t.balance = t
            .balance
            .checked_add(Amount(amount))
            .ok_or(NativeError::Overflow)?;
        self.state.set_account(*to, t);
        Ok(())
    }
}

/// Upper bound of the BBC that a call by `caller` moves out of `caller`'s balance: channel
/// escrow deposits and BBC swap legs. Reads the channel / offer record where the amount is
/// stored there (`JOIN`, `ACCEPT_OFFER`). Mempool policy only (the node's `max_cost`), never
/// consensus; unparsable calls and missing records give 0 (they fail at execution anyway).
pub fn bbc_outflow_bound<S: StateView>(
    s: &S,
    caller: &Address,
    module: u32,
    method: u32,
    args: &[u8],
) -> u128 {
    match Op::parse(module, method, args) {
        Ok(Op::Channels(o)) => channels::bbc_outflow_bound(s, caller, &o),
        Ok(Op::Nfts(o)) => nfts::bbc_outflow_bound(s, caller, &o),
        _ => 0,
    }
}

/// A parsed native call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// Module 1.
    Tokens(tokens::Op),
    /// Module 2.
    Nfts(nfts::Op),
    /// Module 3.
    Channels(channels::Op),
    /// Module 4.
    Agents(agents::Op),
}

impl Op {
    /// Parse `module.method(args)` completely (stateless). Modules other than 1-4 are
    /// `UnknownModule` here (the vault has its own path; contracts never reach it).
    pub fn parse(module: u32, method: u32, args: &[u8]) -> Result<Op, NativeError> {
        match module {
            TOKENS => tokens::Op::parse(method, args).map(Op::Tokens),
            NFTS => nfts::Op::parse(method, args).map(Op::Nfts),
            CHANNELS => channels::Op::parse(method, args).map(Op::Channels),
            AGENTS => agents::Op::parse(method, args).map(Op::Agents),
            _ => Err(NativeError::UnknownModule),
        }
    }

    /// Gas charged before execution (on top of the VM's `NATIVE + 8/byte` for contracts).
    pub fn gas(&self) -> u64 {
        match self {
            Op::Tokens(o) => o.gas(),
            Op::Nfts(o) => o.gas(),
            Op::Channels(o) => o.gas(),
            Op::Agents(o) => o.gas(),
        }
    }

    /// Execute; returns the method's return data.
    pub fn exec<S: StateWrite>(&self, ctx: &mut Ctx<'_, S>) -> Result<Vec<u8>, NativeError> {
        match self {
            Op::Tokens(o) => o.exec(ctx),
            Op::Nfts(o) => o.exec(ctx),
            Op::Channels(o) => o.exec(ctx),
            Op::Agents(o) => o.exec(ctx),
        }
    }
}

/// Gas classes (PROPOSAL, like the rest of the Phase-1 schedule; benchmarked in T5).
pub mod gas {
    /// A read-only method (a few slot reads).
    pub const READ: u64 = 5_000;
    /// Per slot written (matches `bbc_vm::gas::STORAGE_WRITE`).
    pub const WRITE: u64 = bbc_vm::gas::STORAGE_WRITE;
    /// Base of every state-changing method.
    pub const BASE: u64 = 10_000;
    /// One signature verification (matches `bbc_vm::gas::VERIFY_SIG`).
    pub const VERIFY: u64 = bbc_vm::gas::VERIFY_SIG;
    /// `BASE + n · WRITE`.
    pub const fn writes(n: u64) -> u64 {
        BASE.saturating_add(WRITE.saturating_mul(n))
    }
}

// ----------------------------------------------------------------- arg helpers

pub(crate) fn addr(r: &mut Rd<'_>) -> Result<Address, NativeError> {
    r.b32().map(Address).ok_or(NativeError::BadArgs)
}

/// A recipient / role address: not zero and not reserved.
pub(crate) fn party(r: &mut Rd<'_>) -> Result<Address, NativeError> {
    let a = addr(r)?;
    if a == Address([0; 32]) || is_reserved_address(&a) {
        return Err(NativeError::BadArgs);
    }
    Ok(a)
}

pub(crate) fn b32(r: &mut Rd<'_>) -> Result<[u8; 32], NativeError> {
    r.b32().ok_or(NativeError::BadArgs)
}
pub(crate) fn u8_(r: &mut Rd<'_>) -> Result<u8, NativeError> {
    r.u8().ok_or(NativeError::BadArgs)
}
pub(crate) fn u64_(r: &mut Rd<'_>) -> Result<u64, NativeError> {
    r.u64().ok_or(NativeError::BadArgs)
}
pub(crate) fn u128_(r: &mut Rd<'_>) -> Result<u128, NativeError> {
    r.u128().ok_or(NativeError::BadArgs)
}
pub(crate) fn nonzero(v: u128) -> Result<u128, NativeError> {
    if v == 0 {
        Err(NativeError::BadArgs)
    } else {
        Ok(v)
    }
}
pub(crate) fn flag(r: &mut Rd<'_>) -> Result<bool, NativeError> {
    match u8_(r)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(NativeError::BadArgs),
    }
}
pub(crate) fn done(r: &Rd<'_>) -> Result<(), NativeError> {
    if r.done() {
        Ok(())
    } else {
        Err(NativeError::BadArgs)
    }
}

/// Printable ASCII (0x20..=0x7e), `min..=max` bytes; `no_space` also refuses 0x20.
/// Chain-sourced text is still untrusted for display (SPEC §6), but control characters,
/// non-ASCII look-alikes and empty names are refused at the source (W3-5).
pub(crate) fn text(b: &[u8], min: usize, max: usize, no_space: bool) -> Result<(), NativeError> {
    let lo = if no_space { 0x21 } else { 0x20 };
    if b.len() < min || b.len() > max || !b.iter().all(|c| (lo..=0x7e).contains(c)) {
        return Err(NativeError::BadArgs);
    }
    Ok(())
}

pub(crate) fn key(parts: &[&[u8]]) -> Vec<u8> {
    let mut k = Vec::with_capacity(parts.iter().map(|p| p.len()).sum());
    for p in parts {
        k.extend_from_slice(p);
    }
    k
}

#[cfg(test)]
mod tests;
