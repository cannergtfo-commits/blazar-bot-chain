//! Native fungible tokens (module 1, SPEC §5.2, §7.4).
//!
//! * `CREATE` fixes everything at creation and everyone can read it (`INFO`): decimals,
//!   the protocol-enforced `max_supply`, and the optional issuer roles, which can only be
//!   held by the creator and never change hands: **mint** (`supply + amount ≤ max_supply`,
//!   plus an optional per-period cap: at most `period_cap` per `period_blocks`-block
//!   window, windows aligned to `height / period_blocks`) and **freeze**.
//! * Allowances are **exact** (APPROVE overwrites, never adds) and **expire** at a height
//!   (`height > expires_at` ⇒ unusable); `TRANSFER_FROM` decrements exactly.
//! * A frozen account can neither send, receive, burn nor be spent from.
//! * Records (keys in the module account): `T‖id` info, `B‖owner‖id` balance (absent =
//!   0; owner first so an owner's holdings are one key range), `A‖id‖owner‖spender`
//!   allowance, `F‖id‖owner` frozen marker.
//! * Invariant: for every token, `Σ balances == supply ≤ max_supply`.

use super::{
    Ctx, NativeError, TOKENS, addr, b32, done, flag, gas, key, nonzero, party, text, u8_, u64_,
    u128_,
};
use crate::codec::{Rd, put_short, put_u64, put_u128};
use bbc_crypto::hash::{tagged_hash, tags};
use bbc_state::{StateView, StateWrite};
use bbc_types::Address;

/// Method ids (consensus-critical).
pub mod methods {
    /// `salt[32] ‖ decimals u8 ‖ max_supply u128 ‖ initial u128 ‖ flags u8 ‖
    /// period_blocks u64 ‖ period_cap u128 ‖ name(u8 len) ‖ symbol(u8 len)` → `id[32]`.
    /// `initial` goes to the caller.
    pub const CREATE: u32 = 1;
    /// `id ‖ to ‖ amount u128` (mint role).
    pub const MINT: u32 = 2;
    /// `id ‖ amount u128`, from the caller.
    pub const BURN: u32 = 3;
    /// `id ‖ to ‖ amount u128`.
    pub const TRANSFER: u32 = 4;
    /// `id ‖ spender ‖ amount u128 ‖ expires_at u64`; amount 0 revokes.
    pub const APPROVE: u32 = 5;
    /// `id ‖ owner ‖ to ‖ amount u128` (caller is the spender).
    pub const TRANSFER_FROM: u32 = 6;
    /// `id ‖ account ‖ frozen u8` (freeze role).
    pub const SET_FROZEN: u32 = 7;
    /// `id ‖ owner` → `u128`.
    pub const BALANCE_OF: u32 = 8;
    /// `id` → info record.
    pub const INFO: u32 = 9;
    /// `id ‖ owner ‖ spender` → `amount u128 ‖ expires_at u64` (zeros if none/expired).
    pub const ALLOWANCE: u32 = 10;
}

/// Creator holds the mint role.
pub const FLAG_MINTABLE: u8 = 1;
/// Creator holds the freeze role.
pub const FLAG_FREEZABLE: u8 = 2;
/// Max name bytes.
pub const MAX_NAME: usize = 32;
/// Max symbol bytes.
pub const MAX_SYMBOL: usize = 12;
/// Max decimals.
pub const MAX_DECIMALS: u8 = 18;

/// Parsed token call.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Op {
    Create {
        salt: [u8; 32],
        decimals: u8,
        max_supply: u128,
        initial: u128,
        flags: u8,
        period_blocks: u64,
        period_cap: u128,
        name: Vec<u8>,
        symbol: Vec<u8>,
    },
    Mint {
        id: [u8; 32],
        to: Address,
        amount: u128,
    },
    Burn {
        id: [u8; 32],
        amount: u128,
    },
    Transfer {
        id: [u8; 32],
        to: Address,
        amount: u128,
    },
    Approve {
        id: [u8; 32],
        spender: Address,
        amount: u128,
        expires_at: u64,
    },
    TransferFrom {
        id: [u8; 32],
        owner: Address,
        to: Address,
        amount: u128,
    },
    SetFrozen {
        id: [u8; 32],
        account: Address,
        frozen: bool,
    },
    BalanceOf {
        id: [u8; 32],
        owner: Address,
    },
    Info {
        id: [u8; 32],
    },
    Allowance {
        id: [u8; 32],
        owner: Address,
        spender: Address,
    },
}

impl Op {
    /// Parse (stateless).
    pub fn parse(method: u32, args: &[u8]) -> Result<Op, NativeError> {
        let mut r = Rd::new(args);
        let op = match method {
            methods::CREATE => {
                let salt = b32(&mut r)?;
                let decimals = u8_(&mut r)?;
                let max_supply = nonzero(u128_(&mut r)?)?;
                let initial = u128_(&mut r)?;
                let flags = u8_(&mut r)?;
                let period_blocks = u64_(&mut r)?;
                let period_cap = u128_(&mut r)?;
                let name = r.short().ok_or(NativeError::BadArgs)?.to_vec();
                let symbol = r.short().ok_or(NativeError::BadArgs)?.to_vec();
                text(&name, 1, MAX_NAME, false)?;
                text(&symbol, 1, MAX_SYMBOL, true)?;
                let mintable = flags & FLAG_MINTABLE != 0;
                if decimals > MAX_DECIMALS
                    || initial > max_supply
                    || flags & !(FLAG_MINTABLE | FLAG_FREEZABLE) != 0
                    // A period cap only makes sense with the mint role; both or neither.
                    || (period_blocks == 0) != (period_cap == 0)
                    || (!mintable && period_blocks != 0)
                {
                    return Err(NativeError::BadArgs);
                }
                Op::Create {
                    salt,
                    decimals,
                    max_supply,
                    initial,
                    flags,
                    period_blocks,
                    period_cap,
                    name,
                    symbol,
                }
            }
            methods::MINT => Op::Mint {
                id: b32(&mut r)?,
                to: party(&mut r)?,
                amount: nonzero(u128_(&mut r)?)?,
            },
            methods::BURN => Op::Burn {
                id: b32(&mut r)?,
                amount: nonzero(u128_(&mut r)?)?,
            },
            methods::TRANSFER => Op::Transfer {
                id: b32(&mut r)?,
                to: party(&mut r)?,
                amount: nonzero(u128_(&mut r)?)?,
            },
            methods::APPROVE => Op::Approve {
                id: b32(&mut r)?,
                spender: party(&mut r)?,
                amount: u128_(&mut r)?,
                expires_at: u64_(&mut r)?,
            },
            methods::TRANSFER_FROM => Op::TransferFrom {
                id: b32(&mut r)?,
                owner: party(&mut r)?,
                to: party(&mut r)?,
                amount: nonzero(u128_(&mut r)?)?,
            },
            methods::SET_FROZEN => Op::SetFrozen {
                id: b32(&mut r)?,
                account: party(&mut r)?,
                frozen: flag(&mut r)?,
            },
            methods::BALANCE_OF => Op::BalanceOf {
                id: b32(&mut r)?,
                owner: addr(&mut r)?,
            },
            methods::INFO => Op::Info { id: b32(&mut r)? },
            methods::ALLOWANCE => Op::Allowance {
                id: b32(&mut r)?,
                owner: addr(&mut r)?,
                spender: addr(&mut r)?,
            },
            _ => return Err(NativeError::UnknownMethod),
        };
        done(&r)?;
        Ok(op)
    }

    /// Gas (fixed per method).
    pub fn gas(&self) -> u64 {
        match self {
            Op::Create { .. } => gas::writes(2),
            Op::Mint { .. } | Op::Burn { .. } | Op::Transfer { .. } => gas::writes(2),
            Op::Approve { .. } | Op::SetFrozen { .. } => gas::writes(1),
            Op::TransferFrom { .. } => gas::writes(3),
            Op::BalanceOf { .. } | Op::Info { .. } | Op::Allowance { .. } => gas::READ,
        }
    }

    /// Execute.
    pub fn exec<S: StateWrite>(&self, ctx: &mut Ctx<'_, S>) -> Result<Vec<u8>, NativeError> {
        let caller = ctx.caller;
        let height = ctx.env.height;
        match self {
            Op::Create {
                salt,
                decimals,
                max_supply,
                initial,
                flags,
                period_blocks,
                period_cap,
                name,
                symbol,
            } => {
                let id = token_id(&caller, salt);
                if ctx.get(TOKENS, &info_key(&id)).is_some() {
                    return Err(NativeError::Exists);
                }
                let info = TokenInfo {
                    creator: caller,
                    decimals: *decimals,
                    max_supply: *max_supply,
                    supply: *initial,
                    flags: *flags,
                    period_blocks: *period_blocks,
                    period_cap: *period_cap,
                    period_index: height.checked_div(*period_blocks).unwrap_or(0),
                    period_minted: 0,
                    name: name.clone(),
                    symbol: symbol.clone(),
                };
                ctx.put(TOKENS, &info_key(&id), Some(&info.encode()))?;
                set_balance(ctx, &id, &caller, *initial)?;
                Ok(id.to_vec())
            }
            Op::Mint { id, to, amount } => {
                let mut info = load(ctx.state, id)?;
                if info.flags & FLAG_MINTABLE == 0 || info.creator != caller {
                    return Err(NativeError::Unauthorized);
                }
                let supply = info
                    .supply
                    .checked_add(*amount)
                    .ok_or(NativeError::CapExceeded)?;
                if supply > info.max_supply {
                    return Err(NativeError::CapExceeded);
                }
                if let Some(idx) = height.checked_div(info.period_blocks) {
                    if idx != info.period_index {
                        info.period_index = idx;
                        info.period_minted = 0;
                    }
                    info.period_minted = info
                        .period_minted
                        .checked_add(*amount)
                        .filter(|m| *m <= info.period_cap)
                        .ok_or(NativeError::CapExceeded)?;
                }
                check_not_frozen(ctx.state, id, to)?;
                info.supply = supply;
                ctx.put(TOKENS, &info_key(id), Some(&info.encode()))?;
                let b = balance(ctx.state, id, to)?
                    .checked_add(*amount)
                    .ok_or(NativeError::Overflow)?;
                set_balance(ctx, id, to, b)?;
                Ok(Vec::new())
            }
            Op::Burn { id, amount } => {
                let mut info = load(ctx.state, id)?;
                check_not_frozen(ctx.state, id, &caller)?;
                let b = balance(ctx.state, id, &caller)?
                    .checked_sub(*amount)
                    .ok_or(NativeError::InsufficientBalance)?;
                info.supply = info
                    .supply
                    .checked_sub(*amount)
                    .ok_or(NativeError::BadState)?;
                ctx.put(TOKENS, &info_key(id), Some(&info.encode()))?;
                set_balance(ctx, id, &caller, b)?;
                Ok(Vec::new())
            }
            Op::Transfer { id, to, amount } => {
                move_tokens(ctx, id, &caller, to, *amount)?;
                Ok(Vec::new())
            }
            Op::Approve {
                id,
                spender,
                amount,
                expires_at,
            } => {
                load(ctx.state, id)?;
                if *spender == caller {
                    return Err(NativeError::Unauthorized);
                }
                let k = allow_key(id, &caller, spender);
                if *amount == 0 {
                    ctx.put(TOKENS, &k, None)?;
                } else {
                    if *expires_at < height {
                        return Err(NativeError::Expired);
                    }
                    let mut v = Vec::with_capacity(24);
                    put_u128(&mut v, *amount);
                    put_u64(&mut v, *expires_at);
                    ctx.put(TOKENS, &k, Some(&v))?;
                }
                Ok(Vec::new())
            }
            Op::TransferFrom {
                id,
                owner,
                to,
                amount,
            } => {
                let k = allow_key(id, owner, &caller);
                let (allowed, expires_at) = allowance(ctx.state, id, owner, &caller)?
                    .ok_or(NativeError::InsufficientAllowance)?;
                if height > expires_at {
                    return Err(NativeError::Expired);
                }
                let left = allowed
                    .checked_sub(*amount)
                    .ok_or(NativeError::InsufficientAllowance)?;
                if left == 0 {
                    ctx.put(TOKENS, &k, None)?;
                } else {
                    let mut v = Vec::with_capacity(24);
                    put_u128(&mut v, left);
                    put_u64(&mut v, expires_at);
                    ctx.put(TOKENS, &k, Some(&v))?;
                }
                move_tokens(ctx, id, owner, to, *amount)?;
                Ok(Vec::new())
            }
            Op::SetFrozen {
                id,
                account,
                frozen,
            } => {
                let info = load(ctx.state, id)?;
                if info.flags & FLAG_FREEZABLE == 0 || info.creator != caller {
                    return Err(NativeError::Unauthorized);
                }
                let v: Option<&[u8]> = if *frozen { Some(&[1]) } else { None };
                ctx.put(TOKENS, &frozen_key(id, account), v)?;
                Ok(Vec::new())
            }
            Op::BalanceOf { id, owner } => {
                load(ctx.state, id)?;
                Ok(balance(ctx.state, id, owner)?.to_le_bytes().to_vec())
            }
            Op::Info { id } => Ok(load(ctx.state, id)?.encode()),
            Op::Allowance { id, owner, spender } => {
                load(ctx.state, id)?;
                let (a, e) = allowance(ctx.state, id, owner, spender)?
                    .filter(|(_, e)| *e >= height)
                    .unwrap_or((0, 0));
                let mut v = Vec::with_capacity(24);
                put_u128(&mut v, a);
                put_u64(&mut v, e);
                Ok(v)
            }
        }
    }
}

/// Token id: `H("BBC/v1/token-id", creator ‖ salt)`.
pub fn token_id(creator: &Address, salt: &[u8; 32]) -> [u8; 32] {
    tagged_hash(tags::TOKEN_ID, &[&creator.0, salt]).0
}

/// Token metadata and supply.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct TokenInfo {
    pub creator: Address,
    pub decimals: u8,
    pub max_supply: u128,
    pub supply: u128,
    pub flags: u8,
    pub period_blocks: u64,
    pub period_cap: u128,
    pub period_index: u64,
    pub period_minted: u128,
    /// Untrusted display text.
    pub name: Vec<u8>,
    /// Untrusted display text.
    pub symbol: Vec<u8>,
}

impl TokenInfo {
    /// Fixed layout (also the `INFO` return value).
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(160);
        v.extend_from_slice(&self.creator.0);
        v.push(self.decimals);
        put_u128(&mut v, self.max_supply);
        put_u128(&mut v, self.supply);
        v.push(self.flags);
        put_u64(&mut v, self.period_blocks);
        put_u128(&mut v, self.period_cap);
        put_u64(&mut v, self.period_index);
        put_u128(&mut v, self.period_minted);
        put_short(&mut v, &self.name);
        put_short(&mut v, &self.symbol);
        v
    }
    /// Strict decode.
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let t = TokenInfo {
            creator: Address(r.b32()?),
            decimals: r.u8()?,
            max_supply: r.u128()?,
            supply: r.u128()?,
            flags: r.u8()?,
            period_blocks: r.u64()?,
            period_cap: r.u128()?,
            period_index: r.u64()?,
            period_minted: r.u128()?,
            name: r.short()?.to_vec(),
            symbol: r.short()?.to_vec(),
        };
        r.done().then_some(t)
    }
}

/// `T‖id`.
pub fn info_key(id: &[u8; 32]) -> Vec<u8> {
    key(&[b"T", id])
}
/// `B‖owner‖id` (owner first: an owner's holdings are one key range).
pub fn balance_key(owner: &Address, id: &[u8; 32]) -> Vec<u8> {
    key(&[b"B", &owner.0, id])
}
fn allow_key(id: &[u8; 32], owner: &Address, spender: &Address) -> Vec<u8> {
    key(&[b"A", id, &owner.0, &spender.0])
}
fn frozen_key(id: &[u8; 32], owner: &Address) -> Vec<u8> {
    key(&[b"F", id, &owner.0])
}

/// Token info (`NotFound` if absent).
pub fn load<S: StateView>(s: &S, id: &[u8; 32]) -> Result<TokenInfo, NativeError> {
    let b = s
        .storage(&super::module_address(TOKENS), &info_key(id))
        .ok_or(NativeError::NotFound)?;
    TokenInfo::decode(&b).ok_or(NativeError::BadState)
}

/// Balance of `owner` (0 if none).
pub fn balance<S: StateView>(s: &S, id: &[u8; 32], owner: &Address) -> Result<u128, NativeError> {
    match s.storage(&super::module_address(TOKENS), &balance_key(owner, id)) {
        None => Ok(0),
        Some(b) => decode_amount(&b).ok_or(NativeError::BadState),
    }
}

/// Decode a stored balance (16 bytes, non-zero).
pub fn decode_amount(b: &[u8]) -> Option<u128> {
    let a: [u8; 16] = b.try_into().ok()?;
    Some(u128::from_le_bytes(a)).filter(|v| *v != 0)
}

fn allowance<S: StateView>(
    s: &S,
    id: &[u8; 32],
    owner: &Address,
    spender: &Address,
) -> Result<Option<(u128, u64)>, NativeError> {
    match s.storage(
        &super::module_address(TOKENS),
        &allow_key(id, owner, spender),
    ) {
        None => Ok(None),
        Some(b) => {
            let mut r = Rd::new(&b);
            let a = r.u128().ok_or(NativeError::BadState)?;
            let e = r.u64().ok_or(NativeError::BadState)?;
            if !r.done() || a == 0 {
                return Err(NativeError::BadState);
            }
            Ok(Some((a, e)))
        }
    }
}

fn check_not_frozen<S: StateView>(s: &S, id: &[u8; 32], who: &Address) -> Result<(), NativeError> {
    if s.storage(&super::module_address(TOKENS), &frozen_key(id, who))
        .is_some()
    {
        return Err(NativeError::Frozen);
    }
    Ok(())
}

fn set_balance<S: StateWrite>(
    ctx: &mut Ctx<'_, S>,
    id: &[u8; 32],
    owner: &Address,
    v: u128,
) -> Result<(), NativeError> {
    let b = v.to_le_bytes();
    ctx.put(
        TOKENS,
        &balance_key(owner, id),
        (v != 0).then_some(b.as_slice()),
    )
}

/// Move `amount` of token `id` (also used by NFT swaps). Checks existence, freezes and
/// balance; `from == to` is a checked no-op.
pub(crate) fn move_tokens<S: StateWrite>(
    ctx: &mut Ctx<'_, S>,
    id: &[u8; 32],
    from: &Address,
    to: &Address,
    amount: u128,
) -> Result<(), NativeError> {
    load(ctx.state, id)?;
    check_not_frozen(ctx.state, id, from)?;
    check_not_frozen(ctx.state, id, to)?;
    let fb = balance(ctx.state, id, from)?
        .checked_sub(amount)
        .ok_or(NativeError::InsufficientBalance)?;
    if from == to {
        return Ok(());
    }
    set_balance(ctx, id, from, fb)?;
    let tb = balance(ctx.state, id, to)?
        .checked_add(amount)
        .ok_or(NativeError::Overflow)?;
    set_balance(ctx, id, to, tb)
}
