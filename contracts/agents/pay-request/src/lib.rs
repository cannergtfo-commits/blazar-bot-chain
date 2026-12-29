//! Pay-per-request: prepaid credits plus signed vouchers for an HTTP 402 flow.
//!
//! A client deposits BBC, binds the ML-DSA-65 public key that will sign vouchers
//! (the account address is the *first* key, so a rotated key cannot be recovered
//! from the address), and signs off-chain vouchers. A service verifies the voucher
//! off-chain, serves the request, and later settles on chain (payee only). Native
//! module 3 channels are the right tool when two parties already share a
//! long-lived session: this contract does not open channels (participants must be
//! key-holding accounts, never contracts). See the crate docs Limits and
//! `docs/AGENT-CONTRACTS.md` for the channel recipe.
//!
//! Withdrawal & key-rotation timelock (PR-1): the first `bind_key` is immediate,
//! while rotating an already-bound key or withdrawing credit requires a two-step
//! timelock of [`LOCK_BLOCKS`] blocks (`request_bind_key` / `request_withdraw`
//! followed by `bind_key` / `withdraw` at or after `unlock_height`). HTTP 402
//! servers accepting unconfirmed off-chain vouchers should check `pending_withdraw`
//! and `pending_key`, require `voucher.expiry <= now + LOCK_BLOCKS`, and settle
//! on chain before `unlock_height` (or settle before serving / use module-3
//! channels for hard payment finality).
//!
//! Voucher v1 is exactly [`VOUCHER_V1_LEN`] = 230 bytes, signed with FIPS 204
//! context [`VOUCHER_CTX`]:
//! `version u8 ‖ scheme u8 ‖ chain_id u32 ‖ genesis[32] ‖ contract[32] ‖
//!  payer[32] ‖ payee[32] ‖ amount u128 ‖ nonce u64 ‖ expiry u64 ‖
//!  resource[32] ‖ key_fingerprint[32]`.
//! `key_fingerprint = H("BBC/v1/contract-hash", scheme ‖ pk)` of the key that
//! signed. After `bind_key` rotates the payer key, vouchers carrying the old
//! fingerprint are rejected. `nonce` must equal the payer's current voucher
//! nonce; settle increments it.
//!
//! Entry points:
//! * `init(chain_id u32 genesis[32])` once (`chain_id != 0`, `genesis != 0`).
//! * `deposit()` payable: credit `value` to caller.
//! * `request_bind_key(fp[32])`: start (or cancel with zero) key rotation timelock;
//!   a non-zero `fp` requires a bound key (`InvalidState` otherwise).
//! * `bind_key(pk[1952])`: first bind is immediate; rotation requires matured request.
//! * `request_withdraw(amount u128)`: start (or cancel with 0) withdrawal timelock.
//! * `withdraw(amount u128)`: pull unused credit after matured withdrawal request.
//! * `settle(voucher[230] pk[1952] sig[3309])`: payee only. `redeem` is an alias.
//! * `credit_of(who) -> u128`, `nonce_of(who) -> u64`, `fingerprint_of(who) -> [32]`,
//!   `pending_withdraw(who) -> amount u128 ‖ unlock u64`,
//!   `pending_key(who) -> fp[32] ‖ unlock u64`.
//!
//! Threats:
//! * T-PR-1 replay of a voucher: nonce must match and then increments.
//! * T-PR-2 voucher for another chain / contract / genesis: those fields are signed.
//! * T-PR-3 stolen voucher redeemed by a third party: only `payee` may redeem.
//! * T-PR-4 wrong key: pk must equal the payer's bound key; sig must verify.
//! * T-PR-5 overdraft: redeem fails if credit < amount.
//! * T-PR-6 withdraw of someone else's credit: withdraw uses caller.
//! * T-PR-7 expired or over-long voucher: `height >= expiry` or `expiry - height > MAX_VOUCHER_LIFE` refused.
//! * T-PR-8 key rotation: old fingerprint / old key vouchers are rejected.
//! * T-PR-9 voucher fingerprint does not match the presented pk.
//! * T-PR-10 instant rug-pull of off-chain vouchers: withdrawal and key rotation require `LOCK_BLOCKS`.
//!
//! Limits: ML-DSA-65 only (scheme 1); pk 1952 bytes; sig 3309 bytes; amount > 0;
//! expiry > current height and at most `MAX_VOUCHER_LIFE` blocks ahead. Deposit
//! credits the caller; there is no fee. Channel OPEN/JOIN stay native-module
//! transactions signed by the participants.

#![cfg_attr(target_arch = "wasm32", no_std)]

use bbc_agent_common as c;
use bbc_contract_sdk::codec::{Reader, Writer};
use bbc_contract_sdk::storage::{get_array, get_u64, get_u128, set_u64, set_u128};
use bbc_contract_sdk::{Addr, Error, Host, Result, Topic, topic};

/// `Deposited(who ‖ amount ‖ credit)`.
pub const DEPOSITED: Topic = topic("Deposited");
/// `KeyRequested(who ‖ fp ‖ unlock)`.
pub const KEY_REQUESTED: Topic = topic("KeyRequested");
/// `KeyBound(who ‖ fp)`.
pub const KEY_BOUND: Topic = topic("KeyBound");
/// `WithdrawRequested(who ‖ amount ‖ unlock)`.
pub const WITHDRAW_REQUESTED: Topic = topic("WithdrawRequested");
/// `Withdrawn(who ‖ amount)`.
pub const WITHDRAWN: Topic = topic("Withdrawn");
/// `Redeemed(payer ‖ payee ‖ amount ‖ nonce ‖ resource)`.
pub const REDEEMED: Topic = topic("Redeemed");

/// FIPS 204 context for voucher signatures.
pub const VOUCHER_CTX: &[u8] = b"BBC/v1/pay-voucher";
/// Voucher v1 version byte.
pub const VOUCHER_VERSION: u8 = 1;
/// Canonical voucher v1 length.
pub const VOUCHER_V1_LEN: usize = 230;
/// ML-DSA-65 public key length.
pub const PK_LEN: usize = 1952;
/// ML-DSA-65 signature length.
pub const SIG_LEN: usize = 3309;
/// Scheme id for ML-DSA-65.
pub const SCHEME_MLDSA65: u8 = 1;
/// Longest voucher lifetime in blocks.
pub const MAX_VOUCHER_LIFE: u64 = 20_160;
/// Timelock in blocks (~10 min at 30 s/block) for withdrawals and key rotations.
pub const LOCK_BLOCKS: u64 = 20;

const K_CHAIN: &[u8] = b"C";
const K_GEN: &[u8] = b"G";
const PENDING_W_LEN: usize = 16 + 8;
const PENDING_K_LEN: usize = 32 + 8;

fn credit_key(a: &Addr) -> Result<[u8; 33]> {
    c::skey(b'B', &[a])
}
fn nonce_key(a: &Addr) -> Result<[u8; 33]> {
    c::skey(b'N', &[a])
}
fn pk_key(a: &Addr) -> Result<[u8; 33]> {
    c::skey(b'K', &[a])
}
fn fp_key(a: &Addr) -> Result<[u8; 33]> {
    c::skey(b'F', &[a])
}
fn pending_w_key(a: &Addr) -> Result<[u8; 33]> {
    c::skey(b'W', &[a])
}
fn pending_k_key(a: &Addr) -> Result<[u8; 33]> {
    c::skey(b'P', &[a])
}

/// Key fingerprint bound into voucher v1.
pub fn key_fingerprint(h: &impl Host, scheme: u8, pk: &[u8]) -> Result<[u8; 32]> {
    let mut buf = [0u8; 1 + PK_LEN];
    buf[0] = scheme;
    buf.get_mut(1..)
        .ok_or(Error::Decode)?
        .copy_from_slice(pk.get(..PK_LEN).ok_or(Error::Decode)?);
    Ok(h.hash(&buf))
}

fn chain_id(h: &impl Host) -> Result<u32> {
    Ok(u32::from_le_bytes(
        get_array::<4>(h, K_CHAIN)?.ok_or(Error::InvalidState)?,
    ))
}
fn genesis(h: &impl Host) -> Result<[u8; 32]> {
    get_array::<32>(h, K_GEN)?.ok_or(Error::InvalidState)
}

/// Fields of a pay-per-request voucher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Voucher {
    /// Chain id.
    pub chain_id: u32,
    /// Genesis id.
    pub genesis: [u8; 32],
    /// Pay-request contract.
    pub contract: Addr,
    /// Prepaid client.
    pub payer: Addr,
    /// Service that may redeem.
    pub payee: Addr,
    /// Amount in base units.
    pub amount: u128,
    /// Must equal the payer's current nonce.
    pub nonce: u64,
    /// First height at which the voucher is invalid.
    pub expiry: u64,
    /// Hash of the HTTP resource / request.
    pub resource: [u8; 32],
    /// Fingerprint of the signing key.
    pub key_fingerprint: [u8; 32],
}

/// Canonical voucher v1 (also the signed message).
pub fn voucher_msg(v: &Voucher) -> Result<[u8; VOUCHER_V1_LEN]> {
    let mut out = [0u8; VOUCHER_V1_LEN];
    let mut w = Writer::new(&mut out);
    w.u8(VOUCHER_VERSION)?;
    w.u8(SCHEME_MLDSA65)?;
    w.u32(v.chain_id)?;
    w.put(&v.genesis)?;
    w.put(&v.contract)?;
    w.put(&v.payer)?;
    w.put(&v.payee)?;
    w.u128(v.amount)?;
    w.u64(v.nonce)?;
    w.u64(v.expiry)?;
    w.put(&v.resource)?;
    w.put(&v.key_fingerprint)?;
    Ok(out)
}

/// Strict decode of voucher v1.
pub fn decode_voucher(b: &[u8]) -> Result<Voucher> {
    let mut r = Reader::new(b);
    let version = r.u8()?;
    let scheme = r.u8()?;
    if version != VOUCHER_VERSION || scheme != SCHEME_MLDSA65 {
        return Err(Error::InvalidArgument);
    }
    let v = Voucher {
        chain_id: r.u32()?,
        genesis: r.addr()?,
        contract: r.addr()?,
        payer: r.addr()?,
        payee: r.addr()?,
        amount: r.u128()?,
        nonce: r.u64()?,
        expiry: r.u64()?,
        resource: r.addr()?,
        key_fingerprint: r.addr()?,
    };
    r.finish()?;
    Ok(v)
}

/// `init(chain_id, genesis)`.
pub fn init(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    if get_array::<4>(h, K_CHAIN)?.is_some() {
        return Err(Error::AlreadyExists);
    }
    let (buf, n) = c::args::<36>(h)?;
    let mut r = c::reader(&buf, n)?;
    let id = r.u32()?;
    let g = r.addr()?;
    r.finish()?;
    if id == 0 || g == c::ZERO {
        return Err(Error::InvalidArgument);
    }
    h.storage_write(K_CHAIN, &id.to_le_bytes());
    h.storage_write(K_GEN, &g);
    Ok(())
}

/// `deposit()` payable.
pub fn deposit(h: &mut impl Host) -> Result<()> {
    let v = h.value();
    if v == 0 {
        return Err(Error::InvalidArgument);
    }
    let _ = chain_id(h)?;
    let who = h.caller();
    let k = credit_key(&who)?;
    let next = get_u128(h, &k)?.checked_add(v).ok_or(Error::Overflow)?;
    set_u128(h, &k, next);
    c::emit_parts::<64>(
        h,
        &DEPOSITED,
        &[&who, &v.to_le_bytes(), &next.to_le_bytes()],
    )
}

/// `request_bind_key(fp[32])`: start a key-rotation timelock, or cancel with zero.
pub fn request_bind_key(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let _ = chain_id(h)?;
    let (buf, n) = c::args::<32>(h)?;
    let mut r = c::reader(&buf, n)?;
    let fp = r.addr()?;
    r.finish()?;
    let who = h.caller();
    let pk = pending_k_key(&who)?;
    // R2-PR-1: a rotation can only be requested once a key is bound, so a payer cannot
    // pre-arm a matured rotation before the first bind. Cancelling (zero) stays allowed.
    if fp != c::ZERO && get_array::<32>(h, &fp_key(&who)?)?.is_none() {
        return Err(Error::InvalidState);
    }
    if fp == c::ZERO {
        h.storage_remove(&pk);
        return c::emit_parts::<72>(h, &KEY_REQUESTED, &[&who, &c::ZERO, &0u64.to_le_bytes()]);
    }
    let unlock = h
        .block_height()
        .checked_add(LOCK_BLOCKS)
        .ok_or(Error::Overflow)?;
    let mut rec = [0u8; PENDING_K_LEN];
    let mut w = Writer::new(&mut rec);
    w.put(&fp)?;
    w.u64(unlock)?;
    h.storage_write(&pk, w.written());
    c::emit_parts::<72>(h, &KEY_REQUESTED, &[&who, &fp, &unlock.to_le_bytes()])
}

/// `bind_key(pk)`: first bind is immediate; rotating an existing key requires a matured `request_bind_key`.
pub fn bind_key(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let _ = chain_id(h)?;
    let (buf, n) = c::args::<PK_LEN>(h)?;
    if n != PK_LEN {
        return Err(Error::Decode);
    }
    let pk = buf.get(..PK_LEN).ok_or(Error::Decode)?;
    if pk.iter().all(|b| *b == 0) {
        return Err(Error::InvalidArgument);
    }
    let who = h.caller();
    let fp = key_fingerprint(h, SCHEME_MLDSA65, pk)?;
    if get_array::<32>(h, &fp_key(&who)?)?.is_some() {
        let pkey = pending_k_key(&who)?;
        let raw = get_array::<PENDING_K_LEN>(h, &pkey)?.ok_or(Error::InvalidState)?;
        let mut r = Reader::new(&raw);
        let req_fp = r.addr()?;
        let unlock = r.u64()?;
        r.finish()?;
        if req_fp != fp {
            return Err(Error::InvalidArgument);
        }
        if h.block_height() < unlock {
            return Err(Error::InvalidState);
        }
        h.storage_remove(&pkey);
    } else {
        // R2-PR-1 defense in depth: the first bind drops any rotation request stored
        // before a key was bound, so it can never mature into an instant rotation.
        h.storage_remove(&pending_k_key(&who)?);
    }
    h.storage_write(&pk_key(&who)?, pk);
    h.storage_write(&fp_key(&who)?, &fp);
    c::emit_parts::<64>(h, &KEY_BOUND, &[&who, &fp])
}

/// `request_withdraw(amount)`: start a withdrawal timelock, or cancel with 0.
pub fn request_withdraw(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let _ = chain_id(h)?;
    let (buf, n) = c::args::<16>(h)?;
    let mut r = c::reader(&buf, n)?;
    let amount = r.u128()?;
    r.finish()?;
    let who = h.caller();
    let wk = pending_w_key(&who)?;
    if amount == 0 {
        h.storage_remove(&wk);
        return c::emit_parts::<56>(
            h,
            &WITHDRAW_REQUESTED,
            &[&who, &0u128.to_le_bytes(), &0u64.to_le_bytes()],
        );
    }
    let bal = get_u128(h, &credit_key(&who)?)?;
    if amount > bal {
        return Err(Error::Insufficient);
    }
    let unlock = h
        .block_height()
        .checked_add(LOCK_BLOCKS)
        .ok_or(Error::Overflow)?;
    let mut rec = [0u8; PENDING_W_LEN];
    let mut w = Writer::new(&mut rec);
    w.u128(amount)?;
    w.u64(unlock)?;
    h.storage_write(&wk, w.written());
    c::emit_parts::<56>(
        h,
        &WITHDRAW_REQUESTED,
        &[&who, &amount.to_le_bytes(), &unlock.to_le_bytes()],
    )
}

/// `withdraw(amount)`: requires a matured `request_withdraw` with `amount <= requested`.
pub fn withdraw(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<16>(h)?;
    let mut r = c::reader(&buf, n)?;
    let amount = r.u128()?;
    r.finish()?;
    if amount == 0 {
        return Err(Error::InvalidArgument);
    }
    let who = h.caller();
    let wk = pending_w_key(&who)?;
    let raw = get_array::<PENDING_W_LEN>(h, &wk)?.ok_or(Error::InvalidState)?;
    let mut pr = Reader::new(&raw);
    let req_amount = pr.u128()?;
    let unlock = pr.u64()?;
    pr.finish()?;
    if h.block_height() < unlock {
        return Err(Error::InvalidState);
    }
    if amount > req_amount {
        return Err(Error::InvalidArgument);
    }
    let k = credit_key(&who)?;
    let bal = get_u128(h, &k)?;
    let next = bal.checked_sub(amount).ok_or(Error::Insufficient)?;
    h.storage_remove(&wk);
    set_u128(h, &k, next);
    c::emit_parts::<48>(h, &WITHDRAWN, &[&who, &amount.to_le_bytes()])?;
    h.transfer(&who, amount)
}

/// `settle(voucher v1 ‖ pk ‖ sig)` and `redeem` alias.
pub fn settle(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    const N: usize = VOUCHER_V1_LEN + PK_LEN + SIG_LEN;
    let (buf, n) = c::args::<N>(h)?;
    let mut r = c::reader(&buf, n)?;
    let raw = r.take(VOUCHER_V1_LEN)?;
    let v = decode_voucher(raw)?;
    let pk = r.take(PK_LEN)?;
    let sig = r.take(SIG_LEN)?;
    r.finish()?;
    if v.amount == 0 {
        return Err(Error::InvalidArgument);
    }
    if h.caller() != v.payee {
        return Err(Error::Unauthorized);
    }
    c::check_party(h, &v.payee)?;
    if v.contract != h.self_address() || v.chain_id != chain_id(h)? || v.genesis != genesis(h)? {
        return Err(Error::InvalidArgument);
    }
    let now = h.block_height();
    if now >= v.expiry {
        return Err(Error::InvalidState);
    }
    // PR-2: enforce MAX_VOUCHER_LIFE.
    if v.expiry.checked_sub(now).ok_or(Error::Overflow)? > MAX_VOUCHER_LIFE {
        return Err(Error::InvalidArgument);
    }
    let bound_fp = get_array::<32>(h, &fp_key(&v.payer)?)?.ok_or(Error::Unauthorized)?;
    if bound_fp != v.key_fingerprint {
        return Err(Error::Unauthorized);
    }
    let presented = key_fingerprint(h, SCHEME_MLDSA65, pk)?;
    if presented != v.key_fingerprint {
        return Err(Error::Unauthorized);
    }
    let bound = get_array::<PK_LEN>(h, &pk_key(&v.payer)?)?.ok_or(Error::Unauthorized)?;
    if bound.as_slice() != pk {
        return Err(Error::Unauthorized);
    }
    let expect = get_u64(h, &nonce_key(&v.payer)?)?;
    if v.nonce != expect {
        return Err(Error::InvalidArgument);
    }
    if !h.verify_sig(SCHEME_MLDSA65, pk, raw, VOUCHER_CTX, sig) {
        return Err(Error::Unauthorized);
    }
    let ck = credit_key(&v.payer)?;
    let bal = get_u128(h, &ck)?;
    let next = bal.checked_sub(v.amount).ok_or(Error::Insufficient)?;
    set_u128(h, &ck, next);
    set_u64(
        h,
        &nonce_key(&v.payer)?,
        v.nonce.checked_add(1).ok_or(Error::Overflow)?,
    );
    c::emit_parts::<{ 32 + 32 + 16 + 8 + 32 }>(
        h,
        &REDEEMED,
        &[
            &v.payer,
            &v.payee,
            &v.amount.to_le_bytes(),
            &v.nonce.to_le_bytes(),
            &v.resource,
        ],
    )?;
    h.transfer(&v.payee, v.amount)
}

/// Alias of [`settle`] for older callers.
pub fn redeem(h: &mut impl Host) -> Result<()> {
    settle(h)
}

/// `credit_of(who) -> u128`.
pub fn credit_of(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<32>(h)?;
    let mut r = c::reader(&buf, n)?;
    let who = r.addr()?;
    r.finish()?;
    h.set_return(&get_u128(h, &credit_key(&who)?)?.to_le_bytes());
    Ok(())
}

/// `fingerprint_of(who) -> [32]`.
pub fn fingerprint_of(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<32>(h)?;
    let mut r = c::reader(&buf, n)?;
    let who = r.addr()?;
    r.finish()?;
    let fp = get_array::<32>(h, &fp_key(&who)?)?.ok_or(Error::NotFound)?;
    h.set_return(&fp);
    Ok(())
}

/// `nonce_of(who) -> u64`.
pub fn nonce_of(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<32>(h)?;
    let mut r = c::reader(&buf, n)?;
    let who = r.addr()?;
    r.finish()?;
    h.set_return(&get_u64(h, &nonce_key(&who)?)?.to_le_bytes());
    Ok(())
}

/// `pending_withdraw(who) -> amount u128 ‖ unlock u64` (zeros if none).
pub fn pending_withdraw(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<32>(h)?;
    let mut r = c::reader(&buf, n)?;
    let who = r.addr()?;
    r.finish()?;
    let raw = get_array::<PENDING_W_LEN>(h, &pending_w_key(&who)?)?.unwrap_or([0u8; PENDING_W_LEN]);
    h.set_return(&raw);
    Ok(())
}

/// `pending_key(who) -> fp[32] ‖ unlock u64` (zeros if none).
pub fn pending_key(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<32>(h)?;
    let mut r = c::reader(&buf, n)?;
    let who = r.addr()?;
    r.finish()?;
    let raw = get_array::<PENDING_K_LEN>(h, &pending_k_key(&who)?)?.unwrap_or([0u8; PENDING_K_LEN]);
    h.set_return(&raw);
    Ok(())
}

#[cfg(target_arch = "wasm32")]
bbc_contract_env::export!(
    init,
    deposit,
    request_bind_key,
    bind_key,
    request_withdraw,
    withdraw,
    settle,
    redeem,
    credit_of,
    nonce_of,
    fingerprint_of,
    pending_withdraw,
    pending_key
);

#[cfg(test)]
mod tests;
