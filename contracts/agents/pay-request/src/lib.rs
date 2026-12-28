//! Pay-per-request: prepaid credits plus signed vouchers for an HTTP 402 flow.
//!
//! A client deposits BBC, binds the ML-DSA-65 public key that will sign vouchers
//! (the account address is the *first* key, so a rotated key cannot be recovered
//! from the address), and signs off-chain vouchers. A service verifies the voucher
//! off-chain, serves the request, and later redeems on chain (possibly batched by
//! a keeper). Native module 3 channels are the right tool when two parties already
//! share a long-lived session: this contract does not open channels (participants
//! must be key-holding accounts, never contracts). See the crate docs Limits and
//! `docs/AGENT-CONTRACTS.md` for the channel recipe.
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
//! * `init(chain_id u32 genesis[32])` once.
//! * `deposit()` payable: credit `value` to caller.
//! * `bind_key(pk[1952])`: caller binds / rotates the voucher key.
//! * `withdraw(amount u128)`: pull unused credit.
//! * `settle(voucher[230] pk[1952] sig[3309])`: payee only. `redeem` is an alias.
//! * `credit_of(who) -> u128`, `nonce_of(who) -> u64`, `fingerprint_of(who) -> [32]`.
//!
//! Threats:
//! * T-PR-1 replay of a voucher: nonce must match and then increments.
//! * T-PR-2 voucher for another chain / contract / genesis: those fields are signed.
//! * T-PR-3 stolen voucher redeemed by a third party: only `payee` may redeem.
//! * T-PR-4 wrong key: pk must equal the payer's bound key; sig must verify.
//! * T-PR-5 overdraft: redeem fails if credit < amount.
//! * T-PR-6 withdraw of someone else's credit: withdraw uses caller.
//! * T-PR-7 expired voucher: `height >= expiry` refused.
//! * T-PR-8 key rotation: old fingerprint / old key vouchers are rejected.
//! * T-PR-9 voucher fingerprint does not match the presented pk.
//!
//! Limits: ML-DSA-65 only (scheme 1); pk 1952 bytes; sig 3309 bytes; amount > 0;
//! expiry > current height and at most `MAX_VOUCHER_LIFE` blocks ahead. Deposit
//! credits the caller; there is no fee. Channel OPEN/JOIN stay native-module
//! transactions signed by the participants.

#![cfg_attr(target_arch = "wasm32", no_std)]

use bbc_agent_common as c;
use bbc_contract_sdk::codec::Writer;
use bbc_contract_sdk::storage::{get_array, get_u64, get_u128, set_u64, set_u128};
use bbc_contract_sdk::{Addr, Error, Host, Result, Topic, topic};

/// `Deposited(who ‖ amount ‖ credit)`.
pub const DEPOSITED: Topic = topic("Deposited");
/// `KeyBound(who)`.
pub const KEY_BOUND: Topic = topic("KeyBound");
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

const K_CHAIN: &[u8] = b"C";
const K_GEN: &[u8] = b"G";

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
    let mut r = bbc_contract_sdk::codec::Reader::new(b);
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
    if g == c::ZERO {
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

/// `bind_key(pk)`.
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
    h.storage_write(&pk_key(&who)?, pk);
    h.storage_write(&fp_key(&who)?, &fp);
    c::emit_parts::<64>(h, &KEY_BOUND, &[&who, &fp])
}

/// `withdraw(amount)`.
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
    let k = credit_key(&who)?;
    let bal = get_u128(h, &k)?;
    let next = bal.checked_sub(amount).ok_or(Error::Insufficient)?;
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
    if h.block_height() >= v.expiry {
        return Err(Error::InvalidState);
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

#[cfg(target_arch = "wasm32")]
bbc_contract_env::export!(
    init,
    deposit,
    bind_key,
    withdraw,
    settle,
    redeem,
    credit_of,
    nonce_of,
    fingerprint_of
);

#[cfg(test)]
mod tests;
