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
//! Voucher message (exact bytes, signed with FIPS 204 context [`VOUCHER_CTX`]):
//! `BBC/v1/pay-voucher ‖ chain_id u32 ‖ genesis[32] ‖ contract[32] ‖ payer[32] ‖
//!  payee[32] ‖ amount u128 ‖ nonce u64 ‖ expiry_height u64 ‖ resource[32]`.
//! `nonce` must equal the payer's current voucher nonce; redeem increments it.
//!
//! Entry points:
//! * `init(chain_id u32 genesis[32])` once.
//! * `deposit()` payable: credit `value` to caller.
//! * `bind_key(pk[1952])`: caller binds / rotates the voucher key.
//! * `withdraw(amount u128)`: pull unused credit.
//! * `redeem(payer[32] payee[32] amount u128 nonce u64 expiry u64 resource[32]
//!   pk[1952] sig[3309])`: payee only; verifies sig against the bound key.
//! * `credit_of(who) -> u128`, `nonce_of(who) -> u64`.
//!
//! Threats:
//! * T-PR-1 replay of a voucher: nonce must match and then increments.
//! * T-PR-2 voucher for another chain / contract / genesis: those fields are signed.
//! * T-PR-3 stolen voucher redeemed by a third party: only `payee` may redeem.
//! * T-PR-4 wrong key: pk must equal the payer's bound key; sig must verify.
//! * T-PR-5 overdraft: redeem fails if credit < amount.
//! * T-PR-6 withdraw of someone else's credit: withdraw uses caller.
//! * T-PR-7 expired voucher: `height >= expiry` refused.
//! * T-PR-8 key rotation without rebind: old key no longer matches bound pk.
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
/// Domain prefix inside the signed message.
pub const VOUCHER_TAG: &[u8] = b"BBC/v1/pay-voucher";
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
}

/// Canonical voucher message.
pub fn voucher_msg(v: &Voucher) -> Result<[u8; 214]> {
    let mut out = [0u8; 214];
    let mut w = Writer::new(&mut out);
    w.put(VOUCHER_TAG)?;
    w.u32(v.chain_id)?;
    w.put(&v.genesis)?;
    w.put(&v.contract)?;
    w.put(&v.payer)?;
    w.put(&v.payee)?;
    w.u128(v.amount)?;
    w.u64(v.nonce)?;
    w.u64(v.expiry)?;
    w.put(&v.resource)?;
    Ok(out)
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
    h.storage_write(&pk_key(&who)?, pk);
    c::emit_parts::<32>(h, &KEY_BOUND, &[&who])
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

/// `redeem(...)`.
pub fn redeem(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    const N: usize = 32 + 32 + 16 + 8 + 8 + 32 + PK_LEN + SIG_LEN;
    let (buf, n) = c::args::<N>(h)?;
    let mut r = c::reader(&buf, n)?;
    let payer = r.addr()?;
    let payee = r.addr()?;
    let amount = r.u128()?;
    let nonce = r.u64()?;
    let expiry = r.u64()?;
    let resource = r.addr()?;
    let pk = r.take(PK_LEN)?;
    let sig = r.take(SIG_LEN)?;
    r.finish()?;
    if amount == 0 {
        return Err(Error::InvalidArgument);
    }
    if h.caller() != payee {
        return Err(Error::Unauthorized);
    }
    c::check_party(h, &payee)?;
    if h.block_height() >= expiry {
        return Err(Error::InvalidState);
    }
    let bound = get_array::<PK_LEN>(h, &pk_key(&payer)?)?.ok_or(Error::Unauthorized)?;
    if bound.as_slice() != pk {
        return Err(Error::Unauthorized);
    }
    let expect = get_u64(h, &nonce_key(&payer)?)?;
    if nonce != expect {
        return Err(Error::InvalidArgument);
    }
    let msg = voucher_msg(&Voucher {
        chain_id: chain_id(h)?,
        genesis: genesis(h)?,
        contract: h.self_address(),
        payer,
        payee,
        amount,
        nonce,
        expiry,
        resource,
    })?;
    if !h.verify_sig(SCHEME_MLDSA65, pk, &msg, VOUCHER_CTX, sig) {
        return Err(Error::Unauthorized);
    }
    let ck = credit_key(&payer)?;
    let bal = get_u128(h, &ck)?;
    let next = bal.checked_sub(amount).ok_or(Error::Insufficient)?;
    set_u128(h, &ck, next);
    set_u64(
        h,
        &nonce_key(&payer)?,
        nonce.checked_add(1).ok_or(Error::Overflow)?,
    );
    c::emit_parts::<{ 32 + 32 + 16 + 8 + 32 }>(
        h,
        &REDEEMED,
        &[
            &payer,
            &payee,
            &amount.to_le_bytes(),
            &nonce.to_le_bytes(),
            &resource,
        ],
    )?;
    h.transfer(&payee, amount)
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
    init, deposit, bind_key, withdraw, redeem, credit_of, nonce_of
);

#[cfg(test)]
mod tests;
