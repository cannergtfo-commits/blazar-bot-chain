//! Hash-time-locked contract (HTLC) for cross-chain atomic swaps (docs/ATOMIC-SWAPS.md).
//!
//! A sender locks BBC (call value) and/or a protocol-native token (module 1) under a
//! hashlock `H(secret)` for one recipient until a timeout. Before the timeout only the
//! recipient can `claim` with the 32-byte secret, which is published in the `HtlcClaimed`
//! event so the counterparty can complete the other chain. From the timeout on only the
//! sender can `refund`. There is no admin, no fee, no pause and no upgrade path: nobody but
//! the two parties of a swap can ever move its escrow.
//!
//! Entry points (little-endian, fixed width, no trailing bytes):
//! * `lock(recipient[32] hashlock[32] hash_alg u8 timeout_kind u8 timeout u64
//!   bbc_amount u128 token[32] token_amount u128) -> id[32]`. `value` must equal
//!   `bbc_amount`. `token = 0^32` means no token leg (then `token_amount` must be 0);
//!   otherwise the sender must first `APPROVE` this contract for `token_amount` of
//!   `token` (module 1) and the contract pulls it with `TRANSFER_FROM(owner = caller)`.
//!   Freezable tokens are refused (their issuer could freeze the escrow).
//! * `claim(id[32] preimage[32])`: recipient only, while `now < timeout`.
//! * `refund(id[32])`: sender only, once `now >= timeout`.
//! * `get(id[32]) -> record[170]` (active swaps only), `next_nonce(sender[32]) -> u64`,
//!   `swap_id(sender[32] nonce u64) -> id[32]`: read-only helpers for bots and wallets.
//!
//! `hash_alg`: [`ALG_SHA3_256`] (FIPS 202, the default) or [`ALG_KECCAK_256`] (what EVM's
//! `keccak256` computes), always over exactly the 32 secret bytes. `timeout_kind`:
//! [`TIMEOUT_HEIGHT`] (recommended) or [`TIMEOUT_TIMESTAMP`]; `now` is the block height or
//! the block timestamp. Claim and refund windows are disjoint and leave no gap.
//!
//! Safety: checks-effects-interactions everywhere. The swap record is deleted (its storage
//! deposit refunds to the sender, the recorded payer) and the event emitted **before** any
//! BBC or token leaves the contract, so a second claim/refund of the same id finds nothing.
//! The module carries no `bbc.reentrancy` section, so the VM refuses re-entry anyway.
//! Ids are `H(tag ‖ contract ‖ sender ‖ per-sender nonce)`: unique, not choosable by anyone
//! else, and never reused after a swap ends.

#![cfg_attr(target_arch = "wasm32", no_std)]

use bbc_contract_sdk::abi::native;
use bbc_contract_sdk::codec::{Reader, Writer, key};
use bbc_contract_sdk::storage::{get_array, get_u64, set_u64};
use bbc_contract_sdk::{Addr, Error, Host, Result, Topic, topic};
use sha3::{Digest, Keccak256, Sha3_256};

/// `HtlcLocked(id ‖ record)` event topic.
pub const LOCKED: Topic = topic("HtlcLocked");
/// `HtlcClaimed(id ‖ recipient ‖ preimage)` event topic.
pub const CLAIMED: Topic = topic("HtlcClaimed");
/// `HtlcRefunded(id ‖ sender)` event topic.
pub const REFUNDED: Topic = topic("HtlcRefunded");

/// Hashlock is FIPS 202 SHA3-256 of the 32-byte secret.
pub const ALG_SHA3_256: u8 = 0;
/// Hashlock is Keccak-256 (EVM `keccak256`) of the 32-byte secret.
pub const ALG_KECCAK_256: u8 = 1;
/// `timeout` is a block height.
pub const TIMEOUT_HEIGHT: u8 = 0;
/// `timeout` is a block timestamp (seconds). Miner-influenced: prefer heights.
pub const TIMEOUT_TIMESTAMP: u8 = 1;
/// Longest lock, in blocks (60 days at 30 s): a typo cannot freeze funds for decades.
pub const MAX_LOCK_BLOCKS: u64 = 172_800;
/// Longest lock, in seconds (60 days).
pub const MAX_LOCK_SECS: u64 = 5_184_000;

/// Native token module method ids (docs/NATIVE-MODULES.md, consensus-fixed).
const TOK_TRANSFER: u32 = 4;
const TOK_TRANSFER_FROM: u32 = 6;
const TOK_INFO: u32 = 9;
/// `TokenInfo` layout: creator[32] decimals u8 max_supply u128 supply u128 flags u8 …
const TOK_INFO_FLAGS_AT: usize = 65;
const TOK_FLAG_FREEZABLE: u8 = 2;

const ID_TAG: &[u8] = b"BBC/htlc/v1/swap-id";
/// Encoded swap record length.
pub const RECORD_LEN: usize = 170;
const LOCK_ARGS_LEN: usize = 138;

/// One active swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Swap {
    /// Who locked (and gets the refund).
    pub sender: Addr,
    /// Who may claim.
    pub recipient: Addr,
    /// `H(secret)`.
    pub hashlock: [u8; 32],
    /// [`ALG_SHA3_256`] or [`ALG_KECCAK_256`].
    pub hash_alg: u8,
    /// [`TIMEOUT_HEIGHT`] or [`TIMEOUT_TIMESTAMP`].
    pub timeout_kind: u8,
    /// Claim while `now < timeout`; refund once `now >= timeout`.
    pub timeout: u64,
    /// Escrowed native BBC (base units).
    pub bbc_amount: u128,
    /// Native token id (`0^32` = none).
    pub token: [u8; 32],
    /// Escrowed token amount.
    pub token_amount: u128,
}

impl Swap {
    /// Canonical 170-byte encoding (also the `HtlcLocked` payload after the id).
    pub fn encode(&self) -> Result<[u8; RECORD_LEN]> {
        let mut out = [0u8; RECORD_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.sender)?;
        w.put(&self.recipient)?;
        w.put(&self.hashlock)?;
        w.u8(self.hash_alg)?;
        w.u8(self.timeout_kind)?;
        w.u64(self.timeout)?;
        w.u128(self.bbc_amount)?;
        w.put(&self.token)?;
        w.u128(self.token_amount)?;
        Ok(out)
    }

    fn read(r: &mut Reader<'_>, sender: Addr) -> Result<Swap> {
        Ok(Swap {
            sender,
            recipient: r.addr()?,
            hashlock: r.addr()?,
            hash_alg: r.u8()?,
            timeout_kind: r.u8()?,
            timeout: r.u64()?,
            bbc_amount: r.u128()?,
            token: r.addr()?,
            token_amount: r.u128()?,
        })
    }

    /// Strict decode.
    pub fn decode(b: &[u8]) -> Result<Swap> {
        let mut r = Reader::new(b);
        let sender = r.addr()?;
        let s = Swap::read(&mut r, sender)?;
        r.finish()?;
        Ok(s)
    }
}

/// Plain (untagged) digest of a 32-byte secret, as the other chain computes it.
pub fn digest(alg: u8, secret: &[u8; 32]) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    match alg {
        ALG_SHA3_256 => out.copy_from_slice(Sha3_256::digest(secret).as_slice()),
        ALG_KECCAK_256 => out.copy_from_slice(Keccak256::digest(secret).as_slice()),
        _ => return Err(Error::InvalidArgument),
    }
    Ok(out)
}

fn now(h: &impl Host, kind: u8) -> Result<u64> {
    match kind {
        TIMEOUT_HEIGHT => Ok(h.block_height()),
        TIMEOUT_TIMESTAMP => Ok(h.block_timestamp()),
        _ => Err(Error::InvalidArgument),
    }
}

fn swap_key(id: &[u8; 32]) -> Result<[u8; 33]> {
    let mut k = [0u8; 33];
    key(&mut k, b'S', &[id])?;
    Ok(k)
}

fn nonce_key(a: &Addr) -> Result<[u8; 33]> {
    let mut k = [0u8; 33];
    key(&mut k, b'N', &[a])?;
    Ok(k)
}

/// Swap id of `sender`'s `nonce`-th lock on this contract.
pub fn compute_id(h: &impl Host, sender: &Addr, nonce: u64) -> Result<[u8; 32]> {
    let mut buf = [0u8; 19 + 32 + 32 + 8];
    let mut w = Writer::new(&mut buf);
    w.put(ID_TAG)?;
    w.put(&h.self_address())?;
    w.put(sender)?;
    w.u64(nonce)?;
    Ok(h.hash(w.written()))
}

fn args<const N: usize>(h: &impl Host) -> Result<([u8; N], usize)> {
    let mut buf = [0u8; N];
    let n = h.input(&mut buf)?;
    Ok((buf, n))
}

fn load(h: &impl Host, id: &[u8; 32]) -> Result<Swap> {
    let rec = get_array::<RECORD_LEN>(h, &swap_key(id)?)?.ok_or(Error::NotFound)?;
    Swap::decode(&rec)
}

fn cat<const N: usize>(parts: &[&[u8]]) -> Result<([u8; N], usize)> {
    let mut buf = [0u8; N];
    let mut w = Writer::new(&mut buf);
    for p in parts {
        w.put(p)?;
    }
    let n = w.written().len();
    Ok((buf, n))
}

fn refuse_freezable(h: &mut impl Host, token: &[u8; 32]) -> Result<()> {
    h.native(native::TOKENS, TOK_INFO, token)?;
    let mut info = [0u8; 256];
    let n = h.return_data(&mut info)?;
    let flags = *info
        .get(..n)
        .and_then(|i| i.get(TOK_INFO_FLAGS_AT))
        .ok_or(Error::Decode)?;
    if flags & TOK_FLAG_FREEZABLE != 0 {
        return Err(Error::InvalidArgument);
    }
    Ok(())
}

/// Effects are done; move the escrow out (interactions last).
fn pay_out(h: &mut impl Host, s: &Swap, to: &Addr) -> Result<()> {
    if s.bbc_amount != 0 {
        h.transfer(to, s.bbc_amount)?;
    }
    if s.token_amount != 0 {
        let (a, n) = cat::<80>(&[&s.token, to, &s.token_amount.to_le_bytes()])?;
        h.native(
            native::TOKENS,
            TOK_TRANSFER,
            a.get(..n).ok_or(Error::Decode)?,
        )?;
    }
    Ok(())
}

/// `lock(...) -> id`.
pub fn lock(h: &mut impl Host) -> Result<()> {
    let (buf, n) = args::<LOCK_ARGS_LEN>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let sender = h.caller();
    let s = Swap::read(&mut r, sender)?;
    r.finish()?;
    let me = h.self_address();
    // Checks.
    if s.hashlock == [0; 32] {
        return Err(Error::InvalidArgument);
    }
    if s.hash_alg != ALG_SHA3_256 && s.hash_alg != ALG_KECCAK_256 {
        return Err(Error::InvalidArgument);
    }
    if s.recipient == [0; 32] || s.recipient == me || s.recipient == sender {
        return Err(Error::InvalidArgument);
    }
    let t = now(h, s.timeout_kind)?;
    let max = if s.timeout_kind == TIMEOUT_HEIGHT {
        MAX_LOCK_BLOCKS
    } else {
        MAX_LOCK_SECS
    };
    if s.timeout <= t || s.timeout.checked_sub(t).ok_or(Error::Overflow)? > max {
        return Err(Error::InvalidArgument);
    }
    if s.bbc_amount == 0 && s.token_amount == 0 {
        return Err(Error::InvalidArgument);
    }
    if (s.token == [0; 32]) != (s.token_amount == 0) {
        return Err(Error::InvalidArgument);
    }
    if h.value() != s.bbc_amount {
        return Err(Error::InvalidArgument);
    }
    if s.token_amount != 0 {
        refuse_freezable(h, &s.token)?;
    }
    // Effects.
    let nk = nonce_key(&sender)?;
    let nonce = get_u64(h, &nk)?;
    set_u64(h, &nk, nonce.checked_add(1).ok_or(Error::Overflow)?);
    let id = compute_id(h, &sender, nonce)?;
    let sk = swap_key(&id)?;
    if get_array::<RECORD_LEN>(h, &sk)?.is_some() {
        return Err(Error::AlreadyExists);
    }
    let rec = s.encode()?;
    h.storage_write(&sk, &rec);
    let (ev, en) = cat::<{ 32 + RECORD_LEN }>(&[&id, &rec])?;
    h.emit(&LOCKED, ev.get(..en).ok_or(Error::Decode)?);
    // Interaction: pull the token leg from the caller only (never a third-party owner).
    if s.token_amount != 0 {
        let (a, an) = cat::<112>(&[&s.token, &sender, &me, &s.token_amount.to_le_bytes()])?;
        h.native(
            native::TOKENS,
            TOK_TRANSFER_FROM,
            a.get(..an).ok_or(Error::Decode)?,
        )?;
    }
    h.set_return(&id);
    Ok(())
}

/// `claim(id, preimage)`: recipient only, before the timeout.
pub fn claim(h: &mut impl Host) -> Result<()> {
    let (buf, n) = args::<64>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let (id, preimage) = (r.addr()?, r.addr()?);
    r.finish()?;
    let s = load(h, &id)?;
    if h.caller() != s.recipient {
        return Err(Error::Unauthorized);
    }
    if now(h, s.timeout_kind)? >= s.timeout {
        return Err(Error::InvalidState);
    }
    if digest(s.hash_alg, &preimage)? != s.hashlock {
        return Err(Error::InvalidArgument);
    }
    h.storage_remove(&swap_key(&id)?);
    let (ev, en) = cat::<96>(&[&id, &s.recipient, &preimage])?;
    h.emit(&CLAIMED, ev.get(..en).ok_or(Error::Decode)?);
    pay_out(h, &s, &s.recipient)
}

/// `refund(id)`: sender only, from the timeout on.
pub fn refund(h: &mut impl Host) -> Result<()> {
    let (buf, n) = args::<32>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let id = r.addr()?;
    r.finish()?;
    let s = load(h, &id)?;
    if h.caller() != s.sender {
        return Err(Error::Unauthorized);
    }
    if now(h, s.timeout_kind)? < s.timeout {
        return Err(Error::InvalidState);
    }
    h.storage_remove(&swap_key(&id)?);
    let (ev, en) = cat::<64>(&[&id, &s.sender])?;
    h.emit(&REFUNDED, ev.get(..en).ok_or(Error::Decode)?);
    pay_out(h, &s, &s.sender)
}

/// `get(id) -> record` (active swaps only; `NotFound` once claimed or refunded).
pub fn get(h: &mut impl Host) -> Result<()> {
    let (buf, n) = args::<32>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let id = r.addr()?;
    r.finish()?;
    let rec = load(h, &id)?.encode()?;
    h.set_return(&rec);
    Ok(())
}

/// `next_nonce(sender) -> u64`: the nonce `sender`'s next lock will use.
pub fn next_nonce(h: &mut impl Host) -> Result<()> {
    let (buf, n) = args::<32>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let who = r.addr()?;
    r.finish()?;
    let v = get_u64(h, &nonce_key(&who)?)?;
    h.set_return(&v.to_le_bytes());
    Ok(())
}

/// `swap_id(sender, nonce) -> id`.
pub fn swap_id(h: &mut impl Host) -> Result<()> {
    let (buf, n) = args::<40>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let (who, nonce) = (r.addr()?, r.u64()?);
    r.finish()?;
    let id = compute_id(h, &who, nonce)?;
    h.set_return(&id);
    Ok(())
}

#[cfg(target_arch = "wasm32")]
bbc_contract_env::export!(lock, claim, refund, get, next_nonce, swap_id);

#[cfg(test)]
mod tests;
