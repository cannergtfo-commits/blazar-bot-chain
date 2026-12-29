//! Shared helpers for the agent-contract suite.
//!
//! Every helper is `no_std`, panic-free, and uses checked math. Native-module
//! argument layouts match `docs/NATIVE-MODULES.md`.

#![no_std]

use bbc_contract_sdk::abi::native;
use bbc_contract_sdk::codec::{Reader, Writer, key};
use bbc_contract_sdk::storage::get_array;
use bbc_contract_sdk::{Addr, Error, Host, Result, Topic};

/// Native token method ids (consensus-fixed).
pub const TOK_TRANSFER: u32 = 4;
/// `TRANSFER_FROM`.
pub const TOK_TRANSFER_FROM: u32 = 6;
/// `INFO`.
pub const TOK_INFO: u32 = 9;
/// `TokenInfo` flags byte offset.
pub const TOK_INFO_FLAGS_AT: usize = 65;
/// Issuer can freeze balances.
pub const TOK_FLAG_FREEZABLE: u8 = 2;

/// Agents registry `GET`.
pub const AGENT_GET: u32 = 3;

/// Zero address.
pub const ZERO: Addr = [0u8; 32];

/// Read call arguments into a stack buffer of size `N`. Extra bytes are `BufferTooSmall`.
pub fn args<const N: usize>(h: &impl Host) -> Result<([u8; N], usize)> {
    let mut buf = [0u8; N];
    let n = h.input(&mut buf)?;
    Ok((buf, n))
}

/// Reader over the first `n` bytes of `buf`.
pub fn reader<'a>(buf: &'a [u8], n: usize) -> Result<Reader<'a>> {
    Ok(Reader::new(buf.get(..n).ok_or(Error::Decode)?))
}

/// Concatenate `parts` into a stack buffer.
pub fn cat<const N: usize>(parts: &[&[u8]]) -> Result<([u8; N], usize)> {
    let mut buf = [0u8; N];
    let mut w = Writer::new(&mut buf);
    for p in parts {
        w.put(p)?;
    }
    let n = w.written().len();
    Ok((buf, n))
}

/// Build a storage key.
pub fn skey<const N: usize>(prefix: u8, parts: &[&[u8]]) -> Result<[u8; N]> {
    let mut k = [0u8; N];
    key(&mut k, prefix, parts)?;
    Ok(k)
}

/// Refuse a non-zero call value.
pub fn no_value(h: &impl Host) -> Result<()> {
    if h.value() != 0 {
        return Err(Error::InvalidArgument);
    }
    Ok(())
}

/// Require `h.value() == expected`.
pub fn exact_value(h: &impl Host, expected: u128) -> Result<()> {
    if h.value() != expected {
        return Err(Error::InvalidArgument);
    }
    Ok(())
}

/// Refuse the zero address and this contract as a party.
pub fn check_party(h: &impl Host, a: &Addr) -> Result<()> {
    if *a == ZERO || *a == h.self_address() {
        return Err(Error::InvalidArgument);
    }
    Ok(())
}

/// Emit `topic` with concatenated `parts`.
pub fn emit_parts<const N: usize>(h: &mut impl Host, topic: &Topic, parts: &[&[u8]]) -> Result<()> {
    let (buf, n) = cat::<N>(parts)?;
    h.emit(topic, buf.get(..n).ok_or(Error::Decode)?);
    Ok(())
}

/// Pull `amount` of native token `token` from `owner` (must have approved this contract).
pub fn pull_token(h: &mut impl Host, token: &[u8; 32], owner: &Addr, amount: u128) -> Result<()> {
    if amount == 0 {
        return Ok(());
    }
    refuse_freezable(h, token)?;
    let me = h.self_address();
    let (a, n) = cat::<112>(&[token, owner, &me, &amount.to_le_bytes()])?;
    h.native(
        native::TOKENS,
        TOK_TRANSFER_FROM,
        a.get(..n).ok_or(Error::Decode)?,
    )
}

/// Send `amount` of native token `token` from this contract to `to`.
pub fn push_token(h: &mut impl Host, token: &[u8; 32], to: &Addr, amount: u128) -> Result<()> {
    if amount == 0 {
        return Ok(());
    }
    let (a, n) = cat::<80>(&[token, to, &amount.to_le_bytes()])?;
    h.native(
        native::TOKENS,
        TOK_TRANSFER,
        a.get(..n).ok_or(Error::Decode)?,
    )
}

/// Refuse freezable tokens: the issuer could freeze escrow.
pub fn refuse_freezable(h: &mut impl Host, token: &[u8; 32]) -> Result<()> {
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

/// Pay BBC then tokens (interactions last). Zero amounts are skipped.
pub fn pay_out(
    h: &mut impl Host,
    to: &Addr,
    bbc: u128,
    token: &[u8; 32],
    token_amount: u128,
) -> Result<()> {
    if bbc != 0 {
        h.transfer(to, bbc)?;
    }
    if token_amount != 0 {
        push_token(h, token, to, token_amount)?;
    }
    Ok(())
}

/// `true` if `owner` has a live (not revoked) module-4 profile.
pub fn agent_registered(h: &mut impl Host, owner: &Addr) -> Result<bool> {
    match h.native(native::AGENTS, AGENT_GET, owner) {
        Ok(()) => {
            let mut buf = [0u8; 512];
            let n = h.return_data(&mut buf)?;
            // Layout: name(u8 len) ‖ manifest[32] ‖ endpoint(u16 len) ‖ revoked u8 ‖ updated_at u64
            let name_len = usize::from(*buf.first().ok_or(Error::Decode)?);
            let revoked_at = 1usize
                .checked_add(name_len)
                .and_then(|x| x.checked_add(32))
                .ok_or(Error::Overflow)?;
            let endpoint_len_at = revoked_at;
            let lo = *buf.get(endpoint_len_at).ok_or(Error::Decode)?;
            let hi = *buf
                .get(endpoint_len_at.checked_add(1).ok_or(Error::Overflow)?)
                .ok_or(Error::Decode)?;
            let endpoint_len = usize::from(u16::from_le_bytes([lo, hi]));
            let flag_at = endpoint_len_at
                .checked_add(2)
                .and_then(|x| x.checked_add(endpoint_len))
                .ok_or(Error::Overflow)?;
            if n <= flag_at {
                return Err(Error::Decode);
            }
            let revoked = *buf.get(flag_at).ok_or(Error::Decode)?;
            Ok(revoked == 0)
        }
        Err(_) => Ok(false),
    }
}

/// Read a stored `[u8; N]` or `NotFound`.
pub fn load<const N: usize>(h: &impl Host, key: &[u8]) -> Result<[u8; N]> {
    get_array::<N>(h, key)?.ok_or(Error::NotFound)
}

/// Domain-separated id: `H(tag ‖ contract ‖ sender ‖ nonce)`.
pub fn keyed_id(h: &impl Host, tag: &[u8], sender: &Addr, nonce: u64) -> Result<[u8; 32]> {
    let mut buf = [0u8; 96];
    let mut w = Writer::new(&mut buf);
    w.put(tag)?;
    w.put(&h.self_address())?;
    w.put(sender)?;
    w.u64(nonce)?;
    Ok(h.hash(w.written()))
}
