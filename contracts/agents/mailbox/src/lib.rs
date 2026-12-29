//! Encrypted agent mailbox.
//!
//! Anyone may post a ciphertext plus an ephemeral public key to a recipient,
//! attaching a BBC deposit (`value >= MIN_DEPOSIT`). The chain stores bytes
//! only; encryption is off-chain (hybrid X25519MLKEM768 or the recipient's
//! published key). The recipient `ack`s to delete the message and refund the
//! deposit to the sender. After `TTL` blocks anyone may `prune`, also refunding
//! the sender. Deposit + storage cost is the spam control.
//!
//! Entry points:
//! * `post(to[32] eph_len u16 eph[eph_len] ct_len u16 ct[ct_len]) -> id[32]` payable.
//! * `ack(id)` recipient only.
//! * `prune(id)` anyone after expiry.
//! * `get(id) -> record`.
//!
//! Threats:
//! * T-MB-1 spam without paying: `value < MIN_DEPOSIT` refused.
//! * T-MB-2 oversized ciphertext griefs storage: `MAX_CT` / `MAX_EPH`.
//! * T-MB-3 stranger acks and takes the deposit: ack is recipient-only; refund goes to sender.
//! * T-MB-4 double ack: record deleted first.
//! * T-MB-5 prune before expiry.
//! * T-MB-6 post to self / zero / this contract.
//!
//! Privacy note (MB-3): `from`, `to`, `deposit`, `expiry`, and ciphertext size
//! are public on chain and emitted in `Posted`.
//!
//! Limits: ephemeral key 1..=`MAX_EPH`; ciphertext 1..=`MAX_CT`; deposit
//! `>= MIN_DEPOSIT`; TTL `TTL_BLOCKS`. Ciphertext and keys are untrusted.
//! The contract never decrypts.

#![cfg_attr(target_arch = "wasm32", no_std)]

use bbc_agent_common as c;
use bbc_contract_sdk::codec::{Reader, Writer};
use bbc_contract_sdk::storage::{get_u64, set_u64};
use bbc_contract_sdk::{Addr, Error, Host, Result, Topic, topic};

/// `Posted(id ‖ from ‖ to ‖ deposit)`.
pub const POSTED: Topic = topic("Posted");
/// `Acked(id)`.
pub const ACKED: Topic = topic("Acked");
/// `Pruned(id)`.
pub const PRUNED: Topic = topic("Pruned");

/// Minimum deposit (0.001 BBC in base units).
pub const MIN_DEPOSIT: u128 = 1_000_000_000_000_000;
/// Max ephemeral key bytes (fits 1,120-byte hybrid X25519MLKEM768 encapsulation).
pub const MAX_EPH: usize = 1152;
/// Max ciphertext bytes.
pub const MAX_CT: usize = 2048;
/// Blocks until prune is allowed.
pub const TTL_BLOCKS: u64 = 20_160;

const ID_TAG: &[u8] = b"BBC/mailbox/v1/id";
const HEAD: usize = 32 + 32 + 16 + 8 + 2 + 2;

fn msg_key(id: &[u8; 32]) -> Result<[u8; 33]> {
    c::skey(b'M', &[id])
}
fn nonce_key(a: &Addr) -> Result<[u8; 33]> {
    c::skey(b'N', &[a])
}

/// `post(...) -> id`.
pub fn post(h: &mut impl Host) -> Result<()> {
    let deposit = h.value();
    if deposit < MIN_DEPOSIT {
        return Err(Error::InvalidArgument);
    }
    let mut buf = [0u8; 32 + 2 + MAX_EPH + 2 + MAX_CT];
    let n = h.input(&mut buf)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let to = r.addr()?;
    let eph_len = u16::from_le_bytes([r.u8()?, r.u8()?]);
    let eph = r.take(usize::from(eph_len))?;
    let ct_len = u16::from_le_bytes([r.u8()?, r.u8()?]);
    let ct = r.take(usize::from(ct_len))?;
    r.finish()?;
    c::check_party(h, &to)?;
    let from = h.caller();
    if to == from {
        return Err(Error::InvalidArgument);
    }
    if eph.is_empty() || eph.len() > MAX_EPH || ct.is_empty() || ct.len() > MAX_CT {
        return Err(Error::InvalidArgument);
    }
    let nk = nonce_key(&from)?;
    let nonce = get_u64(h, &nk)?;
    set_u64(h, &nk, nonce.checked_add(1).ok_or(Error::Overflow)?);
    let id = c::keyed_id(h, ID_TAG, &from, nonce)?;
    let expiry = h
        .block_height()
        .checked_add(TTL_BLOCKS)
        .ok_or(Error::Overflow)?;
    let mut rec = [0u8; HEAD + MAX_EPH + MAX_CT];
    let mut w = Writer::new(&mut rec);
    w.put(&from)?;
    w.put(&to)?;
    w.u128(deposit)?;
    w.u64(expiry)?;
    w.put(&eph_len.to_le_bytes())?;
    w.put(eph)?;
    w.put(
        &u16::try_from(ct.len())
            .map_err(|_| Error::Overflow)?
            .to_le_bytes(),
    )?;
    w.put(ct)?;
    h.storage_write(&msg_key(&id)?, w.written());
    c::emit_parts::<112>(h, &POSTED, &[&id, &from, &to, &deposit.to_le_bytes()])?;
    h.set_return(&id);
    Ok(())
}

fn load(h: &impl Host, id: &[u8; 32]) -> Result<([u8; HEAD + MAX_EPH + MAX_CT], usize)> {
    let mut buf = [0u8; HEAD + MAX_EPH + MAX_CT];
    let n = h
        .storage_read(&msg_key(id)?, &mut buf)?
        .ok_or(Error::NotFound)?;
    Ok((buf, n))
}

fn parse_head(raw: &[u8]) -> Result<(Addr, Addr, u128, u64)> {
    let mut r = Reader::new(raw);
    Ok((r.addr()?, r.addr()?, r.u128()?, r.u64()?))
}

fn read_id(h: &impl Host) -> Result<[u8; 32]> {
    let (buf, n) = c::args::<32>(h)?;
    let mut r = c::reader(&buf, n)?;
    let id = r.addr()?;
    r.finish()?;
    Ok(id)
}

fn close(h: &mut impl Host, id: &[u8; 32], topic: &Topic) -> Result<()> {
    let (raw, n) = load(h, id)?;
    let (from, _to, deposit, _) = parse_head(raw.get(..n).ok_or(Error::Decode)?)?;
    h.storage_remove(&msg_key(id)?);
    c::emit_parts::<32>(h, topic, &[id])?;
    h.transfer(&from, deposit)
}

/// `ack(id)`.
pub fn ack(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let id = read_id(h)?;
    let (raw, n) = load(h, &id)?;
    let (_from, to, _, _) = parse_head(raw.get(..n).ok_or(Error::Decode)?)?;
    if h.caller() != to {
        return Err(Error::Unauthorized);
    }
    close(h, &id, &ACKED)
}

/// `prune(id)`.
pub fn prune(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let id = read_id(h)?;
    let (raw, n) = load(h, &id)?;
    let (_, _, _, expiry) = parse_head(raw.get(..n).ok_or(Error::Decode)?)?;
    if h.block_height() < expiry {
        return Err(Error::InvalidState);
    }
    close(h, &id, &PRUNED)
}

/// `get(id)`.
pub fn get(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let id = read_id(h)?;
    let (raw, n) = load(h, &id)?;
    h.set_return(raw.get(..n).ok_or(Error::Decode)?);
    Ok(())
}

#[cfg(target_arch = "wasm32")]
bbc_contract_env::export!(post, ack, prune, get);

#[cfg(test)]
mod tests;
