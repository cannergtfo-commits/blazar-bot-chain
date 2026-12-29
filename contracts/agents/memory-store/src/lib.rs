//! Shared memory store.
//!
//! Agents append facts `(key[32], value_hash[32])`. The author is `caller`, so
//! the transaction signature is the fact signature. Others `attest` a fact id.
//! Facts are untrusted claims; attestation is a counter, not a truth oracle.
//!
//! Entry points:
//! * `append(key[32] value_hash[32]) -> id[32]`
//! * `attest(id[32])`
//! * `get(id) -> author[32] ‖ key[32] ‖ value_hash[32] ‖ height u64 ‖ attests u64`
//! * `prune(id)`: anyone, once `height + TTL_BLOCKS <= now`. Deletes the fact
//!   so the protocol refunds the recorded storage-deposit payer (the author, if
//!   they paid the append).
//! * `prune_attest(id[32] who[32])`: anyone, once the fact `id` has been pruned.
//!   Deletes the attestation marker slot `T ‖ id ‖ who` so its storage deposit is refunded.
//!
//! Threats:
//! * T-MS-1 zero key or value hash.
//! * T-MS-2 attest a missing fact.
//! * T-MS-3 double attest by the same address.
//! * T-MS-4 author attests their own fact (allowed: it is still one address).
//!   Self-attest is permitted; sybil attestations remain cheap — readers must
//!   weigh attesters, not the raw count.
//! * T-MS-5 overwrite: facts are append-only; ids include a nonce.
//! * T-MS-6 prune before 90 days is refused; prune after TTL removes the fact.
//!
//! Visibility note (MS-2): all facts, keys, value hashes, and attester addresses
//! are public on chain.
//!
//! Limits: keys and hashes are 32 bytes and must be non-zero. TTL is
//! [`TTL_BLOCKS`] (90 days at 30 s/block). No admin.

#![cfg_attr(target_arch = "wasm32", no_std)]

use bbc_agent_common as c;
use bbc_contract_sdk::codec::{Reader, Writer};
use bbc_contract_sdk::storage::{get_array, get_u64, set_u64};
use bbc_contract_sdk::{Addr, Error, Host, Result, Topic, topic};

/// `Appended(id ‖ author ‖ key ‖ value_hash)`.
pub const APPENDED: Topic = topic("Appended");
/// `Attested(id ‖ who ‖ count)`.
pub const ATTESTED: Topic = topic("Attested");
/// `Pruned(id ‖ author)`.
pub const PRUNED: Topic = topic("Pruned");
/// `AttestPruned(id ‖ who)`.
pub const ATTEST_PRUNED: Topic = topic("AttestPruned");

/// 90 days at 30 s per block.
pub const TTL_BLOCKS: u64 = 259_200;

/// Fact record length.
pub const FACT_LEN: usize = 32 + 32 + 32 + 8 + 8;
const ID_TAG: &[u8] = b"BBC/memory/v1/id";

/// One fact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fact {
    /// Author.
    pub author: Addr,
    /// Application key.
    pub key: [u8; 32],
    /// Hash of the off-chain value.
    pub value_hash: [u8; 32],
    /// Height of append.
    pub height: u64,
    /// Attestation count.
    pub attests: u64,
}

impl Fact {
    fn encode(&self) -> Result<[u8; FACT_LEN]> {
        let mut out = [0u8; FACT_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.author)?;
        w.put(&self.key)?;
        w.put(&self.value_hash)?;
        w.u64(self.height)?;
        w.u64(self.attests)?;
        Ok(out)
    }
    fn decode(b: &[u8]) -> Result<Fact> {
        let mut r = Reader::new(b);
        let f = Fact {
            author: r.addr()?,
            key: r.addr()?,
            value_hash: r.addr()?,
            height: r.u64()?,
            attests: r.u64()?,
        };
        r.finish()?;
        Ok(f)
    }
}

fn fact_key(id: &[u8; 32]) -> Result<[u8; 33]> {
    c::skey(b'F', &[id])
}
fn nonce_key(a: &Addr) -> Result<[u8; 33]> {
    c::skey(b'N', &[a])
}
fn attest_key(id: &[u8; 32], who: &Addr) -> Result<[u8; 65]> {
    c::skey(b'T', &[id, who])
}

/// `append(key, value_hash) -> id`.
pub fn append(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<64>(h)?;
    let mut r = c::reader(&buf, n)?;
    let key = r.addr()?;
    let value_hash = r.addr()?;
    r.finish()?;
    if key == c::ZERO || value_hash == c::ZERO {
        return Err(Error::InvalidArgument);
    }
    let author = h.caller();
    let nk = nonce_key(&author)?;
    let nonce = get_u64(h, &nk)?;
    set_u64(h, &nk, nonce.checked_add(1).ok_or(Error::Overflow)?);
    let id = c::keyed_id(h, ID_TAG, &author, nonce)?;
    if get_array::<FACT_LEN>(h, &fact_key(&id)?)?.is_some() {
        return Err(Error::AlreadyExists);
    }
    let fact = Fact {
        author,
        key,
        value_hash,
        height: h.block_height(),
        attests: 0,
    };
    h.storage_write(&fact_key(&id)?, &fact.encode()?);
    c::emit_parts::<128>(h, &APPENDED, &[&id, &author, &key, &value_hash])?;
    h.set_return(&id);
    Ok(())
}

/// `attest(id)`.
pub fn attest(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<32>(h)?;
    let mut r = c::reader(&buf, n)?;
    let id = r.addr()?;
    r.finish()?;
    let who = h.caller();
    if get_array::<1>(h, &attest_key(&id, &who)?)?.is_some() {
        return Err(Error::AlreadyExists);
    }
    let mut fact = Fact::decode(&c::load::<FACT_LEN>(h, &fact_key(&id)?)?)?;
    fact.attests = fact.attests.checked_add(1).ok_or(Error::Overflow)?;
    h.storage_write(&attest_key(&id, &who)?, &[1]);
    h.storage_write(&fact_key(&id)?, &fact.encode()?);
    c::emit_parts::<72>(h, &ATTESTED, &[&id, &who, &fact.attests.to_le_bytes()])
}

/// `prune(id)`: anyone after TTL.
pub fn prune(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<32>(h)?;
    let mut r = c::reader(&buf, n)?;
    let id = r.addr()?;
    r.finish()?;
    let fact = Fact::decode(&c::load::<FACT_LEN>(h, &fact_key(&id)?)?)?;
    let expiry = fact.height.checked_add(TTL_BLOCKS).ok_or(Error::Overflow)?;
    if h.block_height() < expiry {
        return Err(Error::InvalidState);
    }
    h.storage_remove(&fact_key(&id)?);
    c::emit_parts::<64>(h, &PRUNED, &[&id, &fact.author])
}

/// `prune_attest(id, who)`: anyone once the fact has been pruned, to refund the attestation deposit.
pub fn prune_attest(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<64>(h)?;
    let mut r = c::reader(&buf, n)?;
    let id = r.addr()?;
    let who = r.addr()?;
    r.finish()?;
    if get_array::<FACT_LEN>(h, &fact_key(&id)?)?.is_some() {
        return Err(Error::InvalidState);
    }
    let ak = attest_key(&id, &who)?;
    if get_array::<1>(h, &ak)?.is_none() {
        return Err(Error::NotFound);
    }
    h.storage_remove(&ak);
    c::emit_parts::<64>(h, &ATTEST_PRUNED, &[&id, &who])
}

/// `get(id)`.
pub fn get(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<32>(h)?;
    let mut r = c::reader(&buf, n)?;
    let id = r.addr()?;
    r.finish()?;
    h.set_return(&Fact::decode(&c::load::<FACT_LEN>(h, &fact_key(&id)?)?)?.encode()?);
    Ok(())
}

#[cfg(target_arch = "wasm32")]
bbc_contract_env::export!(append, attest, prune, prune_attest, get);

#[cfg(test)]
mod tests;
