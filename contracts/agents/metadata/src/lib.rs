//! Metadata / verified-source registry.
//!
//! Maps `(code_hash, publisher)` (`code_hash = H("BBC/v1/contract-code", wasm)`)
//! to an ABI JSON hash, a source URL, and a build-recipe hash. Because records
//! are keyed per publisher (MD-1), any author can publish their own claim
//! without being squatted by an earlier caller, and clients query by
//! `(code_hash, trusted_publisher)`. This contract cannot read another account's
//! code hash (no host import), so clients must check
//! `bbc_getAccount(addr).code_hash` themselves. URLs and hashes are untrusted.
//!
//! Entry points:
//! * `publish(code_hash[32] abi_hash[32] recipe_hash[32] url_len u16 url)`
//! * `update(...)` same layout, publisher only.
//! * `remove(code_hash[32])` publisher only; deletes the record to reclaim storage deposit.
//! * `get(code_hash[32] publisher[32]) -> publisher[32] ‖ abi[32] ‖ recipe[32] ‖ url_len u16 ‖ url`.
//!
//! Threats:
//! * T-MD-1 overwrite of someone else's record: records are keyed by `(code_hash, caller)`.
//! * T-MD-2 empty / oversized / whitespace URL.
//! * T-MD-3 zero code hash.
//! * T-MD-4 duplicate publish of the same `(code_hash, publisher)` refused.
//! * T-MD-5 squatting by an earlier stranger cannot block the real author's publish.
//!
//! Limits: URL 1..=`MAX_URL` printable non-space ASCII (`0x21..0x7f`); hashes must
//! be non-zero. No admin. This is a claim, not a proof that the URL matches the hash.

#![cfg_attr(target_arch = "wasm32", no_std)]

use bbc_agent_common as c;
use bbc_contract_sdk::codec::{Reader, Writer};
use bbc_contract_sdk::{Addr, Error, Host, Result, Topic, topic};

/// `Published(code_hash ‖ publisher)`.
pub const PUBLISHED: Topic = topic("Published");
/// `Updated(code_hash ‖ publisher)`.
pub const UPDATED: Topic = topic("Updated");
/// `Removed(code_hash ‖ publisher)`.
pub const REMOVED: Topic = topic("Removed");

/// Max source URL bytes.
pub const MAX_URL: usize = 256;
const HEAD: usize = 32 + 32 + 32 + 2;

fn rec_key(code: &[u8; 32], publisher: &Addr) -> Result<[u8; 65]> {
    c::skey(b'M', &[code, publisher])
}

struct Body {
    code: [u8; 32],
    abi: [u8; 32],
    recipe: [u8; 32],
    url: [u8; MAX_URL],
    url_len: usize,
}

fn parse_body(h: &impl Host) -> Result<Body> {
    let mut buf = [0u8; 32 + 32 + 32 + 2 + MAX_URL];
    let n = h.input(&mut buf)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let code = r.addr()?;
    let abi = r.addr()?;
    let recipe = r.addr()?;
    let url_len = u16::from_le_bytes([r.u8()?, r.u8()?]);
    let url = r.take(usize::from(url_len))?;
    r.finish()?;
    if code == c::ZERO || abi == c::ZERO || recipe == c::ZERO {
        return Err(Error::InvalidArgument);
    }
    if url.is_empty() || url.len() > MAX_URL {
        return Err(Error::InvalidArgument);
    }
    // MD-2: disallow spaces (0x20); require printable non-whitespace ASCII URI bytes.
    if !url.iter().all(|b| (0x21..0x7f).contains(b)) {
        return Err(Error::InvalidArgument);
    }
    let mut u = [0u8; MAX_URL];
    u.get_mut(..url.len())
        .ok_or(Error::Decode)?
        .copy_from_slice(url);
    Ok(Body {
        code,
        abi,
        recipe,
        url: u,
        url_len: url.len(),
    })
}

fn encode(
    publisher: &Addr,
    abi: &[u8; 32],
    recipe: &[u8; 32],
    url: &[u8],
) -> Result<([u8; HEAD + MAX_URL], usize)> {
    let mut out = [0u8; HEAD + MAX_URL];
    let mut w = Writer::new(&mut out);
    w.put(publisher)?;
    w.put(abi)?;
    w.put(recipe)?;
    w.put(&(u16::try_from(url.len()).map_err(|_| Error::Overflow)?).to_le_bytes())?;
    w.put(url)?;
    let n = w.written().len();
    Ok((out, n))
}

fn write_rec(h: &mut impl Host, updating: bool) -> Result<()> {
    c::no_value(h)?;
    let body = parse_body(h)?;
    let code = body.code;
    let abi = body.abi;
    let recipe = body.recipe;
    let url = body.url.get(..body.url_len).ok_or(Error::Decode)?;
    let publisher = h.caller();
    let key = rec_key(&code, &publisher)?;
    let mut existing = [0u8; HEAD + MAX_URL];
    match h.storage_read(&key, &mut existing)? {
        Some(_) => {
            if !updating {
                return Err(Error::AlreadyExists);
            }
        }
        None => {
            if updating {
                return Err(Error::NotFound);
            }
        }
    }
    let (rec, n) = encode(&publisher, &abi, &recipe, url)?;
    h.storage_write(&key, rec.get(..n).ok_or(Error::Decode)?);
    let topic = if updating { &UPDATED } else { &PUBLISHED };
    c::emit_parts::<64>(h, topic, &[&code, &publisher])
}

/// `publish(...)`.
pub fn publish(h: &mut impl Host) -> Result<()> {
    write_rec(h, false)
}
/// `update(...)`.
pub fn update(h: &mut impl Host) -> Result<()> {
    write_rec(h, true)
}

/// `remove(code_hash)`: publisher deletes their own record to reclaim storage deposit.
pub fn remove(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<32>(h)?;
    let mut r = c::reader(&buf, n)?;
    let code = r.addr()?;
    r.finish()?;
    let publisher = h.caller();
    let key = rec_key(&code, &publisher)?;
    let mut probe = [0u8; HEAD + MAX_URL];
    if h.storage_read(&key, &mut probe)?.is_none() {
        return Err(Error::NotFound);
    }
    h.storage_remove(&key);
    c::emit_parts::<64>(h, &REMOVED, &[&code, &publisher])
}

/// `get(code_hash, publisher)`.
pub fn get(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<64>(h)?;
    let mut r = c::reader(&buf, n)?;
    let code = r.addr()?;
    let publisher = r.addr()?;
    r.finish()?;
    let mut out = [0u8; HEAD + MAX_URL];
    let n = h
        .storage_read(&rec_key(&code, &publisher)?, &mut out)?
        .ok_or(Error::NotFound)?;
    h.set_return(out.get(..n).ok_or(Error::Decode)?);
    Ok(())
}

#[cfg(target_arch = "wasm32")]
bbc_contract_env::export!(publish, update, remove, get);

#[cfg(test)]
mod tests;
