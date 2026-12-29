//! Metadata / verified-source registry.
//!
//! Maps a contract `code_hash` (`H("BBC/v1/contract-code", wasm)`) to an ABI JSON
//! hash, a source URL, and a build-recipe hash. The publisher is the caller; this
//! contract cannot read another account's code hash (no host import), so clients
//! must check `bbc_getAccount(addr).code_hash` themselves. First publisher owns
//! the record; only they may update it. URLs and hashes are untrusted input.
//!
//! Entry points:
//! * `publish(code_hash[32] abi_hash[32] recipe_hash[32] url_len u16 url)`
//! * `update(...)` same layout, publisher only.
//! * `get(code_hash) -> publisher[32] ‖ abi[32] ‖ recipe[32] ‖ url_len u16 ‖ url`.
//!
//! Threats:
//! * T-MD-1 overwrite of someone else's record: publisher check.
//! * T-MD-2 empty / oversized URL.
//! * T-MD-3 zero code hash.
//! * T-MD-4 publish of an existing hash by a stranger.
//!
//! Limits: URL 1..=`MAX_URL` printable bytes; hashes must be non-zero. No admin.
//! This is a claim, not a proof that the URL matches the hash.

#![cfg_attr(target_arch = "wasm32", no_std)]

use bbc_agent_common as c;
use bbc_contract_sdk::codec::{Reader, Writer};
use bbc_contract_sdk::{Addr, Error, Host, Result, Topic, topic};

/// `Published(code_hash ‖ publisher)`.
pub const PUBLISHED: Topic = topic("Published");
/// `Updated(code_hash ‖ publisher)`.
pub const UPDATED: Topic = topic("Updated");

/// Max source URL bytes.
pub const MAX_URL: usize = 256;
const HEAD: usize = 32 + 32 + 32 + 2;

fn rec_key(code: &[u8; 32]) -> Result<[u8; 33]> {
    c::skey(b'M', &[code])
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
    if !url.iter().all(|b| (0x20..0x7f).contains(b)) {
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
    let key = rec_key(&code)?;
    let mut existing = [0u8; HEAD + MAX_URL];
    let publisher = h.caller();
    match h.storage_read(&key, &mut existing)? {
        Some(n) => {
            if !updating {
                return Err(Error::AlreadyExists);
            }
            let prev: Addr = existing
                .get(..32)
                .ok_or(Error::Decode)?
                .try_into()
                .map_err(|_| Error::Decode)?;
            if prev != publisher {
                return Err(Error::Unauthorized);
            }
            let _ = n;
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

/// `get(code_hash)`.
pub fn get(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<32>(h)?;
    let mut r = c::reader(&buf, n)?;
    let code = r.addr()?;
    r.finish()?;
    let mut out = [0u8; HEAD + MAX_URL];
    let n = h
        .storage_read(&rec_key(&code)?, &mut out)?
        .ok_or(Error::NotFound)?;
    h.set_return(out.get(..n).ok_or(Error::Decode)?);
    Ok(())
}

#[cfg(target_arch = "wasm32")]
bbc_contract_env::export!(publish, update, get);

#[cfg(test)]
mod tests;
