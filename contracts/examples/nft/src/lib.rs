//! Example NFT / game-item contract.
//!
//! Most games should use the protocol-native NFT module (module 2); this shows the same
//! rules as a contract: only the minter mints, only the owner transfers or burns, and an
//! item **locked** by the game operator (for example while equipped in a match) cannot be
//! transferred or burned.
//!
//! Entry points:
//! * `init()`: caller becomes the minter (once).
//! * `mint(to [32], id u64, meta_hash [32])`: minter only; ids are unique.
//! * `transfer(to [32], id u64)`: owner only, not locked.
//! * `burn(id u64)`: owner only, not locked.
//! * `set_lock(id u64, locked u8)`: minter only.
//! * `owner_of(id u64) -> [32]`, `meta_of(id u64) -> [32]`, `is_locked(id u64) -> u8`.

#![cfg_attr(target_arch = "wasm32", no_std)]

use bbc_contract_sdk::codec::{Reader, key};
use bbc_contract_sdk::storage::get_array;
use bbc_contract_sdk::{Addr, Error, Host, Result, Topic, topic};

/// `Transfer(from, to, id)` (mint: from = 0; burn: to = 0).
pub const TRANSFER: Topic = topic("NftTransfer");
/// `Lock(id, locked)`.
pub const LOCK: Topic = topic("NftLock");

const K_MINTER: &[u8] = b"M";

fn input<const N: usize>(h: &impl Host) -> Result<([u8; N], usize)> {
    let mut b = [0u8; N];
    let n = h.input(&mut b)?;
    Ok((b, n))
}

fn k(prefix: u8, id: u64) -> Result<[u8; 9]> {
    let mut out = [0u8; 9];
    key(&mut out, prefix, &[&id.to_le_bytes()])?;
    Ok(out)
}

fn owner(h: &impl Host, id: u64) -> Result<Addr> {
    get_array::<32>(h, &k(b'O', id)?)?.ok_or(Error::NotFound)
}

fn locked(h: &impl Host, id: u64) -> Result<bool> {
    Ok(get_array::<1>(h, &k(b'L', id)?)?.is_some())
}

fn minter_only(h: &impl Host) -> Result<()> {
    let m = get_array::<32>(h, K_MINTER)?.ok_or(Error::InvalidState)?;
    if h.caller() == m {
        Ok(())
    } else {
        Err(Error::Unauthorized)
    }
}

fn emit_transfer(h: &mut impl Host, from: &Addr, to: &Addr, id: u64) {
    let mut d = [0u8; 72];
    let (a, rest) = d.split_at_mut(32);
    let (b, c) = rest.split_at_mut(32);
    a.copy_from_slice(from);
    b.copy_from_slice(to);
    c.copy_from_slice(&id.to_le_bytes());
    h.emit(&TRANSFER, &d);
}

/// `init()`.
pub fn init(h: &mut impl Host) -> Result<()> {
    if h.input_len() != 0 {
        return Err(Error::Decode);
    }
    if get_array::<32>(h, K_MINTER)?.is_some() {
        return Err(Error::InvalidState);
    }
    let c = h.caller();
    h.storage_write(K_MINTER, &c);
    Ok(())
}

/// `mint(to, id, meta_hash)`.
pub fn mint(h: &mut impl Host) -> Result<()> {
    let (b, n) = input::<72>(h)?;
    let mut r = Reader::new(b.get(..n).ok_or(Error::Decode)?);
    let (to, id, meta) = (r.addr()?, r.u64()?, r.addr()?);
    r.finish()?;
    minter_only(h)?;
    if to == [0; 32] {
        return Err(Error::InvalidArgument);
    }
    let ko = k(b'O', id)?;
    if get_array::<32>(h, &ko)?.is_some() {
        return Err(Error::AlreadyExists);
    }
    h.storage_write(&ko, &to);
    h.storage_write(&k(b'H', id)?, &meta);
    emit_transfer(h, &[0; 32], &to, id);
    Ok(())
}

/// `transfer(to, id)`.
pub fn transfer(h: &mut impl Host) -> Result<()> {
    let (b, n) = input::<40>(h)?;
    let mut r = Reader::new(b.get(..n).ok_or(Error::Decode)?);
    let (to, id) = (r.addr()?, r.u64()?);
    r.finish()?;
    let from = owner(h, id)?;
    if h.caller() != from {
        return Err(Error::Unauthorized);
    }
    if locked(h, id)? {
        return Err(Error::InvalidState);
    }
    if to == [0; 32] {
        return Err(Error::InvalidArgument);
    }
    h.storage_write(&k(b'O', id)?, &to);
    emit_transfer(h, &from, &to, id);
    Ok(())
}

/// `burn(id)`.
pub fn burn(h: &mut impl Host) -> Result<()> {
    let (b, n) = input::<8>(h)?;
    let mut r = Reader::new(b.get(..n).ok_or(Error::Decode)?);
    let id = r.u64()?;
    r.finish()?;
    let from = owner(h, id)?;
    if h.caller() != from {
        return Err(Error::Unauthorized);
    }
    if locked(h, id)? {
        return Err(Error::InvalidState);
    }
    h.storage_remove(&k(b'O', id)?);
    h.storage_remove(&k(b'H', id)?);
    emit_transfer(h, &from, &[0; 32], id);
    Ok(())
}

/// `set_lock(id, locked)`.
pub fn set_lock(h: &mut impl Host) -> Result<()> {
    let (b, n) = input::<9>(h)?;
    let mut r = Reader::new(b.get(..n).ok_or(Error::Decode)?);
    let (id, flag) = (r.u64()?, r.u8()?);
    r.finish()?;
    minter_only(h)?;
    owner(h, id)?;
    let kl = k(b'L', id)?;
    match flag {
        0 => h.storage_remove(&kl),
        1 => h.storage_write(&kl, &[1]),
        _ => return Err(Error::InvalidArgument),
    }
    let mut d = [0u8; 9];
    d.get_mut(..8)
        .ok_or(Error::Decode)?
        .copy_from_slice(&id.to_le_bytes());
    *d.get_mut(8).ok_or(Error::Decode)? = flag;
    h.emit(&LOCK, &d);
    Ok(())
}

fn read_id(h: &impl Host) -> Result<u64> {
    let (b, n) = input::<8>(h)?;
    let mut r = Reader::new(b.get(..n).ok_or(Error::Decode)?);
    let id = r.u64()?;
    r.finish()?;
    Ok(id)
}

/// `owner_of(id) -> [32]`.
pub fn owner_of(h: &mut impl Host) -> Result<()> {
    let o = owner(h, read_id(h)?)?;
    h.set_return(&o);
    Ok(())
}

/// `meta_of(id) -> [32]`.
pub fn meta_of(h: &mut impl Host) -> Result<()> {
    let id = read_id(h)?;
    let m = get_array::<32>(h, &k(b'H', id)?)?.ok_or(Error::NotFound)?;
    h.set_return(&m);
    Ok(())
}

/// `is_locked(id) -> u8`.
pub fn is_locked(h: &mut impl Host) -> Result<()> {
    let id = read_id(h)?;
    let l = locked(h, id)?;
    h.set_return(&[u8::from(l)]);
    Ok(())
}

#[cfg(target_arch = "wasm32")]
bbc_contract_env::export!(
    init, mint, transfer, burn, set_lock, owner_of, meta_of, is_locked,
);

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use bbc_contract_sdk::mock::MockHost;

    const M: Addr = [9; 32];
    const A: Addr = [1; 32];
    const B: Addr = [2; 32];

    fn args(parts: &[&[u8]]) -> ([u8; 128], usize) {
        let mut b = [0u8; 128];
        let mut n = 0;
        for p in parts {
            b[n..n + p.len()].copy_from_slice(p);
            n += p.len();
        }
        (b, n)
    }

    fn call(
        h: &mut MockHost,
        who: Addr,
        parts: &[&[u8]],
        f: fn(&mut MockHost) -> Result<()>,
    ) -> Result<()> {
        let (b, n) = args(parts);
        h.run(who, &b[..n], f).map(|_| ())
    }

    #[test]
    fn mint_transfer_lock_burn() {
        let mut h = MockHost::default();
        call(&mut h, M, &[], init).unwrap();
        assert_eq!(
            call(&mut h, A, &[&A, &1u64.to_le_bytes(), &[7; 32]], mint),
            Err(Error::Unauthorized)
        );
        call(&mut h, M, &[&A, &1u64.to_le_bytes(), &[7; 32]], mint).unwrap();
        assert_eq!(
            call(&mut h, M, &[&B, &1u64.to_le_bytes(), &[7; 32]], mint),
            Err(Error::AlreadyExists)
        );
        assert_eq!(
            call(&mut h, B, &[&B, &1u64.to_le_bytes()], transfer),
            Err(Error::Unauthorized)
        );
        call(&mut h, M, &[&1u64.to_le_bytes(), &[1]], set_lock).unwrap();
        assert_eq!(
            call(&mut h, A, &[&B, &1u64.to_le_bytes()], transfer),
            Err(Error::InvalidState)
        );
        assert_eq!(
            call(&mut h, A, &[&1u64.to_le_bytes()], burn),
            Err(Error::InvalidState)
        );
        call(&mut h, M, &[&1u64.to_le_bytes(), &[0]], set_lock).unwrap();
        call(&mut h, A, &[&B, &1u64.to_le_bytes()], transfer).unwrap();
        let out = h.run(A, &1u64.to_le_bytes(), owner_of).unwrap();
        assert_eq!(out, B.to_vec());
        call(&mut h, B, &[&1u64.to_le_bytes()], burn).unwrap();
        assert_eq!(
            h.run(A, &1u64.to_le_bytes(), owner_of),
            Err(Error::NotFound)
        );
    }
}
