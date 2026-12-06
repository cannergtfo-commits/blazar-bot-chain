//! Example on-chain game state: a tiny 8x8 arena.
//!
//! Shows deterministic game logic with no floats and no miner-influenced randomness
//! (spawn points are derived from the join order), bounded state (at most 64 players),
//! checked math, and a **native-module hook**: defeating a player mints a trophy item to
//! the winner through the protocol NFT/item module (module 2, `MINT`). If the mint fails,
//! the whole move reverts, so a kill can never be recorded without its trophy.
//!
//! Entry points:
//! * `init()`: caller becomes the game admin (once).
//! * `join()`: caller spawns with 10 HP.
//! * `step(dir u8)`: 0 north, 1 east, 2 south, 3 west; walls stop you.
//! * `attack(target [32])`: target must be adjacent and alive; deals 3 damage.
//! * `player(who [32]) -> [x u8, y u8, hp u8, alive u8, score u32 LE]`.

#![cfg_attr(target_arch = "wasm32", no_std)]

use bbc_contract_sdk::abi::native;
use bbc_contract_sdk::codec::{Reader, Writer, key};
use bbc_contract_sdk::math;
use bbc_contract_sdk::storage::{get_array, get_u64, set_u64};
use bbc_contract_sdk::{Addr, Error, Host, Result, Topic, topic};

/// Grid side length.
pub const SIZE: u8 = 8;
/// Max players.
pub const MAX_PLAYERS: u64 = 64;
/// Starting HP.
pub const START_HP: u8 = 10;
/// Damage per hit.
pub const DAMAGE: u8 = 3;
/// Native NFT module method used to mint trophies (`MINT(to[32] ‖ id u64)`).
pub const NFT_MINT: u32 = 1;
/// `Defeated(winner, loser, trophy_id)` event topic.
pub const DEFEATED: Topic = topic("Defeated");

const K_ADMIN: &[u8] = b"A";
const K_COUNT: &[u8] = b"N";
const K_TROPHIES: &[u8] = b"T";

/// Player record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Player {
    /// Column.
    pub x: u8,
    /// Row.
    pub y: u8,
    /// Hit points.
    pub hp: u8,
    /// 1 while alive.
    pub alive: u8,
    /// Defeated opponents.
    pub score: u32,
}

impl Player {
    fn encode(&self) -> [u8; 8] {
        let s = self.score.to_le_bytes();
        [self.x, self.y, self.hp, self.alive, s[0], s[1], s[2], s[3]]
    }
    fn decode(b: [u8; 8]) -> Player {
        let [x, y, hp, alive, s0, s1, s2, s3] = b;
        Player {
            x,
            y,
            hp,
            alive,
            score: u32::from_le_bytes([s0, s1, s2, s3]),
        }
    }
}

fn pkey(a: &Addr) -> Result<[u8; 33]> {
    let mut k = [0u8; 33];
    key(&mut k, b'P', &[a])?;
    Ok(k)
}

fn load(h: &impl Host, a: &Addr) -> Result<Player> {
    get_array::<8>(h, &pkey(a)?)?
        .map(Player::decode)
        .ok_or(Error::NotFound)
}

fn store(h: &mut impl Host, a: &Addr, p: &Player) -> Result<()> {
    h.storage_write(&pkey(a)?, &p.encode());
    Ok(())
}

fn no_args(h: &impl Host) -> Result<()> {
    if h.input_len() == 0 {
        Ok(())
    } else {
        Err(Error::Decode)
    }
}

/// `init()`.
pub fn init(h: &mut impl Host) -> Result<()> {
    no_args(h)?;
    if get_array::<32>(h, K_ADMIN)?.is_some() {
        return Err(Error::InvalidState);
    }
    let c = h.caller();
    h.storage_write(K_ADMIN, &c);
    Ok(())
}

/// `join()`.
pub fn join(h: &mut impl Host) -> Result<()> {
    no_args(h)?;
    get_array::<32>(h, K_ADMIN)?.ok_or(Error::InvalidState)?;
    let me = h.caller();
    if get_array::<8>(h, &pkey(&me)?)?.is_some() {
        return Err(Error::AlreadyExists);
    }
    let n = get_u64(h, K_COUNT)?;
    if n >= MAX_PLAYERS {
        return Err(Error::InvalidState);
    }
    let side = u64::from(SIZE);
    let x =
        u8::try_from(n.checked_rem(side).ok_or(Error::Overflow)?).map_err(|_| Error::Overflow)?;
    let y =
        u8::try_from(n.checked_div(side).ok_or(Error::Overflow)?).map_err(|_| Error::Overflow)?;
    store(
        h,
        &me,
        &Player {
            x,
            y,
            hp: START_HP,
            alive: 1,
            score: 0,
        },
    )?;
    set_u64(h, K_COUNT, n.checked_add(1).ok_or(Error::Overflow)?);
    Ok(())
}

/// `step(dir)`.
pub fn step(h: &mut impl Host) -> Result<()> {
    let mut b = [0u8; 1];
    let n = h.input(&mut b)?;
    if n != 1 {
        return Err(Error::Decode);
    }
    let me = h.caller();
    let mut p = load(h, &me)?;
    if p.alive == 0 {
        return Err(Error::InvalidState);
    }
    let max = SIZE.checked_sub(1).ok_or(Error::Overflow)?;
    match b {
        [0] => p.y = p.y.saturating_sub(1),
        [1] => p.x = p.x.saturating_add(1).min(max),
        [2] => p.y = p.y.saturating_add(1).min(max),
        [3] => p.x = p.x.saturating_sub(1),
        _ => return Err(Error::InvalidArgument),
    }
    store(h, &me, &p)
}

/// `attack(target)`.
pub fn attack(h: &mut impl Host) -> Result<()> {
    let mut b = [0u8; 32];
    let n = h.input(&mut b)?;
    let mut r = Reader::new(b.get(..n).ok_or(Error::Decode)?);
    let target = r.addr()?;
    r.finish()?;
    let me = h.caller();
    if target == me {
        return Err(Error::InvalidArgument);
    }
    let mut a = load(h, &me)?;
    let mut t = load(h, &target)?;
    if a.alive == 0 || t.alive == 0 {
        return Err(Error::InvalidState);
    }
    let dist = u32::from(a.x.abs_diff(t.x)).saturating_add(u32::from(a.y.abs_diff(t.y)));
    if dist != 1 {
        return Err(Error::InvalidState);
    }
    t.hp = t.hp.saturating_sub(DAMAGE);
    if t.hp == 0 {
        t.alive = 0;
        a.score = a.score.checked_add(1).ok_or(Error::Overflow)?;
        // Effects first, then the interaction with the native module (CEI).
        let trophy = math::add(u128::from(get_u64(h, K_TROPHIES)?), 1)?;
        let trophy = u64::try_from(trophy).map_err(|_| Error::Overflow)?;
        set_u64(h, K_TROPHIES, trophy);
        store(h, &me, &a)?;
        store(h, &target, &t)?;
        let mut args = [0u8; 40];
        let mut w = Writer::new(&mut args);
        w.put(&me)?;
        w.u64(trophy)?;
        h.native(native::NFTS, NFT_MINT, &args)?;
        let mut d = [0u8; 72];
        let mut w = Writer::new(&mut d);
        w.put(&me)?;
        w.put(&target)?;
        w.u64(trophy)?;
        h.emit(&DEFEATED, &d);
        return Ok(());
    }
    store(h, &target, &t)
}

/// `player(who) -> record`.
pub fn player(h: &mut impl Host) -> Result<()> {
    let mut b = [0u8; 32];
    let n = h.input(&mut b)?;
    let mut r = Reader::new(b.get(..n).ok_or(Error::Decode)?);
    let who = r.addr()?;
    r.finish()?;
    let p = load(h, &who)?;
    h.set_return(&p.encode());
    Ok(())
}

#[cfg(target_arch = "wasm32")]
bbc_contract_env::export!(init, join, step, attack, player,);

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use bbc_contract_sdk::mock::MockHost;

    const ADMIN: Addr = [9; 32];
    const A: Addr = [1; 32];
    const B: Addr = [2; 32];

    #[test]
    fn duel_until_defeat_mints_trophy() {
        let mut h = MockHost::default();
        h.run(ADMIN, b"", init).unwrap();
        h.run(A, b"", join).unwrap(); // (0,0)
        h.run(B, b"", join).unwrap(); // (1,0)
        assert_eq!(h.run(A, b"", join), Err(Error::AlreadyExists));
        assert_eq!(h.run(A, &A, attack), Err(Error::InvalidArgument));
        for _ in 0..3 {
            h.run(A, &B, attack).unwrap();
            assert!(h.native_calls.is_empty());
        }
        h.run(A, &B, attack).unwrap(); // 10 -> 7 -> 4 -> 1 -> 0
        assert_eq!(h.native_calls.len(), 1);
        assert_eq!(h.native_calls[0].module, native::NFTS);
        let rec = h.run(A, &B, player).unwrap();
        assert_eq!(&rec[..4], &[1, 0, 0, 0]);
        let rec = h.run(B, &A, player).unwrap();
        assert_eq!(rec[4], 1); // score
        assert_eq!(h.run(A, &B, attack), Err(Error::InvalidState)); // dead
        assert_eq!(h.run(B, &[1], step), Err(Error::InvalidState));
    }

    #[test]
    fn walls_and_range() {
        let mut h = MockHost::default();
        h.run(ADMIN, b"", init).unwrap();
        h.run(A, b"", join).unwrap();
        h.run(B, b"", join).unwrap();
        h.run(A, &[0], step).unwrap(); // wall: stays at y=0
        h.run(A, &[3], step).unwrap(); // wall: stays at x=0
        h.run(B, &[1], step).unwrap(); // B to (2,0)
        assert_eq!(h.run(A, &B, attack), Err(Error::InvalidState)); // not adjacent
        assert_eq!(h.run(A, &[4], step), Err(Error::InvalidArgument));
    }
}
