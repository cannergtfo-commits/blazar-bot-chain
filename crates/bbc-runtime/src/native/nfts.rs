//! Native NFTs, multi-tokens and game items (module 2, SPEC §5.2, §7.3, §7.4).
//!
//! * **Collections** (`CREATE_COLLECTION`, id `H("BBC/v1/collection-id", creator ‖
//!   salt)`): the creator is the only minter. Flags fixed at creation: semi-fungible
//!   (stackable, any supply per item id) or unique (supply ≤ 1 per id, `OWNER_OF`), and
//!   **soulbound** (never transferable; still burnable by the holder). A royalty in basis
//!   points is a **signalled** field only; the protocol never enforces it.
//! * **Default collection** (`MINT`, method 1, the game example's `MINT(to ‖ id)`): the
//!   caller's collection with salt `0^32`, auto-created on first use as unique,
//!   transferable, royalty 0 (DECISIONS W3-6).
//! * **Metadata**: a 32-byte hash per item, changeable by the creator until frozen;
//!   freezing is one-way.
//! * **Lock / equip**: the holder can lock a holding to a `locker` (e.g. a match contract)
//!   until a height. While locked it cannot be transferred, burned or swapped. The locker
//!   can unlock at any time; the holder only after `until`.
//! * **Atomic swaps** (`OFFER` / `ACCEPT_OFFER`): no escrow. An offer names what the maker
//!   gives and wants (a native token, an item, or BBC) and optionally one taker; accepting
//!   moves both legs in one step or nothing, re-checking balances, locks and soulbound
//!   at that moment.
//! * Records: `C‖coll` collection, `I‖coll‖id BE` item, `O‖owner‖coll‖id BE` holding
//!   (owner first), `W‖coll‖id BE` owner of a unique item, `S‖offer` swap offer.
//! * Invariants: per item, `Σ holdings == supply`; unique ⇒ `supply ≤ 1` and the `W`
//!   index names the only holder.

use super::{
    Ctx, NFTS, NativeError, addr, b32, done, flag, gas, key, nonzero, party, text, tokens, u8_,
    u64_, u128_,
};
use crate::codec::{Rd, put_short, put_u64, put_u128};
use bbc_crypto::hash::{tagged_hash, tags};
use bbc_state::{StateView, StateWrite};
use bbc_types::Address;

/// Method ids (consensus-critical).
pub mod methods {
    /// `to[32] ‖ id u64 LE`: mint unique item `id` of the caller's default collection.
    pub const MINT: u32 = 1;
    /// `collection[32] ‖ id u64` → `owner[32]` (unique collections).
    pub const OWNER_OF: u32 = 2;
    /// `salt[32] ‖ flags u8 ‖ royalty_bps u16 ‖ metadata[32] ‖ name(u8 len)` → `coll[32]`.
    pub const CREATE_COLLECTION: u32 = 3;
    /// `coll ‖ to ‖ id u64 ‖ amount u128 ‖ metadata[32]` (creator).
    pub const MINT_TO: u32 = 4;
    /// `coll ‖ id u64 ‖ to ‖ amount u128`.
    pub const TRANSFER: u32 = 5;
    /// `coll ‖ id u64 ‖ amount u128`, from the caller.
    pub const BURN: u32 = 6;
    /// `coll ‖ id u64 ‖ metadata[32] ‖ freeze u8` (creator; until frozen).
    pub const SET_METADATA: u32 = 7;
    /// `coll ‖ id u64 ‖ locker[32] ‖ until u64` (holder).
    pub const LOCK: u32 = 8;
    /// `owner ‖ coll ‖ id u64` (locker any time; holder after `until`).
    pub const UNLOCK: u32 = 9;
    /// `salt[32] ‖ give asset ‖ want asset ‖ taker[32] (0 = anyone) ‖ expires_at u64`
    /// → `offer[32]`.
    pub const OFFER: u32 = 10;
    /// `offer[32]` (maker).
    pub const CANCEL_OFFER: u32 = 11;
    /// `offer[32]` (taker).
    pub const ACCEPT_OFFER: u32 = 12;
    /// `owner ‖ coll ‖ id u64` → `u128`.
    pub const BALANCE_OF: u32 = 13;
    /// `coll ‖ id u64` → item record.
    pub const ITEM: u32 = 14;
    /// `coll` → collection record.
    pub const COLLECTION: u32 = 15;
}

/// Stackable items (any supply per id).
pub const FLAG_SEMI_FUNGIBLE: u8 = 1;
/// Non-transferable items.
pub const FLAG_SOULBOUND: u8 = 2;
/// Max collection name bytes.
pub const MAX_NAME: usize = 32;
/// Max royalty (100%).
pub const MAX_ROYALTY_BPS: u16 = 10_000;

/// One side of a swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asset {
    /// `1 ‖ token[32] ‖ amount u128`.
    Token {
        /// Token id.
        id: [u8; 32],
        /// Amount.
        amount: u128,
    },
    /// `2 ‖ coll[32] ‖ id u64 ‖ amount u128`.
    Item {
        /// Collection.
        coll: [u8; 32],
        /// Item id.
        id: u64,
        /// Amount.
        amount: u128,
    },
    /// `3 ‖ amount u128` native BBC.
    Bbc {
        /// Base units.
        amount: u128,
    },
}

impl Asset {
    fn parse(r: &mut Rd<'_>) -> Result<Asset, NativeError> {
        Ok(match u8_(r)? {
            1 => Asset::Token {
                id: b32(r)?,
                amount: nonzero(u128_(r)?)?,
            },
            2 => Asset::Item {
                coll: b32(r)?,
                id: u64_(r)?,
                amount: nonzero(u128_(r)?)?,
            },
            3 => Asset::Bbc {
                amount: nonzero(u128_(r)?)?,
            },
            _ => return Err(NativeError::BadArgs),
        })
    }
    fn encode(&self, v: &mut Vec<u8>) {
        match self {
            Asset::Token { id, amount } => {
                v.push(1);
                v.extend_from_slice(id);
                put_u128(v, *amount);
            }
            Asset::Item { coll, id, amount } => {
                v.push(2);
                v.extend_from_slice(coll);
                put_u64(v, *id);
                put_u128(v, *amount);
            }
            Asset::Bbc { amount } => {
                v.push(3);
                put_u128(v, *amount);
            }
        }
    }
    fn send<S: StateWrite>(
        &self,
        ctx: &mut Ctx<'_, S>,
        from: &Address,
        to: &Address,
    ) -> Result<(), NativeError> {
        match self {
            Asset::Token { id, amount } => tokens::move_tokens(ctx, id, from, to, *amount),
            Asset::Item { coll, id, amount } => move_item(ctx, coll, *id, from, to, *amount),
            Asset::Bbc { amount } => ctx.move_bbc(from, to, *amount),
        }
    }
}

/// BBC `caller` pays through `op` at most: the `want` leg of an offer it accepts, if that
/// leg is BBC. Creating an offer escrows nothing. 0 otherwise.
pub(super) fn bbc_outflow_bound<S: StateView>(s: &S, _caller: &Address, op: &Op) -> u128 {
    match op {
        Op::AcceptOffer { offer } => match load_offer(s, offer) {
            Ok(Offer {
                want: Asset::Bbc { amount },
                ..
            }) => amount,
            _ => 0,
        },
        _ => 0,
    }
}

/// Parsed NFT call.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Op {
    Mint {
        to: Address,
        id: u64,
    },
    OwnerOf {
        coll: [u8; 32],
        id: u64,
    },
    CreateCollection {
        salt: [u8; 32],
        flags: u8,
        royalty_bps: u16,
        metadata: [u8; 32],
        name: Vec<u8>,
    },
    MintTo {
        coll: [u8; 32],
        to: Address,
        id: u64,
        amount: u128,
        metadata: [u8; 32],
    },
    Transfer {
        coll: [u8; 32],
        id: u64,
        to: Address,
        amount: u128,
    },
    Burn {
        coll: [u8; 32],
        id: u64,
        amount: u128,
    },
    SetMetadata {
        coll: [u8; 32],
        id: u64,
        metadata: [u8; 32],
        freeze: bool,
    },
    Lock {
        coll: [u8; 32],
        id: u64,
        locker: Address,
        until: u64,
    },
    Unlock {
        owner: Address,
        coll: [u8; 32],
        id: u64,
    },
    Offer {
        salt: [u8; 32],
        give: Asset,
        want: Asset,
        taker: Address,
        expires_at: u64,
    },
    CancelOffer {
        offer: [u8; 32],
    },
    AcceptOffer {
        offer: [u8; 32],
    },
    BalanceOf {
        owner: Address,
        coll: [u8; 32],
        id: u64,
    },
    Item {
        coll: [u8; 32],
        id: u64,
    },
    Collection {
        coll: [u8; 32],
    },
}

impl Op {
    /// Parse (stateless).
    pub fn parse(method: u32, args: &[u8]) -> Result<Op, NativeError> {
        let mut r = Rd::new(args);
        let op = match method {
            methods::MINT => Op::Mint {
                to: party(&mut r)?,
                id: u64_(&mut r)?,
            },
            methods::OWNER_OF => Op::OwnerOf {
                coll: b32(&mut r)?,
                id: u64_(&mut r)?,
            },
            methods::CREATE_COLLECTION => {
                let salt = b32(&mut r)?;
                let flags = u8_(&mut r)?;
                let royalty_bps = r.u16().ok_or(NativeError::BadArgs)?;
                let metadata = b32(&mut r)?;
                let name = r.short().ok_or(NativeError::BadArgs)?.to_vec();
                text(&name, 1, MAX_NAME, false)?;
                if flags & !(FLAG_SEMI_FUNGIBLE | FLAG_SOULBOUND) != 0
                    || royalty_bps > MAX_ROYALTY_BPS
                {
                    return Err(NativeError::BadArgs);
                }
                Op::CreateCollection {
                    salt,
                    flags,
                    royalty_bps,
                    metadata,
                    name,
                }
            }
            methods::MINT_TO => Op::MintTo {
                coll: b32(&mut r)?,
                to: party(&mut r)?,
                id: u64_(&mut r)?,
                amount: nonzero(u128_(&mut r)?)?,
                metadata: b32(&mut r)?,
            },
            methods::TRANSFER => Op::Transfer {
                coll: b32(&mut r)?,
                id: u64_(&mut r)?,
                to: party(&mut r)?,
                amount: nonzero(u128_(&mut r)?)?,
            },
            methods::BURN => Op::Burn {
                coll: b32(&mut r)?,
                id: u64_(&mut r)?,
                amount: nonzero(u128_(&mut r)?)?,
            },
            methods::SET_METADATA => Op::SetMetadata {
                coll: b32(&mut r)?,
                id: u64_(&mut r)?,
                metadata: b32(&mut r)?,
                freeze: flag(&mut r)?,
            },
            methods::LOCK => Op::Lock {
                coll: b32(&mut r)?,
                id: u64_(&mut r)?,
                locker: party(&mut r)?,
                until: u64_(&mut r)?,
            },
            methods::UNLOCK => Op::Unlock {
                owner: party(&mut r)?,
                coll: b32(&mut r)?,
                id: u64_(&mut r)?,
            },
            methods::OFFER => {
                let salt = b32(&mut r)?;
                let give = Asset::parse(&mut r)?;
                let want = Asset::parse(&mut r)?;
                let taker = addr(&mut r)?;
                if bbc_consensus::is_reserved_address(&taker) {
                    return Err(NativeError::BadArgs);
                }
                Op::Offer {
                    salt,
                    give,
                    want,
                    taker,
                    expires_at: u64_(&mut r)?,
                }
            }
            methods::CANCEL_OFFER => Op::CancelOffer {
                offer: b32(&mut r)?,
            },
            methods::ACCEPT_OFFER => Op::AcceptOffer {
                offer: b32(&mut r)?,
            },
            methods::BALANCE_OF => Op::BalanceOf {
                owner: addr(&mut r)?,
                coll: b32(&mut r)?,
                id: u64_(&mut r)?,
            },
            methods::ITEM => Op::Item {
                coll: b32(&mut r)?,
                id: u64_(&mut r)?,
            },
            methods::COLLECTION => Op::Collection { coll: b32(&mut r)? },
            _ => return Err(NativeError::UnknownMethod),
        };
        done(&r)?;
        Ok(op)
    }

    /// Gas (fixed per method).
    pub fn gas(&self) -> u64 {
        match self {
            Op::Mint { .. } | Op::MintTo { .. } => gas::writes(4),
            Op::CreateCollection { .. } => gas::writes(1),
            Op::Transfer { .. } => gas::writes(3),
            Op::Burn { .. } => gas::writes(3),
            Op::SetMetadata { .. } | Op::Lock { .. } | Op::Unlock { .. } => gas::writes(1),
            Op::Offer { .. } | Op::CancelOffer { .. } => gas::writes(1),
            // Offer deletion + two legs of up to 3 writes each.
            Op::AcceptOffer { .. } => gas::writes(7),
            Op::OwnerOf { .. } | Op::BalanceOf { .. } | Op::Item { .. } | Op::Collection { .. } => {
                gas::READ
            }
        }
    }

    /// Execute.
    pub fn exec<S: StateWrite>(&self, ctx: &mut Ctx<'_, S>) -> Result<Vec<u8>, NativeError> {
        let caller = ctx.caller;
        let height = ctx.env.height;
        match self {
            Op::Mint { to, id } => {
                let coll = collection_id(&caller, &[0; 32]);
                if ctx.get(NFTS, &coll_key(&coll)).is_none() {
                    let c = Collection {
                        creator: caller,
                        flags: 0,
                        royalty_bps: 0,
                        metadata: [0; 32],
                        name: Vec::new(),
                    };
                    ctx.put(NFTS, &coll_key(&coll), Some(&c.encode()))?;
                }
                mint(ctx, &coll, to, *id, 1, &[0; 32])?;
                Ok(Vec::new())
            }
            Op::OwnerOf { coll, id } => {
                let c = load_collection(ctx.state, coll)?;
                if c.flags & FLAG_SEMI_FUNGIBLE != 0 {
                    return Err(NativeError::WrongState);
                }
                let o = ctx
                    .get(NFTS, &owner_key(coll, *id))
                    .ok_or(NativeError::NotFound)?;
                let o: [u8; 32] = o.as_slice().try_into().map_err(|_| NativeError::BadState)?;
                Ok(o.to_vec())
            }
            Op::CreateCollection {
                salt,
                flags,
                royalty_bps,
                metadata,
                name,
            } => {
                let coll = collection_id(&caller, salt);
                if ctx.get(NFTS, &coll_key(&coll)).is_some() {
                    return Err(NativeError::Exists);
                }
                let c = Collection {
                    creator: caller,
                    flags: *flags,
                    royalty_bps: *royalty_bps,
                    metadata: *metadata,
                    name: name.clone(),
                };
                ctx.put(NFTS, &coll_key(&coll), Some(&c.encode()))?;
                Ok(coll.to_vec())
            }
            Op::MintTo {
                coll,
                to,
                id,
                amount,
                metadata,
            } => {
                let c = load_collection(ctx.state, coll)?;
                if c.creator != caller {
                    return Err(NativeError::Unauthorized);
                }
                mint(ctx, coll, to, *id, *amount, metadata)?;
                Ok(Vec::new())
            }
            Op::Transfer {
                coll,
                id,
                to,
                amount,
            } => {
                move_item(ctx, coll, *id, &caller, to, *amount)?;
                Ok(Vec::new())
            }
            Op::Burn { coll, id, amount } => {
                load_collection(ctx.state, coll)?;
                let mut h = load_holding(ctx.state, &caller, coll, *id)?
                    .ok_or(NativeError::InsufficientBalance)?;
                if h.is_locked() {
                    return Err(NativeError::Locked);
                }
                h.amount = h
                    .amount
                    .checked_sub(*amount)
                    .ok_or(NativeError::InsufficientBalance)?;
                let mut item = load_item(ctx.state, coll, *id)?.ok_or(NativeError::BadState)?;
                item.supply = item
                    .supply
                    .checked_sub(*amount)
                    .ok_or(NativeError::BadState)?;
                // The item record stays (supply 0): a unique id is never re-minted.
                ctx.put(NFTS, &item_key(coll, *id), Some(&item.encode()))?;
                put_holding(ctx, &caller, coll, *id, &h)?;
                if h.amount == 0 {
                    ctx.put(NFTS, &owner_key(coll, *id), None)?;
                }
                Ok(Vec::new())
            }
            Op::SetMetadata {
                coll,
                id,
                metadata,
                freeze,
            } => {
                let c = load_collection(ctx.state, coll)?;
                if c.creator != caller {
                    return Err(NativeError::Unauthorized);
                }
                let mut item = load_item(ctx.state, coll, *id)?.ok_or(NativeError::NotFound)?;
                if item.frozen {
                    return Err(NativeError::Frozen);
                }
                item.metadata = *metadata;
                item.frozen = *freeze;
                ctx.put(NFTS, &item_key(coll, *id), Some(&item.encode()))?;
                Ok(Vec::new())
            }
            Op::Lock {
                coll,
                id,
                locker,
                until,
            } => {
                let mut h = load_holding(ctx.state, &caller, coll, *id)?
                    .ok_or(NativeError::InsufficientBalance)?;
                if h.is_locked() {
                    return Err(NativeError::Locked);
                }
                if *until <= height {
                    return Err(NativeError::Expired);
                }
                h.locker = *locker;
                h.until = *until;
                put_holding(ctx, &caller, coll, *id, &h)?;
                Ok(Vec::new())
            }
            Op::Unlock { owner, coll, id } => {
                let mut h = load_holding(ctx.state, owner, coll, *id)?
                    .filter(Holding::is_locked)
                    .ok_or(NativeError::WrongState)?;
                if caller != h.locker {
                    if caller != *owner {
                        return Err(NativeError::Unauthorized);
                    }
                    if height <= h.until {
                        return Err(NativeError::TooEarly);
                    }
                }
                h.locker = Address([0; 32]);
                h.until = 0;
                put_holding(ctx, owner, coll, *id, &h)?;
                Ok(Vec::new())
            }
            Op::Offer {
                salt,
                give,
                want,
                taker,
                expires_at,
            } => {
                if *expires_at < height {
                    return Err(NativeError::Expired);
                }
                if *taker == caller {
                    return Err(NativeError::Unauthorized);
                }
                let id = offer_id(&caller, salt);
                if ctx.get(NFTS, &offer_key(&id)).is_some() {
                    return Err(NativeError::Exists);
                }
                let o = Offer {
                    maker: caller,
                    taker: *taker,
                    expires_at: *expires_at,
                    give: *give,
                    want: *want,
                };
                ctx.put(NFTS, &offer_key(&id), Some(&o.encode()))?;
                Ok(id.to_vec())
            }
            Op::CancelOffer { offer } => {
                let o = load_offer(ctx.state, offer)?;
                if o.maker != caller {
                    return Err(NativeError::Unauthorized);
                }
                ctx.put(NFTS, &offer_key(offer), None)?;
                Ok(Vec::new())
            }
            Op::AcceptOffer { offer } => {
                let o = load_offer(ctx.state, offer)?;
                if caller == o.maker || (o.taker != Address([0; 32]) && o.taker != caller) {
                    return Err(NativeError::Unauthorized);
                }
                if height > o.expires_at {
                    return Err(NativeError::Expired);
                }
                ctx.put(NFTS, &offer_key(offer), None)?;
                o.give.send(ctx, &o.maker, &caller)?;
                o.want.send(ctx, &caller, &o.maker)?;
                Ok(Vec::new())
            }
            Op::BalanceOf { owner, coll, id } => {
                let a = load_holding(ctx.state, owner, coll, *id)?.map_or(0, |h| h.amount);
                Ok(a.to_le_bytes().to_vec())
            }
            Op::Item { coll, id } => Ok(load_item(ctx.state, coll, *id)?
                .ok_or(NativeError::NotFound)?
                .encode()),
            Op::Collection { coll } => Ok(load_collection(ctx.state, coll)?.encode()),
        }
    }
}

fn mint<S: StateWrite>(
    ctx: &mut Ctx<'_, S>,
    coll: &[u8; 32],
    to: &Address,
    id: u64,
    amount: u128,
    metadata: &[u8; 32],
) -> Result<(), NativeError> {
    let c = load_collection(ctx.state, coll)?;
    let unique = c.flags & FLAG_SEMI_FUNGIBLE == 0;
    let item = match load_item(ctx.state, coll, id)? {
        None => {
            if unique && amount != 1 {
                return Err(NativeError::CapExceeded);
            }
            Item {
                supply: amount,
                metadata: *metadata,
                frozen: false,
            }
        }
        Some(_) if unique => return Err(NativeError::Exists),
        Some(mut it) => {
            if *metadata != [0; 32] && *metadata != it.metadata {
                return Err(NativeError::WrongState);
            }
            it.supply = it
                .supply
                .checked_add(amount)
                .ok_or(NativeError::CapExceeded)?;
            it
        }
    };
    ctx.put(NFTS, &item_key(coll, id), Some(&item.encode()))?;
    let mut h = load_holding(ctx.state, to, coll, id)?.unwrap_or_default();
    h.amount = h.amount.checked_add(amount).ok_or(NativeError::Overflow)?;
    put_holding(ctx, to, coll, id, &h)?;
    if unique {
        ctx.put(NFTS, &owner_key(coll, id), Some(&to.0))?;
    }
    Ok(())
}

/// Move `amount` of an item: not soulbound, not locked, enough balance.
pub(crate) fn move_item<S: StateWrite>(
    ctx: &mut Ctx<'_, S>,
    coll: &[u8; 32],
    id: u64,
    from: &Address,
    to: &Address,
    amount: u128,
) -> Result<(), NativeError> {
    let c = load_collection(ctx.state, coll)?;
    if c.flags & FLAG_SOULBOUND != 0 {
        return Err(NativeError::Soulbound);
    }
    let mut fh =
        load_holding(ctx.state, from, coll, id)?.ok_or(NativeError::InsufficientBalance)?;
    if fh.is_locked() {
        return Err(NativeError::Locked);
    }
    fh.amount = fh
        .amount
        .checked_sub(amount)
        .ok_or(NativeError::InsufficientBalance)?;
    if from == to {
        return Ok(());
    }
    put_holding(ctx, from, coll, id, &fh)?;
    let mut th = load_holding(ctx.state, to, coll, id)?.unwrap_or_default();
    th.amount = th.amount.checked_add(amount).ok_or(NativeError::Overflow)?;
    put_holding(ctx, to, coll, id, &th)?;
    if c.flags & FLAG_SEMI_FUNGIBLE == 0 {
        ctx.put(NFTS, &owner_key(coll, id), Some(&to.0))?;
    }
    Ok(())
}

/// Collection id: `H("BBC/v1/collection-id", creator ‖ salt)`; salt `0^32` is the
/// creator's default collection.
pub fn collection_id(creator: &Address, salt: &[u8; 32]) -> [u8; 32] {
    tagged_hash(tags::COLLECTION_ID, &[&creator.0, salt]).0
}
/// Offer id: `H("BBC/v1/swap-offer-id", maker ‖ salt)`.
pub fn offer_id(maker: &Address, salt: &[u8; 32]) -> [u8; 32] {
    tagged_hash(tags::SWAP_OFFER_ID, &[&maker.0, salt]).0
}

/// Collection record.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Collection {
    pub creator: Address,
    pub flags: u8,
    /// Signalled only; never enforced.
    pub royalty_bps: u16,
    pub metadata: [u8; 32],
    /// Untrusted display text (empty for an auto-created default collection).
    pub name: Vec<u8>,
}

impl Collection {
    /// Fixed layout (also the `COLLECTION` return value).
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(100);
        v.extend_from_slice(&self.creator.0);
        v.push(self.flags);
        v.extend_from_slice(&self.royalty_bps.to_le_bytes());
        v.extend_from_slice(&self.metadata);
        put_short(&mut v, &self.name);
        v
    }
    /// Strict decode.
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let c = Collection {
            creator: Address(r.b32()?),
            flags: r.u8()?,
            royalty_bps: r.u16()?,
            metadata: r.b32()?,
            name: r.short()?.to_vec(),
        };
        r.done().then_some(c)
    }
}

/// Item record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Item {
    pub supply: u128,
    pub metadata: [u8; 32],
    pub frozen: bool,
}

impl Item {
    /// Fixed layout (also the `ITEM` return value).
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(49);
        put_u128(&mut v, self.supply);
        v.extend_from_slice(&self.metadata);
        v.push(u8::from(self.frozen));
        v
    }
    fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let it = Item {
            supply: r.u128()?,
            metadata: r.b32()?,
            frozen: match r.u8()? {
                0 => false,
                1 => true,
                _ => return None,
            },
        };
        r.done().then_some(it)
    }
}

/// One holder's balance of one item, with its lock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Holding {
    /// Units held (> 0 when stored).
    pub amount: u128,
    /// Locker (zero = unlocked).
    pub locker: Address,
    /// Holder may unlock after this height.
    pub until: u64,
}

impl Holding {
    fn is_locked(&self) -> bool {
        self.locker != Address([0; 32])
    }
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(56);
        put_u128(&mut v, self.amount);
        v.extend_from_slice(&self.locker.0);
        put_u64(&mut v, self.until);
        v
    }
    /// Strict decode (amount must be non-zero).
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let h = Holding {
            amount: r.u128()?,
            locker: Address(r.b32()?),
            until: r.u64()?,
        };
        (r.done() && h.amount != 0).then_some(h)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Offer {
    maker: Address,
    taker: Address,
    expires_at: u64,
    give: Asset,
    want: Asset,
}

impl Offer {
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(160);
        v.extend_from_slice(&self.maker.0);
        v.extend_from_slice(&self.taker.0);
        put_u64(&mut v, self.expires_at);
        self.give.encode(&mut v);
        self.want.encode(&mut v);
        v
    }
    fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let o = Offer {
            maker: Address(r.b32()?),
            taker: Address(r.b32()?),
            expires_at: r.u64()?,
            give: Asset::parse(&mut r).ok()?,
            want: Asset::parse(&mut r).ok()?,
        };
        r.done().then_some(o)
    }
}

fn coll_key(coll: &[u8; 32]) -> Vec<u8> {
    key(&[b"C", coll])
}
fn item_key(coll: &[u8; 32], id: u64) -> Vec<u8> {
    key(&[b"I", coll, &id.to_be_bytes()])
}
/// `O‖owner‖coll‖id BE` (owner first: an owner's holdings are one key range).
pub fn holding_key(owner: &Address, coll: &[u8; 32], id: u64) -> Vec<u8> {
    key(&[b"O", &owner.0, coll, &id.to_be_bytes()])
}
fn owner_key(coll: &[u8; 32], id: u64) -> Vec<u8> {
    key(&[b"W", coll, &id.to_be_bytes()])
}
fn offer_key(id: &[u8; 32]) -> Vec<u8> {
    key(&[b"S", id])
}

/// Collection record (`NotFound` if absent).
pub fn load_collection<S: StateView>(s: &S, coll: &[u8; 32]) -> Result<Collection, NativeError> {
    let b = s
        .storage(&super::module_address(NFTS), &coll_key(coll))
        .ok_or(NativeError::NotFound)?;
    Collection::decode(&b).ok_or(NativeError::BadState)
}
fn load_item<S: StateView>(s: &S, coll: &[u8; 32], id: u64) -> Result<Option<Item>, NativeError> {
    s.storage(&super::module_address(NFTS), &item_key(coll, id))
        .map(|b| Item::decode(&b).ok_or(NativeError::BadState))
        .transpose()
}
fn load_holding<S: StateView>(
    s: &S,
    owner: &Address,
    coll: &[u8; 32],
    id: u64,
) -> Result<Option<Holding>, NativeError> {
    s.storage(&super::module_address(NFTS), &holding_key(owner, coll, id))
        .map(|b| Holding::decode(&b).ok_or(NativeError::BadState))
        .transpose()
}
fn put_holding<S: StateWrite>(
    ctx: &mut Ctx<'_, S>,
    owner: &Address,
    coll: &[u8; 32],
    id: u64,
    h: &Holding,
) -> Result<(), NativeError> {
    let k = holding_key(owner, coll, id);
    if h.amount == 0 {
        ctx.put(NFTS, &k, None)
    } else {
        ctx.put(NFTS, &k, Some(&h.encode()))
    }
}
fn load_offer<S: StateView>(s: &S, id: &[u8; 32]) -> Result<Offer, NativeError> {
    let b = s
        .storage(&super::module_address(NFTS), &offer_key(id))
        .ok_or(NativeError::NotFound)?;
    Offer::decode(&b).ok_or(NativeError::BadState)
}
