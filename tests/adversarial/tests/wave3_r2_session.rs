//! Re-review d1a1606 (W3-B/W3-E fixes): session allowlist and caps across every native
//! asset kind (tokens, items, offers, locks, mint, burn), period rollover, and what a
//! revocation leaves behind. Defense-in-depth only. The R2-1 / R2-2 findings are fixed
//! (wave3-r2: `ItemCap` scopes, MINT counted against caps) and their tests flipped.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    dead_code,
    unused_imports
)]

use bbc_adversarial::*;
use bbc_consensus::miner_pool::native_module_address;
use bbc_crypto::sig::contexts;
use bbc_crypto::sig::signing::MlDsa65Keypair;
use bbc_runtime::native::{NativeError, nfts, tokens};
use bbc_runtime::session::{self, SessionError};
use bbc_runtime::{Event, TxError, TxStatus, apply_tx, modules};
use bbc_state::{MemoryState, StateView, StateWrite};
use bbc_types::encode::Canonical;
use bbc_types::{Action, Address, Hash32, SignedTx, TxBody, Witness};
use std::time::Instant;

const EVE: Address = Address([0xee; 32]);
const BOB: Address = Address([0xb0; 32]);

fn native(module: u32, method: u32, args: Vec<u8>) -> Action {
    Action::Native {
        module,
        method,
        args,
    }
}

fn scope_module(m: u32, f: u32) -> Vec<u8> {
    let mut v = vec![2];
    v.extend(m.to_le_bytes());
    v.extend(f.to_le_bytes());
    v
}

fn scope_recipient(a: &Address) -> Vec<u8> {
    let mut v = vec![3];
    v.extend(a.0);
    v
}

fn scope_token_cap(id: &[u8; 32], cap: u128) -> Vec<u8> {
    let mut v = vec![4];
    v.extend(id);
    v.extend(cap.to_le_bytes());
    v
}

fn scope_item_cap(coll: &[u8; 32], cap: u128) -> Vec<u8> {
    let mut v = vec![5];
    v.extend(coll);
    v.extend(cap.to_le_bytes());
    v
}

/// The [`stack`] collection id (alice, salt 3), known before it exists.
fn gear() -> [u8; 32] {
    nfts::collection_id(&user(1).addr, &[3; 32])
}

/// The fixture token id ([`fx`] creates it as alice with salt 9).
fn gld() -> [u8; 32] {
    tokens::token_id(&user(1).addr, &[9; 32])
}

fn grant_args(
    salt: u8,
    pk: &[u8],
    expires: u64,
    uses: u32,
    cap: u128,
    scopes: &[Vec<u8>],
) -> Vec<u8> {
    let mut v = vec![salt; 32];
    v.push(1);
    v.extend(u16::try_from(pk.len()).unwrap().to_le_bytes());
    v.extend(pk);
    v.extend(expires.to_le_bytes());
    v.extend(uses.to_le_bytes());
    v.extend(100u64.to_le_bytes()); // period
    v.extend(cap.to_le_bytes());
    v.push(u8::try_from(scopes.len()).unwrap());
    for s in scopes {
        v.extend(s);
    }
    v
}

/// Body with a small storage-deposit cap so the session's worst-case spend is ~gas only.
fn lean(sender: Address, nonce: u64, action: Action) -> TxBody {
    TxBody {
        max_storage_deposit: 10u128.pow(17),
        ..body(sender, nonce, action)
    }
}

fn session_tx(b: TxBody, key: &MlDsa65Keypair) -> SignedTx {
    let signature = key
        .sign_deterministic(b.signing_message(&GENESIS).as_bytes(), contexts::SESSION_TX)
        .unwrap_or_default();
    SignedTx {
        body: b,
        witness: Witness {
            scheme: 1,
            public_key: None,
            signature,
        },
    }
}

fn execute(
    owner: Address,
    nonce: u64,
    key: &MlDsa65Keypair,
    sid: &[u8; 32],
    inner: &Action,
) -> SignedTx {
    let mut p = sid.to_vec();
    p.extend(inner.to_canonical_bytes());
    session_tx(
        lean(
            owner,
            nonce,
            native(modules::AUTH, session::methods::EXECUTE, p),
        ),
        key,
    )
}

fn create_token_args(salt: u8, supply: u128) -> Vec<u8> {
    let mut v = vec![salt; 32];
    v.push(0); // decimals
    v.extend(supply.to_le_bytes()); // max
    v.extend(supply.to_le_bytes()); // initial
    v.push(0); // flags
    v.extend(0u64.to_le_bytes());
    v.extend(0u128.to_le_bytes());
    v.push(4);
    v.extend(b"Gold");
    v.push(3);
    v.extend(b"GLD");
    v
}

fn token_transfer(id: &[u8; 32], to: &Address, amount: u128) -> Action {
    let mut v = id.to_vec();
    v.extend(to.0);
    v.extend(amount.to_le_bytes());
    native(modules::TOKENS, tokens::methods::TRANSFER, v)
}

fn token_balance(s: &MemoryState, owner: &Address, id: &[u8; 32]) -> u128 {
    let mut k = vec![b'B'];
    k.extend(owner.0);
    k.extend(id);
    s.storage(&native_module_address(modules::TOKENS), &k)
        .map(|b| u128::from_le_bytes(b[..16].try_into().unwrap()))
        .unwrap_or(0)
}

fn ok(s: &mut MemoryState, h: u64, t: &SignedTx) -> bbc_runtime::Receipt {
    let r = apply_tx(s, &env(h), t).expect("included");
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    r
}

fn rejected(s: &mut MemoryState, h: u64, t: &SignedTx) -> TxError {
    let root = s.state_root();
    let e = apply_tx(s, &env(h), t).expect_err("must be invalid (not includable)");
    assert_eq!(
        s.state_root(),
        root,
        "an invalid tx changed state (fee/griefing)"
    );
    e
}

/// Alice holds 1e9 GLD and grants a session key with `scopes`.
struct Fx {
    a: User,
    key: MlDsa65Keypair,
    s: MemoryState,
    sid: [u8; 32],
    tok: [u8; 32],
}

fn fx(expires: u64, uses: u32, cap: u128, scopes: &[Vec<u8>]) -> Fx {
    let a = user(1);
    let key = MlDsa65Keypair::from_seed(&[0x5f; 32]);
    let mut s = funded(&[&a, &user(2)]);
    ok(
        &mut s,
        1,
        &sign(
            &a,
            &body(
                a.addr,
                0,
                native(
                    modules::TOKENS,
                    tokens::methods::CREATE,
                    create_token_args(9, 1_000_000_000),
                ),
            ),
            true,
        ),
    );
    let tok = tokens::token_id(&a.addr, &[9; 32]);
    assert_eq!(token_balance(&s, &a.addr, &tok), 1_000_000_000);
    let g = native(
        modules::AUTH,
        session::methods::GRANT,
        grant_args(1, &key.public_key(), expires, uses, cap, scopes),
    );
    ok(&mut s, 1, &sign(&a, &body(a.addr, 1, g), false));
    let sid = session::session_id(&a.addr, &[1; 32]);
    Fx {
        a,
        key,
        s,
        sid,
        tok,
    }
}

/// One EXECUTE's worst-case BBC spend for a [`lean`] body.
fn lean_spend() -> u128 {
    let b = lean(Address([0; 32]), 0, transfer(BOB, 0));
    u128::from(b.gas_limit) * b.max_fee_per_gas + b.max_storage_deposit
}

fn nft(method: u32, args: Vec<u8>) -> Action {
    native(modules::NFTS, method, args)
}

fn direct(f: &mut Fx, h: u64, a: Action) {
    let n = f.s.account(&f.a.addr).nonce;
    ok(&mut f.s, h, &sign(&f.a, &body(f.a.addr, n, a), false));
}

fn ex_ok(f: &mut Fx, h: u64, a: &Action) {
    let t = exec_tx(f, a);
    ok(&mut f.s, h, &t);
}

fn ex_rej(f: &mut Fx, h: u64, a: &Action) -> TxError {
    let t = exec_tx(f, a);
    rejected(&mut f.s, h, &t)
}

fn exec_tx(f: &Fx, a: &Action) -> SignedTx {
    let n = f.s.account(&f.a.addr).nonce;
    execute(f.a.addr, n, &f.key, &f.sid, a)
}

/// Semi-fungible collection of alice (salt 3) holding 1000 units of item 7.
fn stack(f: &mut Fx) -> [u8; 32] {
    let mut c = vec![3u8; 32];
    c.push(nfts::FLAG_SEMI_FUNGIBLE);
    c.extend(0u16.to_le_bytes());
    c.extend([0u8; 32]);
    c.push(4);
    c.extend(b"Gear");
    direct(f, 1, nft(nfts::methods::CREATE_COLLECTION, c));
    let coll = nfts::collection_id(&f.a.addr, &[3; 32]);
    let mut m = coll.to_vec();
    m.extend(f.a.addr.0);
    m.extend(7u64.to_le_bytes());
    m.extend(1000u128.to_le_bytes());
    m.extend([0u8; 32]);
    direct(f, 1, nft(nfts::methods::MINT_TO, m));
    coll
}

fn item_transfer(coll: &[u8; 32], to: &Address, amount: u128) -> Action {
    let mut v = coll.to_vec();
    v.extend(7u64.to_le_bytes());
    v.extend(to.0);
    v.extend(amount.to_le_bytes());
    nft(nfts::methods::TRANSFER, v)
}

fn offer(salt: u8, give: &[u8], taker: &Address) -> Action {
    let mut v = vec![salt; 32];
    v.extend(give);
    v.push(3); // want 1 base unit of BBC
    v.extend(1u128.to_le_bytes());
    v.extend(taker.0);
    v.extend(900u64.to_le_bytes());
    nft(nfts::methods::OFFER, v)
}

fn give_item(coll: &[u8; 32], amount: u128) -> Vec<u8> {
    let mut v = vec![2];
    v.extend(coll);
    v.extend(7u64.to_le_bytes());
    v.extend(amount.to_le_bytes());
    v
}

fn give_token(id: &[u8; 32], amount: u128) -> Vec<u8> {
    let mut v = vec![1];
    v.extend(id);
    v.extend(amount.to_le_bytes());
    v
}

fn item_balance(s: &MemoryState, owner: &Address, coll: &[u8; 32]) -> u128 {
    s.storage(
        &native_module_address(modules::NFTS),
        &nfts::holding_key(owner, coll, 7),
    )
    .map(|b| u128::from_le_bytes(b[..16].try_into().unwrap()))
    .unwrap_or(0)
}

/// Item transfers, offers (named, open) and locks: every counterparty must be allowlisted.
#[test]
fn session_item_counterparties_are_allowlisted() {
    let scopes = [
        scope_module(modules::NFTS, nfts::methods::TRANSFER),
        scope_module(modules::NFTS, nfts::methods::OFFER),
        scope_module(modules::NFTS, nfts::methods::LOCK),
        scope_recipient(&BOB),
        scope_item_cap(&gear(), 10),
    ];
    let mut f = fx(500, 50, u128::MAX, &scopes);
    let (tok, sid) = (f.tok, f.sid);
    let coll = stack(&mut f);
    let e = ex_rej(&mut f, 2, &item_transfer(&coll, &EVE, 1));
    assert_eq!(e, TxError::Session(SessionError::OutOfScope));
    ex_ok(&mut f, 2, &item_transfer(&coll, &BOB, 1));
    for taker in [EVE, Address([0; 32])] {
        let e = ex_rej(&mut f, 2, &offer(1, &give_item(&coll, 1), &taker));
        assert_eq!(
            e,
            TxError::Session(SessionError::OutOfScope),
            "taker {taker:?}"
        );
    }
    ex_ok(&mut f, 2, &offer(1, &give_item(&coll, 1), &BOB));
    let mut l = coll.to_vec();
    l.extend(7u64.to_le_bytes());
    l.extend(EVE.0);
    l.extend(400u64.to_le_bytes());
    let e = ex_rej(&mut f, 2, &nft(nfts::methods::LOCK, l));
    assert_eq!(e, TxError::Session(SessionError::OutOfScope));
}

/// NFT OFFER giving a native token counts against that token's cap (and needs one);
/// token BURN counts too; caps reset at the period boundary only.
#[test]
fn session_token_outflows_via_offer_and_burn_are_capped() {
    let scopes = [
        scope_module(modules::NFTS, nfts::methods::OFFER),
        scope_module(modules::TOKENS, tokens::methods::BURN),
        scope_recipient(&BOB),
        scope_token_cap(&gld(), 10),
    ];
    let mut f = fx(500, 50, u128::MAX, &scopes);
    let (tok, sid) = (f.tok, f.sid);
    let e = ex_rej(&mut f, 2, &offer(1, &give_token(&tok, 11), &BOB));
    assert_eq!(e, TxError::Session(SessionError::CapExceeded));
    ex_ok(&mut f, 2, &offer(1, &give_token(&tok, 6), &BOB));
    let mut b = f.tok.to_vec();
    b.extend(5u128.to_le_bytes());
    let burn5 = native(modules::TOKENS, tokens::methods::BURN, b);
    let e = ex_rej(&mut f, 99, &burn5);
    assert_eq!(
        e,
        TxError::Session(SessionError::CapExceeded),
        "6 + 5 > 10 in period 0"
    );
    let mut b = f.tok.to_vec();
    b.extend(4u128.to_le_bytes());
    ex_ok(
        &mut f,
        99,
        &native(modules::TOKENS, tokens::methods::BURN, b),
    );
    // Period 1 (h = 100): reset.
    ex_ok(&mut f, 100, &burn5);
    // A token without a TokenCap is untouchable, even via an offer.
    let other = tokens::token_id(&f.a.addr, &[8; 32]);
    direct(
        &mut f,
        100,
        native(
            modules::TOKENS,
            tokens::methods::CREATE,
            create_token_args(8, 50),
        ),
    );
    let e = ex_rej(&mut f, 100, &offer(2, &give_token(&other, 1), &BOB));
    assert_eq!(e, TxError::Session(SessionError::OutOfScope));
}

/// R2-1 fixed: item units are capped per period by an `ItemCap(collection, cap)` scope
/// (all ids together) covering TRANSFER, BURN and OFFER; without one the collection is
/// untouchable.
#[test]
fn session_item_amounts_are_capped() {
    let burn = |amount: u128| {
        let mut b = gear().to_vec();
        b.extend(7u64.to_le_bytes());
        b.extend(amount.to_le_bytes());
        nft(nfts::methods::BURN, b)
    };
    let base = [
        scope_module(modules::NFTS, nfts::methods::BURN),
        scope_module(modules::NFTS, nfts::methods::TRANSFER),
        scope_module(modules::NFTS, nfts::methods::OFFER),
        scope_recipient(&BOB),
    ];
    // No ItemCap: neither transfer nor burn (the old whole-stack drain) is possible.
    let mut f = fx(500, 50, u128::MAX, &base);
    let coll = stack(&mut f);
    for a in [item_transfer(&coll, &BOB, 600), burn(400)] {
        let e = ex_rej(&mut f, 2, &a);
        assert_eq!(e, TxError::Session(SessionError::OutOfScope));
    }
    assert_eq!(item_balance(&f.s, &f.a.addr, &coll), 1000);
    // ItemCap 500 per period: transfer + burn + offer share it.
    let mut scopes = base.to_vec();
    scopes.push(scope_item_cap(&gear(), 500));
    let mut f = fx(500, 50, u128::MAX, &scopes);
    let coll = stack(&mut f);
    let e = ex_rej(&mut f, 2, &item_transfer(&coll, &BOB, 600));
    assert_eq!(e, TxError::Session(SessionError::CapExceeded));
    ex_ok(&mut f, 2, &item_transfer(&coll, &BOB, 300));
    let e = ex_rej(&mut f, 2, &burn(201));
    assert_eq!(e, TxError::Session(SessionError::CapExceeded));
    ex_ok(&mut f, 2, &burn(150));
    let e = ex_rej(&mut f, 2, &offer(1, &give_item(&coll, 51), &BOB));
    assert_eq!(e, TxError::Session(SessionError::CapExceeded));
    ex_ok(&mut f, 99, &offer(1, &give_item(&coll, 50), &BOB));
    let e = ex_rej(&mut f, 99, &burn(1));
    assert_eq!(e, TxError::Session(SessionError::CapExceeded));
    // Next period (h = 100): the cap resets.
    ex_ok(&mut f, 100, &burn(1));
    assert_eq!(item_balance(&f.s, &f.a.addr, &coll), 549);
    assert_eq!(item_balance(&f.s, &BOB, &coll), 300);
}

/// R2-2 fixed: `TOKENS.MINT` through a session counts against the token's `TokenCap`;
/// without one the session can't mint.
#[test]
fn session_token_mint_needs_and_counts_against_token_cap() {
    let id = tokens::token_id(&user(1).addr, &[4; 32]);
    let create = || {
        let mut c = vec![4u8; 32];
        c.push(0);
        c.extend(u128::MAX.to_le_bytes()); // max supply
        c.extend(1u128.to_le_bytes()); // initial
        c.push(tokens::FLAG_MINTABLE);
        c.extend(0u64.to_le_bytes());
        c.extend(0u128.to_le_bytes());
        c.push(3);
        c.extend(b"Inf");
        c.push(3);
        c.extend(b"INF");
        native(modules::TOKENS, tokens::methods::CREATE, c)
    };
    let mint = |to: &Address, amount: u128| {
        let mut m = id.to_vec();
        m.extend(to.0);
        m.extend(amount.to_le_bytes());
        native(modules::TOKENS, tokens::methods::MINT, m)
    };
    let mint_scope = scope_module(modules::TOKENS, tokens::methods::MINT);
    let mut f = fx(500, 50, u128::MAX, &[mint_scope.clone()]);
    direct(&mut f, 1, create());
    let me = f.a.addr;
    let e = ex_rej(&mut f, 2, &mint(&me, u128::MAX - 1));
    assert_eq!(e, TxError::Session(SessionError::OutOfScope));
    let mut f = fx(
        500,
        50,
        u128::MAX,
        &[mint_scope, scope_token_cap(&id, 100)],
    );
    direct(&mut f, 1, create());
    let e = ex_rej(&mut f, 2, &mint(&me, 101));
    assert_eq!(e, TxError::Session(SessionError::CapExceeded));
    ex_ok(&mut f, 2, &mint(&me, 100));
    let e = ex_rej(&mut f, 2, &mint(&me, 1));
    assert_eq!(e, TxError::Session(SessionError::CapExceeded));
    assert_eq!(token_balance(&f.s, &me, &id), 101);
}

/// INFO (R2-3, documented in session.rs and NATIVE-MODULES.md): REVOKE kills the key,
/// not what it already did. An item offer and a token
/// approval made through the session stay live after revocation.
#[test]
fn revoke_leaves_session_made_offers_and_approvals_live() {
    let scopes = [
        scope_module(modules::NFTS, nfts::methods::OFFER),
        scope_module(modules::TOKENS, tokens::methods::APPROVE),
        scope_recipient(&BOB),
        scope_token_cap(&gld(), 10),
        scope_item_cap(&gear(), 10),
    ];
    let mut f = fx(500, 50, u128::MAX, &scopes);
    let (tok, sid) = (f.tok, f.sid);
    let coll = stack(&mut f);
    ex_ok(&mut f, 2, &offer(1, &give_item(&coll, 5), &BOB));
    let mut ap = f.tok.to_vec();
    ap.extend(BOB.0);
    ap.extend(10u128.to_le_bytes());
    ap.extend(400u64.to_le_bytes());
    ex_ok(
        &mut f,
        2,
        &native(modules::TOKENS, tokens::methods::APPROVE, ap),
    );
    direct(
        &mut f,
        2,
        native(modules::AUTH, session::methods::REVOKE, sid.to_vec()),
    );
    assert!(session::is_revoked(&f.s, &f.a.addr, &f.sid));
    let oid = nfts::offer_id(&f.a.addr, &[1; 32]);
    assert!(
        f.s.storage(&native_module_address(modules::NFTS), &{
            let mut k = b"S".to_vec();
            k.extend(oid);
            k
        })
        .is_some(),
        "offer survives REVOKE"
    );
    let mut ak = vec![b'A'];
    ak.extend(f.tok);
    ak.extend(f.a.addr.0);
    ak.extend(BOB.0);
    assert!(
        f.s.storage(&native_module_address(modules::TOKENS), &ak)
            .is_some(),
        "allowance survives REVOKE"
    );
}

/// W3-E: tombstones are permanent and cheap; a different salt still works.
#[test]
fn tombstone_blocks_reuse_but_not_new_salts() {
    let scopes = [scope_recipient(&BOB)];
    let mut f = fx(500, 50, u128::MAX, &scopes);
    let (tok, sid) = (f.tok, f.sid);
    direct(
        &mut f,
        2,
        native(modules::AUTH, session::methods::REVOKE, sid.to_vec()),
    );
    let k = {
        let mut k = vec![b'G'];
        k.extend(f.a.addr.0);
        k.extend(f.sid);
        k
    };
    assert_eq!(
        f.s.storage(&native_module_address(modules::AUTH), &k)
            .unwrap(),
        session::TOMBSTONE
    );
    // Revoking again: invalid or failed, never resurrects.
    let n = f.s.account(&f.a.addr).nonce;
    let r = apply_tx(
        &mut f.s,
        &env(2),
        &sign(
            &f.a,
            &body(
                f.a.addr,
                n,
                native(modules::AUTH, session::methods::REVOKE, sid.to_vec()),
            ),
            false,
        ),
    );
    assert!(r.is_err() || matches!(r.unwrap().status, TxStatus::Failed(_)));
    assert!(session::is_revoked(&f.s, &f.a.addr, &f.sid));
    let g = native(
        modules::AUTH,
        session::methods::GRANT,
        grant_args(2, &f.key.public_key(), 500, 5, u128::MAX, &scopes),
    );
    direct(&mut f, 2, g);
    let sid2 = session::session_id(&f.a.addr, &[2; 32]);
    let n = f.s.account(&f.a.addr).nonce;
    ok(
        &mut f.s,
        2,
        &execute(f.a.addr, n, &f.key, &sid2, &transfer(BOB, 1)),
    );
}
