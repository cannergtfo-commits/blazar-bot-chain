//! Native modules 1-4: behaviour, authorization, atomicity and state invariants
//! (including proptest-driven random operation sequences).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::panic
)]

use super::*;
use crate::deposit;
use bbc_consensus::vault::{UNBONDING_BLOCKS, WARMUP_BLOCKS};
use bbc_crypto::sig::{SigScheme, contexts, signing::MlDsa65Keypair};
use bbc_state::{Account, Journaled, MemoryState, StateView};
use bbc_types::{Address, Amount, Hash32};
use proptest::prelude::*;

const A: Address = Address([0xa1; 32]);
const B: Address = Address([0xb2; 32]);
const C: Address = Address([0xc3; 32]);

fn env(h: u64) -> BlockEnv {
    BlockEnv {
        chain_id: 0xBBC0_0003,
        genesis_id: Hash32([7; 32]),
        height: h,
        timestamp: 1_000,
        base_fee: 100,
        miner: Address([0xee; 32]),
        vault_warmup_blocks: WARMUP_BLOCKS,
        vault_unbonding_blocks: UNBONDING_BLOCKS,
    }
}

fn state(users: &[Address]) -> MemoryState {
    let mut s = MemoryState::default();
    for u in users {
        s.set_account(
            *u,
            Account {
                balance: Amount(10u128.pow(22)),
                ..Default::default()
            },
        );
    }
    s
}

/// Run like a transaction: parse, exec, roll back on any error.
fn run(
    s: &mut MemoryState,
    h: u64,
    caller: Address,
    module: u32,
    method: u32,
    args: &[u8],
) -> Result<Vec<u8>, NativeError> {
    let op = Op::parse(module, method, args)?;
    let e = env(h);
    let mut j = Journaled::new(s);
    let mark = j.checkpoint();
    let mut dm = DepositMeter::new(u128::MAX);
    let r = {
        let mut ctx = Ctx {
            state: &mut j,
            deposits: &mut dm,
            payer: caller,
            caller,
            env: &e,
        };
        op.exec(&mut ctx)
    };
    if r.is_err() {
        j.rollback(mark);
    }
    r
}

type Snap = (Vec<(Address, Account)>, Vec<(Address, Vec<u8>, Vec<u8>)>);

/// Full comparable snapshot of a state (accounts + every slot).
fn snap(s: &MemoryState) -> Snap {
    (
        s.accounts().map(|(a, x)| (*a, x.clone())).collect(),
        s.slots()
            .map(|(a, k, v)| (*a, k.to_vec(), v.to_vec()))
            .collect(),
    )
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn short(b: &[u8]) -> Vec<u8> {
    let mut v = vec![b.len() as u8];
    v.extend_from_slice(b);
    v
}

/// Module-account deposit invariant: deposit == Σ ledger == PER_BYTE · Σ slot bytes.
fn module_deposits_ok(s: &MemoryState, module: u32) {
    let m = module_address(module);
    let mut bytes = 0u128;
    let mut ledger = 0u128;
    for (k, v) in s.storage_of(&m) {
        bytes += deposit::slot_bytes(k.len(), v.len()).unwrap();
        ledger += deposit::slot_record(s, &m, k).unwrap().unwrap().amount;
    }
    assert_eq!(s.account(&m).storage_deposit.0, bytes * deposit::PER_BYTE);
    assert_eq!(ledger, bytes * deposit::PER_BYTE);
}

// ------------------------------------------------------------------ tokens

fn create_args(salt: u8, max: u128, initial: u128, flags: u8, pb: u64, pc: u128) -> Vec<u8> {
    cat(&[
        &[salt; 32],
        &[6],
        &max.to_le_bytes(),
        &initial.to_le_bytes(),
        &[flags],
        &pb.to_le_bytes(),
        &pc.to_le_bytes(),
        &short(b"Gold"),
        &short(b"GLD"),
    ])
}

fn token(s: &mut MemoryState, who: Address, max: u128, initial: u128, flags: u8) -> [u8; 32] {
    let id = run(
        s,
        10,
        who,
        TOKENS,
        tokens::methods::CREATE,
        &create_args(1, max, initial, flags, 0, 0),
    )
    .unwrap();
    id.try_into().unwrap()
}

fn tbal(s: &MemoryState, id: &[u8; 32], who: &Address) -> u128 {
    tokens::balance(s, id, who).unwrap()
}

fn amt(v: u128) -> [u8; 16] {
    v.to_le_bytes()
}

#[test]
fn token_create_mint_cap_transfer_burn() {
    let mut s = state(&[A, B]);
    let id = token(&mut s, A, 1_000, 100, tokens::FLAG_MINTABLE);
    assert_eq!(id, tokens::token_id(&A, &[1; 32]));
    assert_eq!(tbal(&s, &id, &A), 100);
    // Same creator + salt: exists.
    assert_eq!(
        run(&mut s, 10, A, TOKENS, 1, &create_args(1, 5, 0, 0, 0, 0)),
        Err(NativeError::Exists)
    );
    // Mint: only the creator; never above max_supply.
    let mint = |to: &Address, v: u128| cat(&[&id, &to.0, &amt(v)]);
    assert_eq!(
        run(&mut s, 10, B, TOKENS, tokens::methods::MINT, &mint(&B, 1)),
        Err(NativeError::Unauthorized)
    );
    run(&mut s, 10, A, TOKENS, tokens::methods::MINT, &mint(&B, 900)).unwrap();
    assert_eq!(
        run(&mut s, 10, A, TOKENS, tokens::methods::MINT, &mint(&B, 1)),
        Err(NativeError::CapExceeded)
    );
    assert_eq!(
        run(
            &mut s,
            10,
            A,
            TOKENS,
            tokens::methods::MINT,
            &mint(&B, u128::MAX)
        ),
        Err(NativeError::CapExceeded)
    );
    // Transfer and burn.
    let xfer = cat(&[&id, &C.0, &amt(50)]);
    run(&mut s, 10, B, TOKENS, tokens::methods::TRANSFER, &xfer).unwrap();
    assert_eq!(tbal(&s, &id, &B), 850);
    assert_eq!(tbal(&s, &id, &C), 50);
    assert_eq!(
        run(
            &mut s,
            10,
            C,
            TOKENS,
            tokens::methods::TRANSFER,
            &cat(&[&id, &A.0, &amt(51)])
        ),
        Err(NativeError::InsufficientBalance)
    );
    run(
        &mut s,
        10,
        C,
        TOKENS,
        tokens::methods::BURN,
        &cat(&[&id, &amt(50)]),
    )
    .unwrap();
    let info = tokens::load(&s, &id).unwrap();
    assert_eq!(info.supply, 950);
    assert_eq!(tbal(&s, &id, &C), 0);
    // A zero balance frees its slot (deposit refunded to its payer).
    assert!(
        s.storage(&module_address(TOKENS), &tokens::balance_key(&C, &id))
            .is_none()
    );
    module_deposits_ok(&s, TOKENS);
    // Not mintable: no one can mint.
    let fixed = run(&mut s, 10, B, TOKENS, 1, &create_args(2, 10, 10, 0, 0, 0)).unwrap();
    assert_eq!(
        run(&mut s, 10, B, TOKENS, 2, &cat(&[&fixed, &B.0, &amt(1)])),
        Err(NativeError::Unauthorized)
    );
}

#[test]
fn token_static_checks() {
    let bad = [
        create_args(1, 0, 0, 0, 0, 0),                // zero max supply
        create_args(1, 5, 6, 0, 0, 0),                // initial above max
        create_args(1, 5, 0, 4, 0, 0),                // unknown flag
        create_args(1, 5, 0, 0, 10, 1),               // period cap without mint role
        create_args(1, 5, 0, 1, 10, 0),               // period without cap
        cat(&[&create_args(1, 5, 0, 0, 0, 0), &[0]]), // trailing byte
    ];
    for b in bad {
        assert_eq!(Op::parse(TOKENS, 1, &b), Err(NativeError::BadArgs));
    }
    let mut name = create_args(1, 5, 0, 0, 0, 0);
    let l = name.len();
    name[l - 2] = b'\n'; // control char in the symbol
    assert_eq!(Op::parse(TOKENS, 1, &name), Err(NativeError::BadArgs));
    // Reserved / zero recipients.
    for to in [
        Address([0; 32]),
        module_address(TOKENS),
        bbc_consensus::miner_pool_address(),
    ] {
        assert_eq!(
            Op::parse(TOKENS, 4, &cat(&[&[1; 32], &to.0, &amt(1)])),
            Err(NativeError::BadArgs)
        );
    }
    assert_eq!(
        Op::parse(TOKENS, 4, &cat(&[&[1; 32], &B.0, &amt(0)])),
        Err(NativeError::BadArgs)
    );
    assert_eq!(Op::parse(TOKENS, 99, &[]), Err(NativeError::UnknownMethod));
    assert_eq!(Op::parse(5, 0, &[]), Err(NativeError::UnknownModule));
}

#[test]
fn token_period_mint_cap() {
    let mut s = state(&[A]);
    let id: [u8; 32] = run(
        &mut s,
        10,
        A,
        TOKENS,
        1,
        &create_args(1, 1_000, 0, tokens::FLAG_MINTABLE, 100, 30),
    )
    .unwrap()
    .try_into()
    .unwrap();
    let mint = |v: u128| cat(&[&id, &A.0, &amt(v)]);
    run(&mut s, 10, A, TOKENS, 2, &mint(20)).unwrap();
    run(&mut s, 99, A, TOKENS, 2, &mint(10)).unwrap();
    assert_eq!(
        run(&mut s, 99, A, TOKENS, 2, &mint(1)),
        Err(NativeError::CapExceeded)
    );
    // New window at height 100.
    run(&mut s, 100, A, TOKENS, 2, &mint(30)).unwrap();
    assert_eq!(tokens::load(&s, &id).unwrap().supply, 60);
}

#[test]
fn token_allowances_are_exact_and_expire() {
    let mut s = state(&[A, B, C]);
    let id = token(&mut s, A, 1_000, 1_000, 0);
    let approve = |v: u128, exp: u64| cat(&[&id, &B.0, &amt(v), &exp.to_le_bytes()]);
    let from = |v: u128| cat(&[&id, &A.0, &C.0, &amt(v)]);
    assert_eq!(
        run(&mut s, 10, B, TOKENS, 6, &from(1)),
        Err(NativeError::InsufficientAllowance)
    );
    assert_eq!(
        run(&mut s, 10, A, TOKENS, 5, &approve(10, 9)),
        Err(NativeError::Expired)
    );
    run(&mut s, 10, A, TOKENS, 5, &approve(10, 20)).unwrap();
    // Overwrite, never add.
    run(&mut s, 10, A, TOKENS, 5, &approve(7, 20)).unwrap();
    assert_eq!(
        run(&mut s, 10, B, TOKENS, 6, &from(8)),
        Err(NativeError::InsufficientAllowance)
    );
    run(&mut s, 10, B, TOKENS, 6, &from(5)).unwrap();
    assert_eq!(tbal(&s, &id, &C), 5);
    let left = run(&mut s, 10, C, TOKENS, 10, &cat(&[&id, &A.0, &B.0])).unwrap();
    assert_eq!(&left[..16], &amt(2));
    // Expired at height 21.
    assert_eq!(
        run(&mut s, 21, B, TOKENS, 6, &from(1)),
        Err(NativeError::Expired)
    );
    // Self-approval refused; revoke deletes.
    assert_eq!(
        run(
            &mut s,
            10,
            B,
            TOKENS,
            5,
            &cat(&[&id, &B.0, &amt(1), &20u64.to_le_bytes()])
        ),
        Err(NativeError::Unauthorized)
    );
    run(&mut s, 10, A, TOKENS, 5, &approve(0, 0)).unwrap();
    assert_eq!(
        run(&mut s, 10, B, TOKENS, 6, &from(1)),
        Err(NativeError::InsufficientAllowance)
    );
    module_deposits_ok(&s, TOKENS);
}

#[test]
fn token_freeze_blocks_every_movement() {
    let mut s = state(&[A, B]);
    let id = token(
        &mut s,
        A,
        1_000,
        1_000,
        tokens::FLAG_FREEZABLE | tokens::FLAG_MINTABLE,
    );
    run(&mut s, 10, A, TOKENS, 4, &cat(&[&id, &B.0, &amt(10)])).unwrap();
    let freeze = |f: u8| cat(&[&id, &B.0, &[f]]);
    assert_eq!(
        run(&mut s, 10, B, TOKENS, 7, &freeze(1)),
        Err(NativeError::Unauthorized)
    );
    run(&mut s, 10, A, TOKENS, 7, &freeze(1)).unwrap();
    assert_eq!(
        run(&mut s, 10, B, TOKENS, 4, &cat(&[&id, &A.0, &amt(1)])),
        Err(NativeError::Frozen)
    );
    assert_eq!(
        run(&mut s, 10, A, TOKENS, 4, &cat(&[&id, &B.0, &amt(1)])),
        Err(NativeError::Frozen)
    );
    assert_eq!(
        run(&mut s, 10, B, TOKENS, 3, &cat(&[&id, &amt(1)])),
        Err(NativeError::Frozen)
    );
    run(&mut s, 10, A, TOKENS, 7, &freeze(0)).unwrap();
    run(&mut s, 10, B, TOKENS, 4, &cat(&[&id, &A.0, &amt(1)])).unwrap();
    // Not freezable: no freeze role.
    let other = run(&mut s, 10, A, TOKENS, 1, &create_args(9, 5, 5, 0, 0, 0)).unwrap();
    assert_eq!(
        run(&mut s, 10, A, TOKENS, 7, &cat(&[&other, &B.0, &[1]])),
        Err(NativeError::Unauthorized)
    );
}

// ------------------------------------------------------------------ NFTs

fn nbal(s: &mut MemoryState, owner: &Address, coll: &[u8; 32], id: u64) -> u128 {
    let r = run(
        s,
        10,
        A,
        NFTS,
        nfts::methods::BALANCE_OF,
        &cat(&[&owner.0, coll, &id.to_le_bytes()]),
    )
    .unwrap();
    u128::from_le_bytes(r.try_into().unwrap())
}

fn collection(s: &mut MemoryState, who: Address, salt: u8, flags: u8) -> [u8; 32] {
    run(
        s,
        10,
        who,
        NFTS,
        nfts::methods::CREATE_COLLECTION,
        &cat(&[
            &[salt; 32],
            &[flags],
            &250u16.to_le_bytes(),
            &[0; 32],
            &short(b"Swords"),
        ]),
    )
    .unwrap()
    .try_into()
    .unwrap()
}

fn mint_to(coll: &[u8; 32], to: &Address, id: u64, amount: u128, meta: [u8; 32]) -> Vec<u8> {
    cat(&[coll, &to.0, &id.to_le_bytes(), &amt(amount), &meta])
}

#[test]
fn default_collection_mint_matches_the_game_abi() {
    // Game example: MINT(to ‖ id) from the contract mints into its default collection.
    let game = Address([0x6a; 32]);
    let mut s = state(&[A]);
    let args = cat(&[&A.0, &7u64.to_le_bytes()]);
    let mut j = Journaled::new(&mut s);
    let e = env(10);
    let mut dm = DepositMeter::new(u128::MAX);
    let mut ctx = Ctx {
        state: &mut j,
        deposits: &mut dm,
        payer: A,
        caller: game,
        env: &e,
    };
    Op::parse(NFTS, nfts::methods::MINT, &args)
        .unwrap()
        .exec(&mut ctx)
        .unwrap();
    // Same id again: refused (unique).
    assert_eq!(
        Op::parse(NFTS, 1, &args).unwrap().exec(&mut ctx),
        Err(NativeError::Exists)
    );
    drop(j);
    let coll = nfts::collection_id(&game, &[0; 32]);
    let owner = run(
        &mut s,
        10,
        B,
        NFTS,
        nfts::methods::OWNER_OF,
        &cat(&[&coll, &7u64.to_le_bytes()]),
    )
    .unwrap();
    assert_eq!(owner, A.0.to_vec());
    let c = nfts::load_collection(&s, &coll).unwrap();
    assert_eq!((c.creator, c.flags, c.royalty_bps), (game, 0, 0));
    // The storage deposit was paid by the transaction sender (A), not the contract.
    assert!(s.account(&A).balance.0 < 10u128.pow(22));
    module_deposits_ok(&s, NFTS);
}

#[test]
fn items_unique_semi_soulbound_metadata() {
    let mut s = state(&[A, B, C]);
    let u = collection(&mut s, A, 1, 0);
    let sf = collection(&mut s, A, 2, nfts::FLAG_SEMI_FUNGIBLE);
    let sb = collection(&mut s, A, 3, nfts::FLAG_SOULBOUND);
    // Only the creator mints.
    assert_eq!(
        run(&mut s, 10, B, NFTS, 4, &mint_to(&u, &B, 1, 1, [0; 32])),
        Err(NativeError::Unauthorized)
    );
    assert_eq!(
        run(&mut s, 10, A, NFTS, 4, &mint_to(&u, &B, 1, 2, [0; 32])),
        Err(NativeError::CapExceeded)
    );
    run(&mut s, 10, A, NFTS, 4, &mint_to(&u, &B, 1, 1, [5; 32])).unwrap();
    run(&mut s, 10, A, NFTS, 4, &mint_to(&sf, &B, 9, 100, [6; 32])).unwrap();
    run(&mut s, 10, A, NFTS, 4, &mint_to(&sf, &C, 9, 50, [0; 32])).unwrap();
    assert_eq!(
        run(&mut s, 10, A, NFTS, 4, &mint_to(&sf, &C, 9, 1, [7; 32])),
        Err(NativeError::WrongState)
    );
    run(&mut s, 10, A, NFTS, 4, &mint_to(&sb, &B, 1, 1, [0; 32])).unwrap();
    // Transfers.
    let xfer = |coll: &[u8; 32], id: u64, to: &Address, a: u128| {
        cat(&[coll, &id.to_le_bytes(), &to.0, &amt(a)])
    };
    run(&mut s, 10, B, NFTS, 5, &xfer(&u, 1, &C, 1)).unwrap();
    assert_eq!(
        run(&mut s, 10, B, NFTS, 2, &cat(&[&u, &1u64.to_le_bytes()])).unwrap(),
        C.0.to_vec()
    );
    assert_eq!(
        run(&mut s, 10, B, NFTS, 5, &xfer(&u, 1, &A, 1)),
        Err(NativeError::InsufficientBalance)
    );
    run(&mut s, 10, B, NFTS, 5, &xfer(&sf, 9, &C, 40)).unwrap();
    assert_eq!(nbal(&mut s, &C, &sf, 9), 90);
    assert_eq!(
        run(&mut s, 10, B, NFTS, 5, &xfer(&sb, 1, &C, 1)),
        Err(NativeError::Soulbound)
    );
    // Soulbound can still be burned by its holder; a burned unique id is never re-minted.
    run(
        &mut s,
        10,
        B,
        NFTS,
        6,
        &cat(&[&sb, &1u64.to_le_bytes(), &amt(1)]),
    )
    .unwrap();
    assert_eq!(
        run(&mut s, 10, A, NFTS, 4, &mint_to(&sb, &B, 1, 1, [0; 32])),
        Err(NativeError::Exists)
    );
    // Metadata: creator-only, one-way freeze.
    let meta = |m: u8, f: u8| cat(&[&u, &1u64.to_le_bytes(), &[m; 32], &[f]]);
    assert_eq!(
        run(&mut s, 10, B, NFTS, 7, &meta(8, 0)),
        Err(NativeError::Unauthorized)
    );
    run(&mut s, 10, A, NFTS, 7, &meta(8, 1)).unwrap();
    assert_eq!(
        run(&mut s, 10, A, NFTS, 7, &meta(9, 0)),
        Err(NativeError::Frozen)
    );
    let item = run(&mut s, 10, A, NFTS, 14, &cat(&[&u, &1u64.to_le_bytes()])).unwrap();
    assert_eq!(&item[16..48], &[8; 32]);
    module_deposits_ok(&s, NFTS);
}

#[test]
fn locked_items_cannot_move_until_unlocked() {
    let mut s = state(&[A, B, C]);
    let u = collection(&mut s, A, 1, 0);
    run(&mut s, 10, A, NFTS, 4, &mint_to(&u, &B, 1, 1, [0; 32])).unwrap();
    let game = Address([0x6a; 32]);
    let lock = cat(&[&u, &1u64.to_le_bytes(), &game.0, &50u64.to_le_bytes()]);
    assert_eq!(
        run(&mut s, 10, C, NFTS, 8, &lock),
        Err(NativeError::InsufficientBalance)
    );
    run(&mut s, 10, B, NFTS, 8, &lock).unwrap();
    assert_eq!(run(&mut s, 10, B, NFTS, 8, &lock), Err(NativeError::Locked));
    let xfer = cat(&[&u, &1u64.to_le_bytes(), &C.0, &amt(1)]);
    assert_eq!(run(&mut s, 10, B, NFTS, 5, &xfer), Err(NativeError::Locked));
    assert_eq!(
        run(
            &mut s,
            10,
            B,
            NFTS,
            6,
            &cat(&[&u, &1u64.to_le_bytes(), &amt(1)])
        ),
        Err(NativeError::Locked)
    );
    let unlock = cat(&[&B.0, &u, &1u64.to_le_bytes()]);
    assert_eq!(
        run(&mut s, 50, B, NFTS, 9, &unlock),
        Err(NativeError::TooEarly)
    );
    assert_eq!(
        run(&mut s, 10, C, NFTS, 9, &unlock),
        Err(NativeError::Unauthorized)
    );
    // The locker may unlock any time.
    run(&mut s, 10, game, NFTS, 9, &unlock).unwrap();
    run(&mut s, 10, B, NFTS, 8, &lock).unwrap();
    // The holder only after `until`.
    run(&mut s, 51, B, NFTS, 9, &unlock).unwrap();
    run(&mut s, 51, B, NFTS, 5, &xfer).unwrap();
}

fn asset_item(coll: &[u8; 32], id: u64, a: u128) -> Vec<u8> {
    cat(&[&[2], coll, &id.to_le_bytes(), &amt(a)])
}
fn asset_token(id: &[u8; 32], a: u128) -> Vec<u8> {
    cat(&[&[1], id, &amt(a)])
}
fn asset_bbc(a: u128) -> Vec<u8> {
    cat(&[&[3], &amt(a)])
}

#[test]
fn atomic_swaps_move_both_legs_or_nothing() {
    let mut s = state(&[A, B, C]);
    let u = collection(&mut s, A, 1, 0);
    run(&mut s, 10, A, NFTS, 4, &mint_to(&u, &A, 1, 1, [0; 32])).unwrap();
    let gold = token(&mut s, B, 1_000, 1_000, 0);
    // A offers sword #1 for 300 GLD, to anyone, until height 30.
    let offer = |salt: u8, give: &[u8], want: &[u8], taker: &Address| {
        cat(&[&[salt; 32], give, want, &taker.0, &30u64.to_le_bytes()])
    };
    let oid: [u8; 32] = run(
        &mut s,
        10,
        A,
        NFTS,
        10,
        &offer(
            1,
            &asset_item(&u, 1, 1),
            &asset_token(&gold, 300),
            &Address([0; 32]),
        ),
    )
    .unwrap()
    .try_into()
    .unwrap();
    // The maker cannot take its own offer; C has no GLD: nothing moves.
    assert_eq!(
        run(&mut s, 10, A, NFTS, 12, &oid),
        Err(NativeError::Unauthorized)
    );
    let before = snap(&s);
    assert_eq!(
        run(&mut s, 10, C, NFTS, 12, &oid),
        Err(NativeError::InsufficientBalance)
    );
    assert_eq!(snap(&s), before, "failed accept leaves no trace");
    // Expired.
    assert_eq!(
        run(&mut s, 31, B, NFTS, 12, &oid),
        Err(NativeError::Expired)
    );
    run(&mut s, 10, B, NFTS, 12, &oid).unwrap();
    assert_eq!(nbal(&mut s, &B, &u, 1), 1);
    assert_eq!(tbal(&s, &gold, &A), 300);
    assert_eq!(tbal(&s, &gold, &B), 700);
    // One-shot.
    assert_eq!(
        run(&mut s, 10, B, NFTS, 12, &oid),
        Err(NativeError::NotFound)
    );
    // Item for BBC, restricted taker; the maker's item moved away meanwhile → fails.
    let oid2: [u8; 32] = run(
        &mut s,
        10,
        B,
        NFTS,
        10,
        &offer(2, &asset_item(&u, 1, 1), &asset_bbc(5_000), &C),
    )
    .unwrap()
    .try_into()
    .unwrap();
    assert_eq!(
        run(&mut s, 10, A, NFTS, 12, &oid2),
        Err(NativeError::Unauthorized)
    );
    let total = s.total_native().unwrap();
    let (bb, cb) = (s.account(&B).balance.0, s.account(&C).balance.0);
    run(&mut s, 10, C, NFTS, 12, &oid2).unwrap();
    // B gets the 5,000 plus the storage deposits of the slots that were freed (its offer
    // and its emptied holding); C pays 5,000 plus the deposit of its new holding.
    assert!(s.account(&B).balance.0 - bb > 5_000);
    assert!(cb - s.account(&C).balance.0 > 5_000);
    assert_eq!(s.total_native().unwrap(), total, "BBC conserved");
    assert_eq!(nbal(&mut s, &C, &u, 1), 1);
    // Cancel: maker only.
    let oid3: [u8; 32] = run(
        &mut s,
        10,
        C,
        NFTS,
        10,
        &offer(3, &asset_item(&u, 1, 1), &asset_bbc(1), &Address([0; 32])),
    )
    .unwrap()
    .try_into()
    .unwrap();
    assert_eq!(
        run(&mut s, 10, A, NFTS, 11, &oid3),
        Err(NativeError::Unauthorized)
    );
    run(&mut s, 10, C, NFTS, 11, &oid3).unwrap();
    module_deposits_ok(&s, NFTS);
    module_deposits_ok(&s, TOKENS);
}

// ------------------------------------------------------------------ channels

struct Player {
    kp: MlDsa65Keypair,
    addr: Address,
}

fn player(seed: u8) -> Player {
    let kp = MlDsa65Keypair::from_seed(&[seed; 32]);
    let addr = Address::from_public_key(SigScheme::MlDsa65, &kp.public_key());
    Player { kp, addr }
}

fn keyed(s: &mut MemoryState, p: &Player) {
    s.set_account(
        p.addr,
        Account {
            balance: Amount(10u128.pow(22)),
            auth_key: Some((1, p.kp.public_key())),
            ..Default::default()
        },
    );
}

fn open_args(salt: u8, parts: &[(Address, u128)]) -> Vec<u8> {
    let mut v = cat(&[
        &[salt; 32],
        &[0x5e; 32],
        &240u64.to_le_bytes(),
        &[parts.len() as u8],
    ]);
    for (a, d) in parts {
        v.extend_from_slice(&a.0);
        v.extend_from_slice(&d.to_le_bytes());
    }
    v
}

fn signed_state(ch: &[u8; 32], seq: u64, fin: bool, bal: &[u128], signers: &[&Player]) -> Vec<u8> {
    let st = channels::State {
        seq,
        final_: fin,
        balances: bal.to_vec(),
    };
    let e = env(0);
    let d = channels::state_digest(e.chain_id, &e.genesis_id.0, ch, &[0x5e; 32], &st);
    let mut v = cat(&[ch, &seq.to_le_bytes(), &[u8::from(fin), bal.len() as u8]]);
    for b in bal {
        v.extend_from_slice(&b.to_le_bytes());
    }
    for p in signers {
        let pk = p.kp.public_key();
        let sig =
            p.kp.sign_deterministic(&d, contexts::CHANNEL_STATE)
                .unwrap();
        v.push(1);
        v.extend_from_slice(&(pk.len() as u16).to_le_bytes());
        v.extend_from_slice(&pk);
        v.extend_from_slice(&(sig.len() as u16).to_le_bytes());
        v.extend_from_slice(&sig);
    }
    v
}

#[test]
fn channel_open_join_cooperative_close() {
    let (p, q) = (player(1), player(2));
    let mut s = MemoryState::default();
    keyed(&mut s, &p);
    keyed(&mut s, &q);
    let total = s.total_native().unwrap();
    let escrow = module_address(CHANNELS);
    let args = open_args(1, &[(p.addr, 600), (q.addr, 400)]);
    // A non-participant cannot open it for others.
    assert_eq!(
        run(&mut s, 10, A, CHANNELS, 1, &args),
        Err(NativeError::Unauthorized)
    );
    let ch: [u8; 32] = run(&mut s, 10, p.addr, CHANNELS, 1, &args)
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(s.account(&escrow).balance.0, 600);
    // Not active yet: no states.
    let st = signed_state(&ch, 1, true, &[300, 700], &[&p, &q]);
    assert_eq!(
        run(&mut s, 10, p.addr, CHANNELS, 4, &st),
        Err(NativeError::WrongState)
    );
    run(&mut s, 11, q.addr, CHANNELS, 2, &ch).unwrap();
    assert_eq!(
        run(&mut s, 11, q.addr, CHANNELS, 2, &ch),
        Err(NativeError::WrongState)
    );
    assert_eq!(s.account(&escrow).balance.0, 1_000);
    // Wrong signer order / forged signature / non-conserving balances fail.
    let swapped = signed_state(&ch, 1, true, &[300, 700], &[&q, &p]);
    assert_eq!(
        run(&mut s, 12, p.addr, CHANNELS, 4, &swapped),
        Err(NativeError::BadSignature)
    );
    let inflated = signed_state(&ch, 1, true, &[300, 701], &[&p, &q]);
    assert_eq!(
        run(&mut s, 12, p.addr, CHANNELS, 4, &inflated),
        Err(NativeError::WrongState)
    );
    let (pb, qb) = (s.account(&p.addr).balance.0, s.account(&q.addr).balance.0);
    run(&mut s, 12, A, CHANNELS, 4, &st).unwrap();
    assert_eq!(s.account(&p.addr).balance.0 - pb, 300);
    // q's JOIN grew the record (balances added), so q became its deposit payer (p was
    // refunded then) and now gets 700 plus that deposit back.
    let rec_deposit = s.account(&q.addr).balance.0 - qb - 700;
    assert!(rec_deposit > 0 && rec_deposit % deposit::PER_BYTE == 0);
    assert_eq!(s.account(&escrow).balance.0, 0);
    assert_eq!(s.total_native().unwrap(), total);
    assert_eq!(
        run(&mut s, 12, A, CHANNELS, 8, &ch),
        Err(NativeError::NotFound)
    );
    module_deposits_ok(&s, CHANNELS);
}

#[test]
fn channel_dispute_takes_the_highest_state_after_the_window() {
    let (p, q) = (player(1), player(2));
    let mut s = MemoryState::default();
    keyed(&mut s, &p);
    keyed(&mut s, &q);
    let ch: [u8; 32] = run(
        &mut s,
        10,
        p.addr,
        CHANNELS,
        1,
        &open_args(1, &[(p.addr, 500), (q.addr, 500)]),
    )
    .unwrap()
    .try_into()
    .unwrap();
    run(&mut s, 10, q.addr, CHANNELS, 2, &ch).unwrap();
    // q starts closing on the deposits, hoping p is offline.
    assert_eq!(
        run(&mut s, 10, A, CHANNELS, 6, &ch),
        Err(NativeError::Unauthorized)
    );
    run(&mut s, 20, q.addr, CHANNELS, 6, &ch).unwrap();
    assert_eq!(
        run(&mut s, 259, A, CHANNELS, 7, &ch),
        Err(NativeError::TooEarly)
    );
    // p (or a watchtower) posts the latest co-signed state: seq 5.
    run(
        &mut s,
        100,
        A,
        CHANNELS,
        5,
        &signed_state(&ch, 5, false, &[900, 100], &[&p, &q]),
    )
    .unwrap();
    // An older state cannot replace it.
    assert_eq!(
        run(
            &mut s,
            101,
            q.addr,
            CHANNELS,
            5,
            &signed_state(&ch, 4, false, &[100, 900], &[&p, &q])
        ),
        Err(NativeError::Stale)
    );
    // The window restarted at height 100.
    assert_eq!(
        run(&mut s, 339, A, CHANNELS, 7, &ch),
        Err(NativeError::TooEarly)
    );
    let pb = s.account(&p.addr).balance.0;
    run(&mut s, 340, A, CHANNELS, 7, &ch).unwrap();
    assert_eq!(s.account(&p.addr).balance.0 - pb, 900);
    assert_eq!(s.account(&module_address(CHANNELS)).balance.0, 0);
}

#[test]
fn channel_dispute_extensions_are_bounded_to_two_windows() {
    // HoS W3-D: a participant holding many co-signed intermediate states submits them one
    // at a time just before each deadline. Extensions stop at close_start + 2 × window.
    let (p, q) = (player(1), player(2));
    let mut s = MemoryState::default();
    keyed(&mut s, &p);
    keyed(&mut s, &q);
    let ch: [u8; 32] = run(
        &mut s,
        10,
        p.addr,
        CHANNELS,
        1,
        &open_args(1, &[(p.addr, 500), (q.addr, 500)]),
    )
    .unwrap()
    .try_into()
    .unwrap();
    run(&mut s, 10, q.addr, CHANNELS, 2, &ch).unwrap();
    // q starts closing at 20 (window 240: deadline 260, cap 20 + 480 = 500).
    run(&mut s, 20, q.addr, CHANNELS, 6, &ch).unwrap();
    let deadline = |s: &MemoryState| channels::load(s, &ch).unwrap().deadline;
    assert_eq!(deadline(&s), 260);
    assert_eq!(channels::load(&s, &ch).unwrap().close_start, 20);
    let mut h = 259;
    for seq in 1..=6u64 {
        let r = run(
            &mut s,
            h,
            A,
            CHANNELS,
            5,
            &signed_state(&ch, seq, false, &[500, 500], &[&p, &q]),
        );
        if h >= deadline(&s) {
            // PB-09: past the (capped) deadline nothing extends it any more.
            assert_eq!(r, Err(NativeError::Expired), "seq {seq} at {h}");
            break;
        }
        r.unwrap();
        let d = deadline(&s);
        assert!(d <= 500, "extension past two windows: {d}");
        h = d.saturating_sub(1).max(h + 1);
    }
    assert_eq!(deadline(&s), 500);
    assert_eq!(
        run(&mut s, 499, A, CHANNELS, 7, &ch),
        Err(NativeError::TooEarly)
    );
    run(&mut s, 500, A, CHANNELS, 7, &ch).unwrap();
    assert_eq!(s.account(&module_address(CHANNELS)).balance.0, 0);
}

#[test]
fn channel_submit_state_after_the_deadline_is_refused() {
    // PB-09: a fully co-signed higher state no longer lands once the dispute window is over.
    let (p, q) = (player(1), player(2));
    let mut s = MemoryState::default();
    keyed(&mut s, &p);
    keyed(&mut s, &q);
    let ch: [u8; 32] = run(
        &mut s,
        10,
        p.addr,
        CHANNELS,
        1,
        &open_args(1, &[(p.addr, 500), (q.addr, 500)]),
    )
    .unwrap()
    .try_into()
    .unwrap();
    run(&mut s, 10, q.addr, CHANNELS, 2, &ch).unwrap();
    run(&mut s, 20, q.addr, CHANNELS, 6, &ch).unwrap(); // deadline 260
    let late = signed_state(&ch, 3, false, &[900, 100], &[&p, &q]);
    // The last block of the window still accepts it...
    let early = signed_state(&ch, 2, false, &[600, 400], &[&p, &q]);
    run(&mut s, 259, A, CHANNELS, 5, &early).unwrap();
    // ...the window now ends at 259 + 240 (capped at 20 + 480 = 500): 499 is in, 500 is out.
    let d = channels::load(&s, &ch).unwrap().deadline;
    assert_eq!(d, 499);
    assert_eq!(
        run(&mut s, d, A, CHANNELS, 5, &late),
        Err(NativeError::Expired)
    );
    assert_eq!(
        run(&mut s, d + 50, A, CHANNELS, 5, &late),
        Err(NativeError::Expired)
    );
    assert_eq!(channels::load(&s, &ch).unwrap().seq, 2, "state unchanged");
    // SETTLE pays the state that made it in time.
    let pb = s.account(&p.addr).balance.0;
    run(&mut s, d, A, CHANNELS, 7, &ch).unwrap();
    assert_eq!(s.account(&p.addr).balance.0 - pb, 600);
}

#[test]
fn channel_record_round_trips_with_close_start() {
    let c = channels::Channel {
        phase: 2,
        rules: [7; 32],
        dispute_blocks: 240,
        parts: Vec::new(),
        seq: 3,
        balances: vec![1, 2],
        deadline: 400,
        close_start: 160,
    };
    let b = c.encode();
    assert_eq!(channels::Channel::decode(&b), Some(c));
    // The pre-W3-D layout (no close_start) is refused, not misread.
    assert_eq!(channels::Channel::decode(&b[..b.len() - 8]), None);
}

#[test]
fn channel_states_do_not_replay_across_chains_and_keys_are_bound() {
    let (p, q, r) = (player(1), player(2), player(3));
    let mut s = MemoryState::default();
    keyed(&mut s, &p);
    keyed(&mut s, &q);
    keyed(&mut s, &r);
    let ch: [u8; 32] = run(
        &mut s,
        10,
        p.addr,
        CHANNELS,
        1,
        &open_args(1, &[(p.addr, 1), (q.addr, 1)]),
    )
    .unwrap()
    .try_into()
    .unwrap();
    run(&mut s, 10, q.addr, CHANNELS, 2, &ch).unwrap();
    // Signed by an outsider's key in q's slot: refused.
    let wrong = signed_state(&ch, 1, true, &[2, 0], &[&p, &r]);
    assert_eq!(
        run(&mut s, 10, p.addr, CHANNELS, 4, &wrong),
        Err(NativeError::BadSignature)
    );
    // A digest for another chain id differs.
    let st = channels::State {
        seq: 1,
        final_: true,
        balances: vec![2, 0],
    };
    let e = env(0);
    assert_ne!(
        channels::state_digest(e.chain_id, &e.genesis_id.0, &ch, &[0x5e; 32], &st),
        channels::state_digest(e.chain_id + 1, &e.genesis_id.0, &ch, &[0x5e; 32], &st)
    );
    // A contract (no key) or an account that never registered a key cannot participate.
    let fresh = Address([0x44; 32]);
    assert_eq!(
        run(
            &mut s,
            10,
            p.addr,
            CHANNELS,
            1,
            &open_args(2, &[(p.addr, 1), (fresh, 1)])
        ),
        Err(NativeError::WrongState)
    );
}

#[test]
fn channel_cancel_refunds_joined_deposits() {
    let (p, q) = (player(1), player(2));
    let mut s = MemoryState::default();
    keyed(&mut s, &p);
    keyed(&mut s, &q);
    let total = s.total_native().unwrap();
    let ch: [u8; 32] = run(
        &mut s,
        10,
        p.addr,
        CHANNELS,
        1,
        &open_args(1, &[(p.addr, 70), (q.addr, 30)]),
    )
    .unwrap()
    .try_into()
    .unwrap();
    assert_eq!(
        run(&mut s, 10, q.addr, CHANNELS, 3, &ch),
        Err(NativeError::Unauthorized)
    );
    run(&mut s, 10, p.addr, CHANNELS, 3, &ch).unwrap();
    assert_eq!(s.account(&module_address(CHANNELS)).balance.0, 0);
    assert_eq!(s.total_native().unwrap(), total);
}

#[test]
fn channel_static_checks() {
    let one = open_args(1, &[(A, 1)]);
    assert_eq!(Op::parse(CHANNELS, 1, &one), Err(NativeError::BadArgs));
    let dup = open_args(1, &[(A, 1), (A, 1)]);
    assert_eq!(Op::parse(CHANNELS, 1, &dup), Err(NativeError::BadArgs));
    let zero = open_args(1, &[(A, 0), (B, 0)]);
    assert_eq!(Op::parse(CHANNELS, 1, &zero), Err(NativeError::BadArgs));
    let mut short_window = open_args(1, &[(A, 1), (B, 1)]);
    short_window[64..72].copy_from_slice(&5u64.to_le_bytes());
    assert_eq!(
        Op::parse(CHANNELS, 1, &short_window),
        Err(NativeError::BadArgs)
    );
    let parts: Vec<(Address, u128)> = (0..9u8).map(|i| (Address([i + 1; 32]), 1)).collect();
    assert_eq!(
        Op::parse(CHANNELS, 1, &open_args(1, &parts)),
        Err(NativeError::BadArgs)
    );
}

// ------------------------------------------------------------------ agents

fn register(name: &[u8], endpoint: &[u8]) -> Vec<u8> {
    let mut v = short(name);
    v.extend_from_slice(&[0x33; 32]);
    v.extend_from_slice(&(endpoint.len() as u16).to_le_bytes());
    v.extend_from_slice(endpoint);
    v
}

#[test]
fn agents_register_update_and_revoke_one_way() {
    let mut s = state(&[A]);
    run(
        &mut s,
        10,
        A,
        AGENTS,
        1,
        &register(b"trader-bot", b"https://bot.example/mcp"),
    )
    .unwrap();
    run(&mut s, 11, A, AGENTS, 1, &register(b"trader-bot v2", b"")).unwrap();
    let p = agents::Profile::decode(&run(&mut s, 11, B, AGENTS, 3, &A.0).unwrap()).unwrap();
    assert_eq!(
        (p.name.as_slice(), p.revoked, p.updated_at),
        (&b"trader-bot v2"[..], false, 11)
    );
    run(&mut s, 12, A, AGENTS, 2, &[]).unwrap();
    assert_eq!(
        run(&mut s, 12, A, AGENTS, 2, &[]),
        Err(NativeError::WrongState)
    );
    assert_eq!(
        run(&mut s, 13, A, AGENTS, 1, &register(b"again", b"")),
        Err(NativeError::WrongState)
    );
    assert!(agents::load(&s, &A).unwrap().unwrap().revoked);
    assert_eq!(
        run(&mut s, 13, B, AGENTS, 2, &[]),
        Err(NativeError::NotFound)
    );
    for bad in [
        register(b"", b""),
        register(b"x", b"http://insecure.example"),
        register(b"x", b"https://a b"),
        register(b"\x1b[31m", b""),
        register(&[b'a'; 65], b""),
    ] {
        assert_eq!(Op::parse(AGENTS, 1, &bad), Err(NativeError::BadArgs));
    }
    module_deposits_ok(&s, AGENTS);
}

// ------------------------------------------------------------------ invariants (proptest)

#[derive(Clone, Debug)]
enum Rnd {
    Mint(u8, u128),
    Xfer(u8, u8, u128),
    Burn(u8, u128),
    Approve(u8, u8, u128, u64),
    From(u8, u8, u8, u128),
    Freeze(u8, bool),
    ItemMint(u8, u64, u128),
    ItemXfer(u8, u8, u64, u128),
    ItemBurn(u8, u64, u128),
    Lock(u8, u64),
    Unlock(u8, u8, u64),
    Height(u64),
}

fn rnd() -> impl Strategy<Value = Rnd> {
    let who = 0u8..3;
    let a = 0u128..400;
    prop_oneof![
        (who.clone(), a.clone()).prop_map(|(w, a)| Rnd::Mint(w, a)),
        (who.clone(), who.clone(), a.clone()).prop_map(|(f, t, a)| Rnd::Xfer(f, t, a)),
        (who.clone(), a.clone()).prop_map(|(w, a)| Rnd::Burn(w, a)),
        (who.clone(), who.clone(), a.clone(), 0u64..40)
            .prop_map(|(o, sp, a, e)| Rnd::Approve(o, sp, a, e)),
        (who.clone(), who.clone(), who.clone(), a.clone())
            .prop_map(|(sp, o, t, a)| Rnd::From(sp, o, t, a)),
        (who.clone(), any::<bool>()).prop_map(|(w, f)| Rnd::Freeze(w, f)),
        (who.clone(), 0u64..4, a.clone()).prop_map(|(w, i, a)| Rnd::ItemMint(w, i, a)),
        (who.clone(), who.clone(), 0u64..4, a.clone())
            .prop_map(|(f, t, i, a)| Rnd::ItemXfer(f, t, i, a)),
        (who.clone(), 0u64..4, a.clone()).prop_map(|(w, i, a)| Rnd::ItemBurn(w, i, a)),
        (who.clone(), 0u64..4).prop_map(|(w, i)| Rnd::Lock(w, i)),
        (who.clone(), who.clone(), 0u64..4).prop_map(|(c, o, i)| Rnd::Unlock(c, o, i)),
        (0u64..20).prop_map(Rnd::Height),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 96, ..ProptestConfig::default() })]

    /// Random token/item operations never break: Σ balances == supply ≤ max_supply,
    /// Σ holdings == item supply (unique ⇒ ≤ 1 with a consistent owner index), the
    /// module deposit ledgers, and BBC conservation. Every failed call leaves no trace.
    #[test]
    fn native_state_invariants(ops in proptest::collection::vec(rnd(), 1..60)) {
        let users = [A, B, C];
        let mut s = state(&users);
        let total = s.total_native().unwrap();
        let tok = token(&mut s, A, 5_000, 1_000, tokens::FLAG_MINTABLE | tokens::FLAG_FREEZABLE);
        let semi = collection(&mut s, A, 1, nfts::FLAG_SEMI_FUNGIBLE);
        let uniq = collection(&mut s, A, 2, 0);
        let mut h = 10u64;
        for op in ops {
            let u = |i: u8| users[usize::from(i)];
            let before = snap(&s);
            let r = match op {
                Rnd::Mint(w, a) => run(&mut s, h, u(w), TOKENS, 2, &cat(&[&tok, &u(w).0, &amt(a)])),
                Rnd::Xfer(f, t, a) => run(&mut s, h, u(f), TOKENS, 4, &cat(&[&tok, &u(t).0, &amt(a)])),
                Rnd::Burn(w, a) => run(&mut s, h, u(w), TOKENS, 3, &cat(&[&tok, &amt(a)])),
                Rnd::Approve(o, sp, a, e) => run(&mut s, h, u(o), TOKENS, 5, &cat(&[&tok, &u(sp).0, &amt(a), &e.to_le_bytes()])),
                Rnd::From(sp, o, t, a) => run(&mut s, h, u(sp), TOKENS, 6, &cat(&[&tok, &u(o).0, &u(t).0, &amt(a)])),
                Rnd::Freeze(w, f) => run(&mut s, h, A, TOKENS, 7, &cat(&[&tok, &u(w).0, &[u8::from(f)]])),
                Rnd::ItemMint(w, i, a) => {
                    let coll = if i % 2 == 0 { semi } else { uniq };
                    let a = if i % 2 == 0 { a } else { 1 };
                    run(&mut s, h, A, NFTS, 4, &mint_to(&coll, &u(w), i, a, [0; 32]))
                }
                Rnd::ItemXfer(f, t, i, a) => {
                    let coll = if i % 2 == 0 { semi } else { uniq };
                    run(&mut s, h, u(f), NFTS, 5, &cat(&[&coll, &i.to_le_bytes(), &u(t).0, &amt(a)]))
                }
                Rnd::ItemBurn(w, i, a) => {
                    let coll = if i % 2 == 0 { semi } else { uniq };
                    run(&mut s, h, u(w), NFTS, 6, &cat(&[&coll, &i.to_le_bytes(), &amt(a)]))
                }
                Rnd::Lock(w, i) => {
                    let coll = if i % 2 == 0 { semi } else { uniq };
                    run(&mut s, h, u(w), NFTS, 8, &cat(&[&coll, &i.to_le_bytes(), &C.0, &(h + 5).to_le_bytes()]))
                }
                Rnd::Unlock(c, o, i) => {
                    let coll = if i % 2 == 0 { semi } else { uniq };
                    run(&mut s, h, u(c), NFTS, 9, &cat(&[&u(o).0, &coll, &i.to_le_bytes()]))
                }
                Rnd::Height(d) => { h += d; Ok(Vec::new()) }
            };
            match r {
                Err(NativeError::BadArgs) | Ok(_) => {}
                Err(e) => {
                    prop_assert!(e.is_state_dependent(), "integrity error {e:?}");
                    prop_assert_eq!(snap(&s), before, "failed call left state behind");
                }
            }
            // Token invariant.
            let info = tokens::load(&s, &tok).unwrap();
            let sum: u128 = users.iter().map(|w| tbal(&s, &tok, w)).sum();
            prop_assert_eq!(sum, info.supply);
            prop_assert!(info.supply <= info.max_supply);
            // Item invariants.
            for i in 0..4u64 {
                let coll = if i % 2 == 0 { semi } else { uniq };
                let it = run(&mut s, h, A, NFTS, 14, &cat(&[&coll, &i.to_le_bytes()]));
                let supply = it.map_or(0, |b| u128::from_le_bytes(b[..16].try_into().unwrap()));
                let held: Vec<u128> = users.iter().map(|w| nbal(&mut s, w, &coll, i)).collect();
                prop_assert_eq!(held.iter().sum::<u128>(), supply);
                if coll == uniq {
                    prop_assert!(supply <= 1);
                    let owner = run(&mut s, h, A, NFTS, 2, &cat(&[&coll, &i.to_le_bytes()]));
                    match held.iter().position(|x| *x == 1) {
                        Some(k) => prop_assert_eq!(owner.unwrap(), users[k].0.to_vec()),
                        None => prop_assert!(owner.is_err()),
                    }
                }
            }
            module_deposits_ok(&s, TOKENS);
            module_deposits_ok(&s, NFTS);
            prop_assert_eq!(s.total_native().unwrap(), total);
        }
    }

    /// Arbitrary bytes never panic the parsers, and anything that parses re-executes
    /// deterministically (same input state ⇒ same result and same output state).
    #[test]
    fn parsers_total_and_exec_deterministic(module in 0u32..7, method in 0u32..17, args in proptest::collection::vec(any::<u8>(), 0..200)) {
        if let Ok(op) = Op::parse(module, method, &args) {
            let mut s1 = state(&[A, B]);
            let mut s2 = s1.clone();
            let r1 = run(&mut s1, 10, A, module, method, &args);
            let r2 = run(&mut s2, 10, A, module, method, &args);
            prop_assert_eq!(r1, r2);
            prop_assert_eq!(snap(&s1), snap(&s2));
            prop_assert!(op.gas() > 0);
        }
    }
}
