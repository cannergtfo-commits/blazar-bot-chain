//! The SDK example contracts (compiled to wasm32v1-none by scripts/build-contracts.sh)
//! executed end-to-end through the real VM and the journaled host.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use bbc_contract_sdk::abi::status;
use bbc_types::{Address, Amount};
use bbc_vm::memory_host::MemoryHost;
use bbc_vm::{CallContext, CallRequest, GasMeter, Vm, VmError, VmLimits, WasmiVm, validate};

const TOKEN: &[u8] = include_bytes!("fixtures/token.wasm");
const NFT: &[u8] = include_bytes!("fixtures/nft.wasm");
const GAME: &[u8] = include_bytes!("fixtures/game.wasm");
const HTLC: &[u8] = include_bytes!("fixtures/htlc.wasm");

const C: Address = Address([0xC0; 32]);
const ALICE: Address = Address([1; 32]);
const BOB: Address = Address([2; 32]);

fn run(
    host: &mut MemoryHost,
    code: &[u8],
    caller: Address,
    entry: &str,
    args: &[u8],
) -> Result<Vec<u8>, VmError> {
    let vm = WasmiVm::new(VmLimits::default()).unwrap();
    let ctx = CallContext {
        caller,
        contract: C,
        value: Amount(0),
        height: 1,
        timestamp: 1,
        depth: 0,
    };
    let mut gas = GasMeter::new(5_000_000);
    vm.call(
        &CallRequest { code, entry, args },
        &ctx,
        host,
        &mut gas,
        &VmLimits::default(),
    )
    .map(|o| o.output)
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn revert_code(r: Result<Vec<u8>, VmError>) -> u32 {
    match r {
        Err(VmError::Revert(d)) => u32::from_le_bytes(d.try_into().unwrap()),
        other => panic!("expected revert, got {other:?}"),
    }
}

#[test]
fn fixtures_pass_the_validator() {
    for (name, code, entries) in [
        (
            "token",
            TOKEN,
            &[
                "init",
                "transfer",
                "approve",
                "transfer_from",
                "mint",
                "balance_of",
                "allowance",
                "total_supply",
            ][..],
        ),
        (
            "nft",
            NFT,
            &[
                "init",
                "mint",
                "transfer",
                "burn",
                "set_lock",
                "owner_of",
                "meta_of",
                "is_locked",
            ][..],
        ),
        (
            "game",
            GAME,
            &["init", "join", "step", "attack", "player"][..],
        ),
        (
            "htlc",
            HTLC,
            &["lock", "claim", "refund", "get", "next_nonce", "swap_id"][..],
        ),
    ] {
        let info = validate(code, &VmLimits::default()).unwrap_or_else(|e| panic!("{name}: {e}"));
        for e in entries {
            assert!(
                info.entries.iter().any(|x| x == e),
                "{name} missing entry {e}"
            );
        }
    }
}

#[test]
fn token_end_to_end() {
    let mut h = MemoryHost::new();
    run(
        &mut h,
        TOKEN,
        ALICE,
        "init",
        &cat(&[&1000u128.to_le_bytes(), &5000u128.to_le_bytes()]),
    )
    .unwrap();
    run(
        &mut h,
        TOKEN,
        ALICE,
        "transfer",
        &cat(&[&BOB.0, &250u128.to_le_bytes()]),
    )
    .unwrap();
    let bal = |h: &mut MemoryHost, a: &Address| {
        u128::from_le_bytes(
            run(h, TOKEN, BOB, "balance_of", &a.0)
                .unwrap()
                .try_into()
                .unwrap(),
        )
    };
    assert_eq!((bal(&mut h, &ALICE), bal(&mut h, &BOB)), (750, 250));
    let before = h.storage.clone();
    let events = h.events.len();
    // overdraft reverts with Error::Insufficient (6) and changes nothing
    let r = run(
        &mut h,
        TOKEN,
        BOB,
        "transfer",
        &cat(&[&ALICE.0, &251u128.to_le_bytes()]),
    );
    assert_eq!(revert_code(r), 6);
    assert_eq!(h.storage, before);
    assert_eq!(h.events.len(), events);
    // only the owner can mint, and never past the cap
    assert_eq!(
        revert_code(run(
            &mut h,
            TOKEN,
            BOB,
            "mint",
            &cat(&[&BOB.0, &1u128.to_le_bytes()])
        )),
        3
    );
    assert_eq!(
        revert_code(run(
            &mut h,
            TOKEN,
            ALICE,
            "mint",
            &cat(&[&BOB.0, &4001u128.to_le_bytes()])
        )),
        2
    );
    // re-init refused
    assert_eq!(revert_code(run(&mut h, TOKEN, BOB, "init", &[0; 32])), 7);
    let supply = run(&mut h, TOKEN, BOB, "total_supply", b"").unwrap();
    assert_eq!(u128::from_le_bytes(supply.try_into().unwrap()), 1000);
}

#[test]
fn nft_end_to_end_locked_items_cannot_move() {
    let mut h = MemoryHost::new();
    run(&mut h, NFT, ALICE, "init", b"").unwrap();
    run(
        &mut h,
        NFT,
        ALICE,
        "mint",
        &cat(&[&BOB.0, &42u64.to_le_bytes(), &[7; 32]]),
    )
    .unwrap();
    run(
        &mut h,
        NFT,
        ALICE,
        "set_lock",
        &cat(&[&42u64.to_le_bytes(), &[1]]),
    )
    .unwrap();
    assert_eq!(
        revert_code(run(
            &mut h,
            NFT,
            BOB,
            "transfer",
            &cat(&[&ALICE.0, &42u64.to_le_bytes()])
        )),
        7
    );
    run(
        &mut h,
        NFT,
        ALICE,
        "set_lock",
        &cat(&[&42u64.to_le_bytes(), &[0]]),
    )
    .unwrap();
    run(
        &mut h,
        NFT,
        BOB,
        "transfer",
        &cat(&[&ALICE.0, &42u64.to_le_bytes()]),
    )
    .unwrap();
    assert_eq!(
        run(&mut h, NFT, BOB, "owner_of", &42u64.to_le_bytes()).unwrap(),
        ALICE.0.to_vec()
    );
}

#[test]
fn game_defeat_mints_trophy_through_native_hook_atomically() {
    let mut h = MemoryHost::new();
    run(&mut h, GAME, ALICE, "init", b"").unwrap();
    run(&mut h, GAME, ALICE, "join", b"").unwrap();
    run(&mut h, GAME, BOB, "join", b"").unwrap();
    for _ in 0..3 {
        run(&mut h, GAME, ALICE, "attack", &BOB.0).unwrap();
    }
    // Make the trophy mint fail: id 1 of this collection already exists.
    h.nfts.insert((C, 1), Address([9; 32]));
    let before = h.storage.clone();
    let r = run(&mut h, GAME, ALICE, "attack", &BOB.0);
    assert_eq!(revert_code(r), 0x1000 + status::NATIVE_FAILED);
    assert_eq!(
        h.storage, before,
        "a kill without its trophy must not be recorded"
    );
    h.nfts.clear();
    run(&mut h, GAME, ALICE, "attack", &BOB.0).unwrap();
    assert_eq!(h.nfts.get(&(C, 1)), Some(&ALICE));
    let bob = run(&mut h, GAME, ALICE, "player", &BOB.0).unwrap();
    assert_eq!(&bob[2..4], &[0, 0]); // hp 0, dead
    assert!(h.events.iter().any(|e| e.topic.0[..8] == *b"Defeated"));
}

#[test]
fn htlc_fixture_denies_reentrancy() {
    // The HTLC relies on CEI and on the VM refusing re-entry; pin the second layer.
    let info = validate(HTLC, &VmLimits::default()).unwrap();
    assert_eq!(info.reentrancy, bbc_vm::Reentrancy::Deny);
}
