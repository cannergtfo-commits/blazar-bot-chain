//! Mailbox tests.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use bbc_agent_testhost::Chain;

const C: Addr = [0xC6; 32];
const ALICE: Addr = [1; 32];
const BOB: Addr = [2; 32];
const EVE: Addr = [4; 32];

fn setup() -> Chain {
    let mut c = Chain::new(C);
    c.fund(ALICE, 1_000 * MIN_DEPOSIT);
    c.fund(BOB, 1_000);
    c.fund(EVE, 1_000);
    c
}

fn post_args(to: Addr, ct: &[u8]) -> Vec<u8> {
    let mut v = to.to_vec();
    v.extend(4u16.to_le_bytes());
    v.extend([9u8; 4]);
    v.extend((ct.len() as u16).to_le_bytes());
    v.extend(ct);
    v
}

#[test]
fn post_ack_refunds_sender() {
    let mut c = setup();
    let id: [u8; 32] = c
        .run(ALICE, MIN_DEPOSIT, &post_args(BOB, b"cipher"), post)
        .unwrap()
        .try_into()
        .unwrap();
    c.run(BOB, 0, &id, ack).unwrap();
    assert_eq!(c.bal(&ALICE), 1_000 * MIN_DEPOSIT);
    assert_eq!(c.bal(&C), 0);
}

#[test]
fn t_mb_1_under_min_deposit() {
    let mut c = setup();
    assert_eq!(
        c.run(ALICE, 0, &post_args(BOB, b"x"), post),
        Err(Error::InvalidArgument)
    );
}

#[test]
fn t_mb_2_oversized_ciphertext() {
    let mut c = setup();
    let big = vec![1u8; MAX_CT + 1];
    // input() BufferTooSmall because args() buffer is capped
    let r = c.run(ALICE, MIN_DEPOSIT, &post_args(BOB, &big), post);
    assert!(r.is_err());
}

#[test]
fn t_mb_3_stranger_cannot_ack() {
    let mut c = setup();
    let id: [u8; 32] = c
        .run(ALICE, MIN_DEPOSIT, &post_args(BOB, b"cipher"), post)
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(c.run(EVE, 0, &id, ack), Err(Error::Unauthorized));
    assert_eq!(c.bal(&C), MIN_DEPOSIT);
}

#[test]
fn t_mb_4_double_ack() {
    let mut c = setup();
    let id: [u8; 32] = c
        .run(ALICE, MIN_DEPOSIT, &post_args(BOB, b"cipher"), post)
        .unwrap()
        .try_into()
        .unwrap();
    c.run(BOB, 0, &id, ack).unwrap();
    assert_eq!(c.run(BOB, 0, &id, ack), Err(Error::NotFound));
}

#[test]
fn t_mb_5_prune_before_expiry() {
    let mut c = setup();
    let id: [u8; 32] = c
        .run(ALICE, MIN_DEPOSIT, &post_args(BOB, b"cipher"), post)
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(c.run(EVE, 0, &id, prune), Err(Error::InvalidState));
}

#[test]
fn t_mb_6_cannot_post_to_self() {
    let mut c = setup();
    assert_eq!(
        c.run(ALICE, MIN_DEPOSIT, &post_args(ALICE, b"x"), post),
        Err(Error::InvalidArgument)
    );
}

#[test]
fn prune_after_ttl() {
    let mut c = setup();
    let id: [u8; 32] = c
        .run(ALICE, MIN_DEPOSIT, &post_args(BOB, b"cipher"), post)
        .unwrap()
        .try_into()
        .unwrap();
    c.m.height = 100 + TTL_BLOCKS;
    c.run(EVE, 0, &id, prune).unwrap();
    assert_eq!(c.bal(&ALICE), 1_000 * MIN_DEPOSIT);
}

mod prop {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn deposits_return_to_sender(n in 1u8..6) {
            let mut c = setup();
            let total: u128 = c.bbc.values().sum();
            let mut ids = Vec::new();
            for _ in 0..n {
                let id: [u8; 32] = c.run(ALICE, MIN_DEPOSIT, &post_args(BOB, b"z"), post).unwrap().try_into().unwrap();
                ids.push(id);
            }
            for id in ids {
                c.run(BOB, 0, &id, ack).unwrap();
            }
            prop_assert_eq!(c.bbc.values().sum::<u128>(), total);
            prop_assert_eq!(c.bal(&C), 0);
        }
    }
}

#[test]
fn mb_1_hybrid_mlkem768_ephemeral_key_fits_and_mb_2_dust_refused() {
    let mut c = setup();
    // 1 base unit dust deposit must be refused (MB-2).
    assert_eq!(
        c.run(ALICE, 1, &post_args(BOB, b"x"), post),
        Err(Error::InvalidArgument)
    );
    // 1,120-byte X25519MLKEM768 encapsulation must succeed (MB-1).
    let mut args = BOB.to_vec();
    args.extend(1120u16.to_le_bytes());
    args.extend(vec![0x5Au8; 1120]);
    args.extend(6u16.to_le_bytes());
    args.extend(b"cipher");
    let id: [u8; 32] = c
        .run(ALICE, MIN_DEPOSIT, &args, post)
        .unwrap()
        .try_into()
        .unwrap();
    let rec = c.run(BOB, 0, &id, get).unwrap();
    assert_eq!(rec.len(), HEAD + 1120 + 6);
    c.run(BOB, 0, &id, ack).unwrap();
}
