//! Prepaid credit + voucher tests, adversarial cases, conservation property.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use bbc_agent_testhost::Chain;
use bbc_crypto::sig::signing::MlDsa65Keypair;

const C: Addr = [0xC2; 32];
const PAYER: Addr = [1; 32];
const PAYEE: Addr = [2; 32];
const EVE: Addr = [4; 32];
const GEN: [u8; 32] = [0x77; 32];
const RES: [u8; 32] = [0x88; 32];
const CHAIN_ID: u32 = 42;

fn kp() -> MlDsa65Keypair {
    MlDsa65Keypair::from_seed(&[9; 32])
}

fn setup() -> (Chain, MlDsa65Keypair) {
    let mut c = Chain::new(C);
    c.fund(PAYER, 1_000_000);
    c.fund(PAYEE, 1_000);
    c.fund(EVE, 1_000);
    let mut init_args = CHAIN_ID.to_le_bytes().to_vec();
    init_args.extend(GEN);
    c.run(EVE, 0, &init_args, init).unwrap();
    let k = kp();
    c.run(PAYER, 0, k.public_key().as_slice(), bind_key)
        .unwrap();
    c.run(PAYER, 500, &[], deposit).unwrap();
    (c, k)
}

fn voucher(payee: Addr, amount: u128, nonce: u64, expiry: u64, chain_id: u32) -> Voucher {
    Voucher {
        chain_id,
        genesis: GEN,
        contract: C,
        payer: PAYER,
        payee,
        amount,
        nonce,
        expiry,
        resource: RES,
    }
}

fn sign_voucher(k: &MlDsa65Keypair, payee: Addr, amount: u128, nonce: u64, expiry: u64) -> Vec<u8> {
    let msg = voucher_msg(&voucher(payee, amount, nonce, expiry, CHAIN_ID)).unwrap();
    k.sign_deterministic(&msg, VOUCHER_CTX).unwrap()
}

fn redeem_args(
    k: &MlDsa65Keypair,
    payee: Addr,
    amount: u128,
    nonce: u64,
    expiry: u64,
    sig: &[u8],
) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(PAYER);
    v.extend(payee);
    v.extend(amount.to_le_bytes());
    v.extend(nonce.to_le_bytes());
    v.extend(expiry.to_le_bytes());
    v.extend(RES);
    v.extend(k.public_key());
    v.extend(sig);
    v
}

#[test]
fn deposit_redeem_withdraw() {
    let (mut c, k) = setup();
    let sig = sign_voucher(&k, PAYEE, 40, 0, 200);
    c.run(PAYEE, 0, &redeem_args(&k, PAYEE, 40, 0, 200, &sig), redeem)
        .unwrap();
    assert_eq!(c.bal(&PAYEE), 1_040);
    let cred = u128::from_le_bytes(
        c.run(EVE, 0, &PAYER, credit_of)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(cred, 460);
    c.run(PAYER, 0, &460u128.to_le_bytes(), withdraw).unwrap();
    assert_eq!(c.bal(&C), 0);
}

#[test]
fn t_pr_1_replay_refused() {
    let (mut c, k) = setup();
    let sig = sign_voucher(&k, PAYEE, 10, 0, 200);
    let args = redeem_args(&k, PAYEE, 10, 0, 200, &sig);
    c.run(PAYEE, 0, &args, redeem).unwrap();
    assert_eq!(c.run(PAYEE, 0, &args, redeem), Err(Error::InvalidArgument));
}

#[test]
fn t_pr_2_wrong_chain_id_does_not_verify() {
    let (mut c, k) = setup();
    let msg = voucher_msg(&voucher(PAYEE, 10, 0, 200, CHAIN_ID + 1)).unwrap();
    let sig = k.sign_deterministic(&msg, VOUCHER_CTX).unwrap();
    assert_eq!(
        c.run(PAYEE, 0, &redeem_args(&k, PAYEE, 10, 0, 200, &sig), redeem),
        Err(Error::Unauthorized)
    );
}

#[test]
fn t_pr_3_third_party_cannot_redeem() {
    let (mut c, k) = setup();
    let sig = sign_voucher(&k, PAYEE, 10, 0, 200);
    assert_eq!(
        c.run(EVE, 0, &redeem_args(&k, PAYEE, 10, 0, 200, &sig), redeem),
        Err(Error::Unauthorized)
    );
}

#[test]
fn t_pr_4_wrong_key_or_bad_sig() {
    let (mut c, k) = setup();
    let other = MlDsa65Keypair::from_seed(&[8; 32]);
    let sig = sign_voucher(&other, PAYEE, 10, 0, 200);
    assert_eq!(
        c.run(
            PAYEE,
            0,
            &redeem_args(&other, PAYEE, 10, 0, 200, &sig),
            redeem
        ),
        Err(Error::Unauthorized)
    );
    let mut bad = sign_voucher(&k, PAYEE, 10, 0, 200);
    bad[0] ^= 1;
    assert_eq!(
        c.run(PAYEE, 0, &redeem_args(&k, PAYEE, 10, 0, 200, &bad), redeem),
        Err(Error::Unauthorized)
    );
}

#[test]
fn t_pr_5_overdraft() {
    let (mut c, k) = setup();
    let sig = sign_voucher(&k, PAYEE, 501, 0, 200);
    assert_eq!(
        c.run(PAYEE, 0, &redeem_args(&k, PAYEE, 501, 0, 200, &sig), redeem),
        Err(Error::Insufficient)
    );
}

#[test]
fn t_pr_6_cannot_withdraw_others_credit() {
    let (mut c, _) = setup();
    assert_eq!(
        c.run(EVE, 0, &10u128.to_le_bytes(), withdraw),
        Err(Error::Insufficient)
    );
    assert_eq!(c.bal(&C), 500);
}

#[test]
fn t_pr_7_expired_voucher() {
    let (mut c, k) = setup();
    let sig = sign_voucher(&k, PAYEE, 10, 0, 100);
    c.m.height = 100;
    assert_eq!(
        c.run(PAYEE, 0, &redeem_args(&k, PAYEE, 10, 0, 100, &sig), redeem),
        Err(Error::InvalidState)
    );
}

#[test]
fn t_pr_8_rebind_invalidates_old_key() {
    let (mut c, k) = setup();
    let newk = MlDsa65Keypair::from_seed(&[3; 32]);
    c.run(PAYER, 0, newk.public_key().as_slice(), bind_key)
        .unwrap();
    let sig = sign_voucher(&k, PAYEE, 10, 0, 200);
    assert_eq!(
        c.run(PAYEE, 0, &redeem_args(&k, PAYEE, 10, 0, 200, &sig), redeem),
        Err(Error::Unauthorized)
    );
}

mod prop {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn credit_plus_payouts_equal_deposits(
            deposits in proptest::collection::vec(1u16..40, 1..8),
            redeems in proptest::collection::vec(1u16..20, 0..8),
        ) {
            let (mut c, k) = setup();
            // setup already deposited 500
            let mut deposited = 500u128;
            for d in deposits {
                c.fund(PAYER, u128::from(d));
                c.run(PAYER, u128::from(d), &[], deposit).unwrap();
                deposited += u128::from(d);
            }
            let mut nonce = 0u64;
            let mut paid = 0u128;
            for amt in redeems {
                let amount = u128::from(amt);
                let sig = sign_voucher(&k, PAYEE, amount, nonce, 10_000);
                if c.run(PAYEE, 0, &redeem_args(&k, PAYEE, amount, nonce, 10_000, &sig), redeem).is_ok() {
                    paid += amount;
                    nonce += 1;
                }
            }
            let cred = u128::from_le_bytes(c.run(EVE, 0, &PAYER, credit_of).unwrap().try_into().unwrap());
            prop_assert_eq!(cred + paid, deposited);
            prop_assert_eq!(c.bal(&C), cred);
        }
    }
}
