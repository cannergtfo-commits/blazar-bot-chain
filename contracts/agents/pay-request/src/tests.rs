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

fn voucher(
    c: &Chain,
    k: &MlDsa65Keypair,
    payee: Addr,
    amount: u128,
    nonce: u64,
    expiry: u64,
    chain_id: u32,
) -> Voucher {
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
        key_fingerprint: key_fingerprint(c, SCHEME_MLDSA65, &k.public_key()).unwrap(),
    }
}

fn sign_voucher(
    c: &Chain,
    k: &MlDsa65Keypair,
    payee: Addr,
    amount: u128,
    nonce: u64,
    expiry: u64,
) -> (Vec<u8>, Vec<u8>) {
    let msg = voucher_msg(&voucher(c, k, payee, amount, nonce, expiry, CHAIN_ID)).unwrap();
    let sig = k.sign_deterministic(&msg, VOUCHER_CTX).unwrap();
    (msg.to_vec(), sig)
}

fn redeem_args(msg: &[u8], k: &MlDsa65Keypair, sig: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(msg);
    v.extend(k.public_key());
    v.extend(sig);
    v
}

#[test]
fn deposit_redeem_withdraw() {
    let (mut c, k) = setup();
    let (msg, sig) = sign_voucher(&c, &k, PAYEE, 40, 0, 200);
    c.run(PAYEE, 0, &redeem_args(&msg, &k, &sig), settle)
        .unwrap();
    assert_eq!(c.bal(&PAYEE), 1_040);
    let cred = u128::from_le_bytes(
        c.run(EVE, 0, &PAYER, credit_of)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(cred, 460);
    // Immediate withdraw without timelock must fail (PR-1).
    assert_eq!(
        c.run(PAYER, 0, &460u128.to_le_bytes(), withdraw),
        Err(Error::InvalidState)
    );
    c.run(PAYER, 0, &460u128.to_le_bytes(), request_withdraw)
        .unwrap();
    c.m.height += LOCK_BLOCKS - 1;
    assert_eq!(
        c.run(PAYER, 0, &460u128.to_le_bytes(), withdraw),
        Err(Error::InvalidState)
    );
    c.m.height += 1;
    c.run(PAYER, 0, &460u128.to_le_bytes(), withdraw).unwrap();
    assert_eq!(c.bal(&C), 0);
}

#[test]
fn t_pr_1_replay_refused() {
    let (mut c, k) = setup();
    let (msg, sig) = sign_voucher(&c, &k, PAYEE, 10, 0, 200);
    let args = redeem_args(&msg, &k, &sig);
    c.run(PAYEE, 0, &args, settle).unwrap();
    assert_eq!(c.run(PAYEE, 0, &args, settle), Err(Error::InvalidArgument));
}

#[test]
fn t_pr_2_wrong_chain_id_does_not_verify() {
    let (mut c, k) = setup();
    let msg = voucher_msg(&voucher(&c, &k, PAYEE, 10, 0, 200, CHAIN_ID + 1)).unwrap();
    let sig = k.sign_deterministic(&msg, VOUCHER_CTX).unwrap();
    assert_eq!(
        c.run(PAYEE, 0, &redeem_args(&msg, &k, &sig), settle),
        Err(Error::InvalidArgument)
    );
}

#[test]
fn t_pr_3_third_party_cannot_redeem() {
    let (mut c, k) = setup();
    let (msg, sig) = sign_voucher(&c, &k, PAYEE, 10, 0, 200);
    assert_eq!(
        c.run(EVE, 0, &redeem_args(&msg, &k, &sig), settle),
        Err(Error::Unauthorized)
    );
}

#[test]
fn t_pr_4_wrong_key_or_bad_sig() {
    let (mut c, k) = setup();
    let other = MlDsa65Keypair::from_seed(&[8; 32]);
    let (msg, sig) = sign_voucher(&c, &other, PAYEE, 10, 0, 200);
    assert_eq!(
        c.run(PAYEE, 0, &redeem_args(&msg, &other, &sig), settle),
        Err(Error::Unauthorized)
    );
    let (msg, mut bad) = sign_voucher(&c, &k, PAYEE, 10, 0, 200);
    bad[0] ^= 1;
    assert_eq!(
        c.run(PAYEE, 0, &redeem_args(&msg, &k, &bad), settle),
        Err(Error::Unauthorized)
    );
}

#[test]
fn t_pr_5_overdraft() {
    let (mut c, k) = setup();
    let (msg, sig) = sign_voucher(&c, &k, PAYEE, 501, 0, 200);
    assert_eq!(
        c.run(PAYEE, 0, &redeem_args(&msg, &k, &sig), settle),
        Err(Error::Insufficient)
    );
}

#[test]
fn t_pr_6_cannot_withdraw_others_credit() {
    let (mut c, _) = setup();
    assert_eq!(
        c.run(EVE, 0, &10u128.to_le_bytes(), request_withdraw),
        Err(Error::Insufficient)
    );
    assert_eq!(
        c.run(EVE, 0, &10u128.to_le_bytes(), withdraw),
        Err(Error::InvalidState)
    );
    assert_eq!(c.bal(&C), 500);
}

#[test]
fn t_pr_7_expired_voucher() {
    let (mut c, k) = setup();
    let (msg, sig) = sign_voucher(&c, &k, PAYEE, 10, 0, 100);
    c.m.height = 100;
    assert_eq!(
        c.run(PAYEE, 0, &redeem_args(&msg, &k, &sig), settle),
        Err(Error::InvalidState)
    );
}

#[test]
fn t_pr_8_rebind_invalidates_old_key() {
    let (mut c, k) = setup();
    let newk = MlDsa65Keypair::from_seed(&[3; 32]);
    // Immediate rotation without timelock must fail (PR-1).
    assert_eq!(
        c.run(PAYER, 0, newk.public_key().as_slice(), bind_key),
        Err(Error::InvalidState)
    );
    let new_fp = key_fingerprint(&c, SCHEME_MLDSA65, &newk.public_key()).unwrap();
    c.run(PAYER, 0, &new_fp, request_bind_key).unwrap();
    c.m.height += LOCK_BLOCKS - 1;
    assert_eq!(
        c.run(PAYER, 0, newk.public_key().as_slice(), bind_key),
        Err(Error::InvalidState)
    );
    c.m.height += 1;
    c.run(PAYER, 0, newk.public_key().as_slice(), bind_key)
        .unwrap();
    let (msg, sig) = sign_voucher(&c, &k, PAYEE, 10, 0, 200);
    assert_eq!(
        c.run(PAYEE, 0, &redeem_args(&msg, &k, &sig), settle),
        Err(Error::Unauthorized)
    );
}

#[test]
fn t_pr_9_fingerprint_must_match_presented_key() {
    let (mut c, k) = setup();
    let mut v = voucher(&c, &k, PAYEE, 10, 0, 200, CHAIN_ID);
    v.key_fingerprint = [0xEE; 32];
    let msg = voucher_msg(&v).unwrap();
    let sig = k.sign_deterministic(&msg, VOUCHER_CTX).unwrap();
    assert_eq!(
        c.run(PAYEE, 0, &redeem_args(&msg, &k, &sig), settle),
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
                let (msg, sig) = sign_voucher(&c, &k, PAYEE, amount, nonce, 10_000);
                if c.run(PAYEE, 0, &redeem_args(&msg, &k, &sig), settle).is_ok() {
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

#[test]
fn pr_2_voucher_exceeding_max_life_rejected() {
    let (mut c, k) = setup();
    let expiry = c.m.height + MAX_VOUCHER_LIFE + 1;
    let (msg, sig) = sign_voucher(&c, &k, PAYEE, 10, 0, expiry);
    assert_eq!(
        c.run(PAYEE, 0, &redeem_args(&msg, &k, &sig), settle),
        Err(Error::InvalidArgument)
    );
}

#[test]
fn pr_3_init_rejects_zero_chain_id() {
    let mut c = Chain::new(C);
    let mut args = 0u32.to_le_bytes().to_vec();
    args.extend(GEN);
    assert_eq!(c.run(EVE, 0, &args, init), Err(Error::InvalidArgument));
}

#[test]
fn r2_pr_1_rotation_request_before_first_bind_refused() {
    // Abuse case: request a rotation to k2 before any key is bound, wait out the
    // timelock, bind k1, then try to rotate to k2 immediately.
    let mut c = Chain::new(C);
    c.fund(PAYER, 1_000_000);
    let mut init_args = CHAIN_ID.to_le_bytes().to_vec();
    init_args.extend(GEN);
    c.run(EVE, 0, &init_args, init).unwrap();
    let k1 = kp();
    let k2 = MlDsa65Keypair::from_seed(&[3; 32]);
    let fp2 = key_fingerprint(&c, SCHEME_MLDSA65, &k2.public_key()).unwrap();
    assert_eq!(
        c.run(PAYER, 0, &fp2, request_bind_key),
        Err(Error::InvalidState)
    );
    // Cancelling with a zero fingerprint is still allowed before the first bind.
    c.run(PAYER, 0, &c::ZERO, request_bind_key).unwrap();
    c.m.height += LOCK_BLOCKS;
    c.run(PAYER, 0, k1.public_key().as_slice(), bind_key)
        .unwrap();
    assert_eq!(c.run(PAYER, 0, &PAYER, pending_key).unwrap(), vec![0u8; 40]);
    // No matured request exists, so rotating right after the first bind fails.
    assert_eq!(
        c.run(PAYER, 0, k2.public_key().as_slice(), bind_key),
        Err(Error::InvalidState)
    );
    // A rotation requested after the first bind still works, but only after LOCK_BLOCKS.
    c.run(PAYER, 0, &fp2, request_bind_key).unwrap();
    assert_eq!(
        c.run(PAYER, 0, k2.public_key().as_slice(), bind_key),
        Err(Error::InvalidState)
    );
    c.m.height += LOCK_BLOCKS;
    c.run(PAYER, 0, k2.public_key().as_slice(), bind_key)
        .unwrap();
}

#[test]
fn r2_pr_1_first_bind_clears_preexisting_pending_rotation() {
    // Defense in depth: even if a pending rotation were stored before the first bind
    // (for example state written by an older build), the first bind removes it.
    let mut c = Chain::new(C);
    c.fund(PAYER, 1_000_000);
    let mut init_args = CHAIN_ID.to_le_bytes().to_vec();
    init_args.extend(GEN);
    c.run(EVE, 0, &init_args, init).unwrap();
    let k1 = kp();
    let k2 = MlDsa65Keypair::from_seed(&[3; 32]);
    let fp2 = key_fingerprint(&c, SCHEME_MLDSA65, &k2.public_key()).unwrap();
    let mut rec = fp2.to_vec();
    rec.extend(0u64.to_le_bytes()); // already matured
    c.m.storage
        .insert(pending_k_key(&PAYER).unwrap().to_vec(), rec);
    assert_ne!(c.run(PAYER, 0, &PAYER, pending_key).unwrap(), vec![0u8; 40]);
    c.run(PAYER, 0, k1.public_key().as_slice(), bind_key)
        .unwrap();
    assert_eq!(c.run(PAYER, 0, &PAYER, pending_key).unwrap(), vec![0u8; 40]);
    assert_eq!(
        c.run(PAYER, 0, k2.public_key().as_slice(), bind_key),
        Err(Error::InvalidState)
    );
}
