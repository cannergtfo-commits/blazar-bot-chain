//! Random sequences of signed transactions: supply conservation and atomicity.
//!
//! Since T4 nothing is burned: each tx moves its base fee to the miner-pool and vault
//! accounts (receipt amounts exactly), and only the tip leaves the ledger until the
//! block's coinbase pays it (see block_stream.rs for full-block conservation).

use bbc_adversarial::*;
use bbc_consensus::{miner_pool_address, vault_address};
use bbc_runtime::apply_tx;
use bbc_state::{StateView, StateWrite};
use bbc_types::Action;
use proptest::prelude::*;

#[derive(Debug, Clone)]
enum Step {
    Transfer {
        from: usize,
        to: usize,
        amount: u128,
        nonce_skew: i8,
        with_pk: bool,
    },
    Rotate {
        who: usize,
        to: usize,
    },
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        4 => (0usize..3, 0usize..4, 0u128..(1u128 << 70), -1i8..=1, any::<bool>())
            .prop_map(|(from, to, amount, nonce_skew, with_pk)| Step::Transfer { from, to, amount, nonce_skew, with_pk }),
        1 => (0usize..3, 0usize..3).prop_map(|(who, to)| Step::Rotate { who, to }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    #[test]
    fn supply_conserved_and_errors_atomic(steps in proptest::collection::vec(step(), 1..24)) {
        let users = [user(11), user(12), user(13)];
        let refs: Vec<&User> = users.iter().collect();
        let mut s = funded(&refs);
        // Which key currently controls each account (index into `users`).
        let mut controller = [0usize, 1, 2];
        let mut tips_in_flight = 0u128;
        let (mut to_pool, mut to_vault) = (0u128, 0u128);
        let supply0 = s.total_native().expect("supply");
        for (h, st) in steps.into_iter().enumerate() {
            let h = h as u64 + 1;
            let (tx, sender) = match st {
                Step::Transfer { from, to, amount, nonce_skew, with_pk } => {
                    let acct = s.account(&users[from].addr);
                    let nonce = acct.nonce.saturating_add_signed(i64::from(nonce_skew));
                    let to_addr = if to == 3 { MINER } else { users[to].addr };
                    let b = body(users[from].addr, nonce, transfer(to_addr, amount));
                    (sign(&users[controller[from]], &b, with_pk), from)
                }
                Step::Rotate { who, to } => {
                    let acct = s.account(&users[who].addr);
                    let epoch = acct.key_epoch.saturating_add(1);
                    let b = body(users[who].addr, acct.nonce, rotate_to(&users[to], &users[who].addr, epoch));
                    let with_pk = acct.auth_key.is_none();
                    (sign(&users[controller[who]], &b, with_pk), who)
                }
            };
            let root = s.state_root();
            let before = s.account(&users[sender].addr);
            match apply_tx(&mut s, &env(h), &tx) {
                Ok(r) => {
                    prop_assert_eq!(r.base_fee, u128::from(r.gas_used) * 100);
                    prop_assert_eq!(r.base_fee_to_miner_pool, r.base_fee / 2);
                    prop_assert_eq!(r.base_fee_to_miner_pool + r.base_fee_to_vault, r.base_fee);
                    tips_in_flight += r.tip;
                    to_pool += r.base_fee_to_miner_pool;
                    to_vault += r.base_fee_to_vault;
                    prop_assert_eq!(s.account(&users[sender].addr).nonce, before.nonce + 1);
                    if let Action::RotateKey { public_key, .. } = &tx.body.action {
                        controller[sender] = users.iter().position(|u| &u.pk == public_key).expect("known key");
                    }
                }
                Err(_) => prop_assert_eq!(s.state_root(), root),
            }
            prop_assert_eq!(s.total_native().expect("no overflow"), supply0 - tips_in_flight);
            prop_assert_eq!(s.account(&miner_pool_address()).balance.0, to_pool);
            prop_assert_eq!(s.account(&vault_address()).balance.0, to_vault);
        }
    }
}

#[test]
fn self_transfer_only_costs_fee() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let before = s.account(&a.addr).balance.0;
    let r = apply_tx(
        &mut s,
        &env(1),
        &sign(&a, &body(a.addr, 0, transfer(a.addr, 12345)), true),
    )
    .expect("ok");
    assert_eq!(s.account(&a.addr).balance.0, before - r.base_fee - r.tip);
}

#[test]
fn recipient_balance_overflow_is_rejected_atomically() {
    let (a, b) = (user(1), user(2));
    let mut s = funded(&[&a]);
    s.set_account(
        b.addr,
        bbc_state::Account {
            balance: bbc_types::Amount(u128::MAX - 1),
            ..Default::default()
        },
    );
    let root = s.state_root();
    let r = apply_tx(
        &mut s,
        &env(1),
        &sign(&a, &body(a.addr, 0, transfer(b.addr, 10)), true),
    );
    assert!(r.is_err());
    assert_eq!(s.state_root(), root);
}
