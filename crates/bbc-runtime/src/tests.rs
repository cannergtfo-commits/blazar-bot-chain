//! Unit tests for transactions, contracts, the vault and blocks. The cross-block
//! property tests live in `tests/block_stream.rs`.

use super::*;
use crate::genesis::{GenesisError, apply_genesis};
use crate::vault::{VaultError, load_position, load_state, methods};
use bbc_consensus::coinbase::{COINBASE_DUST_FLOOR, CoinbaseError};
use bbc_consensus::emission::block_reward;
use bbc_consensus::vault::{MIN_STAKE, UNBONDING_BLOCKS, WARMUP_BLOCKS};
use bbc_crypto::keys::rotation_pop_message;
use bbc_crypto::sig::{contexts, signing::MlDsa65Keypair};
use bbc_state::{Account, MemoryState, StateView};
use bbc_types::params::ChainParams;
use bbc_types::{TxBody, Witness};

const CHAIN: u32 = 0xBBC0_0003;
const MINER: Address = Address([0xaa; 32]);
const TOKEN: &[u8] = include_bytes!("../../bbc-vm/tests/fixtures/token.wasm");

fn env() -> BlockEnv {
    BlockEnv {
        chain_id: CHAIN,
        genesis_id: Hash32([7; 32]),
        height: 10,
        timestamp: 1_000,
        base_fee: 100,
        miner: MINER,
    }
}

struct User {
    kp: MlDsa65Keypair,
    addr: Address,
}

fn user(seed: u8) -> User {
    let kp = MlDsa65Keypair::from_seed(&[seed; 32]);
    let addr = Address::from_public_key(SigScheme::MlDsa65, &kp.public_key());
    User { kp, addr }
}

fn signed(u: &User, body: TxBody, with_pk: bool) -> SignedTx {
    let sig =
        u.kp.sign_deterministic(
            body.signing_message(&env().genesis_id).as_bytes(),
            contexts::TX,
        )
        .unwrap();
    SignedTx {
        body,
        witness: Witness {
            scheme: 1,
            public_key: with_pk.then(|| u.kp.public_key()),
            signature: sig,
        },
    }
}

fn body(sender: Address, nonce: u64, action: Action, gas_limit: u64) -> TxBody {
    TxBody {
        chain_id: CHAIN,
        sender,
        nonce,
        valid_until: 1_000_000,
        gas_limit,
        max_fee_per_gas: 150,
        max_priority_fee_per_gas: 10,
        action,
    }
}

fn tx(u: &User, nonce: u64, action: Action, with_pk: bool) -> SignedTx {
    signed(u, body(u.addr, nonce, action, 300_000), with_pk)
}

fn big_tx(u: &User, nonce: u64, action: Action, with_pk: bool) -> SignedTx {
    signed(u, body(u.addr, nonce, action, 20_000_000), with_pk)
}

fn transfer(to: Address, amount: u128) -> Action {
    Action::Transfer {
        to,
        amount: Amount(amount),
    }
}

fn funded(users: &[&User]) -> MemoryState {
    let mut s = MemoryState::default();
    for u in users {
        s.set_account(
            u.addr,
            Account {
                balance: Amount(10u128.pow(22)),
                ..Default::default()
            },
        );
    }
    s
}

fn bal(s: &MemoryState, a: &Address) -> u128 {
    s.account(a).balance.0
}

fn pop_for(new: &MlDsa65Keypair, addr: &Address, epoch: u32) -> Vec<u8> {
    let m = rotation_pop_message(
        CHAIN,
        &env().genesis_id,
        addr,
        epoch,
        &new.typed_public_key(),
    );
    new.sign_deterministic(m.as_bytes(), contexts::KEY_ROTATION)
        .unwrap()
}

fn rotate(new: &MlDsa65Keypair, pop: Vec<u8>) -> Action {
    Action::RotateKey {
        scheme: 1,
        public_key: new.public_key(),
        pop,
    }
}

// ------------------------------------------------------------------ fees (T4-1, T4-2)

#[test]
fn transfer_splits_base_fee_and_holds_tip_for_the_coinbase() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let before = s.total_native().unwrap();
    let r = apply_tx(
        &mut s,
        &env(),
        &tx(&a, 0, transfer(Address([9; 32]), 1234), true),
    )
    .unwrap();
    assert_eq!(r.status, TxStatus::Success);
    assert_eq!(r.base_fee, u128::from(r.gas_used) * 100);
    assert_eq!(r.tip, u128::from(r.gas_used) * 10);
    assert_eq!(r.base_fee_to_miner_pool, r.base_fee / 2);
    assert_eq!(r.base_fee_to_miner_pool + r.base_fee_to_vault, r.base_fee);
    // Nothing burned: the only thing in flight is the tip, which only the coinbase pays.
    assert_eq!(s.total_native().unwrap() + r.tip, before);
    assert_eq!(bal(&s, &miner_pool_address()), r.base_fee_to_miner_pool);
    assert_eq!(bal(&s, &vault_address()), r.base_fee_to_vault);
    assert_eq!(
        bal(&s, &MINER),
        0,
        "T4-1: apply_tx never pays the miner a tip"
    );
    assert_eq!(bal(&s, &Address([9; 32])), 1234);
    assert_eq!(s.account(&a.addr).nonce, 1);
    // Sender paid exactly value + base fee + tip (the rest of the prepay was refunded).
    assert_eq!(bal(&s, &a.addr), 10u128.pow(22) - 1234 - r.base_fee - r.tip);
}

#[test]
fn odd_base_fee_rounds_miner_half_down() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let mut e = env();
    e.base_fee = 101;
    let r = apply_tx(&mut s, &e, &tx(&a, 0, transfer(Address([9; 32]), 1), true)).unwrap();
    assert_eq!(r.base_fee % 2, u128::from(r.gas_used % 2));
    assert_eq!(r.base_fee_to_miner_pool, r.base_fee / 2);
    assert_eq!(r.base_fee_to_vault, r.base_fee - r.base_fee / 2);
}

// ------------------------------------------------------------------ reserved (T4-3)

#[test]
fn reserved_addresses_are_unusable_by_transactions() {
    let a = user(1);
    for reserved in [miner_pool_address(), vault_address()] {
        let mut s = funded(&[&a]);
        let root = s.state_root();
        for action in [
            transfer(reserved, 1),
            Action::CallContract {
                contract: reserved,
                value: Amount(0),
                entry: b"run".to_vec(),
                args: vec![],
            },
        ] {
            assert_eq!(
                apply_tx(&mut s, &env(), &tx(&a, 0, action, true)),
                Err(TxError::ReservedAddress)
            );
            assert_eq!(s.state_root(), root);
        }
        let mut e = env();
        e.miner = reserved;
        assert_eq!(
            apply_tx(&mut s, &e, &tx(&a, 0, transfer(Address([9; 32]), 1), true)),
            Err(TxError::ReservedAddress)
        );
        // A forged tx "from" the reserved account, even when it is funded.
        s.set_account(
            reserved,
            Account {
                balance: Amount(10u128.pow(20)),
                ..Default::default()
            },
        );
        let root = s.state_root();
        let mut forged = tx(&a, 0, transfer(Address([9; 32]), 1), true);
        forged.body.sender = reserved;
        assert_eq!(
            apply_tx(&mut s, &env(), &forged),
            Err(TxError::ReservedAddress)
        );
        assert_eq!(s.state_root(), root);
    }
}

#[test]
fn genesis_refuses_reserved_premine_duplicates_and_over_cap() {
    let mut s = MemoryState::default();
    let p = ChainParams::regtest();
    for r in [miner_pool_address(), vault_address()] {
        assert_eq!(
            apply_genesis(&mut s, &p, &[(r, 1)]),
            Err(GenesisError::ReservedAddress)
        );
    }
    assert_eq!(
        apply_genesis(&mut s, &p, &[(MINER, 1), (MINER, 2)]),
        Err(GenesisError::Duplicate)
    );
    assert_eq!(
        apply_genesis(&mut s, &p, &[(MINER, bbc_types::params::SUPPLY_CAP + 1)]),
        Err(GenesisError::OverCap)
    );
    assert_eq!(
        apply_genesis(&mut s, &ChainParams::mainnet(), &[(MINER, 1)]),
        Err(GenesisError::Premine)
    );
    assert_eq!(s.state_root(), MemoryState::default().state_root());
    apply_genesis(&mut s, &ChainParams::mainnet(), &[]).unwrap();
    assert_eq!(s.total_native(), Some(0), "no premine");
}

#[test]
fn contract_addresses_never_collide_with_reserved() {
    for i in 0..64u8 {
        let a = contract_address(&Address([i; 32]), &[i; 32], &Hash32([i; 32]));
        assert!(!is_reserved_address(&a));
    }
}

// ------------------------------------------------------------------ auth (ported)

#[test]
fn replay_and_key_rules() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let t = tx(&a, 0, transfer(Address([9; 32]), 1), true);
    apply_tx(&mut s, &env(), &t).unwrap();
    assert!(matches!(
        apply_tx(&mut s, &env(), &t),
        Err(TxError::BadNonce { .. })
    ));
    let t2 = tx(&a, 1, transfer(Address([9; 32]), 1), true);
    assert_eq!(apply_tx(&mut s, &env(), &t2), Err(TxError::KeyMismatch));
    let t3 = tx(&a, 1, transfer(Address([9; 32]), 1), false);
    apply_tx(&mut s, &env(), &t3).unwrap();
}

#[test]
fn stolen_key_for_other_address_rejected_and_state_untouched() {
    let a = user(1);
    let b = user(2);
    let mut s = funded(&[&a]);
    let mut t = tx(&b, 0, transfer(b.addr, 1), true);
    t.body.sender = a.addr;
    let root = s.state_root();
    assert_eq!(apply_tx(&mut s, &env(), &t), Err(TxError::KeyMismatch));
    assert_eq!(s.state_root(), root);
}

#[test]
fn fee_and_funds_checks() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let mut e = env();
    e.base_fee = 151;
    let t = tx(&a, 0, transfer(Address([9; 32]), 1), true);
    assert_eq!(apply_tx(&mut s, &e, &t), Err(TxError::FeeTooLow));
    let t = tx(&a, 0, transfer(Address([9; 32]), u128::MAX), true);
    assert!(matches!(
        apply_tx(&mut s, &env(), &t),
        Err(TxError::InsufficientFunds | TxError::Overflow)
    ));
    let mut e = env();
    e.height = 1_000_001;
    let t = tx(&a, 0, transfer(Address([9; 32]), 1), true);
    assert_eq!(apply_tx(&mut s, &e, &t), Err(TxError::Expired));
    let low = signed(
        &a,
        body(a.addr, 0, transfer(Address([9; 32]), 1), 1_000),
        true,
    );
    assert_eq!(apply_tx(&mut s, &env(), &low), Err(TxError::GasLimitTooLow));
}

#[test]
fn native_modules_one_to_four_fail_closed() {
    let a = user(1);
    let mut s = funded(&[&a]);
    for module in [
        modules::TOKENS,
        modules::NFTS,
        modules::CHANNELS,
        modules::AGENTS,
        99,
    ] {
        let t = tx(
            &a,
            0,
            Action::Native {
                module,
                method: 0,
                args: vec![],
            },
            true,
        );
        assert_eq!(apply_tx(&mut s, &env(), &t), Err(TxError::Unsupported));
    }
}

// ------------------------------------------------------------------ RotateKey PoP (I-4)

#[test]
fn rotate_key_requires_proof_of_possession_by_the_new_key() {
    let a = user(1);
    let new = MlDsa65Keypair::from_seed(&[50; 32]);
    let mut s = funded(&[&a]);
    let root = s.state_root();
    // Bad PoPs: signed by the old key, for the wrong epoch, garbage, empty.
    let bad = [
        pop_for(&a.kp, &a.addr, 1),
        pop_for(&new, &a.addr, 2),
        pop_for(&new, &Address([3; 32]), 1),
        vec![0; 3309],
        vec![],
    ];
    for p in bad {
        let r = apply_tx(&mut s, &env(), &tx(&a, 0, rotate(&new, p), true));
        assert!(matches!(r, Err(TxError::Auth(_))), "{r:?}");
        assert_eq!(s.state_root(), root);
    }
    // A typo'd key (wrong length) or inactive scheme is refused too.
    let t = tx(
        &a,
        0,
        Action::RotateKey {
            scheme: 1,
            public_key: vec![1; 1951],
            pop: vec![],
        },
        true,
    );
    assert!(matches!(
        apply_tx(&mut s, &env(), &t),
        Err(TxError::Auth(_))
    ));
    // Good PoP.
    let good = pop_for(&new, &a.addr, 1);
    apply_tx(&mut s, &env(), &tx(&a, 0, rotate(&new, good.clone()), true)).unwrap();
    let acct = s.account(&a.addr);
    assert_eq!(acct.auth_key, Some((1, new.public_key())));
    assert_eq!(acct.key_epoch, 1);
    // The old key can no longer sign.
    let old = tx(&a, 1, transfer(Address([9; 32]), 1), false);
    assert!(matches!(
        apply_tx(&mut s, &env(), &old),
        Err(TxError::Auth(_))
    ));
    let rotated = User {
        kp: new,
        addr: a.addr,
    };
    // Rotating back to the old key with the old epoch-1 PoP fails (no rollback replay);
    // it needs a fresh PoP for epoch 2.
    let back_stale = tx(
        &rotated,
        1,
        rotate(&a.kp, pop_for(&a.kp, &a.addr, 1)),
        false,
    );
    assert!(matches!(
        apply_tx(&mut s, &env(), &back_stale),
        Err(TxError::Auth(_))
    ));
    // Rotating to the identical key is a refused no-op.
    let same = tx(
        &rotated,
        1,
        rotate(&rotated.kp, pop_for(&rotated.kp, &a.addr, 2)),
        false,
    );
    assert!(matches!(
        apply_tx(&mut s, &env(), &same),
        Err(TxError::Auth(_))
    ));
    let back = tx(
        &rotated,
        1,
        rotate(&a.kp, pop_for(&a.kp, &a.addr, 2)),
        false,
    );
    apply_tx(&mut s, &env(), &back).unwrap();
    assert_eq!(s.account(&a.addr).key_epoch, 2);
}

// ------------------------------------------------------------------ vault + MIN_STAKE

fn stake(amount: u128) -> Action {
    Action::Native {
        module: modules::VAULT,
        method: methods::STAKE,
        args: amount.to_le_bytes().to_vec(),
    }
}

fn unstake(amount: u128) -> Action {
    Action::Native {
        module: modules::VAULT,
        method: methods::UNSTAKE,
        args: amount.to_le_bytes().to_vec(),
    }
}

fn vault_op(method: u32) -> Action {
    Action::Native {
        module: modules::VAULT,
        method,
        args: vec![],
    }
}

#[test]
fn vault_tx_rules_and_min_stake() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let e = env();
    let below = apply_tx(&mut s, &e, &tx(&a, 0, stake(MIN_STAKE - 1), true));
    assert_eq!(below, Err(TxError::Vault(VaultError::BelowMinStake)));
    let r = apply_tx(&mut s, &e, &tx(&a, 0, stake(MIN_STAKE * 3), true)).unwrap();
    assert!(r.gas_used >= gas::VAULT_OP);
    let p = load_position(&s, &a.addr).unwrap();
    assert_eq!(p.warming, MIN_STAKE * 3);
    assert_eq!(p.warm_at, e.height + WARMUP_BLOCKS);
    assert_eq!(p.effective, 0);
    assert_eq!(
        bal(&s, &vault_address()),
        MIN_STAKE * 3 + r.base_fee_to_vault
    );
    // Nothing effective yet: unstake, withdraw and claim all refuse.
    let mut n = 1;
    for (act, err) in [
        (unstake(MIN_STAKE), VaultError::NotEnoughStake),
        (vault_op(methods::WITHDRAW), VaultError::NothingToWithdraw),
        (vault_op(methods::CLAIM), VaultError::NothingToClaim),
        (vault_op(9), VaultError::UnknownMethod),
        (
            Action::Native {
                module: modules::VAULT,
                method: methods::STAKE,
                args: vec![1, 2, 3],
            },
            VaultError::BadArgs,
        ),
    ] {
        assert_eq!(
            apply_tx(&mut s, &e, &tx(&a, n, act, false)),
            Err(TxError::Vault(err))
        );
    }
    // Promote by running the hook at every height up to the warm-up end.
    vault::init_genesis(&mut s);
    for h in 1..=(e.height + WARMUP_BLOCKS) {
        vault::on_block(&mut s, 0, h).unwrap();
    }
    let p = load_position(&s, &a.addr).unwrap();
    assert_eq!(p.effective, MIN_STAKE * 3);
    assert_eq!(load_state(&s).unwrap().acc.total_effective, MIN_STAKE * 3);
    let mut e2 = env();
    e2.height = e.height + WARMUP_BLOCKS + 1;
    // Unstaking leaving a dust remainder is refused; leaving >= MIN_STAKE is fine.
    assert_eq!(
        apply_tx(&mut s, &e2, &tx(&a, n, unstake(MIN_STAKE * 2 + 1), false)),
        Err(TxError::Vault(VaultError::DustRemainder))
    );
    apply_tx(&mut s, &e2, &tx(&a, n, unstake(MIN_STAKE * 2), false)).unwrap();
    n += 1;
    let p = load_position(&s, &a.addr).unwrap();
    assert_eq!((p.effective, p.unbonding), (MIN_STAKE, MIN_STAKE * 2));
    assert_eq!(p.unbond_at, e2.height + UNBONDING_BLOCKS);
    assert_eq!(
        apply_tx(&mut s, &e2, &tx(&a, n, vault_op(methods::WITHDRAW), false)),
        Err(TxError::Vault(VaultError::NotMatured))
    );
    let mut e3 = env();
    e3.height = p.unbond_at;
    let before = bal(&s, &a.addr);
    let r = apply_tx(&mut s, &e3, &tx(&a, n, vault_op(methods::WITHDRAW), false)).unwrap();
    assert_eq!(
        bal(&s, &a.addr),
        before + MIN_STAKE * 2 - r.base_fee - r.tip
    );
}

#[test]
fn vault_on_block_has_a_consecutive_height_guard() {
    let mut s = MemoryState::default();
    vault::init_genesis(&mut s);
    vault::on_block(&mut s, 5, 1).unwrap();
    let root = s.state_root();
    for bad in [0u64, 1, 3, u64::MAX] {
        assert_eq!(
            vault::on_block(&mut s, 5, bad),
            Err(VaultError::HeightMismatch {
                expected: 2,
                got: bad
            })
        );
        assert_eq!(s.state_root(), root);
    }
    vault::on_block(&mut s, 0, 2).unwrap();
    assert_eq!(load_state(&s).unwrap().height, 2);
}

// ------------------------------------------------------------------ contracts

fn wat(src: &str) -> Vec<u8> {
    wat::parse_str(src).unwrap()
}

/// A contract whose `pay` entry transfers 1 base unit to the 32-byte address in its input,
/// `put` writes `input` under key "k", `del` removes "k", `boom` writes then reverts.
fn probe_contract() -> Vec<u8> {
    wat(r#"(module
      (import "bbc" "transfer" (func $tr (param i32 i32) (result i32)))
      (import "bbc" "storage_write" (func $sw (param i32 i32 i32 i32)))
      (import "bbc" "storage_remove" (func $rm (param i32 i32)))
      (import "bbc" "input_len" (func $ilen (result i32)))
      (import "bbc" "input_read" (func $iread (param i32)))
      (import "bbc" "revert" (func $revert (param i32 i32)))
      (memory (export "memory") 1 4)
      (data (i32.const 100) "\01")
      (data (i32.const 200) "k")
      (func (export "pay")
        (call $iread (i32.const 0))
        (if (i32.ne (call $tr (i32.const 0) (i32.const 100)) (i32.const 0)) (then unreachable)))
      (func (export "put")
        (call $iread (i32.const 300))
        (call $sw (i32.const 200) (i32.const 1) (i32.const 300) (call $ilen)))
      (func (export "del") (call $rm (i32.const 200) (i32.const 1)))
      (func (export "boom")
        (call $sw (i32.const 200) (i32.const 1) (i32.const 200) (i32.const 1))
        (call $revert (i32.const 0) (i32.const 0))))"#)
}

fn deploy_tx(u: &User, nonce: u64, code: Vec<u8>, init_args: Vec<u8>, with_pk: bool) -> SignedTx {
    big_tx(
        u,
        nonce,
        Action::DeployContract {
            code,
            init_args,
            salt: [1; 32],
        },
        with_pk,
    )
}

fn call_tx(u: &User, nonce: u64, c: Address, value: u128, entry: &str, args: Vec<u8>) -> SignedTx {
    big_tx(
        u,
        nonce,
        Action::CallContract {
            contract: c,
            value: Amount(value),
            entry: entry.as_bytes().to_vec(),
            args,
        },
        false,
    )
}

/// `storage_deposit(c) == PER_BYTE * (contract bytes + Σ slot bytes)`.
fn deposit_invariant(s: &MemoryState, c: &Address, code_len: usize) {
    let mut bytes = deposit::contract_bytes(code_len).unwrap();
    for (k, v) in s.storage_of(c) {
        bytes += deposit::slot_bytes(k.len(), v.len()).unwrap();
    }
    assert_eq!(s.account(c).storage_deposit.0, bytes * deposit::PER_BYTE);
}

#[test]
fn deploy_token_locks_deposits_and_conserves_supply() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let before = s.total_native().unwrap();
    let mut init = 1_000u128.to_le_bytes().to_vec();
    init.extend_from_slice(&10_000u128.to_le_bytes());
    let r = apply_tx(
        &mut s,
        &env(),
        &deploy_tx(&a, 0, TOKEN.to_vec(), init, true),
    )
    .unwrap();
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    let c = r.contract_address.unwrap();
    assert_eq!(
        c,
        contract_address(&a.addr, &[1; 32], &s.account(&c).code_hash.unwrap())
    );
    assert!(!r.events.is_empty());
    deposit_invariant(&s, &c, TOKEN.len());
    assert!(s.account(&c).storage_deposit.0 > 0);
    assert_eq!(s.total_native().unwrap() + r.tip, before);
    // Token transfer: writes a new balance slot (deposit from the caller).
    let mut args = Address([9; 32]).0.to_vec();
    args.extend_from_slice(&5u128.to_le_bytes());
    let r2 = apply_tx(&mut s, &env(), &call_tx(&a, 1, c, 0, "transfer", args)).unwrap();
    assert_eq!(r2.status, TxStatus::Success);
    deposit_invariant(&s, &c, TOKEN.len());
    assert_eq!(s.total_native().unwrap() + r.tip + r2.tip, before);
    // Same deployer + salt + code again: address in use, included as failed, fee paid.
    let r3 = apply_tx(
        &mut s,
        &env(),
        &deploy_tx(&a, 2, TOKEN.to_vec(), vec![0; 32], false),
    )
    .unwrap();
    assert!(matches!(r3.status, TxStatus::Failed(_)));
    assert_eq!(s.account(&a.addr).nonce, 3);
}

#[test]
fn contract_cannot_pay_reserved_addresses_and_value_is_rolled_back() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let r = apply_tx(
        &mut s,
        &env(),
        &deploy_tx(&a, 0, probe_contract(), vec![], true),
    )
    .unwrap();
    let c = r.contract_address.unwrap();
    let mut n = 1;
    // Fund the contract through call value to a harmless target.
    let ok = apply_tx(
        &mut s,
        &env(),
        &call_tx(&a, n, c, 50, "pay", Address([9; 32]).0.to_vec()),
    )
    .unwrap();
    n += 1;
    assert_eq!(ok.status, TxStatus::Success);
    assert_eq!(bal(&s, &c), 49);
    assert_eq!(bal(&s, &Address([9; 32])), 1);
    for reserved in [miner_pool_address(), vault_address()] {
        let pool_before = bal(&s, &miner_pool_address());
        let vault_before = bal(&s, &vault_address());
        let sender_before = bal(&s, &a.addr);
        let r = apply_tx(
            &mut s,
            &env(),
            &call_tx(&a, n, c, 7, "pay", reserved.0.to_vec()),
        )
        .unwrap();
        n += 1;
        assert!(matches!(r.status, TxStatus::Failed(_)), "{r:?}");
        // The contract's transfer and the call value were both rolled back; only the fee
        // halves reached the pool and vault.
        assert_eq!(bal(&s, &c), 49);
        assert_eq!(bal(&s, &a.addr), sender_before - r.base_fee - r.tip);
        assert_eq!(
            bal(&s, &miner_pool_address()),
            pool_before + r.base_fee_to_miner_pool
        );
        assert_eq!(
            bal(&s, &vault_address()),
            vault_before + r.base_fee_to_vault
        );
    }
}

#[test]
fn storage_deposit_charged_refunded_and_reverted() {
    let a = user(1);
    let b = user(2);
    let mut s = funded(&[&a, &b]);
    let code = probe_contract();
    let r = apply_tx(
        &mut s,
        &env(),
        &deploy_tx(&a, 0, code.clone(), vec![], true),
    )
    .unwrap();
    let c = r.contract_address.unwrap();
    deposit_invariant(&s, &c, code.len());
    let base_dep = s.account(&c).storage_deposit.0;
    // a writes a 100-byte value: a pays the slot deposit.
    let a0 = bal(&s, &a.addr);
    let r = apply_tx(&mut s, &env(), &call_tx(&a, 1, c, 0, "put", vec![7; 100])).unwrap();
    let slot = deposit::for_bytes(deposit::slot_bytes(1, 100).unwrap()).unwrap();
    assert_eq!(bal(&s, &a.addr), a0 - r.base_fee - r.tip - slot);
    assert_eq!(s.account(&c).storage_deposit.0, base_dep + slot);
    deposit_invariant(&s, &c, code.len());
    // Shrinking to 10 bytes refunds the difference to the payer.
    let a1 = bal(&s, &a.addr);
    let r = apply_tx(&mut s, &env(), &call_tx(&a, 2, c, 0, "put", vec![7; 10])).unwrap();
    let small = deposit::for_bytes(deposit::slot_bytes(1, 10).unwrap()).unwrap();
    assert_eq!(bal(&s, &a.addr), a1 - r.base_fee - r.tip + (slot - small));
    deposit_invariant(&s, &c, code.len());
    // A write that reverts charges nothing beyond the fee.
    let a2 = bal(&s, &a.addr);
    let r = apply_tx(&mut s, &env(), &call_tx(&a, 3, c, 0, "boom", vec![])).unwrap();
    assert!(matches!(r.status, TxStatus::Failed(ExecFailure::Revert(_))));
    assert_eq!(bal(&s, &a.addr), a2 - r.base_fee - r.tip);
    deposit_invariant(&s, &c, code.len());
    // b deletes the slot and receives the refund (the payer of the freeing tx).
    let b0 = bal(&s, &b.addr);
    let r = apply_tx(
        &mut s,
        &env(),
        &call_tx(&b, 0, c, 0, "del", vec![]).with_pk(&b),
    )
    .unwrap();
    assert_eq!(bal(&s, &b.addr), b0 - r.base_fee - r.tip + small);
    assert_eq!(s.account(&c).storage_deposit.0, base_dep);
    deposit_invariant(&s, &c, code.len());
}

trait WithPk {
    fn with_pk(self, u: &User) -> SignedTx;
}
impl WithPk for SignedTx {
    fn with_pk(self, u: &User) -> SignedTx {
        signed(u, self.body, true)
    }
}

#[test]
fn deposit_unaffordable_fails_the_call_not_the_fee() {
    let a = user(1);
    let poor = user(3);
    let mut s = funded(&[&a]);
    let r = apply_tx(
        &mut s,
        &env(),
        &deploy_tx(&a, 0, probe_contract(), vec![], true),
    )
    .unwrap();
    let c = r.contract_address.unwrap();
    // Enough for the max fee, not for a 4 KiB slot deposit.
    let max_fee = 20_000_000u128 * 150;
    s.set_account(
        poor.addr,
        Account {
            balance: Amount(max_fee + 10),
            ..Default::default()
        },
    );
    let t = signed(
        &poor,
        body(
            poor.addr,
            0,
            Action::CallContract {
                contract: c,
                value: Amount(0),
                entry: b"put".to_vec(),
                args: vec![1; 4096],
            },
            20_000_000,
        ),
        true,
    );
    let r = apply_tx(&mut s, &env(), &t).unwrap();
    assert!(matches!(r.status, TxStatus::Failed(_)));
    assert_eq!(s.storage(&c, b"k"), None);
    assert_eq!(bal(&s, &poor.addr), max_fee + 10 - r.base_fee - r.tip);
}

#[test]
fn call_to_non_contract_is_invalid() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let t = big_tx(
        &a,
        0,
        Action::CallContract {
            contract: Address([9; 32]),
            value: Amount(0),
            entry: b"run".to_vec(),
            args: vec![],
        },
        true,
    );
    assert_eq!(apply_tx(&mut s, &env(), &t), Err(TxError::NoContract));
}

// ------------------------------------------------------------------ blocks

fn genesis(users: &[&User]) -> MemoryState {
    let mut s = MemoryState::default();
    let allocs: Vec<_> = users.iter().map(|u| (u.addr, 10u128.pow(22))).collect();
    apply_genesis(&mut s, &ChainParams::regtest(), &allocs).unwrap();
    s
}

fn benv(h: u64) -> BlockEnv {
    BlockEnv { height: h, ..env() }
}

fn max_claim(s: &MemoryState, p: &ChainParams, h: u64, tips: u128) -> u128 {
    let pool = block::load_pool(s).unwrap();
    block_reward(p, h) + pool.next_release(p).unwrap() + tips
}

#[test]
fn block_settles_pool_vault_and_conserves_supply() {
    let p = ChainParams::regtest();
    let a = user(1);
    let mut s = genesis(&[&a]);
    let mut supply = s.total_native().unwrap();
    let mut nonce = 0;
    for h in 1..=30u64 {
        let txs = if h % 3 == 0 {
            vec![]
        } else {
            let t = tx(&a, nonce, transfer(Address([9; 32]), 1), nonce == 0);
            nonce += 1;
            vec![t]
        };
        // Dry-run to learn the tips (template building), then claim everything.
        let mut probe = s.clone();
        let tips: u128 = txs
            .iter()
            .map(|t| apply_tx(&mut probe, &benv(h), t).unwrap().tip)
            .sum();
        let claim = max_claim(&s, &p, h, tips);
        let cb = if claim >= COINBASE_DUST_FLOOR {
            vec![(MINER, claim)]
        } else {
            vec![]
        };
        let out = apply_block(&mut s, &p, &benv(h), &cb, &txs).unwrap();
        supply += out.settlement.minted;
        assert_eq!(s.total_native().unwrap(), supply, "h={h}");
        assert_eq!(bal(&s, &miner_pool_address()), out.pool.balance());
        assert_eq!(block::load_pool(&s).unwrap(), out.pool);
        assert_eq!(
            load_state(&s).unwrap().height,
            h,
            "on_block ran once at h={h}"
        );
        assert_eq!(out.state_root, s.state_root());
    }
}

#[test]
fn coinbase_claiming_its_own_base_fee_is_rejected() {
    let p = ChainParams::regtest();
    let a = user(1);
    let mut s = genesis(&[&a]);
    let t = tx(&a, 0, transfer(Address([9; 32]), 1), true);
    let mut probe = s.clone();
    let r = apply_tx(&mut probe, &benv(1), &t).unwrap();
    let root = s.state_root();
    let claim = max_claim(&s, &p, 1, r.tip) + r.base_fee_to_miner_pool;
    assert_eq!(
        apply_block(
            &mut s,
            &p,
            &benv(1),
            &[(MINER, claim)],
            std::slice::from_ref(&t)
        ),
        Err(BlockError::Coinbase(CoinbaseError::Overpay))
    );
    assert_eq!(s.state_root(), root, "rejected block leaves no trace");
    // Tips cannot be claimed twice either: claiming tips + full cap + 1 unit over fails.
    let over = max_claim(&s, &p, 1, r.tip) + 1;
    assert!(
        apply_block(
            &mut s,
            &p,
            &benv(1),
            &[(MINER, over)],
            std::slice::from_ref(&t)
        )
        .is_err()
    );
    assert_eq!(s.state_root(), root);
    let ok = max_claim(&s, &p, 1, r.tip);
    apply_block(&mut s, &p, &benv(1), &[(MINER, ok)], &[t]).unwrap();
    assert_eq!(bal(&s, &MINER), ok);
}

#[test]
fn blocks_must_be_consecutive_and_complete() {
    let p = ChainParams::regtest();
    let mut s = genesis(&[]);
    apply_block(&mut s, &p, &benv(1), &[], &[]).unwrap();
    let root = s.state_root();
    for h in [0u64, 1, 3] {
        assert!(
            apply_block(&mut s, &p, &benv(h), &[], &[]).is_err(),
            "h={h}"
        );
        assert_eq!(s.state_root(), root);
    }
    // No genesis record: refuse to run.
    let mut empty = MemoryState::default();
    assert_eq!(
        apply_block(&mut empty, &p, &benv(1), &[], &[]),
        Err(BlockError::BadPoolRecord)
    );
    // Reserved miner.
    let mut e = benv(2);
    e.miner = vault_address();
    assert_eq!(
        apply_block(&mut s, &p, &e, &[], &[]),
        Err(BlockError::ReservedMiner)
    );
    // Wrong chain.
    let mut e = benv(2);
    e.chain_id = 1;
    assert_eq!(
        apply_block(&mut s, &p, &e, &[], &[]),
        Err(BlockError::WrongChain)
    );
}

#[test]
fn pool_account_tampering_is_detected() {
    let p = ChainParams::regtest();
    let mut s = genesis(&[]);
    apply_block(&mut s, &p, &benv(1), &[], &[]).unwrap();
    let mut acct = s.account(&miner_pool_address());
    acct.balance = Amount(1);
    s.set_account(miner_pool_address(), acct);
    assert_eq!(
        apply_block(&mut s, &p, &benv(2), &[], &[]),
        Err(BlockError::PoolMismatch {
            account: 1,
            record: 0
        })
    );
    // A corrupted record fails closed too.
    let mut s = genesis(&[]);
    s.set_storage(
        miner_pool_address(),
        block::POOL_RECORD_KEY.to_vec(),
        Some(vec![1; 56]),
    );
    assert_eq!(
        apply_block(&mut s, &p, &benv(1), &[], &[]),
        Err(BlockError::BadPoolRecord)
    );
}

#[test]
fn invalid_tx_rejects_the_whole_block() {
    let p = ChainParams::regtest();
    let a = user(1);
    let mut s = genesis(&[&a]);
    let good = tx(&a, 0, transfer(Address([9; 32]), 1), true);
    let replay = good.clone();
    let root = s.state_root();
    assert!(matches!(
        apply_block(&mut s, &p, &benv(1), &[], &[good, replay]),
        Err(BlockError::Tx { index: 1, .. })
    ));
    assert_eq!(s.state_root(), root);
}

/// TRACKS acceptance: a reorg to a competing branch reproduces that branch's pool balance
/// bit for bit (state level: the pool lives in the state, so it follows the chain).
#[test]
fn reorg_pool_follows_chain_state() {
    let p = ChainParams::regtest();
    let a = user(1);
    let mut common = genesis(&[&a]);
    let mut nonce = 0;
    let run = |s: &mut MemoryState, from: u64, to: u64, amt: u128, nonce: &mut u64| {
        for h in from..=to {
            let t = tx(
                &a,
                *nonce,
                transfer(Address([u8::try_from(amt).unwrap_or(9); 32]), amt),
                *nonce == 0,
            );
            *nonce += 1;
            let mut probe = s.clone();
            let tip = apply_tx(&mut probe, &benv(h), &t).unwrap().tip;
            let claim = max_claim(s, &p, h, tip) / 2 + tip; // partial claims
            let cb = if claim >= COINBASE_DUST_FLOOR {
                vec![(MINER, claim)]
            } else {
                vec![]
            };
            apply_block(s, &p, &benv(h), &cb, &[t]).unwrap();
        }
    };
    run(&mut common, 1, 5, 3, &mut nonce);
    let fork = common.clone();
    let mut a_branch = fork.clone();
    let mut na = nonce;
    run(&mut a_branch, 6, 12, 5, &mut na);
    let mut b_branch = fork.clone();
    let mut nb = nonce;
    run(&mut b_branch, 6, 10, 7, &mut nb);
    // Replaying B from genesis reproduces B's state exactly.
    let mut replay = genesis(&[&a]);
    let mut nr = 0;
    run(&mut replay, 1, 5, 3, &mut nr);
    run(&mut replay, 6, 10, 7, &mut nr);
    assert_eq!(replay.state_root(), b_branch.state_root());
    assert_eq!(
        block::load_pool(&replay).unwrap(),
        block::load_pool(&b_branch).unwrap()
    );
    assert_ne!(
        block::load_pool(&a_branch).unwrap(),
        block::load_pool(&b_branch).unwrap()
    );
    assert_eq!(
        bal(&b_branch, &miner_pool_address()),
        block::load_pool(&b_branch).unwrap().balance()
    );
}

#[test]
fn receipts_root_commits_to_receipts() {
    let p = ChainParams::regtest();
    let a = user(1);
    let mut s1 = genesis(&[&a]);
    let mut s2 = genesis(&[&a]);
    let t1 = tx(&a, 0, transfer(Address([9; 32]), 1), true);
    let t2 = tx(&a, 0, transfer(Address([9; 32]), 2), true);
    let o1 = apply_block(&mut s1, &p, &benv(1), &[], &[t1]).unwrap();
    let o2 = apply_block(&mut s2, &p, &benv(1), &[], &[t2]).unwrap();
    assert_ne!(o1.receipts_root, o2.receipts_root);
    assert_eq!(
        o1.receipts_root,
        bbc_crypto::hash::merkle_root(&[block::receipt_leaf(&o1.receipts[0])])
    );
}

#[test]
fn tx_gas_limit_must_fit_the_remaining_block_gas() {
    let p = ChainParams::regtest();
    let a = user(1);
    let mut s = genesis(&[&a]);
    let root = s.state_root();
    // Alone over the block limit: rejected before execution.
    let huge = signed(
        &a,
        body(
            a.addr,
            0,
            transfer(Address([9; 32]), 1),
            p.block_gas_limit + 1,
        ),
        true,
    );
    assert_eq!(
        apply_block(&mut s, &p, &benv(1), &[], &[huge]),
        Err(BlockError::GasLimit)
    );
    assert_eq!(s.state_root(), root);
    // After a first tx, a second asking for the whole block no longer fits (remaining gas
    // is the block limit minus the gas actually used so far).
    let t0 = signed(
        &a,
        body(a.addr, 0, transfer(Address([9; 32]), 1), 300_000),
        true,
    );
    let t1 = signed(
        &a,
        body(a.addr, 1, transfer(Address([9; 32]), 1), p.block_gas_limit),
        false,
    );
    assert_eq!(
        apply_block(&mut s, &p, &benv(1), &[], &[t0.clone(), t1]),
        Err(BlockError::GasLimit)
    );
    assert_eq!(s.state_root(), root);
    apply_block(&mut s, &p, &benv(1), &[], &[t0]).unwrap();
}
