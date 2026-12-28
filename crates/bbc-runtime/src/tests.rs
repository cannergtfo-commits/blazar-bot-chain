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
use bbc_state::{Account, MemoryState, StateView, StateWrite};
use bbc_types::params::ChainParams;
use bbc_types::{BlockHeader, TxBody, Witness};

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
        vault_warmup_blocks: WARMUP_BLOCKS,
        vault_unbonding_blocks: UNBONDING_BLOCKS,
    }
}

/// Regtest with a 100-unit base-fee floor, so block tests run at the fixture base fee
/// (blocks below the gas target keep the parent-derived base fee at the floor).
fn params() -> ChainParams {
    let mut p = ChainParams::regtest();
    p.min_base_fee = 100;
    p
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
        max_storage_deposit: 10u128.pow(21),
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
    let p = params();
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
        let want = if module == 99 {
            TxError::Unsupported
        } else {
            // Implemented in wave 3: an unknown method is a stateless, invalid tx.
            TxError::Native(native::NativeError::UnknownMethod)
        };
        assert_eq!(apply_tx(&mut s, &env(), &t), Err(want));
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

fn vault_op_args(method: u32, args: Vec<u8>) -> Action {
    Action::Native {
        module: modules::VAULT,
        method,
        args,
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
    // Nothing effective yet: unstake, withdraw and claim fail. These are
    // state-dependent (L-1): included, fee-paying, vault untouched.
    let mut n = 1;
    for (act, err) in [
        (unstake(MIN_STAKE), VaultError::NotEnoughStake),
        (vault_op(methods::WITHDRAW), VaultError::NothingToWithdraw),
        (vault_op(methods::CLAIM), VaultError::NothingToClaim),
    ] {
        let pos = load_position(&s, &a.addr).unwrap();
        let v0 = bal(&s, &vault_address());
        let b0 = bal(&s, &a.addr);
        let r = apply_tx(&mut s, &e, &tx(&a, n, act, false)).unwrap();
        assert_eq!(r.status, TxStatus::Failed(ExecFailure::Vault(err)));
        assert_eq!(load_position(&s, &a.addr).unwrap(), pos);
        assert_eq!(bal(&s, &vault_address()), v0 + r.base_fee_to_vault);
        assert_eq!(bal(&s, &a.addr), b0 - r.base_fee - r.tip);
        n += 1;
    }
    // Stateless malformed ops stay invalid (never included, state unchanged).
    for (act, err) in [
        (vault_op(9), VaultError::UnknownMethod),
        (
            Action::Native {
                module: modules::VAULT,
                method: methods::STAKE,
                args: vec![1, 2, 3],
            },
            VaultError::BadArgs,
        ),
        (vault_op_args(methods::CLAIM, vec![0]), VaultError::BadArgs),
        (unstake(0), VaultError::BadArgs),
    ] {
        let root = s.state_root();
        assert_eq!(
            apply_tx(&mut s, &e, &tx(&a, n, act, false)),
            Err(TxError::Vault(err))
        );
        assert_eq!(s.state_root(), root);
    }
    // Promote by running the hook at every height up to the warm-up end.
    vault::init_genesis(&mut s);
    for h in 1..=(e.height + WARMUP_BLOCKS) {
        vault::on_block(&mut s, 0, h).unwrap();
    }
    let p = load_position(&s, &a.addr).unwrap();
    assert_eq!(p.effective, MIN_STAKE * 3);
    assert_eq!(load_state(&s).unwrap().acc.total_effective, MIN_STAKE * 3);
    // Monitoring view (R-FM-M1): exactly the one position, not the state / queue slots.
    assert_eq!(vault::positions(&s), vec![(a.addr, p)]);
    let mut e2 = env();
    e2.height = e.height + WARMUP_BLOCKS + 1;
    // Unstaking leaving a dust remainder fails (fee-paying); leaving >= MIN_STAKE is fine.
    let r = apply_tx(&mut s, &e2, &tx(&a, n, unstake(MIN_STAKE * 2 + 1), false)).unwrap();
    assert_eq!(
        r.status,
        TxStatus::Failed(ExecFailure::Vault(VaultError::DustRemainder))
    );
    n += 1;
    apply_tx(&mut s, &e2, &tx(&a, n, unstake(MIN_STAKE * 2), false)).unwrap();
    n += 1;
    let p = load_position(&s, &a.addr).unwrap();
    assert_eq!((p.effective, p.unbonding), (MIN_STAKE, MIN_STAKE * 2));
    assert_eq!(p.unbond_at, e2.height + UNBONDING_BLOCKS);
    let r = apply_tx(&mut s, &e2, &tx(&a, n, vault_op(methods::WITHDRAW), false)).unwrap();
    assert_eq!(
        r.status,
        TxStatus::Failed(ExecFailure::Vault(VaultError::NotMatured))
    );
    n += 1;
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
    // M-2 ledger: one record per slot plus the code record, summing to the deposit.
    let mut ledger = deposit::code_record(s, c)
        .unwrap()
        .expect("code record")
        .amount;
    for (k, _) in s.storage_of(c) {
        ledger += deposit::slot_record(s, c, k)
            .unwrap()
            .expect("slot record")
            .amount;
    }
    assert_eq!(ledger, s.account(c).storage_deposit.0);
    assert_eq!(
        s.storage_of(&deposit::ledger_address(c)).count(),
        s.storage_of(c).count() + 1
    );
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
    // b deletes the slot: the refund goes to a, the recorded payer, not to b (M-2).
    let b0 = bal(&s, &b.addr);
    let a3 = bal(&s, &a.addr);
    let r = apply_tx(
        &mut s,
        &env(),
        &call_tx(&b, 0, c, 0, "del", vec![]).with_pk(&b),
    )
    .unwrap();
    assert_eq!(bal(&s, &b.addr), b0 - r.base_fee - r.tip);
    assert_eq!(bal(&s, &a.addr), a3 + small);
    assert_eq!(
        (r.storage_deposit_charged, r.storage_deposit_refunded),
        (0, small)
    );
    assert_eq!(s.account(&c).storage_deposit.0, base_dep);
    assert_eq!(deposit::slot_record(&s, &c, b"k").unwrap(), None);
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
    apply_genesis(&mut s, &params(), &allocs).unwrap();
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
    let p = params();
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
    let p = params();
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
    let p = params();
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
        Err(BlockError::BadParentRecord)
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
    let p = params();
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
    let p = params();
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
    let p = params();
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
    let p = params();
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
fn receipt_leaf_commits_every_event_byte() {
    let ev = |c: u8, t: u8, d: &[u8]| Event {
        contract: Address([c; 32]),
        topic: Hash32([t; 32]),
        data: d.to_vec(),
    };
    let base = Receipt {
        txid: Hash32([1; 32]),
        status: TxStatus::Success,
        gas_used: 1,
        base_fee: 0,
        base_fee_to_miner_pool: 0,
        base_fee_to_vault: 0,
        tip: 0,
        storage_deposit_charged: 0,
        storage_deposit_refunded: 0,
        contract_address: None,
        events: vec![ev(1, 2, b"ab"), ev(3, 4, b"")],
    };
    let leaf = block::receipt_leaf(&base);
    let variants = [
        vec![ev(1, 2, b"ac"), ev(3, 4, b"")], // data byte
        vec![ev(1, 2, b"ab"), ev(3, 5, b"")], // topic
        vec![ev(9, 2, b"ab"), ev(3, 4, b"")], // contract
        vec![ev(3, 4, b""), ev(1, 2, b"ab")], // order
        vec![ev(1, 2, b"a"), ev(3, 4, b"b")], // data boundary
        vec![ev(1, 2, b"ab")],                // dropped event
    ];
    for v in variants {
        let mut r = base.clone();
        r.events = v;
        assert_ne!(block::receipt_leaf(&r), leaf);
    }
    assert_eq!(
        block::events_root(&base.events),
        bbc_crypto::hash::merkle_root(&[
            block::event_leaf(&base.events[0]),
            block::event_leaf(&base.events[1])
        ])
    );
}

#[test]
fn tx_gas_limit_must_fit_the_remaining_block_gas() {
    let p = params();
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

// ------------------------------------------------------------------ review of 9e31795

fn capped(u: &User, nonce: u64, action: Action, cap: u128, with_pk: bool) -> SignedTx {
    let mut b = body(u.addr, nonce, action, 20_000_000);
    b.max_storage_deposit = cap;
    signed(u, b, with_pk)
}

fn put_action(c: Address, value: Vec<u8>) -> Action {
    Action::CallContract {
        contract: c,
        value: Amount::ZERO,
        entry: b"put".to_vec(),
        args: value,
    }
}

fn deployed_probe(s: &mut MemoryState, a: &User) -> Address {
    apply_tx(s, &env(), &deploy_tx(a, 0, probe_contract(), vec![], true))
        .unwrap()
        .contract_address
        .unwrap()
}

/// M-1: the signed `max_storage_deposit` caps what a tx may lock; above it the tx fails
/// (fee paid, nothing written); at the cap it succeeds and the receipt shows the charge.
#[test]
fn m1_max_storage_deposit_caps_and_receipts_show_deposits() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let c = deployed_probe(&mut s, &a);
    let slot = deposit::for_bytes(deposit::slot_bytes(1, 100).unwrap()).unwrap();
    let a0 = bal(&s, &a.addr);
    let r = apply_tx(
        &mut s,
        &env(),
        &capped(&a, 1, put_action(c, vec![7; 100]), slot - 1, false),
    )
    .unwrap();
    assert_eq!(r.status, TxStatus::Failed(ExecFailure::StorageDepositLimit));
    assert_eq!(
        (r.storage_deposit_charged, r.storage_deposit_refunded),
        (0, 0)
    );
    assert_eq!(bal(&s, &a.addr), a0 - r.base_fee - r.tip);
    assert_eq!(s.storage(&c, b"k"), None);
    // Zero cap: any deposit fails.
    let r = apply_tx(
        &mut s,
        &env(),
        &capped(&a, 2, put_action(c, vec![7; 1]), 0, false),
    )
    .unwrap();
    assert_eq!(r.status, TxStatus::Failed(ExecFailure::StorageDepositLimit));
    // Exactly the cap: succeeds, receipt shows it.
    let a1 = bal(&s, &a.addr);
    let r = apply_tx(
        &mut s,
        &env(),
        &capped(&a, 3, put_action(c, vec![7; 100]), slot, false),
    )
    .unwrap();
    assert_eq!(r.status, TxStatus::Success);
    assert_eq!(
        (r.storage_deposit_charged, r.storage_deposit_refunded),
        (slot, 0)
    );
    assert_eq!(bal(&s, &a.addr), a1 - r.base_fee - r.tip - slot);
    // Shrinking needs no cap and shows the refund.
    let small = deposit::for_bytes(deposit::slot_bytes(1, 10).unwrap()).unwrap();
    let r = apply_tx(
        &mut s,
        &env(),
        &capped(&a, 4, put_action(c, vec![7; 10]), 0, false),
    )
    .unwrap();
    assert_eq!(r.status, TxStatus::Success);
    assert_eq!(
        (r.storage_deposit_charged, r.storage_deposit_refunded),
        (0, slot - small)
    );
    deposit_invariant(&s, &c, probe_contract().len());
}

/// M-1: a deploy whose code deposit exceeds the cap fails without creating the contract.
#[test]
fn m1_deploy_above_cap_fails_without_a_contract() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let code = probe_contract();
    let dep = deposit::for_bytes(deposit::contract_bytes(code.len()).unwrap()).unwrap();
    let act = Action::DeployContract {
        code: code.clone(),
        init_args: vec![],
        salt: [1; 32],
    };
    let r = apply_tx(&mut s, &env(), &capped(&a, 0, act.clone(), dep - 1, true)).unwrap();
    assert_eq!(r.status, TxStatus::Failed(ExecFailure::StorageDepositLimit));
    assert_eq!(r.contract_address, None);
    let addr = contract_address(
        &a.addr,
        &[1; 32],
        &bbc_vm::validate(&code, &VmLimits::default())
            .unwrap()
            .code_hash,
    );
    assert_eq!(s.account(&addr), Account::default());
    let r = apply_tx(&mut s, &env(), &capped(&a, 1, act, dep, false)).unwrap();
    assert_eq!(r.status, TxStatus::Success);
    assert_eq!(r.storage_deposit_charged, dep);
    assert_eq!(
        deposit::code_record(&s, &addr).unwrap(),
        Some(deposit::Record {
            payer: a.addr,
            amount: dep
        })
    );
}

/// M-1: the cap holds even when a calling contract swallows the failing sub-call.
#[test]
fn m1_cap_is_sticky_through_a_swallowed_subcall() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let target = deployed_probe(&mut s, &a);
    // Caller: input = target(32) ‖ put-args; calls target.put and ignores the status.
    let caller = wat(r#"(module
      (import "bbc" "input_len" (func $ilen (result i32)))
      (import "bbc" "input_read" (func $iread (param i32)))
      (import "bbc" "call" (func $call (param i32 i32 i32 i32 i32 i32 i64) (result i32)))
      (memory (export "memory") 1 1)
      (data (i32.const 900) "put")
      (func (export "go")
        (call $iread (i32.const 0))
        (drop (call $call (i32.const 0) (i32.const 1000) (i32.const 900) (i32.const 3)
                          (i32.const 32) (i32.sub (call $ilen) (i32.const 32)) (i64.const 0)))))"#);
    let r = apply_tx(
        &mut s,
        &env(),
        &big_tx(
            &a,
            1,
            Action::DeployContract {
                code: caller,
                init_args: vec![],
                salt: [2; 32],
            },
            false,
        ),
    )
    .unwrap();
    let k = r.contract_address.unwrap();
    let mut args = target.0.to_vec();
    args.extend_from_slice(&[7; 100]);
    let go = Action::CallContract {
        contract: k,
        value: Amount::ZERO,
        entry: b"go".to_vec(),
        args,
    };
    let r = apply_tx(&mut s, &env(), &capped(&a, 2, go.clone(), 1, false)).unwrap();
    assert_eq!(r.status, TxStatus::Failed(ExecFailure::StorageDepositLimit));
    assert_eq!(s.storage(&target, b"k"), None);
    let r = apply_tx(&mut s, &env(), &capped(&a, 3, go, 10u128.pow(20), false)).unwrap();
    assert_eq!(r.status, TxStatus::Success);
    assert!(s.storage(&target, b"k").is_some());
}

/// M-2: refunds follow the recorded payer. A grower takes over (old payer refunded in
/// full); a non-growing rewrite or delete by anyone refunds the recorded payer only.
#[test]
fn m2_refunds_go_to_the_recorded_payer() {
    let (a, b) = (user(1), user(2));
    let mut s = funded(&[&a, &b]);
    let c = deployed_probe(&mut s, &a);
    let d = |n: usize| deposit::for_bytes(deposit::slot_bytes(1, n).unwrap()).unwrap();
    apply_tx(&mut s, &env(), &call_tx(&a, 1, c, 0, "put", vec![1; 10])).unwrap();
    assert_eq!(
        deposit::slot_record(&s, &c, b"k").unwrap().unwrap().payer,
        a.addr
    );
    // b grows a's slot: a refunded d(10), b pays d(100).
    let (a0, b0) = (bal(&s, &a.addr), bal(&s, &b.addr));
    let r = apply_tx(
        &mut s,
        &env(),
        &call_tx(&b, 0, c, 0, "put", vec![2; 100]).with_pk(&b),
    )
    .unwrap();
    assert_eq!(
        (r.storage_deposit_charged, r.storage_deposit_refunded),
        (d(100), d(10))
    );
    assert_eq!(bal(&s, &a.addr), a0 + d(10));
    assert_eq!(bal(&s, &b.addr), b0 - r.base_fee - r.tip - d(100));
    assert_eq!(
        deposit::slot_record(&s, &c, b"k").unwrap(),
        Some(deposit::Record {
            payer: b.addr,
            amount: d(100)
        })
    );
    // a shrinks it: b (the payer) gets the difference, a pays only the fee.
    let (a1, b1) = (bal(&s, &a.addr), bal(&s, &b.addr));
    let r = apply_tx(&mut s, &env(), &call_tx(&a, 2, c, 0, "put", vec![3; 20])).unwrap();
    assert_eq!(bal(&s, &a.addr), a1 - r.base_fee - r.tip);
    assert_eq!(bal(&s, &b.addr), b1 + d(100) - d(20));
    // a deletes it: b refunded the rest; the freer gains nothing.
    let (a2, b2) = (bal(&s, &a.addr), bal(&s, &b.addr));
    let r = apply_tx(&mut s, &env(), &call_tx(&a, 3, c, 0, "del", vec![])).unwrap();
    assert_eq!(bal(&s, &a.addr), a2 - r.base_fee - r.tip);
    assert_eq!(bal(&s, &b.addr), b2 + d(20));
    deposit_invariant(&s, &c, probe_contract().len());
}

fn header(parent: &BlockHeader, base_fee: u128) -> BlockHeader {
    BlockHeader {
        height: parent.height + 1,
        prev_id: parent.id(),
        timestamp: parent.timestamp + 30,
        base_fee,
        gas_used: 0,
        ..parent.clone()
    }
}

fn genesis_header(p: &ChainParams) -> BlockHeader {
    BlockHeader {
        version: bbc_types::header::HEADER_VERSION,
        chain_id: p.chain_id,
        height: 0,
        prev_id: Hash32::ZERO,
        timestamp: 1_000,
        tx_root: Hash32::ZERO,
        state_root: Hash32::ZERO,
        receipts_root: Hash32::ZERO,
        target: p.pow_limit,
        base_fee: p.min_base_fee,
        gas_used: 0,
        gas_limit: p.block_gas_limit,
        nonce: 0,
        mix_hash: Hash32::ZERO,
    }
}

/// M-3: a producer cannot lower the base fee to move value into tips. Both the header
/// path (`BlockEnv::from_header`) and `apply_block` itself (parent record in state)
/// reject it, and the state is unchanged.
#[test]
fn m3_low_base_fee_moved_to_tips_is_rejected() {
    let p = ChainParams::regtest();
    let a = user(1);
    let mut s = MemoryState::default();
    apply_genesis(&mut s, &p, &[(a.addr, 10u128.pow(22))]).unwrap();
    let g = genesis_header(&p);
    let honest = next_env(&s, &p, env().genesis_id, 1_030, MINER).unwrap();
    assert_eq!(honest.base_fee, p.min_base_fee);
    // The producer's tx pays max_fee 3e9 with a huge tip cap: at base fee 1 almost all of
    // it would be tip (claimable by the coinbase) instead of base fee (pool + vault).
    let mut b = body(a.addr, 0, transfer(Address([9; 32]), 1), 300_000);
    b.max_fee_per_gas = 3_000_000_000;
    b.max_priority_fee_per_gas = 3_000_000_000;
    let t = signed(&a, b, true);
    let low = BlockEnv {
        base_fee: 1,
        ..honest.clone()
    };
    let mut probe = s.clone();
    let r = apply_tx(&mut probe, &low, &t).unwrap();
    assert!(
        r.tip > 1000 * r.base_fee,
        "the attack would move value to tips"
    );
    let root = s.state_root();
    assert_eq!(
        apply_block(&mut s, &p, &low, &[], std::slice::from_ref(&t)),
        Err(BlockError::BaseFeeMismatch {
            expected: p.min_base_fee,
            got: 1
        })
    );
    assert_eq!(s.state_root(), root);
    // Header path: a header with a low base fee does not yield an env.
    assert_eq!(
        BlockEnv::from_header(&p, env().genesis_id, &g, &header(&g, 1), MINER),
        Err(BlockError::BaseFeeMismatch {
            expected: p.min_base_fee,
            got: 1
        })
    );
    assert!(matches!(
        BlockEnv::from_header(
            &p,
            env().genesis_id,
            &g,
            &BlockHeader {
                prev_id: Hash32([1; 32]),
                ..header(&g, p.min_base_fee)
            },
            MINER
        ),
        Err(BlockError::HeaderMismatch(_))
    ));
    // Honest header: env == next_env, block applies, header commitments check out.
    let h1 = header(&g, p.min_base_fee);
    let e = BlockEnv::from_header(&p, env().genesis_id, &g, &h1, MINER).unwrap();
    assert_eq!(
        e,
        BlockEnv {
            timestamp: h1.timestamp,
            ..honest
        }
    );
    let out = apply_block(&mut s, &p, &e, &[], &[t]).unwrap();
    let h1 = BlockHeader {
        gas_used: out.gas_used,
        receipts_root: out.receipts_root,
        state_root: out.state_root,
        ..h1
    };
    check_header_commitments(&out, &h1).unwrap();
    assert!(matches!(
        check_header_commitments(
            &out,
            &BlockHeader {
                gas_used: 0,
                ..h1.clone()
            }
        ),
        Err(BlockError::HeaderMismatch("gas used"))
    ));
    // The next base fee is derived from the gas block 1 actually used.
    let n = next_env(&s, &p, env().genesis_id, 0, MINER).unwrap();
    assert_eq!(
        n.base_fee,
        bbc_consensus::fees::next_base_fee(&p, p.min_base_fee, out.gas_used)
    );
    let h2 = header(&h1, n.base_fee);
    assert_eq!(
        BlockEnv::from_header(&p, env().genesis_id, &h1, &h2, MINER)
            .unwrap()
            .base_fee,
        n.base_fee
    );
    // Too high is rejected as well, and so are wrong vault delays.
    assert!(matches!(
        apply_block(
            &mut s,
            &p,
            &BlockEnv {
                base_fee: n.base_fee + 1,
                ..n.clone()
            },
            &[],
            &[]
        ),
        Err(BlockError::BaseFeeMismatch { .. })
    ));
    assert!(matches!(
        apply_block(
            &mut s,
            &p,
            &BlockEnv {
                vault_unbonding_blocks: 1,
                ..n.clone()
            },
            &[],
            &[]
        ),
        Err(BlockError::HeaderMismatch(_))
    ));
    apply_block(&mut s, &p, &n, &[], &[]).unwrap();
}

/// L-2: the vault uses the chain's configured delays, not the defaults.
#[test]
fn l2_vault_uses_chain_param_delays() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let e = BlockEnv {
        vault_warmup_blocks: 7,
        vault_unbonding_blocks: 11,
        ..env()
    };
    apply_tx(&mut s, &e, &tx(&a, 0, stake(MIN_STAKE), true)).unwrap();
    assert_eq!(load_position(&s, &a.addr).unwrap().warm_at, e.height + 7);
    vault::init_genesis(&mut s);
    for h in 1..=(e.height + 7) {
        vault::on_block(&mut s, 0, h).unwrap();
    }
    let e2 = BlockEnv {
        height: e.height + 8,
        ..e.clone()
    };
    apply_tx(&mut s, &e2, &tx(&a, 1, unstake(MIN_STAKE), false)).unwrap();
    assert_eq!(
        load_position(&s, &a.addr).unwrap().unbond_at,
        e2.height + 11
    );
}

/// L-3: a second unstake restarts unbonding for everything already unbonding.
#[test]
fn l3_second_unstake_restarts_unbonding() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let e = env();
    apply_tx(&mut s, &e, &tx(&a, 0, stake(MIN_STAKE * 3), true)).unwrap();
    vault::init_genesis(&mut s);
    for h in 1..=(e.height + WARMUP_BLOCKS) {
        vault::on_block(&mut s, 0, h).unwrap();
    }
    let e1 = BlockEnv {
        height: e.height + WARMUP_BLOCKS + 1,
        ..e.clone()
    };
    apply_tx(&mut s, &e1, &tx(&a, 1, unstake(MIN_STAKE), false)).unwrap();
    let e2 = BlockEnv {
        height: e1.height + 100,
        ..e.clone()
    };
    apply_tx(&mut s, &e2, &tx(&a, 2, unstake(MIN_STAKE), false)).unwrap();
    let p = load_position(&s, &a.addr).unwrap();
    assert_eq!(
        (p.unbonding, p.unbond_at),
        (MIN_STAKE * 2, e2.height + UNBONDING_BLOCKS)
    );
    let early = BlockEnv {
        height: e1.height + UNBONDING_BLOCKS,
        ..e.clone()
    };
    let r = apply_tx(
        &mut s,
        &early,
        &tx(&a, 3, vault_op(methods::WITHDRAW), false),
    )
    .unwrap();
    assert_eq!(
        r.status,
        TxStatus::Failed(ExecFailure::Vault(VaultError::NotMatured))
    );
}

/// T3: simulate reports the deposit a tx needs even when its signed cap is too low,
/// and the dry run never touches state.
#[test]
fn storage_deposit_needed_reports_uncapped_charge_without_mutating() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let c = deployed_probe(&mut s, &a);
    let slot = deposit::for_bytes(deposit::slot_bytes(1, 100).unwrap()).unwrap();
    let root = s.state_root();
    let tx = capped(&a, 1, put_action(c, vec![7; 100]), 0, false);
    assert_eq!(
        crate::storage_deposit_needed(&mut s, &env(), &tx).unwrap(),
        slot
    );
    assert_eq!(s.state_root(), root);
    // Signing exactly that cap then succeeds.
    let tx = capped(&a, 1, put_action(c, vec![7; 100]), slot, false);
    assert_eq!(
        apply_tx(&mut s, &env(), &tx).unwrap().status,
        TxStatus::Success
    );
    // Invalid txs report the same error as apply_tx.
    let bad = capped(&a, 9, put_action(c, vec![7; 1]), 0, false);
    assert!(matches!(
        crate::storage_deposit_needed(&mut s, &env(), &bad),
        Err(TxError::BadNonce { .. })
    ));
}

// ------------------------------------------------------------------ native modules (wave 3)

const GAME: &[u8] = include_bytes!("../../bbc-vm/tests/fixtures/game.wasm");

fn native_tx(
    u: &User,
    nonce: u64,
    module: u32,
    method: u32,
    args: Vec<u8>,
    with_pk: bool,
) -> SignedTx {
    tx(
        u,
        nonce,
        Action::Native {
            module,
            method,
            args,
        },
        with_pk,
    )
}

#[test]
fn native_token_transactions_success_failure_and_invalid() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let total = s.total_native().unwrap();
    let mut args = vec![4; 32];
    args.push(0);
    args.extend(1_000u128.to_le_bytes());
    args.extend(1_000u128.to_le_bytes());
    args.push(0);
    args.extend(0u64.to_le_bytes());
    args.extend(0u128.to_le_bytes());
    args.extend([3, b'B', b'o', b't']);
    args.extend([3, b'B', b'O', b'T']);
    let r = apply_tx(
        &mut s,
        &env(),
        &native_tx(&a, 0, modules::TOKENS, 1, args.clone(), true),
    )
    .unwrap();
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    assert!(r.storage_deposit_charged > 0);
    let id = native::tokens::token_id(&a.addr, &[4; 32]);
    assert_eq!(native::tokens::balance(&s, &id, &a.addr).unwrap(), 1_000);
    // Same salt again: state-dependent ⇒ included, failed, fee paid, nonce advanced.
    let r = apply_tx(
        &mut s,
        &env(),
        &native_tx(&a, 1, modules::TOKENS, 1, args, false),
    )
    .unwrap();
    assert!(
        matches!(&r.status, TxStatus::Failed(ExecFailure::Failed(m)) if m.contains("already exists")),
        "{r:?}"
    );
    assert_eq!(s.account(&a.addr).nonce, 2);
    // Malformed args ⇒ invalid, nothing changes.
    let root = s.state_root();
    assert_eq!(
        apply_tx(
            &mut s,
            &env(),
            &native_tx(&a, 2, modules::TOKENS, 4, vec![1, 2, 3], false)
        ),
        Err(TxError::Native(native::NativeError::BadArgs))
    );
    assert_eq!(s.state_root(), root);
    // Only the tips left the state (they go to the coinbase); deposits stay counted.
    assert!(s.total_native().unwrap() <= total);
}

#[test]
fn native_storage_deposit_above_signed_cap_fails_the_tx() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let mut args = Vec::new();
    args.push(4u8);
    args.extend(b"name");
    args.extend([0x11; 32]);
    args.extend(0u16.to_le_bytes());
    let mut b = body(
        a.addr,
        0,
        Action::Native {
            module: modules::AGENTS,
            method: 1,
            args,
        },
        300_000,
    );
    b.max_storage_deposit = 1;
    let r = apply_tx(&mut s, &env(), &signed(&a, b, true)).unwrap();
    assert_eq!(r.status, TxStatus::Failed(ExecFailure::StorageDepositLimit));
    assert!(native::agents::load(&s, &a.addr).unwrap().is_none());
}

#[test]
fn game_kill_mints_trophy_through_native_nft_module() {
    // e2e C3: the defeating attack now mints the trophy instead of reverting.
    let (a, b) = (user(1), user(2));
    let mut s = funded(&[&a, &b]);
    let r = apply_tx(
        &mut s,
        &env(),
        &deploy_tx(&a, 0, GAME.to_vec(), vec![], true),
    )
    .unwrap();
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    let game = r.contract_address.unwrap();
    let r = apply_tx(&mut s, &env(), &call_tx(&a, 1, game, 0, "join", vec![])).unwrap();
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    let jb = big_tx(
        &b,
        0,
        Action::CallContract {
            contract: game,
            value: Amount::ZERO,
            entry: b"join".to_vec(),
            args: vec![],
        },
        true,
    );
    assert_eq!(
        apply_tx(&mut s, &env(), &jb).unwrap().status,
        TxStatus::Success
    );
    for (i, want_event) in [false, false, false, true].into_iter().enumerate() {
        let r = apply_tx(
            &mut s,
            &env(),
            &call_tx(&a, 2 + i as u64, game, 0, "attack", b.addr.0.to_vec()),
        )
        .unwrap();
        assert_eq!(r.status, TxStatus::Success, "attack {i}: {r:?}");
        assert_eq!(!r.events.is_empty(), want_event);
    }
    let coll = native::nfts::collection_id(&game, &[0; 32]);
    let c = native::nfts::load_collection(&s, &coll).unwrap();
    assert_eq!(c.creator, game);
    let h = s
        .storage(
            &native::module_address(modules::NFTS),
            &native::nfts::holding_key(&a.addr, &coll, 1),
        )
        .unwrap();
    assert_eq!(native::nfts::Holding::decode(&h).unwrap().amount, 1);
    // A dead target cannot be attacked again (no second trophy).
    let r = apply_tx(
        &mut s,
        &env(),
        &call_tx(&a, 6, game, 0, "attack", b.addr.0.to_vec()),
    )
    .unwrap();
    assert!(matches!(r.status, TxStatus::Failed(_)));
    assert!(
        s.storage(
            &native::module_address(modules::NFTS),
            &native::nfts::holding_key(&a.addr, &coll, 2),
        )
        .is_none()
    );
}

#[test]
fn contracts_cannot_reach_the_vault_or_unknown_modules() {
    use bbc_vm::HostApi;
    let a = user(1);
    let mut s = funded(&[&a]);
    let mut j = Journaled::new(&mut s);
    let mut h = host::StateHost::new(&mut j, a.addr, deposit::DepositMeter::new(u128::MAX), env());
    let mut g = GasMeter::new(1_000_000);
    for m in [0, modules::VAULT, 6, 99] {
        assert_eq!(
            h.native_call(&mut g, &Address([5; 32]), m, 0, &[]),
            Err(VmError::NativeFailed)
        );
    }
}

// ------------------------------------------------------------------ session keys (wave 3)

fn scope_item_cap(coll: &[u8; 32], cap: u128) -> Vec<u8> {
    let mut v = vec![5];
    v.extend(coll);
    v.extend(cap.to_le_bytes());
    v
}
fn scope_recipient(a: &Address) -> Vec<u8> {
    let mut v = vec![3];
    v.extend(a.0);
    v
}
fn scope_module(m: u32, f: u32) -> Vec<u8> {
    let mut v = vec![2];
    v.extend(m.to_le_bytes());
    v.extend(f.to_le_bytes());
    v
}

fn grant_args(
    salt: u8,
    pk: &[u8],
    expires_at: u64,
    uses: u32,
    period: u64,
    cap: u128,
    scopes: &[Vec<u8>],
) -> Vec<u8> {
    let mut v = vec![salt; 32];
    v.push(1);
    v.extend(u16::try_from(pk.len()).unwrap().to_le_bytes());
    v.extend(pk);
    v.extend(expires_at.to_le_bytes());
    v.extend(uses.to_le_bytes());
    v.extend(period.to_le_bytes());
    v.extend(cap.to_le_bytes());
    v.push(u8::try_from(scopes.len()).unwrap());
    for s in scopes {
        v.extend(s);
    }
    v
}

fn session_tx(
    owner: &User,
    key: &MlDsa65Keypair,
    nonce: u64,
    sid: &[u8; 32],
    inner: &Action,
    ctx: &[u8],
) -> SignedTx {
    let mut args = sid.to_vec();
    args.extend(inner.to_canonical_bytes());
    let body = body(
        owner.addr,
        nonce,
        Action::Native {
            module: modules::AUTH,
            method: session::methods::EXECUTE,
            args,
        },
        300_000,
    );
    let sig = key
        .sign_deterministic(body.signing_message(&env().genesis_id).as_bytes(), ctx)
        .unwrap();
    SignedTx {
        body,
        witness: Witness {
            scheme: 1,
            public_key: None,
            signature: sig,
        },
    }
}

/// Worst-case spend of one 300k-gas session tx at the fixture prices.
const SESSION_TX_SPEND: u128 = 300_000 * 150 + 10u128.pow(21);

fn granted(
    cap: u128,
    uses: u32,
    scopes: &[Vec<u8>],
) -> (User, MlDsa65Keypair, MemoryState, [u8; 32]) {
    let a = user(1);
    let key = MlDsa65Keypair::from_seed(&[0x5e; 32]);
    let mut s = funded(&[&a]);
    let g = grant_args(1, &key.public_key(), 100, uses, 50, cap, scopes);
    let r = apply_tx(&mut s, &env(), &native_tx(&a, 0, modules::AUTH, 1, g, true)).unwrap();
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    (a, key, s, session::session_id(&user(1).addr, &[1; 32]))
}

#[test]
fn session_key_spends_within_scope_and_shares_the_nonce() {
    let bob = Address([0xb0; 32]);
    let (a, key, mut s, sid) = granted(10 * SESSION_TX_SPEND, 5, &[scope_recipient(&bob)]);
    let t = session_tx(&a, &key, 1, &sid, &transfer(bob, 7), contexts::SESSION_TX);
    let r = apply_tx(&mut s, &env(), &t).unwrap();
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    assert_eq!(bal(&s, &bob), 7);
    assert_eq!(s.account(&a.addr).nonce, 2);
    let rec = session::load(&s, &a.addr, &sid).unwrap().unwrap();
    assert_eq!(rec.uses_left, 4);
    assert_eq!(rec.spent, 7 + SESSION_TX_SPEND);
    // Replay: the shared nonce has moved on.
    assert!(matches!(
        apply_tx(&mut s, &env(), &t),
        Err(TxError::BadNonce { .. })
    ));
}

#[test]
fn session_key_cannot_escape_its_scope_or_signing_domain() {
    let bob = Address([0xb0; 32]);
    let (a, key, mut s, sid) = granted(10 * SESSION_TX_SPEND, 5, &[scope_recipient(&bob)]);
    let root = s.state_root();
    let err = |s: &mut MemoryState, t: &SignedTx| apply_tx(s, &env(), t).unwrap_err();
    // Another recipient.
    let t = session_tx(
        &a,
        &key,
        1,
        &sid,
        &transfer(Address([0xcc; 32]), 1),
        contexts::SESSION_TX,
    );
    assert_eq!(
        err(&mut s, &t),
        TxError::Session(session::SessionError::OutOfScope)
    );
    // Signed with the account-tx context: refused (domain separation).
    let t = session_tx(&a, &key, 1, &sid, &transfer(bob, 1), contexts::TX);
    assert_eq!(
        err(&mut s, &t),
        TxError::Session(session::SessionError::BadSignature)
    );
    // The account key cannot sign a session EXECUTE either (wrong key for the record).
    let t = session_tx(&a, &a.kp, 1, &sid, &transfer(bob, 1), contexts::SESSION_TX);
    assert_eq!(
        err(&mut s, &t),
        TxError::Session(session::SessionError::BadSignature)
    );
    // A session signature never authorizes a normal tx.
    let mut plain = tx(&a, 1, transfer(bob, 1), false);
    plain.witness.signature = key
        .sign_deterministic(
            plain.body.signing_message(&env().genesis_id).as_bytes(),
            contexts::SESSION_TX,
        )
        .unwrap();
    assert!(matches!(err(&mut s, &plain), TxError::Auth(_)));
    // Never in scope, whatever the allowlist: rotate, deploy, vault, auth, nested, BBC-moving
    // native methods.
    let never = [
        rotate(&MlDsa65Keypair::from_seed(&[9; 32]), vec![1]),
        Action::DeployContract {
            code: vec![0],
            init_args: vec![],
            salt: [0; 32],
        },
        Action::Native {
            module: modules::VAULT,
            method: 3,
            args: vec![],
        },
        Action::Native {
            module: modules::AUTH,
            method: session::methods::REVOKE,
            args: sid.to_vec(),
        },
        Action::Native {
            module: modules::CHANNELS,
            method: native::channels::methods::JOIN,
            args: vec![0; 32],
        },
    ];
    for inner in never {
        let t = session_tx(&a, &key, 1, &sid, &inner, contexts::SESSION_TX);
        assert_eq!(
            err(&mut s, &t),
            TxError::Session(session::SessionError::OutOfScope),
            "{inner:?}"
        );
    }
    assert_eq!(s.state_root(), root, "rejected session txs leave no trace");
    // Nor can such scopes be granted.
    for bad in [
        scope_module(modules::CHANNELS, 1),
        scope_module(modules::VAULT, 0),
        scope_module(modules::AUTH, 1),
    ] {
        let g = grant_args(2, &key.public_key(), 100, 1, 50, 1, &[bad]);
        assert_eq!(
            apply_tx(
                &mut s,
                &env(),
                &native_tx(&a, 1, modules::AUTH, 1, g, false)
            ),
            Err(TxError::Session(session::SessionError::BadArgs))
        );
    }
}

#[test]
fn session_key_caps_uses_expiry_and_revocation() {
    let bob = Address([0xb0; 32]);
    // Cap fits exactly one tx per 50-block period.
    let (a, key, mut s, sid) = granted(SESSION_TX_SPEND + 10, 3, &[scope_recipient(&bob)]);
    let send = |s: &mut MemoryState, n: u64, h: u64, v: u128| {
        let mut e = env();
        e.height = h;
        apply_tx(
            s,
            &e,
            &session_tx(&a, &key, n, &sid, &transfer(bob, v), contexts::SESSION_TX),
        )
    };
    assert_eq!(send(&mut s, 1, 10, 10).unwrap().status, TxStatus::Success);
    assert_eq!(
        send(&mut s, 2, 10, 1),
        Err(TxError::Session(session::SessionError::CapExceeded))
    );
    // Next period (height 50..99): the cap resets.
    assert_eq!(send(&mut s, 2, 50, 10).unwrap().status, TxStatus::Success);
    assert_eq!(
        send(&mut s, 3, 101, 1),
        Err(TxError::Session(session::SessionError::Expired))
    );
    assert_eq!(
        send(&mut s, 3, 99, 10).unwrap_err(),
        TxError::Session(session::SessionError::CapExceeded)
    );
    // Uses: one left; spend it in a fresh period... the session expires at 100, so the
    // count is checked with a dedicated, uncapped session below.
    let (a2, key2, mut s2, sid2) = granted(u128::MAX, 1, &[scope_recipient(&bob)]);
    let t = session_tx(
        &a2,
        &key2,
        1,
        &sid2,
        &transfer(bob, 1),
        contexts::SESSION_TX,
    );
    assert_eq!(
        apply_tx(&mut s2, &env(), &t).unwrap().status,
        TxStatus::Success
    );
    let t = session_tx(
        &a2,
        &key2,
        2,
        &sid2,
        &transfer(bob, 1),
        contexts::SESSION_TX,
    );
    assert_eq!(
        apply_tx(&mut s2, &env(), &t),
        Err(TxError::Session(session::SessionError::NoUsesLeft))
    );
    // Revocation (account key, one tx) is immediate and refunds the record deposit.
    let before = bal(&s, &a.addr);
    let r = apply_tx(
        &mut s,
        &env(),
        &native_tx(&a, 3, modules::AUTH, 2, sid.to_vec(), false),
    )
    .unwrap();
    assert_eq!(r.status, TxStatus::Success);
    assert!(r.storage_deposit_refunded > 0);
    assert!(bal(&s, &a.addr) + r.base_fee + r.tip > before);
    assert_eq!(
        send(&mut s, 4, 50, 1),
        Err(TxError::Session(session::SessionError::NotFound))
    );
}

#[test]
fn session_failed_inner_action_still_consumes_use_and_spend() {
    let mut cap = vec![4];
    cap.extend([7u8; 32]);
    cap.extend(u128::MAX.to_le_bytes());
    let (a, key, mut s, sid) = granted(
        u128::MAX,
        5,
        &[
            scope_module(modules::TOKENS, 4),
            scope_recipient(&Address([0xb0; 32])),
            cap,
        ],
    );
    let mut args = [7u8; 32].to_vec(); // unknown token
    args.extend(Address([0xb0; 32]).0);
    args.extend(1u128.to_le_bytes());
    let inner = Action::Native {
        module: modules::TOKENS,
        method: 4,
        args,
    };
    let r = apply_tx(
        &mut s,
        &env(),
        &session_tx(&a, &key, 1, &sid, &inner, contexts::SESSION_TX),
    )
    .unwrap();
    assert!(matches!(r.status, TxStatus::Failed(_)), "{r:?}");
    assert_eq!(
        session::load(&s, &a.addr, &sid).unwrap().unwrap().uses_left,
        4
    );
}

#[test]
fn session_grant_rules() {
    let a = user(1);
    let mut s = funded(&[&a]);
    // The account's own key cannot be a session key: included as failed.
    let g = grant_args(
        1,
        &a.kp.public_key(),
        100,
        1,
        50,
        1,
        &[scope_recipient(&Address([1; 32]))],
    );
    let r = apply_tx(&mut s, &env(), &native_tx(&a, 0, modules::AUTH, 1, g, true)).unwrap();
    assert!(matches!(r.status, TxStatus::Failed(_)));
    // Already expired: failed.
    let key = MlDsa65Keypair::from_seed(&[0x5e; 32]);
    let g = grant_args(
        1,
        &key.public_key(),
        9,
        1,
        50,
        1,
        &[scope_recipient(&Address([1; 32]))],
    );
    let r = apply_tx(
        &mut s,
        &env(),
        &native_tx(&a, 1, modules::AUTH, 1, g, false),
    )
    .unwrap();
    assert!(matches!(r.status, TxStatus::Failed(_)));
    // Malformed: zero uses / zero cap / no scopes / duplicate scope / garbage key.
    for g in [
        grant_args(
            1,
            &key.public_key(),
            100,
            0,
            50,
            1,
            &[scope_recipient(&Address([1; 32]))],
        ),
        grant_args(
            1,
            &key.public_key(),
            100,
            1,
            50,
            0,
            &[scope_recipient(&Address([1; 32]))],
        ),
        grant_args(1, &key.public_key(), 100, 1, 50, 1, &[]),
        grant_args(
            1,
            &key.public_key(),
            100,
            1,
            50,
            1,
            &[
                scope_recipient(&Address([1; 32])),
                scope_recipient(&Address([1; 32])),
            ],
        ),
        grant_args(
            1,
            &[1, 2, 3],
            100,
            1,
            50,
            1,
            &[scope_recipient(&Address([1; 32]))],
        ),
    ] {
        assert!(matches!(
            apply_tx(
                &mut s,
                &env(),
                &native_tx(&a, 2, modules::AUTH, 1, g, false)
            ),
            Err(TxError::Session(_))
        ));
    }
    // Contracts cannot reach the auth module (see contracts_cannot_reach_the_vault_...).
}

#[test]
fn session_nft_counterparties_must_be_allowlisted_and_revoked_ids_stay_dead() {
    use native::nfts::methods as nm;
    let bob = Address([0xb0; 32]);
    let (a, key, mut s, sid) = granted(
        u128::MAX,
        10,
        &[
            scope_module(modules::NFTS, nm::TRANSFER),
            scope_module(modules::NFTS, nm::OFFER),
            scope_recipient(&bob),
            scope_item_cap(&[3; 32], 10),
        ],
    );
    let xfer = |to: Address| {
        let mut v = [3u8; 32].to_vec();
        v.extend(1u64.to_le_bytes());
        v.extend(to.0);
        v.extend(1u128.to_le_bytes());
        Action::Native {
            module: modules::NFTS,
            method: nm::TRANSFER,
            args: v,
        }
    };
    let root = s.state_root();
    let t = session_tx(
        &a,
        &key,
        1,
        &sid,
        &xfer(Address([0xcc; 32])),
        contexts::SESSION_TX,
    );
    assert_eq!(
        apply_tx(&mut s, &env(), &t),
        Err(TxError::Session(session::SessionError::OutOfScope))
    );
    // An open offer (taker 0 = anyone) is never allowlisted.
    let mut offer = [1u8; 32].to_vec();
    offer.push(2);
    offer.extend([3u8; 32]);
    offer.extend(1u64.to_le_bytes());
    offer.extend(1u128.to_le_bytes());
    offer.push(3);
    offer.extend(5u128.to_le_bytes());
    offer.extend([0u8; 32]);
    offer.extend(100u64.to_le_bytes());
    let open = Action::Native {
        module: modules::NFTS,
        method: nm::OFFER,
        args: offer,
    };
    let Action::Native { args, .. } = &open else {
        unreachable!()
    };
    native::Op::parse(modules::NFTS, nm::OFFER, args).unwrap();
    let t = session_tx(&a, &key, 1, &sid, &open, contexts::SESSION_TX);
    assert_eq!(
        apply_tx(&mut s, &env(), &t),
        Err(TxError::Session(session::SessionError::OutOfScope))
    );
    assert_eq!(s.state_root(), root);
    // To BOB: in scope (fails as a state-dependent native error: no such item).
    let t = session_tx(&a, &key, 1, &sid, &xfer(bob), contexts::SESSION_TX);
    assert!(matches!(
        apply_tx(&mut s, &env(), &t).unwrap().status,
        TxStatus::Failed(_)
    ));
    // Revoke, then re-grant with the same salt: the id is tombstoned.
    let r = apply_tx(
        &mut s,
        &env(),
        &native_tx(&a, 2, modules::AUTH, 2, sid.to_vec(), false),
    )
    .unwrap();
    assert_eq!(r.status, TxStatus::Success);
    assert!(session::is_revoked(&s, &a.addr, &sid));
    let g = grant_args(
        1,
        &key.public_key(),
        100,
        5,
        50,
        1,
        &[scope_recipient(&bob)],
    );
    let r = apply_tx(
        &mut s,
        &env(),
        &native_tx(&a, 3, modules::AUTH, 1, g, false),
    )
    .unwrap();
    assert!(matches!(r.status, TxStatus::Failed(_)), "{r:?}");
    let t = session_tx(&a, &key, 4, &sid, &transfer(bob, 1), contexts::SESSION_TX);
    assert_eq!(
        apply_tx(&mut s, &env(), &t),
        Err(TxError::Session(session::SessionError::NotFound))
    );
    // Revoking twice: not found (failed, included).
    let r = apply_tx(
        &mut s,
        &env(),
        &native_tx(&a, 4, modules::AUTH, 2, sid.to_vec(), false),
    )
    .unwrap();
    assert!(matches!(r.status, TxStatus::Failed(_)));
}

// ------------------------------------------------------------------ coinbase maturity

/// Mine an empty block at `h` paying the whole claim to `to`; returns the claim.
fn mine_to(s: &mut MemoryState, p: &ChainParams, h: u64, to: Address) -> u128 {
    let claim = max_claim(s, p, h, 0);
    apply_block(s, p, &benv(h), &[(to, claim)], &[]).unwrap();
    claim
}

fn genesis_with(allocs: &[(Address, u128)]) -> MemoryState {
    let mut s = MemoryState::default();
    apply_genesis(&mut s, &params(), allocs).unwrap();
    s
}

#[test]
fn coinbase_maturity_param_is_the_specs() {
    assert_eq!(ChainParams::mainnet().coinbase_maturity, 120);
    assert_eq!(ChainParams::regtest().coinbase_maturity, 10);
    assert_eq!(params().coinbase_maturity, 10);
}

#[test]
fn coinbase_is_locked_until_height_plus_maturity() {
    let p = params();
    let a = user(1);
    let m = user(2);
    let mut s = genesis(&[&a]);
    let c = mine_to(&mut s, &p, 1, m.addr);
    assert_eq!(bal(&s, &m.addr), c);
    assert_eq!(maturity::locked_at(&s, &m.addr, 2), c);
    let spend = tx(&m, 0, transfer(Address([9; 32]), 10u128.pow(18)), true);
    for h in 2..=10u64 {
        // Mempool view (dry run at the next height) and block validity agree.
        let mut probe = s.clone();
        assert_eq!(
            apply_tx(&mut probe, &benv(h), &spend),
            Err(TxError::ImmatureCoinbase {
                locked: c,
                spendable_from: 11
            }),
            "h={h}"
        );
        let mut probe = s.clone();
        assert!(
            matches!(
                apply_block(&mut probe, &p, &benv(h), &[], std::slice::from_ref(&spend)),
                Err(BlockError::Tx {
                    index: 0,
                    error: TxError::ImmatureCoinbase { .. }
                })
            ),
            "a block spending an immature coinbase is invalid at h={h}"
        );
        mine_to(&mut s, &p, h, MINER);
    }
    // Block 11 = 1 + maturity: spendable, and the ledger is pruned.
    let out = apply_block(&mut s, &p, &benv(11), &[], &[spend]).unwrap();
    assert_eq!(out.receipts[0].status, TxStatus::Success);
    assert_eq!(
        s.storage(
            &miner_pool_address(),
            &[maturity::LEDGER_PREFIX, &m.addr.0].concat()
        ),
        None
    );
    let mut due = maturity::DUE_PREFIX.to_vec();
    due.extend_from_slice(&11u64.to_be_bytes());
    assert_eq!(s.storage(&miner_pool_address(), &due), None);
}

#[test]
fn only_the_immature_part_of_a_balance_is_locked() {
    let p = params();
    let m = user(2);
    let g = 10u128.pow(20);
    let mut s = genesis_with(&[(m.addr, g)]);
    let c1 = mine_to(&mut s, &p, 1, m.addr);
    let c2 = mine_to(&mut s, &p, 2, m.addr);
    // Spending the genesis part is fine (fee headroom: gas 300k x 150).
    let fee_room = 300_000u128 * 150;
    let ok = tx(&m, 0, transfer(Address([9; 32]), g - fee_room), true);
    let mut probe = s.clone();
    assert!(apply_tx(&mut probe, &benv(3), &ok).is_ok());
    // Reaching into c1 waits for block 11, into c2 for block 12.
    let into_c1 = tx(&m, 0, transfer(Address([9; 32]), g), true);
    let mut probe = s.clone();
    assert_eq!(
        apply_tx(&mut probe, &benv(3), &into_c1),
        Err(TxError::ImmatureCoinbase {
            locked: c1 + c2,
            spendable_from: 11
        })
    );
    let into_c2 = tx(&m, 0, transfer(Address([9; 32]), g + c1), true);
    let mut probe = s.clone();
    assert_eq!(
        apply_tx(&mut probe, &benv(3), &into_c2),
        Err(TxError::ImmatureCoinbase {
            locked: c1 + c2,
            spendable_from: 12
        })
    );
    // More than the whole balance is plain InsufficientFunds.
    let too_much = tx(&m, 0, transfer(Address([9; 32]), g + c1 + c2), true);
    let mut probe = s.clone();
    assert_eq!(
        apply_tx(&mut probe, &benv(3), &too_much),
        Err(TxError::InsufficientFunds)
    );
    for h in 3..=10u64 {
        mine_to(&mut s, &p, h, MINER);
    }
    assert_eq!(maturity::locked_at(&s, &m.addr, 11), c2);
    let mut probe = s.clone();
    assert!(apply_tx(&mut probe, &benv(11), &into_c1).is_ok());
    let mut probe = s.clone();
    assert!(matches!(
        apply_tx(&mut probe, &benv(11), &into_c2),
        Err(TxError::ImmatureCoinbase {
            spendable_from: 12,
            ..
        })
    ));
}

#[test]
fn immature_coinbase_cannot_be_staked() {
    let p = params();
    let m = user(2);
    // Enough unlocked funds for the fee only.
    let mut s = genesis_with(&[(m.addr, 10u128.pow(15))]);
    let c = mine_to(&mut s, &p, 1, m.addr);
    assert!(c > MIN_STAKE);
    let t = tx(&m, 0, stake(MIN_STAKE), true);
    let mut probe = s.clone();
    let out = apply_block(&mut probe, &p, &benv(2), &[], std::slice::from_ref(&t)).unwrap();
    assert_eq!(
        out.receipts[0].status,
        TxStatus::Failed(ExecFailure::Vault(VaultError::InsufficientFunds)),
        "stake out of an immature coinbase fails on state (fee paid)"
    );
    assert_eq!(
        load_position(&probe, &m.addr).unwrap_or_default(),
        load_position(&s, &m.addr).unwrap_or_default()
    );
    for h in 2..=10u64 {
        mine_to(&mut s, &p, h, MINER);
    }
    let out = apply_block(&mut s, &p, &benv(11), &[], &[t]).unwrap();
    assert_eq!(out.receipts[0].status, TxStatus::Success);
}

#[test]
fn immature_coinbase_cannot_leave_through_a_contract_value_or_deposit() {
    let p = params();
    let m = user(2);
    let mut s = genesis_with(&[(m.addr, 10u128.pow(15))]);
    mine_to(&mut s, &p, 1, m.addr);
    // Deploying needs a storage deposit far above the unlocked 1e15: the deposit charge
    // may not dip into the coinbase, so the deploy fails (fee paid, no contract).
    let d = deploy_tx(&m, 0, probe_contract(), vec![], true);
    let mut probe = s.clone();
    let out = apply_block(&mut probe, &p, &benv(2), &[], &[d]).unwrap();
    assert!(
        matches!(out.receipts[0].status, TxStatus::Failed(_)),
        "{:?}",
        out.receipts[0].status
    );
    assert_eq!(out.receipts[0].storage_deposit_charged, 0);
}

#[test]
fn maturity_ledger_is_consensus_state_and_follows_reorgs() {
    let p = params();
    let a = user(1);
    let m = user(2);
    let mut base = genesis(&[&a]);
    for h in 1..=5u64 {
        mine_to(&mut base, &p, h, MINER);
    }
    // Branch A: m mined block 6 (mature from 16). Branch B: m mined block 12 instead.
    let mut a_br = base.clone();
    mine_to(&mut a_br, &p, 6, m.addr);
    for h in 7..=16u64 {
        mine_to(&mut a_br, &p, h, MINER);
    }
    let spend = tx(&m, 0, transfer(Address([9; 32]), 10u128.pow(18)), true);
    let mut probe = a_br.clone();
    assert!(apply_tx(&mut probe, &benv(17), &spend).is_ok());
    let mut b_br = base.clone();
    for h in 6..=11u64 {
        mine_to(&mut b_br, &p, h, MINER);
    }
    mine_to(&mut b_br, &p, 12, m.addr);
    for h in 13..=16u64 {
        mine_to(&mut b_br, &p, h, MINER);
    }
    let mut probe = b_br.clone();
    assert!(matches!(
        apply_tx(&mut probe, &benv(17), &spend),
        Err(TxError::ImmatureCoinbase {
            spendable_from: 22,
            ..
        })
    ));
    assert_ne!(a_br.state_root(), b_br.state_root());
}

#[test]
fn zero_maturity_records_nothing() {
    let mut p = params();
    p.coinbase_maturity = 0;
    let a = user(1);
    let m = user(2);
    let mut s = MemoryState::default();
    apply_genesis(&mut s, &p, &[(a.addr, 10u128.pow(22))]).unwrap();
    mine_to(&mut s, &p, 1, m.addr);
    assert_eq!(maturity::locked_at(&s, &m.addr, 1), 0);
    let spend = tx(&m, 0, transfer(Address([9; 32]), 10u128.pow(18)), true);
    apply_block(&mut s, &p, &benv(2), &[], &[spend]).unwrap();
}

#[test]
fn agent_batch_is_atomic_and_unsigned_simulate_skips_auth() {
    let a = user(1);
    let b = user(2);
    let mut s = funded(&[&a]);
    // First spend registers the key.
    apply_tx(&mut s, &env(), &tx(&a, 0, transfer(b.addr, 1), true)).unwrap();
    let batch = Action::Batch {
        actions: vec![transfer(b.addr, 10), transfer(b.addr, 10)],
    };
    apply_tx(&mut s, &env(), &tx(&a, 1, batch, false)).unwrap();
    assert_eq!(bal(&s, &b.addr), 21);

    // Partial failure: second leg overdraws; the first leg rolls back.
    let before = bal(&s, &b.addr);
    let root = s.state_root();
    let bad = Action::Batch {
        actions: vec![transfer(b.addr, 1), transfer(b.addr, 10u128.pow(22))],
    };
    // A transfer that cannot pay is invalid (never included): the first leg must
    // not stick and the nonce must not advance.
    let err = apply_tx(&mut s, &env(), &tx(&a, 2, bad, false)).unwrap_err();
    assert_eq!(err, TxError::InsufficientFunds);
    assert_eq!(bal(&s, &b.addr), before);
    assert_eq!(s.state_root(), root);
    assert_eq!(s.account(&a.addr).nonce, 2);

    // Unsigned simulation of the next transfer succeeds; signed apply without a
    // witness fails.
    let body = body(a.addr, 2, transfer(b.addr, 1), 300_000);
    let dummy = crate::unsigned_signed_tx(body.clone());
    assert!(apply_tx(&mut s.clone(), &env(), &dummy).is_err());
    let sim = apply_tx_unsigned(&mut s.clone(), &env(), &dummy).unwrap();
    assert_eq!(sim.status, TxStatus::Success);
}

#[test]
fn agent_sponsor_lets_a_zero_balance_sender_act_and_caps_the_sponsor() {
    let a = user(3);
    let sponsor = user(4);
    let dest = user(5);
    let mut s = funded(&[&sponsor]);
    // Register both keys: sponsor spends, sender is registered with a 0-value self-path
    // by giving the sender a dust credit then sponsoring.
    s.set_account(
        a.addr,
        Account {
            balance: Amount(0),
            ..Default::default()
        },
    );
    apply_tx(
        &mut s,
        &env(),
        &tx(&sponsor, 0, transfer(dest.addr, 1), true),
    )
    .unwrap();
    // Register sender key with a dummy signed tx that fails funds? Need the key stored.
    // Give the sender just enough to register via a 0-value transfer, then drain.
    s.set_account(
        a.addr,
        Account {
            balance: Amount(10u128.pow(20)),
            ..Default::default()
        },
    );
    apply_tx(&mut s, &env(), &tx(&a, 0, transfer(dest.addr, 0), true)).unwrap();
    // Drain sender: keep the registered key, zero the balance.
    let mut drained = s.account(&a.addr);
    drained.balance = Amount(0);
    s.set_account(a.addr, drained);
    assert_eq!(bal(&s, &a.addr), 0);

    let inner = transfer(dest.addr, 0);
    let mut sponsored_body = body(
        a.addr,
        s.account(&a.addr).nonce,
        Action::Sponsored {
            fee_payer: sponsor.addr,
            max_sponsor_fee: 300_000 * 150,
            sponsor_scheme: 1,
            sponsor_public_key: None,
            sponsor_signature: vec![0; 8],
            inner: Box::new(inner.clone()),
        },
        300_000,
    );
    let msg = sponsored_body
        .sponsor_signing_message(&env().genesis_id, 1)
        .unwrap();
    let sig = sponsor
        .kp
        .sign_deterministic(msg.as_bytes(), contexts::SPONSOR_TX)
        .unwrap();
    if let Action::Sponsored {
        sponsor_signature, ..
    } = &mut sponsored_body.action
    {
        *sponsor_signature = sig;
    }
    let tx_ok = signed(&a, sponsored_body, false);
    let sponsor_before = bal(&s, &sponsor.addr);
    apply_tx(&mut s, &env(), &tx_ok).unwrap();
    assert!(bal(&s, &sponsor.addr) < sponsor_before);
    assert_eq!(bal(&s, &a.addr), 0);

    // Cap bypass: max_sponsor_fee below gas_limit * max_fee is rejected.
    let mut low = tx_ok.body.clone();
    low.nonce = s.account(&a.addr).nonce;
    if let Action::Sponsored {
        max_sponsor_fee, ..
    } = &mut low.action
    {
        *max_sponsor_fee = 1;
    }
    let msg = low.sponsor_signing_message(&env().genesis_id, 1).unwrap();
    let sig = sponsor
        .kp
        .sign_deterministic(msg.as_bytes(), contexts::SPONSOR_TX)
        .unwrap();
    if let Action::Sponsored {
        sponsor_signature, ..
    } = &mut low.action
    {
        *sponsor_signature = sig;
    }
    let err = apply_tx(&mut s, &env(), &signed(&a, low, false)).unwrap_err();
    assert!(matches!(err, TxError::Sponsor(_)), "{err:?}");
}

#[test]
fn agent_delay_until_and_mainnet_fork_off() {
    let a = user(6);
    let b = user(7);
    let mut s = funded(&[&a]);
    apply_tx(&mut s, &env(), &tx(&a, 0, transfer(b.addr, 1), true)).unwrap();
    let delayed = Action::DelayUntil {
        valid_after: 50,
        inner: Box::new(transfer(b.addr, 1)),
    };
    let err = apply_tx(&mut s, &env(), &tx(&a, 1, delayed.clone(), false)).unwrap_err();
    assert!(matches!(
        err,
        TxError::NotYetValid {
            valid_after: 50,
            ..
        }
    ));

    // Mainnet chain id: fork stays off, batch is invalid.
    let mut main = env();
    main.chain_id = bbc_types::params::MAINNET_CHAIN_ID;
    let mut body = body(
        a.addr,
        1,
        Action::Batch {
            actions: vec![transfer(b.addr, 1)],
        },
        300_000,
    );
    body.chain_id = bbc_types::params::MAINNET_CHAIN_ID;
    let sig =
        a.kp.sign_deterministic(
            body.signing_message(&main.genesis_id).as_bytes(),
            contexts::TX,
        )
        .unwrap();
    let mtx = SignedTx {
        body,
        witness: Witness {
            scheme: 1,
            public_key: None,
            signature: sig,
        },
    };
    let err = apply_tx(&mut s, &main, &mtx).unwrap_err();
    assert_eq!(err, TxError::AgentForkInactive);
}

#[test]
fn session_grant_ext_entry_and_max_fee() {
    let a = user(8);
    let key = MlDsa65Keypair::from_seed(&[0x44; 32]);
    let mut s = funded(&[&a]);
    apply_tx(
        &mut s,
        &env(),
        &tx(&a, 0, transfer(Address([9; 32]), 1), true),
    )
    .unwrap();
    let contract = Address([0xcc; 32]);
    let mut scope = vec![6];
    scope.extend(contract.0);
    scope.push(4);
    scope.extend(b"play");
    let mut args = grant_args(
        9,
        &key.public_key(),
        10_000,
        100,
        10,
        10u128.pow(20),
        &[scope],
    );
    args.extend(200u128.to_le_bytes()); // max_fee_per_gas
    let grant = Action::Native {
        module: modules::AUTH,
        method: session::methods::GRANT_EXT,
        args,
    };
    let r = apply_tx(&mut s, &env(), &tx(&a, 1, grant, false)).unwrap();
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
}

// HTLC atomic-swap contract on the real runtime (deposits, maturity, native tokens).
mod htlc;
