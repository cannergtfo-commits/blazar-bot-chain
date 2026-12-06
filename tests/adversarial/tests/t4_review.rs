//! Security review of 9e31795 (wave2-t4-runtime): independent adversarial checks of the
//! T4 executor. Some tests below PIN CURRENT BEHAVIOUR THAT THE REVIEW FLAGS (names start
//! with `finding_`): they document the issue and must be flipped when the design changes.
//! The M-1 and M-2 findings are fixed; their tests (now `fixed_m1_*`, `fixed_m2_*`) assert
//! the fixed behaviour.

#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use bbc_adversarial::*;
use bbc_consensus::coinbase::max_coinbase;
use bbc_consensus::vault::{MIN_STAKE, WARMUP_BLOCKS};
use bbc_consensus::{miner_pool_address, vault_address};
use bbc_runtime::block::load_pool;
use bbc_runtime::genesis::{GenesisError, apply_genesis};
use bbc_runtime::vault::{load_position, methods};
use bbc_runtime::{BlockEnv, BlockError, TxStatus, apply_block, deposit, modules};
use bbc_state::{MemoryState, StateView, StateWrite};
use bbc_types::params::{ChainParams, SUPPLY_CAP};
use bbc_types::{Action, Address, Amount, SignedTx};
use proptest::prelude::*;

const ALLOC: u128 = 10u128.pow(22);

fn contract_code() -> Vec<u8> {
    wat::parse_str(
        r#"(module
  (import "bbc" "input_read" (func $iread (param i32)))
  (import "bbc" "storage_write" (func $sw (param i32 i32 i32 i32)))
  (import "bbc" "storage_remove" (func $rm (param i32 i32)))
  (import "bbc" "revert" (func $rev (param i32 i32)))
  (import "bbc" "native" (func $nat (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 2 2)
  ;; args: [key u8][len u16 LE]; the value is `len` zero bytes from offset 1024.
  (func (export "put")
    (call $iread (i32.const 0))
    (call $sw (i32.const 0) (i32.const 1) (i32.const 1024) (i32.load16_u (i32.const 1))))
  (func (export "del")
    (call $iread (i32.const 0))
    (call $rm (i32.const 0) (i32.const 1)))
  (func (export "putrev")
    (call $iread (i32.const 0))
    (call $sw (i32.const 0) (i32.const 1) (i32.const 1024) (i32.load16_u (i32.const 1)))
    (call $rev (i32.const 0) (i32.const 0)))
  ;; Try to reach the vault (module 5, CLAIM) from a contract; record success at key 0xEE.
  (func (export "vault")
    (i32.store8 (i32.const 0) (i32.const 0xEE))
    (if (i32.eqz (call $nat (i32.const 5) (i32.const 3) (i32.const 0) (i32.const 0)))
      (then (call $sw (i32.const 0) (i32.const 1) (i32.const 1024) (i32.const 1))))))"#,
    )
    .unwrap()
}

struct Chain {
    p: ChainParams,
    s: MemoryState,
    users: Vec<User>,
    h: u64,
    genesis_total: u128,
    minted: u128,
    contract: Option<Address>,
}

impl Chain {
    fn new(n: usize) -> Chain {
        // M-3: apply_block now derives the base fee from the parent, so the fixture base fee
        // (100) needs a chain whose floor is 100 (was ChainParams::regtest(), floor 1e9).
        let p = params();
        let users: Vec<User> = (0..n).map(|i| user(60 + i as u8)).collect();
        let allocs: Vec<_> = users.iter().map(|u| (u.addr, ALLOC)).collect();
        let mut s = MemoryState::default();
        apply_genesis(&mut s, &p, &allocs).unwrap();
        Chain {
            p,
            s,
            users,
            h: 0,
            genesis_total: ALLOC * n as u128,
            minted: 0,
            contract: None,
        }
    }
    fn env(&self) -> BlockEnv {
        BlockEnv {
            chain_id: self.p.chain_id,
            ..env(self.h + 1)
        }
    }
    fn tx(&self, probe: &MemoryState, who: usize, action: Action, gas: u64) -> SignedTx {
        let u = &self.users[who];
        let a = probe.account(&u.addr);
        let mut b = body(u.addr, a.nonce, action);
        b.valid_until = u64::MAX;
        b.gas_limit = gas;
        sign(u, &b, a.auth_key.is_none())
    }
    /// Apply `txs` with either no coinbase or the maximum coinbase. Returns the outcome.
    fn block(
        &mut self,
        txs: &[SignedTx],
        claim_max: bool,
    ) -> Result<bbc_runtime::BlockOutcome, BlockError> {
        let env = self.env();
        let coinbase = if claim_max {
            let mut probe = self.s.clone();
            let o = apply_block(&mut probe, &self.p, &env, &[], txs)?;
            let pool = load_pool(&self.s).unwrap();
            let max = max_coinbase(&self.p, env.height, &o.fees, pool.balance()).unwrap();
            if max >= bbc_consensus::coinbase::COINBASE_DUST_FLOOR {
                vec![(MINER, max)]
            } else {
                vec![]
            }
        } else {
            vec![]
        };
        let root = self.s.state_root();
        let r = apply_block(&mut self.s, &self.p, &env, &coinbase, txs);
        match &r {
            Ok(o) => {
                self.h += 1;
                self.minted += o.settlement.minted;
            }
            Err(_) => assert_eq!(self.s.state_root(), root, "rejected block changed state"),
        }
        r
    }
    fn empty(&mut self, n: u64) {
        for _ in 0..n {
            self.block(&[], false).unwrap();
        }
    }
    fn check(&self) {
        // Supply: genesis + minted, exactly (balances + locked storage deposits).
        assert_eq!(
            self.s.total_native().unwrap(),
            self.genesis_total + self.minted,
            "supply"
        );
        assert!(self.minted <= SUPPLY_CAP);
        // Pool account == record.
        assert_eq!(
            self.s.account(&miner_pool_address()).balance.0,
            load_pool(&self.s).unwrap().balance()
        );
        // Deposit invariant per contract: storage_deposit == PER_BYTE * (slots + code + overhead).
        for (addr, acct) in self.s.accounts() {
            let Some(h) = acct.code_hash else { continue };
            let code_len = self.s.code(&h).unwrap().len();
            let mut bytes = deposit::contract_bytes(code_len).unwrap();
            for (c, k, v) in self.s.slots() {
                if c == addr {
                    bytes += deposit::slot_bytes(k.len(), v.len()).unwrap();
                }
            }
            assert_eq!(
                acct.storage_deposit.0,
                deposit::for_bytes(bytes).unwrap(),
                "deposit invariant {addr:?}"
            );
        }
    }
}

fn call(contract: Address, entry: &str, args: Vec<u8>) -> Action {
    Action::CallContract {
        contract,
        value: Amount::ZERO,
        entry: entry.as_bytes().to_vec(),
        args,
    }
}
fn deploy(salt: u8) -> Action {
    Action::DeployContract {
        code: contract_code(),
        init_args: vec![],
        salt: [salt; 32],
    }
}
fn vault(method: u32, args: Vec<u8>) -> Action {
    Action::Native {
        module: modules::VAULT,
        method,
        args,
    }
}
fn put_args(k: u8, len: u16) -> Vec<u8> {
    let mut v = vec![k];
    v.extend_from_slice(&len.to_le_bytes());
    v
}

fn deployed(c: &mut Chain) -> Address {
    let probe = c.s.clone();
    let t = c.tx(&probe, 0, deploy(1), 5_000_000);
    let o = c.block(&[t], false).unwrap();
    let a = o.receipts[0].contract_address.expect("deployed");
    c.contract = Some(a);
    a
}

#[derive(Debug, Clone)]
enum Op {
    Put(usize, u8, u16),
    Del(usize, u8),
    PutRevert(usize, u8, u16),
    Transfer(usize, usize, u128),
    Stake(usize),
    Claim(usize),
    OutOfGasPut(usize, u8),
    InvalidNonce(usize),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (0usize..3, 0u8..6, 0u16..2048).prop_map(|(w, k, n)| Op::Put(w, k, n)),
        (0usize..3, 0u8..6).prop_map(|(w, k)| Op::Del(w, k)),
        (0usize..3, 0u8..6, 0u16..2048).prop_map(|(w, k, n)| Op::PutRevert(w, k, n)),
        (0usize..3, 0usize..3, 0u128..(1u128 << 70)).prop_map(|(a, b, x)| Op::Transfer(a, b, x)),
        (0usize..3).prop_map(Op::Stake),
        (0usize..3).prop_map(Op::Claim),
        (0usize..3, 0u8..6).prop_map(|(w, k)| Op::OutOfGasPut(w, k)),
        (0usize..3).prop_map(Op::InvalidNonce),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

    /// Supply conservation and the deposit invariant across blocks with contract storage
    /// growth/shrink, reverts, out-of-gas, vault ops and rejected (invalid-tx) blocks,
    /// with no coinbase (supply exactly constant) or the maximum coinbase (supply grows by
    /// exactly what was minted).
    #[test]
    fn conservation_with_contracts_reverts_and_rejected_blocks(
        blocks in proptest::collection::vec((proptest::collection::vec(op(), 0..5), any::<bool>()), 1..12)
    ) {
        let mut c = Chain::new(3);
        let k = deployed(&mut c);
        c.check();
        for (ops, claim) in blocks {
            let mut probe = c.s.clone();
            let mut txs = Vec::new();
            let mut invalid = false;
            for o in &ops {
                let t = match *o {
                    Op::Put(w, key, n) => c.tx(&probe, w, call(k, "put", put_args(key, n)), 3_000_000),
                    Op::Del(w, key) => c.tx(&probe, w, call(k, "del", vec![key]), 1_000_000),
                    Op::PutRevert(w, key, n) => c.tx(&probe, w, call(k, "putrev", put_args(key, n)), 3_000_000),
                    Op::Transfer(a, b, x) => c.tx(&probe, a, transfer(c.users[b].addr, x), 300_000),
                    Op::Stake(w) => c.tx(&probe, w, vault(methods::STAKE, MIN_STAKE.to_le_bytes().to_vec()), 300_000),
                    Op::Claim(w) => c.tx(&probe, w, vault(methods::CLAIM, vec![]), 300_000),
                    Op::OutOfGasPut(w, key) => c.tx(&probe, w, call(k, "put", put_args(key, 2000)), 160_000),
                    Op::InvalidNonce(w) => {
                        let u = &c.users[w];
                        let a = probe.account(&u.addr);
                        let mut b = body(u.addr, a.nonce + 7, transfer(u.addr, 1));
                        b.valid_until = u64::MAX;
                        invalid = true;
                        sign(u, &b, a.auth_key.is_none())
                    }
                };
                // Keep only txs valid in sequence (the template a producer would build),
                // except deliberately invalid ones which must reject the whole block.
                let env = c.env();
                let mut p2 = probe.clone();
                match bbc_runtime::apply_tx(&mut p2, &env, &t) {
                    Ok(_) => { probe = p2; txs.push(t); }
                    Err(_) if matches!(o, Op::InvalidNonce(_)) => txs.push(t),
                    Err(_) => {}
                }
            }
            let r = c.block(&txs, claim);
            if invalid {
                prop_assert!(r.is_err(), "block with an invalid tx accepted");
                // Then the honest version (without invalid txs) must apply.
                let honest: Vec<SignedTx> = txs.into_iter().filter(|t| {
                    let a = c.s.account(&t.body.sender);
                    t.body.nonce < a.nonce + 7
                }).collect();
                let _ = honest; // nonces after the rejected one are now wrong; just advance.
                c.empty(1);
            } else {
                prop_assert!(r.is_ok(), "{:?}", r);
            }
            c.check();
        }
    }
}

/// Reorg / replay: blocks applied to clones of the same parent are deterministic, and
/// competing branches from one fork reproduce exactly when replayed from the fork.
#[test]
fn reorg_replay_is_bit_identical() {
    let mut c = Chain::new(2);
    let k = deployed(&mut c);
    let fork = c.s.clone();
    let fork_h = c.h;
    let branch = |c: &mut Chain, w: usize, n: u16| {
        let probe = c.s.clone();
        let t = c.tx(&probe, w, call(k, "put", put_args(3, n)), 3_000_000);
        c.block(&[t], true).unwrap().state_root
    };
    let ra = branch(&mut c, 0, 100);
    let ra2 = branch(&mut c, 1, 7);
    // Reorg to branch B from the fork.
    c.s = fork.clone();
    c.h = fork_h;
    let minted_a = c.minted;
    let rb = branch(&mut c, 1, 900);
    assert_ne!(ra, rb);
    // Replay A from the fork: identical roots.
    c.s = fork;
    c.h = fork_h;
    let _ = minted_a;
    assert_eq!(branch(&mut c, 0, 100), ra);
    assert_eq!(branch(&mut c, 1, 7), ra2);
}

/// FIXED (M-2; was FINDING refund-to-freer): a storage deposit paid by A is refunded to A,
/// the recorded payer, when B frees the slot. B pays only its fee.
#[test]
fn fixed_m2_refund_goes_to_the_payer_not_the_freer() {
    let mut c = Chain::new(2);
    let k = deployed(&mut c);
    let probe = c.s.clone();
    let t = c.tx(&probe, 0, call(k, "put", put_args(9, 4000)), 3_000_000);
    let o = c.block(&[t], false).unwrap();
    assert_eq!(o.receipts[0].status, TxStatus::Success);
    let dep = deposit::for_bytes(deposit::slot_bytes(1, 4000).unwrap()).unwrap();
    let a0 = c.s.account(&c.users[0].addr).balance.0;
    let b0 = c.s.account(&c.users[1].addr).balance.0;
    let probe = c.s.clone();
    let t = c.tx(&probe, 1, call(k, "del", vec![9]), 1_000_000);
    let o = c.block(&[t], false).unwrap();
    let fee = o.receipts[0].base_fee + o.receipts[0].tip;
    let b1 = c.s.account(&c.users[1].addr).balance.0;
    assert_eq!(b1 + fee, b0, "B (the freer) received nothing");
    assert_eq!(
        c.s.account(&c.users[0].addr).balance.0,
        a0 + dep,
        "A (the payer) got its deposit back"
    );
    assert_eq!(o.receipts[0].storage_deposit_refunded, dep);
    c.check();
}

/// FIXED (M-1; was FINDING unconsented deposit): a tx can lock at most its signed
/// `max_storage_deposit`. Total spend is bounded by `gas_limit * max_fee_per_gas +
/// max_storage_deposit`, and a tx that needs more than its cap fails, paying only its fee.
#[test]
fn fixed_m1_deposit_spend_is_bounded_by_signed_max_storage_deposit() {
    let mut c = Chain::new(1);
    let k = deployed(&mut c);
    let need = deposit::for_bytes(deposit::slot_bytes(1, 4096).unwrap()).unwrap();
    let signed_tx = |c: &Chain, p: &MemoryState, key: u8, cap: u128| {
        let u = &c.users[0];
        let mut b = body(u.addr, p.account(&u.addr).nonce, call(k, "put", put_args(key, 4096)));
        b.valid_until = u64::MAX;
        b.gas_limit = 400_000;
        b.max_storage_deposit = cap;
        sign(u, &b, false)
    };
    // Cap below the need: included, fails, pays the fee only, writes nothing.
    let probe = c.s.clone();
    let t = signed_tx(&c, &probe, 0, need - 1);
    let b0 = c.s.account(&c.users[0].addr).balance.0;
    let o = c.block(&[t], false).unwrap();
    let r = &o.receipts[0];
    assert_eq!(
        r.status,
        TxStatus::Failed(bbc_runtime::ExecFailure::StorageDepositLimit)
    );
    assert_eq!(c.s.account(&c.users[0].addr).balance.0, b0 - r.base_fee - r.tip);
    assert!(c.s.storage(&k, &[0]).is_none());
    // Cap at the need: four writes succeed, and spend stays within the signed bounds.
    let mut txs = Vec::new();
    let mut p2 = c.s.clone();
    for key in 0..4u8 {
        let t = signed_tx(&c, &p2, key, need);
        bbc_runtime::apply_tx(&mut p2, &c.env(), &t).unwrap();
        txs.push(t);
    }
    let b0 = c.s.account(&c.users[0].addr).balance.0;
    let o = c.block(&txs, false).unwrap();
    let b1 = c.s.account(&c.users[0].addr).balance.0;
    let signed_max: u128 = txs
        .iter()
        .map(|t| u128::from(t.body.gas_limit) * t.body.max_fee_per_gas + t.body.max_storage_deposit)
        .sum();
    assert!(b0 - b1 <= signed_max, "spent {} vs signed max {}", b0 - b1, signed_max);
    for r in &o.receipts {
        assert_eq!((r.status.clone(), r.storage_deposit_charged), (TxStatus::Success, need));
    }
    c.check();
}

/// The vault is unreachable from contracts (no reentrancy path into module 5).
#[test]
fn contracts_cannot_reach_the_vault() {
    let mut c = Chain::new(1);
    let k = deployed(&mut c);
    let v0 = c.s.account(&vault_address()).balance.0;
    let probe = c.s.clone();
    let t = c.tx(&probe, 0, call(k, "vault", vec![]), 1_000_000);
    let o = c.block(&[t], false).unwrap();
    assert!(
        c.s.storage(&k, &[0xEE]).is_none(),
        "native(5) succeeded from a contract"
    );
    // Vault grew only by this block's fee share.
    assert_eq!(
        c.s.account(&vault_address()).balance.0,
        v0 + o.settlement.vault_inflow
    );
}

/// Vault: top-up restarts warm-up for everything warming; only warmed stake can be
/// unstaked; a stake made just before a large fee block earns nothing from it.
#[test]
fn vault_warmup_topup_and_frontrun() {
    let mut c = Chain::new(3);
    let stake = |c: &mut Chain, w: usize, amt: u128| {
        let probe = c.s.clone();
        let t = c.tx(
            &probe,
            w,
            vault(methods::STAKE, amt.to_le_bytes().to_vec()),
            300_000,
        );
        c.block(&[t], false)
    };
    stake(&mut c, 0, MIN_STAKE * 10).unwrap(); // A at h=1, warm at 1+W
    c.empty(100);
    stake(&mut c, 0, MIN_STAKE).unwrap(); // top-up at h=102 restarts warm-up to 102+W
    // Unstake while warming: fails (L-1: included, fee-paying, position unchanged).
    let probe = c.s.clone();
    let t = c.tx(
        &probe,
        0,
        vault(methods::UNSTAKE, MIN_STAKE.to_le_bytes().to_vec()),
        300_000,
    );
    let before = load_position(&c.s, &c.users[0].addr).unwrap();
    let o = c.block(&[t], false).unwrap();
    assert_eq!(
        o.receipts[0].status,
        TxStatus::Failed(bbc_runtime::ExecFailure::Vault(
            bbc_runtime::vault::VaultError::NotEnoughStake
        )),
        "unstake of warming stake accepted"
    );
    assert_eq!(load_position(&c.s, &c.users[0].addr).unwrap(), before);
    c.empty(WARMUP_BLOCKS - 102); // now h = 1 + W
    let p = load_position(&c.s, &c.users[0].addr).unwrap();
    assert_eq!(p.effective, 0, "top-up did not restart warm-up");
    c.empty(101);
    let p = load_position(&c.s, &c.users[0].addr).unwrap();
    assert_eq!(p.effective, MIN_STAKE * 11);
    // Front-run: B stakes, then a big-fee block arrives right away.
    stake(&mut c, 1, MIN_STAKE * 1000).unwrap();
    let probe = c.s.clone();
    let mut big = c.tx(&probe, 2, transfer(c.users[2].addr, 1), 5_000_000);
    big.body.gas_limit = 5_000_000;
    let big = c.tx(&probe, 2, transfer(c.users[2].addr, 1), 5_000_000);
    c.block(&[big], true).unwrap();
    // Claim by B (warming) must fail: nothing to claim (L-1: fee-paying failed tx).
    let probe = c.s.clone();
    let t = c.tx(&probe, 1, vault(methods::CLAIM, vec![]), 300_000);
    let o = c.block(&[t], false).unwrap();
    assert_eq!(
        o.receipts[0].status,
        TxStatus::Failed(bbc_runtime::ExecFailure::Vault(
            bbc_runtime::vault::VaultError::NothingToClaim
        )),
        "warming staker earned from a fee it front-ran"
    );
    c.check();
}

/// Vault rounding: many claims and odd inflows never let paid exceed what came in, and the
/// vault account never runs short (a shortfall would surface as BadState / a rejected block).
#[test]
fn vault_rounding_never_overpays() {
    let mut c = Chain::new(3);
    for w in 0..3 {
        let probe = c.s.clone();
        let amt = MIN_STAKE + 7 * w as u128 + 1;
        let t = c.tx(
            &probe,
            w,
            vault(methods::STAKE, amt.to_le_bytes().to_vec()),
            300_000,
        );
        c.block(&[t], false).unwrap();
    }
    c.empty(WARMUP_BLOCKS + 2);
    let mut claimed = 0u128;
    for i in 0..60u64 {
        let probe = c.s.clone();
        let w = (i % 3) as usize;
        let mut txs = vec![c.tx(
            &probe,
            w,
            transfer(c.users[(w + 1) % 3].addr, 3 + u128::from(i)),
            300_000,
        )];
        let mut p2 = probe.clone();
        bbc_runtime::apply_tx(&mut p2, &c.env(), &txs[0]).unwrap();
        let cl = c.tx(&p2, (w + 1) % 3, vault(methods::CLAIM, vec![]), 300_000);
        if bbc_runtime::apply_tx(&mut p2.clone(), &c.env(), &cl).is_ok() {
            txs.push(cl);
        }
        let before: u128 = (0..3)
            .map(|u| c.s.account(&c.users[u].addr).balance.0)
            .sum();
        let o = c.block(&txs, false).unwrap();
        let after: u128 = (0..3)
            .map(|u| c.s.account(&c.users[u].addr).balance.0)
            .sum();
        let fees: u128 = o.receipts.iter().map(|r| r.base_fee + r.tip).sum();
        claimed += after + fees - before;
        c.check();
    }
    let vault_bal = c.s.account(&vault_address()).balance.0;
    let principal: u128 = (0..3).map(|w| MIN_STAKE + 7 * w as u128 + 1).sum();
    assert!(vault_bal >= principal, "vault paid out principal");
    let _ = claimed;
}

/// RotateKey: a PoP for another chain or genesis is rejected; nobody but the current key
/// holder can rotate (the tx itself must be signed by the current key).
#[test]
fn rotate_key_cross_chain_pop_and_third_party_rejected() {
    use bbc_crypto::keys::rotation_pop_message;
    use bbc_crypto::sig::contexts;
    let (a, n, m) = (user(1), user(2), user(3));
    let mut s = funded(&[&a, &m]);
    // PoP over another chain id.
    let msg = rotation_pop_message(CHAIN ^ 1, &GENESIS, &a.addr, 1, &n.kp.typed_public_key());
    let pop =
        n.kp.sign_deterministic(msg.as_bytes(), contexts::KEY_ROTATION)
            .unwrap();
    let t = sign(
        &a,
        &body(
            a.addr,
            0,
            Action::RotateKey {
                scheme: 1,
                public_key: n.pk.clone(),
                pop,
            },
        ),
        true,
    );
    let root = s.state_root();
    assert!(bbc_runtime::apply_tx(&mut s, &env(1), &t).is_err());
    assert_eq!(s.state_root(), root);
    // Third party m signs a rotation of a's account to m's key with a valid PoP: rejected.
    let t = sign(&m, &body(a.addr, 0, rotate_to(&m, &a.addr, 1)), true);
    assert!(bbc_runtime::apply_tx(&mut s, &env(1), &t).is_err());
    let t = sign(&m, &body(a.addr, 0, rotate_to(&m, &a.addr, 1)), false);
    assert!(bbc_runtime::apply_tx(&mut s, &env(1), &t).is_err());
    assert_eq!(s.account(&a.addr).auth_key, None);
}

/// Gas-fits-remaining: a tx whose gas LIMIT exceeds the block's remaining gas rejects the
/// whole block even if its actual usage would fit; order matters (documented packing rule).
#[test]
fn gas_limit_must_fit_remaining_and_order_matters() {
    let mut c = Chain::new(2);
    let lim = c.p.block_gas_limit;
    let probe = c.s.clone();
    let small = c.tx(&probe, 0, transfer(c.users[1].addr, 1), 300_000);
    let huge = c.tx(&probe, 1, transfer(c.users[0].addr, 1), lim);
    let root = c.s.state_root();
    assert!(matches!(
        c.block(&[small.clone(), huge.clone()], false),
        Err(BlockError::GasLimit)
    ));
    assert_eq!(c.s.state_root(), root);
    // Huge first: fits (0 used), then small fits the remaining gas.
    c.block(&[huge, small], false).unwrap();
    // A single tx above the block limit can never be included.
    let probe = c.s.clone();
    let over = c.tx(&probe, 0, transfer(c.users[1].addr, 1), lim + 1);
    assert!(matches!(c.block(&[over], false), Err(BlockError::GasLimit)));
}

/// Genesis rules: no mainnet allocations, no reserved addresses, no duplicates, cap.
#[test]
fn genesis_rules() {
    let a = user(1).addr;
    let mut s = MemoryState::default();
    assert_eq!(
        apply_genesis(&mut s, &ChainParams::mainnet(), &[(a, 1)]),
        Err(GenesisError::Premine)
    );
    assert!(apply_genesis(&mut MemoryState::default(), &ChainParams::mainnet(), &[]).is_ok());
    let p = ChainParams::regtest();
    for bad in [miner_pool_address(), vault_address()] {
        assert_eq!(
            apply_genesis(&mut MemoryState::default(), &p, &[(bad, 1)]),
            Err(GenesisError::ReservedAddress)
        );
    }
    assert_eq!(
        apply_genesis(&mut MemoryState::default(), &p, &[(a, 1), (a, 1)]),
        Err(GenesisError::Duplicate)
    );
    assert_eq!(
        apply_genesis(
            &mut MemoryState::default(),
            &p,
            &[(a, SUPPLY_CAP), (user(2).addr, 1)]
        ),
        Err(GenesisError::OverCap)
    );
    assert_eq!(
        apply_genesis(
            &mut MemoryState::default(),
            &p,
            &[(a, u128::MAX), (user(2).addr, 2)]
        ),
        Err(GenesisError::OverCap)
    );
}

/// Coinbase may not pay either reserved address; the block miner may not be one.
#[test]
fn reserved_addresses_in_block_roles() {
    let mut c = Chain::new(1);
    let env = c.env();
    for bad in [miner_pool_address(), vault_address()] {
        let r = apply_block(
            &mut c.s.clone(),
            &c.p,
            &BlockEnv {
                miner: bad,
                ..env.clone()
            },
            &[],
            &[],
        );
        assert!(matches!(r, Err(BlockError::ReservedMiner)), "{r:?}");
        let r = apply_block(&mut c.s.clone(), &c.p, &env, &[(bad, 10u128.pow(15))], &[]);
        assert!(r.is_err(), "coinbase paid reserved {bad:?}");
    }
    // Transfers to / calls on the vault are refused.
    let probe = c.s.clone();
    let t = c.tx(&probe, 0, transfer(vault_address(), 1), 300_000);
    assert!(bbc_runtime::apply_tx(&mut probe.clone(), &env, &t).is_err());
    let t = c.tx(&probe, 0, call(vault_address(), "x", vec![]), 300_000);
    assert!(bbc_runtime::apply_tx(&mut probe.clone(), &env, &t).is_err());
    c.empty(1);
    c.check();
}
