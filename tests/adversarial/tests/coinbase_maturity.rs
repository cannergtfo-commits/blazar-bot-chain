//! BUG-1 adversarial: coinbase outputs cannot be spent before `coinbase_maturity` blocks
//! (SPEC §4.6) through any path — plain transfers, partial spends that reach into the
//! locked part, vault stakes, call value, or a contract that received the coinbase and
//! moves it with the `transfer` host call — and the runtime agrees with an independent
//! model of the lock on every random block stream.

use bbc_adversarial::*;
use bbc_consensus::coinbase::COINBASE_DUST_FLOOR;
use bbc_consensus::emission::block_reward;
use bbc_consensus::vault::MIN_STAKE;
use bbc_runtime::block::load_pool;
use bbc_runtime::genesis::apply_genesis;
use bbc_runtime::{
    BlockEnv, BlockError, TxError, TxStatus, apply_block, apply_tx, maturity, modules, next_env,
};
use bbc_state::{MemoryState, StateView, StateWrite};
use bbc_types::{Action, Address, Amount, ChainParams, SignedTx};
use proptest::prelude::*;

const SINK: Address = Address([9; 32]);

struct Chain {
    s: MemoryState,
    p: ChainParams,
}

impl Chain {
    fn new(allocs: &[(Address, u128)]) -> Self {
        let p = params();
        let mut s = MemoryState::default();
        apply_genesis(&mut s, &p, allocs).expect("genesis");
        Chain { s, p }
    }
    fn env(&self) -> BlockEnv {
        let h = maturity::current_height(&self.s);
        next_env(&self.s, &self.p, GENESIS, h * 30, MINER).expect("env")
    }
    fn claim(&self, e: &BlockEnv, tips: u128) -> u128 {
        let pool = load_pool(&self.s).expect("pool");
        block_reward(&self.p, e.height) + pool.next_release(&self.p).expect("release") + tips
    }
    /// Apply a block with `txs`, paying the whole claim to `to`. Returns the receipts'
    /// statuses, or the block error (state unchanged).
    fn block(&mut self, to: Address, txs: &[SignedTx]) -> Result<Vec<TxStatus>, BlockError> {
        let e = self.env();
        let mut probe = self.s.clone();
        let mut tips = 0;
        for t in txs {
            if let Ok(r) = apply_tx(&mut probe, &e, t) {
                tips += r.tip;
            }
        }
        let c = self.claim(&e, tips);
        let cb = if c >= COINBASE_DUST_FLOOR {
            vec![(to, c)]
        } else {
            vec![]
        };
        let out = apply_block(&mut self.s, &self.p, &e, &cb, txs)?;
        Ok(out.receipts.into_iter().map(|r| r.status).collect())
    }
    fn bal(&self, a: &Address) -> u128 {
        self.s.account(a).balance.0
    }
    fn nonce(&self, a: &Address) -> u64 {
        self.s.account(a).nonce
    }
}

fn big(u: &User, nonce: u64, action: Action, with_pk: bool) -> SignedTx {
    let mut b = body(u.addr, nonce, action);
    b.gas_limit = 20_000_000;
    sign(u, &b, with_pk)
}

/// `pay`: transfer 1 base unit to the 32-byte address in the input.
fn payer_contract() -> Vec<u8> {
    wat::parse_str(
        r#"(module
      (import "bbc" "transfer" (func $tr (param i32 i32) (result i32)))
      (import "bbc" "input_read" (func $iread (param i32)))
      (memory (export "memory") 1 4)
      (data (i32.const 100) "\01")
      (func (export "pay")
        (call $iread (i32.const 0))
        (if (i32.ne (call $tr (i32.const 0) (i32.const 100)) (i32.const 0)) (then unreachable))))"#,
    )
    .expect("wat")
}

#[test]
fn coinbase_paid_to_a_contract_cannot_leave_it_early() {
    let a = user(31);
    let mut ch = Chain::new(&[(a.addr, 10u128.pow(22))]);
    // Block 1: deploy the contract.
    let d = big(
        &a,
        0,
        Action::DeployContract {
            code: payer_contract(),
            init_args: vec![],
            salt: [3; 32],
        },
        true,
    );
    let mut probe = ch.s.clone();
    let c = apply_tx(&mut probe, &ch.env(), &d)
        .expect("deploy")
        .contract_address
        .expect("address");
    assert_eq!(ch.block(MINER, &[d]).expect("b1"), vec![TxStatus::Success]);
    // Block 2: the coinbase pays the contract (the miner controls it through `pay`).
    ch.block(c, &[]).expect("b2");
    assert!(ch.bal(&c) > 0);
    let pay = |n| {
        big(
            &a,
            n,
            Action::CallContract {
                contract: c,
                value: Amount(0),
                entry: b"pay".to_vec(),
                args: SINK.0.to_vec(),
            },
            false,
        )
    };
    // Blocks 3..=11: every withdrawal attempt fails (included, fee paid, nothing moved).
    for h in 3..=11u64 {
        let n = ch.nonce(&a.addr);
        let st = ch.block(MINER, &[pay(n)]).expect("block");
        assert!(matches!(st[0], TxStatus::Failed(_)), "h={h}: {st:?}");
        assert_eq!(ch.bal(&SINK), 0, "h={h}");
    }
    // Block 12 = 2 + maturity: the contract can pay.
    let n = ch.nonce(&a.addr);
    assert_eq!(
        ch.block(MINER, &[pay(n)]).expect("b12"),
        vec![TxStatus::Success]
    );
    assert_eq!(ch.bal(&SINK), 1);
}

#[test]
fn every_direct_path_is_closed_while_immature() {
    let m = user(32);
    // Fee money only; everything else m holds is coinbase.
    let mut ch = Chain::new(&[(m.addr, 10u128.pow(15)), (user(33).addr, 10u128.pow(22))]);
    ch.block(m.addr, &[]).expect("b1");
    let cb = ch.bal(&m.addr) - 10u128.pow(15);
    let tries: Vec<Action> = vec![
        transfer(SINK, 1 + 10u128.pow(15)),
        transfer(SINK, cb),
        Action::Native {
            module: modules::VAULT,
            method: bbc_runtime::vault::methods::STAKE,
            args: MIN_STAKE.to_le_bytes().to_vec(),
        },
    ];
    for h in 2..=10u64 {
        for act in &tries {
            let t = sign(&m, &body(m.addr, 0, act.clone()), true);
            let e = ch.env();
            let mut probe = ch.s.clone();
            match apply_tx(&mut probe, &e, &t) {
                Err(TxError::ImmatureCoinbase { spendable_from, .. }) => {
                    assert_eq!(spendable_from, 11, "h={h}")
                }
                // The stake passes the up-front check (value 0) and fails on state.
                Ok(r) => assert!(matches!(r.status, TxStatus::Failed(_)), "h={h} {r:?}"),
                Err(other) => panic!("h={h}: {other:?}"),
            }
            assert!(probe.account(&m.addr).balance.0 >= maturity::locked_at(&probe, &m.addr, h));
        }
        ch.block(MINER, &[]).expect("empty");
    }
    // Height 11: all of them go through.
    for act in &tries {
        let t = sign(&m, &body(m.addr, 0, act.clone()), true);
        let mut probe = ch.s.clone();
        let r = apply_tx(&mut probe, &ch.env(), &t).expect("mature");
        assert_eq!(r.status, TxStatus::Success, "{act:?}");
    }
}

#[derive(Debug, Clone)]
enum Op {
    /// Mine an empty block paying the attacker (true) or someone else.
    Mine(bool),
    /// Attacker transfers `num/16` of its balance (16+ = more than it has).
    Spend(u8),
    /// Attacker stakes `num/16` of its balance.
    Stake(u8),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => any::<bool>().prop_map(Op::Mine),
        3 => (0u8..20).prop_map(Op::Spend),
        1 => (0u8..20).prop_map(Op::Stake),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 32, ..ProptestConfig::default() })]

    /// The runtime agrees with an independent model of the lock, the attacker's balance
    /// never drops below its locked amount, and rejections carry the model's
    /// `spendable_from`.
    #[test]
    fn runtime_matches_a_model_of_the_lock(ops in proptest::collection::vec(op(), 1..40)) {
        let m = user(34);
        let mut ch = Chain::new(&[(m.addr, 10u128.pow(17)), (user(35).addr, 10u128.pow(22))]);
        let maturity_blocks = ch.p.coinbase_maturity;
        let mut mined: Vec<(u64, u128)> = Vec::new(); // (height, amount) paid to m
        for o in ops {
            let e = ch.env();
            let h = e.height;
            let model_locked: u128 = mined
                .iter()
                .filter(|(mh, _)| mh + maturity_blocks > h)
                .map(|(_, v)| *v)
                .sum();
            prop_assert_eq!(maturity::locked_at(&ch.s, &m.addr, h), model_locked);
            let bal = ch.bal(&m.addr);
            match o {
                Op::Mine(to_m) => {
                    let before = ch.bal(&m.addr);
                    ch.block(if to_m { m.addr } else { MINER }, &[]).expect("mine");
                    if to_m {
                        mined.push((h, ch.bal(&m.addr) - before));
                    }
                }
                Op::Spend(k) | Op::Stake(k) => {
                    let amt = bal / 16 * u128::from(k);
                    let act = match o {
                        Op::Spend(_) => transfer(SINK, amt),
                        _ => Action::Native {
                            module: modules::VAULT,
                            method: bbc_runtime::vault::methods::STAKE,
                            args: amt.max(MIN_STAKE).to_le_bytes().to_vec(),
                        },
                    };
                    let n = ch.nonce(&m.addr);
                    let t = sign(&m, &body(m.addr, n, act), n == 0);
                    let mut probe = ch.s.clone();
                    let r = apply_tx(&mut probe, &e, &t);
                    let needed = 300_000u128 * 150 + if matches!(o, Op::Spend(_)) { amt } else { 0 };
                    match &r {
                        Err(TxError::InsufficientFunds) => prop_assert!(bal < needed),
                        Err(TxError::ImmatureCoinbase { locked, spendable_from }) => {
                            prop_assert!(bal >= needed && bal - model_locked < needed);
                            prop_assert_eq!(*locked, model_locked);
                            // Model: earliest height where the released entries suffice.
                            let mut sorted = mined.clone();
                            sorted.sort();
                            let mut lk = model_locked;
                            let mut want = u64::MAX;
                            for (mh, v) in sorted.iter().filter(|(mh, _)| mh + maturity_blocks > h) {
                                lk -= v;
                                if bal - lk >= needed {
                                    want = mh + maturity_blocks;
                                    break;
                                }
                            }
                            prop_assert_eq!(*spendable_from, want);
                        }
                        Ok(_) => prop_assert!(bal - model_locked >= needed),
                        Err(other) => prop_assert!(false, "unexpected {:?}", other),
                    }
                    // Whatever happened, the lock held in the sandbox.
                    prop_assert!(probe.account(&m.addr).balance.0 >= model_locked);
                    if r.is_ok() {
                        ch.block(MINER, &[t]).expect("valid tx makes a valid block");
                    } else {
                        let root = ch.s.state_root();
                        let e2 = ch.env();
                        let res = apply_block(&mut ch.s, &ch.p, &e2, &[], &[t]);
                        prop_assert!(res.is_err(), "invalid tx must invalidate the block");
                        prop_assert_eq!(ch.s.state_root(), root);
                    }
                }
            }
            let after_h = maturity::current_height(&ch.s) - 1;
            let still: u128 = mined
                .iter()
                .filter(|(mh, _)| mh + maturity_blocks > after_h)
                .map(|(_, v)| *v)
                .sum();
            prop_assert!(ch.bal(&m.addr) >= still, "balance below its locked amount");
        }
    }
}
