//! Conservation invariants across **full block application** (T4): random streams of
//! blocks with transfers, vault operations, empty stretches, honest/partial/absent
//! coinbases, and deliberately bad blocks (overpaying coinbase, an invalid tx), applied
//! with `bbc_runtime::apply_block` on top of `apply_genesis`.
//!
//! After every block:
//! * supply == genesis allocations + Σ minted, Σ minted ≤ scheduled issuance ≤ cap;
//! * miner-pool account == stored pool record (T4-4);
//! * Σ fees paid in == pool balance + Σ vault inflow + (Σ coinbase paid − Σ minted)
//!   (nothing burned, tips counted once: T4-1/T4-2);
//! * vault balance ≥ Σ principal + Σ owed + Σ pending + carry (vault solvent);
//! * the vault hook ran exactly once per block (its height == chain height);
//! * every sender's nonce == number of its included txs;
//! * the state root does not depend on insertion order;
//! * a rejected block leaves the state root unchanged.
//!
//! `BBC_BLOCK_CASES` sets the proptest case count (default 24). The ignored
//! `long_run_blocks` test applies `BBC_BLOCKS` blocks (default 100,000).

use bbc_adversarial::*;
use bbc_consensus::coinbase::COINBASE_DUST_FLOOR;
use bbc_consensus::emission::{block_reward, total_issued};
use bbc_consensus::vault::{MIN_STAKE, UNBONDING_BLOCKS, WARMUP_BLOCKS, pending};
use bbc_consensus::{miner_pool_address, vault_address};
use bbc_runtime::block::load_pool;
use bbc_runtime::genesis::apply_genesis;
use bbc_runtime::vault::{load_position, load_state, methods};
use bbc_runtime::{BlockEnv, apply_block, apply_tx, modules};
use bbc_state::{MemoryState, StateView, StateWrite};
use bbc_types::params::{ChainParams, SUPPLY_CAP};
use bbc_types::{Action, Address, SignedTx};
use proptest::prelude::*;

const N: usize = 4;
const ALLOC: u128 = 10u128.pow(22);

#[derive(Debug, Clone)]
enum Op {
    Transfer {
        from: usize,
        to: usize,
        amount: u128,
    },
    Stake {
        who: usize,
        amount: u128,
    },
    Unstake {
        who: usize,
        all: bool,
    },
    Withdraw {
        who: usize,
    },
    Claim {
        who: usize,
    },
}

#[derive(Debug, Clone, Copy)]
enum Claim {
    Full,
    Half,
    Nothing,
    Split,
    Overpay,
}

#[derive(Debug, Clone)]
enum Step {
    Block {
        ops: Vec<Op>,
        claim: Claim,
        miner: usize,
        base_fee: u128,
        inject_invalid: bool,
    },
    Skip(u64),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (0..N, 0..=N, 0u128..10u128.pow(20)).prop_map(|(from, to, amount)| Op::Transfer { from, to, amount }),
        2 => (0..N, prop_oneof![Just(MIN_STAKE - 1), Just(MIN_STAKE), Just(3 * MIN_STAKE), Just(ALLOC / 4)])
            .prop_map(|(who, amount)| Op::Stake { who, amount }),
        1 => (0..N, any::<bool>()).prop_map(|(who, all)| Op::Unstake { who, all }),
        1 => (0..N).prop_map(|who| Op::Withdraw { who }),
        1 => (0..N).prop_map(|who| Op::Claim { who }),
    ]
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        6 => (
            proptest::collection::vec(op(), 0..6),
            prop_oneof![4 => Just(Claim::Full), 1 => Just(Claim::Half), 1 => Just(Claim::Nothing),
                        1 => Just(Claim::Split), 1 => Just(Claim::Overpay)],
            0..=N,
            prop_oneof![Just(1u128), Just(100), Just(149)],
            prop::bool::weighted(0.1),
        ).prop_map(|(ops, claim, miner, base_fee, inject_invalid)| Step::Block { ops, claim, miner, base_fee, inject_invalid }),
        1 => prop_oneof![1u64..4, Just(WARMUP_BLOCKS)].prop_map(Step::Skip),
    ]
}

struct Chain {
    p: ChainParams,
    s: MemoryState,
    users: Vec<User>,
    h: u64,
    genesis_total: u128,
    minted: u128,
    fees_in: u128,
    vault_inflow: u128,
    paid: u128,
    included: [u64; N],
}

fn vault_action(method: u32, args: Vec<u8>) -> Action {
    Action::Native {
        module: modules::VAULT,
        method,
        args,
    }
}

impl Chain {
    fn new() -> Chain {
        let p = ChainParams::regtest();
        let users: Vec<User> = (0..N).map(|i| user(40 + i as u8)).collect();
        let allocs: Vec<_> = users.iter().map(|u| (u.addr, ALLOC)).collect();
        let mut s = MemoryState::default();
        apply_genesis(&mut s, &p, &allocs).expect("genesis");
        Chain {
            p,
            s,
            users,
            h: 0,
            genesis_total: ALLOC * N as u128,
            minted: 0,
            fees_in: 0,
            vault_inflow: 0,
            paid: 0,
            included: [0; N],
        }
    }

    fn env(&self, base_fee: u128) -> BlockEnv {
        BlockEnv {
            height: self.h + 1,
            base_fee,
            ..env(self.h + 1)
        }
    }

    fn addr(&self, i: usize) -> Address {
        if i < N { self.users[i].addr } else { MINER }
    }

    fn tx_for(&self, probe: &MemoryState, o: &Op) -> (usize, SignedTx) {
        let (who, action) = match *o {
            Op::Transfer { from, to, amount } => (from, transfer(self.addr(to), amount)),
            Op::Stake { who, amount } => (
                who,
                vault_action(methods::STAKE, amount.to_le_bytes().to_vec()),
            ),
            Op::Unstake { who, all } => {
                let pos = load_position(probe, &self.users[who].addr).unwrap_or_default();
                let amt = if all {
                    pos.effective
                } else {
                    pos.effective / 2
                };
                (
                    who,
                    vault_action(methods::UNSTAKE, amt.to_le_bytes().to_vec()),
                )
            }
            Op::Withdraw { who } => (who, vault_action(methods::WITHDRAW, vec![])),
            Op::Claim { who } => (who, vault_action(methods::CLAIM, vec![])),
        };
        let u = &self.users[who];
        let acct = probe.account(&u.addr);
        let mut b = body(u.addr, acct.nonce, action);
        b.valid_until = u64::MAX;
        (who, sign(u, &b, acct.auth_key.is_none()))
    }

    /// Build (template) and apply one block. Bad variants must be rejected atomically
    /// first; then the honest version is applied.
    fn block(
        &mut self,
        ops: &[Op],
        claim: Claim,
        miner: usize,
        base_fee: u128,
        inject_invalid: bool,
    ) {
        let env = self.env(base_fee);
        let mut probe = self.s.clone();
        let mut txs = Vec::new();
        let mut senders = Vec::new();
        let mut tips = 0u128;
        let mut fees = 0u128;
        for o in ops {
            let (who, tx) = self.tx_for(&probe, o);
            if let Ok(r) = apply_tx(&mut probe, &env, &tx) {
                tips += r.tip;
                fees += r.base_fee + r.tip;
                txs.push(tx);
                senders.push(who);
            }
        }
        let pool = load_pool(&self.s).expect("pool record");
        let max =
            block_reward(&self.p, env.height) + pool.next_release(&self.p).expect("release") + tips;
        let miner_addr = self.addr(miner);
        let root = self.s.state_root();

        if inject_invalid {
            // A stale-nonce replay of a valid tx anywhere in the block rejects the block.
            let u = &self.users[0];
            let mut b = body(
                u.addr,
                self.s.account(&u.addr).nonce.wrapping_add(1_000),
                transfer(MINER, 1),
            );
            b.valid_until = u64::MAX;
            let mut bad = txs.clone();
            bad.push(sign(u, &b, true));
            assert!(apply_block(&mut self.s, &self.p, &env, &[(miner_addr, max)], &bad).is_err());
            assert_eq!(self.s.state_root(), root, "rejected block mutated state");
        }
        let outputs: Vec<(Address, u128)> = match claim {
            Claim::Overpay => {
                let over = max + 1;
                assert!(
                    apply_block(
                        &mut self.s,
                        &self.p,
                        &env,
                        &[(miner_addr, over.max(COINBASE_DUST_FLOOR))],
                        &txs
                    )
                    .is_err()
                        || over < COINBASE_DUST_FLOOR
                );
                assert_eq!(self.s.state_root(), root, "rejected coinbase mutated state");
                vec![(miner_addr, max)]
            }
            Claim::Full => vec![(miner_addr, max)],
            Claim::Half => vec![(miner_addr, max / 2)],
            Claim::Nothing => vec![],
            Claim::Split => vec![
                (miner_addr, max / 3),
                (self.addr((miner + 1) % (N + 1)), max / 3),
            ],
        };
        let outputs: Vec<_> = outputs
            .into_iter()
            .filter(|(_, v)| *v >= COINBASE_DUST_FLOOR)
            .collect();
        let out =
            apply_block(&mut self.s, &self.p, &env, &outputs, &txs).expect("honest block applies");
        assert_eq!(out.state_root, self.s.state_root());
        assert_eq!(out.receipts.len(), txs.len());
        assert!(out.settlement.minted <= block_reward(&self.p, env.height));
        self.h = env.height;
        self.minted += out.settlement.minted;
        self.paid += out.settlement.paid_to_outputs;
        self.vault_inflow += out.settlement.vault_inflow;
        self.fees_in += fees;
        for w in senders {
            self.included[w] += 1;
        }
    }

    fn check(&self) {
        let s = &self.s;
        // Supply.
        let supply = s.total_native().expect("no overflow");
        assert_eq!(
            supply,
            self.genesis_total + self.minted,
            "supply at h={}",
            self.h
        );
        assert!(self.minted <= total_issued(&self.p, self.h).expect("issued"));
        assert!(supply <= SUPPLY_CAP);
        // Pool account == record.
        let pool = load_pool(s).expect("pool");
        assert_eq!(s.account(&miner_pool_address()).balance.0, pool.balance());
        assert_eq!(pool.height(), self.h);
        // Fee flow: nothing burned, tips counted once.
        assert_eq!(
            self.fees_in,
            pool.balance() + self.vault_inflow + (self.paid - self.minted),
            "fee flow at h={}",
            self.h
        );
        // Vault hook once per block, and solvency.
        let st = load_state(s).expect("vault state");
        assert_eq!(st.height, self.h);
        assert_eq!(st.acc.total_in, self.vault_inflow);
        let mut owed = st.acc.carry();
        let mut effective = 0u128;
        for u in &self.users {
            let pos = load_position(s, &u.addr).expect("position");
            effective += pos.effective;
            owed += pos.effective
                + pos.warming
                + pos.unbonding
                + pos.owed
                + pending(pos.effective, st.acc.acc_per_share, pos.debt_scaled).expect("pending");
        }
        assert_eq!(st.acc.total_effective, effective);
        let vault_bal = s.account(&vault_address()).balance.0;
        assert!(
            vault_bal >= owed,
            "vault insolvent: {vault_bal} < {owed} at h={}",
            self.h
        );
        // Nonces.
        for (i, u) in self.users.iter().enumerate() {
            assert_eq!(s.account(&u.addr).nonce, self.included[i]);
        }
        // Insertion-order independence of the root.
        let mut rebuilt = MemoryState::default();
        let accts: Vec<_> = s.accounts().map(|(a, acc)| (*a, acc.clone())).collect();
        let slots: Vec<_> = s
            .slots()
            .map(|(a, k, v)| (*a, k.to_vec(), v.to_vec()))
            .collect();
        let codes: Vec<_> = s.codes().map(|(h, c)| (*h, c.to_vec())).collect();
        for (h, c) in codes.into_iter().rev() {
            rebuilt.set_code(h, Some(c));
        }
        for (a, k, v) in slots.into_iter().rev() {
            rebuilt.set_storage(a, k, Some(v));
        }
        for (a, acc) in accts.into_iter().rev() {
            rebuilt.set_account(a, acc);
        }
        assert_eq!(rebuilt.state_root(), s.state_root());
    }

    fn skip(&mut self, n: u64) {
        for _ in 0..n {
            self.block(&[], Claim::Full, N, 100, false);
        }
    }
}

fn cases() -> u32 {
    std::env::var("BBC_BLOCK_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(24)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(), ..ProptestConfig::default() })]

    #[test]
    fn block_stream_conserves_everything(steps in proptest::collection::vec(step(), 1..24)) {
        let mut c = Chain::new();
        for st in steps {
            match st {
                Step::Block { ops, claim, miner, base_fee, inject_invalid } => {
                    c.block(&ops, claim, miner, base_fee, inject_invalid);
                }
                Step::Skip(n) => c.skip(n),
            }
            c.check();
        }
    }
}

/// Deterministic full vault lifecycle through blocks: stake, warm-up, rewards, unstake,
/// unbonding, withdraw, claim; conservation checked at every phase.
#[test]
fn vault_lifecycle_through_blocks() {
    let mut c = Chain::new();
    c.block(
        &[
            Op::Stake {
                who: 0,
                amount: ALLOC / 4,
            },
            Op::Stake {
                who: 1,
                amount: MIN_STAKE,
            },
        ],
        Claim::Full,
        N,
        100,
        false,
    );
    c.check();
    c.skip(WARMUP_BLOCKS);
    c.check();
    let pos = load_position(&c.s, &c.users[0].addr).expect("pos");
    assert_eq!(
        (pos.effective, pos.warming),
        (ALLOC / 4, 0),
        "promoted after warm-up"
    );
    for _ in 0..20 {
        c.block(
            &[
                Op::Transfer {
                    from: 2,
                    to: 3,
                    amount: 5,
                },
                Op::Transfer {
                    from: 3,
                    to: 2,
                    amount: 5,
                },
            ],
            Claim::Half,
            N,
            100,
            false,
        );
    }
    c.check();
    let before = c.s.account(&c.users[0].addr).balance.0;
    c.block(&[Op::Claim { who: 0 }], Claim::Full, N, 100, false);
    assert!(
        c.s.account(&c.users[0].addr).balance.0 > before,
        "staker earned"
    );
    c.block(
        &[Op::Unstake { who: 0, all: true }],
        Claim::Full,
        N,
        100,
        false,
    );
    c.block(&[Op::Withdraw { who: 0 }], Claim::Full, N, 100, false);
    assert_eq!(
        load_position(&c.s, &c.users[0].addr)
            .expect("pos")
            .unbonding,
        ALLOC / 4,
        "not matured yet"
    );
    c.skip(UNBONDING_BLOCKS);
    c.block(
        &[
            Op::Withdraw { who: 0 },
            Op::Claim { who: 0 },
            Op::Claim { who: 1 },
        ],
        Claim::Full,
        N,
        100,
        false,
    );
    assert_eq!(
        load_position(&c.s, &c.users[0].addr).expect("pos"),
        Default::default()
    );
    c.check();
}

/// Long run: `BBC_BLOCKS` blocks (default 10^5), a tx every 7th block, invariants every
/// 1,000 blocks. Release only: `cargo test --release --test block_stream -- --ignored`.
#[test]
#[ignore = "long-running: cargo test --release --test block_stream -- --ignored --nocapture"]
fn long_run_blocks() {
    let n: u64 = std::env::var("BBC_BLOCKS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_000);
    let t = std::time::Instant::now();
    let mut c = Chain::new();
    c.block(
        &[Op::Stake {
            who: 0,
            amount: 3 * MIN_STAKE,
        }],
        Claim::Full,
        N,
        100,
        false,
    );
    for i in 1..n {
        let ops = if i % 7 == 0 {
            vec![Op::Transfer {
                from: (i % 4) as usize,
                to: ((i + 1) % 5) as usize,
                amount: u128::from(i),
            }]
        } else if i % 5_000 == 0 {
            vec![Op::Claim { who: 0 }]
        } else {
            vec![]
        };
        let claim = if i % 11 == 0 {
            Claim::Half
        } else {
            Claim::Full
        };
        c.block(&ops, claim, (i % 5) as usize, 100, false);
        if i % 1_000 == 0 {
            c.check();
        }
    }
    c.check();
    println!(
        "long_run_blocks: {n} blocks in {:.1?}; minted {} vault_in {} pool {}",
        t.elapsed(),
        c.minted,
        c.vault_inflow,
        load_pool(&c.s).expect("pool").balance()
    );
}
