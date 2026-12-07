//! Conservation invariants across **full block application** (T4): random streams of
//! blocks with transfers, vault operations, contract deploys and storage writes/deletes
//! (some reverting, some above their signed `max_storage_deposit`), empty stretches,
//! honest/partial/absent coinbases, reorgs, and deliberately bad blocks (overpaying
//! coinbase, an invalid tx, a base fee that is not the parent-derived one), applied with
//! `bbc_runtime::apply_block` on top of `apply_genesis`.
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
//! * a rejected block leaves the state root unchanged;
//! * every contract's locked deposit == its code record + Σ slot records (review M-2),
//!   with exactly one ledger record per slot;
//! * a block whose base fee differs from the parent-derived one is rejected (M-3);
//! * reorg: replaying the last blocks from a fork point reproduces every state root
//!   bit-identically, and an alternative branch from the fork keeps every invariant.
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
use bbc_runtime::{BlockEnv, BlockError, apply_block, apply_tx, deposit, modules, next_env};
use bbc_state::{MemoryState, StateView, StateWrite};
use bbc_types::params::{ChainParams, SUPPLY_CAP};
use bbc_types::{Action, Address, Amount, Hash32, SignedTx};
use proptest::prelude::*;
use std::collections::VecDeque;
use std::rc::Rc;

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
    Deploy {
        who: usize,
    },
    /// Write `len` bytes at `key` in contract `c` (index into the deployed list). `tight`
    /// signs a small `max_storage_deposit` (TIGHT_CAP) so larger writes fail (M-1).
    Put {
        who: usize,
        c: usize,
        key: u8,
        len: u16,
        tight: bool,
        revert: bool,
    },
    Del {
        who: usize,
        c: usize,
        key: u8,
    },
}

/// Fits a 1-byte write (66 bytes of deposit), not a 100-byte one.
const TIGHT_CAP: u128 = 10u128.pow(15);

fn contract_code() -> Vec<u8> {
    wat::parse_str(
        r#"(module
  (import "bbc" "input_read" (func $iread (param i32)))
  (import "bbc" "storage_write" (func $sw (param i32 i32 i32 i32)))
  (import "bbc" "storage_remove" (func $rm (param i32 i32)))
  (import "bbc" "revert" (func $rev (param i32 i32)))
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
    (call $rev (i32.const 0) (i32.const 0))))"#,
    )
    .expect("wat")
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
        /// Also try the block at a base fee other than the parent-derived one (rejected).
        wrong_base_fee: bool,
        inject_invalid: bool,
    },
    Skip(u64),
    /// Replay the last `depth` blocks from their fork point (bit-identical roots), then
    /// switch to an alternative one-block branch with `alt` ops.
    Reorg {
        depth: usize,
        alt: Vec<Op>,
    },
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (0..N, 0..=N, 0u128..10u128.pow(20)).prop_map(|(from, to, amount)| Op::Transfer { from, to, amount }),
        2 => (0..N, prop_oneof![Just(MIN_STAKE - 1), Just(MIN_STAKE), Just(3 * MIN_STAKE), Just(ALLOC / 4)])
            .prop_map(|(who, amount)| Op::Stake { who, amount }),
        1 => (0..N, any::<bool>()).prop_map(|(who, all)| Op::Unstake { who, all }),
        1 => (0..N).prop_map(|who| Op::Withdraw { who }),
        1 => (0..N).prop_map(|who| Op::Claim { who }),
        1 => (0..N).prop_map(|who| Op::Deploy { who }),
        3 => (0..N, 0..3usize, 0..4u8, prop_oneof![Just(0u16), Just(1), Just(100), Just(4000)],
              prop::bool::weighted(0.25), prop::bool::weighted(0.15))
            .prop_map(|(who, c, key, len, tight, revert)| Op::Put { who, c, key, len, tight, revert }),
        1 => (0..N, 0..3usize, 0..4u8).prop_map(|(who, c, key)| Op::Del { who, c, key }),
    ]
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        6 => (
            proptest::collection::vec(op(), 0..6),
            prop_oneof![4 => Just(Claim::Full), 1 => Just(Claim::Half), 1 => Just(Claim::Nothing),
                        1 => Just(Claim::Split), 1 => Just(Claim::Overpay)],
            0..=N,
            prop::bool::weighted(0.15),
            prop::bool::weighted(0.1),
        ).prop_map(|(ops, claim, miner, wrong_base_fee, inject_invalid)| Step::Block { ops, claim, miner, wrong_base_fee, inject_invalid }),
        1 => prop_oneof![1u64..4, Just(WARMUP_BLOCKS)].prop_map(Step::Skip),
        1 => (1..4usize, proptest::collection::vec(op(), 0..4))
            .prop_map(|(depth, alt)| Step::Reorg { depth, alt }),
    ]
}

/// One applied block, enough to replay it.
#[derive(Clone)]
struct Rec {
    env: BlockEnv,
    outputs: Vec<(Address, u128)>,
    txs: Vec<SignedTx>,
    root: Hash32,
}

#[derive(Clone)]
struct Chain {
    p: ChainParams,
    s: MemoryState,
    users: Rc<Vec<User>>,
    contracts: Vec<Address>,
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
        // Floor 100 so the fixture max fee (150) covers the parent-derived base fee.
        let p = params();
        let users: Vec<User> = (0..N).map(|i| user(40 + i as u8)).collect();
        let allocs: Vec<_> = users.iter().map(|u| (u.addr, ALLOC)).collect();
        let mut s = MemoryState::default();
        apply_genesis(&mut s, &p, &allocs).expect("genesis");
        Chain {
            p,
            s,
            users: Rc::new(users),
            contracts: Vec::new(),
            h: 0,
            genesis_total: ALLOC * N as u128,
            minted: 0,
            fees_in: 0,
            vault_inflow: 0,
            paid: 0,
            included: [0; N],
        }
    }

    /// Next block's environment, derived from the parent record in state (M-3).
    fn env(&self) -> BlockEnv {
        let e = next_env(&self.s, &self.p, GENESIS, (self.h + 1) * 30, MINER).expect("env");
        assert_eq!(e.height, self.h + 1);
        e
    }

    fn addr(&self, i: usize) -> Address {
        if i < N { self.users[i].addr } else { MINER }
    }

    fn contract(&self, c: usize) -> Option<Address> {
        (!self.contracts.is_empty()).then(|| self.contracts[c % self.contracts.len()])
    }

    fn tx_for(&self, probe: &MemoryState, o: &Op) -> Option<(usize, SignedTx)> {
        let mut gas = 300_000;
        let mut cap = 10u128.pow(21);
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
            Op::Deploy { who } => {
                gas = 5_000_000;
                let mut salt = [who as u8; 32];
                salt[..8]
                    .copy_from_slice(&probe.account(&self.users[who].addr).nonce.to_le_bytes());
                (
                    who,
                    Action::DeployContract {
                        code: contract_code(),
                        init_args: vec![],
                        salt,
                    },
                )
            }
            Op::Put {
                who,
                c,
                key,
                len,
                tight,
                revert,
            } => {
                gas = 3_000_000;
                if tight {
                    cap = TIGHT_CAP;
                }
                let mut args = vec![key];
                args.extend_from_slice(&len.to_le_bytes());
                (
                    who,
                    call(
                        self.contract(c)?,
                        if revert { "putrev" } else { "put" },
                        args,
                    ),
                )
            }
            Op::Del { who, c, key } => {
                gas = 1_000_000;
                (who, call(self.contract(c)?, "del", vec![key]))
            }
        };
        let u = &self.users[who];
        let acct = probe.account(&u.addr);
        let mut b = body(u.addr, acct.nonce, action);
        b.valid_until = u64::MAX;
        b.gas_limit = gas;
        b.max_storage_deposit = cap;
        Some((who, sign(u, &b, acct.auth_key.is_none())))
    }

    /// Build (template) and apply one block. Bad variants must be rejected atomically
    /// first; then the honest version is applied.
    fn block(
        &mut self,
        ops: &[Op],
        claim: Claim,
        miner: usize,
        wrong_base_fee: bool,
        inject_invalid: bool,
    ) -> Rec {
        let env = self.env();
        let mut probe = self.s.clone();
        let mut txs = Vec::new();
        let mut senders = Vec::new();
        let mut tips = 0u128;
        let mut fees = 0u128;
        for o in ops {
            let Some((who, tx)) = self.tx_for(&probe, o) else {
                continue;
            };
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

        if wrong_base_fee {
            // M-3: a producer lowering the base fee (to move value into tips) or raising
            // it is rejected, whatever the claim, and nothing changes.
            for bf in [env.base_fee / 2, 1, env.base_fee + 1] {
                let bad = BlockEnv {
                    base_fee: bf,
                    ..env.clone()
                };
                assert_eq!(
                    apply_block(&mut self.s, &self.p, &bad, &[], &txs),
                    Err(BlockError::BaseFeeMismatch {
                        expected: env.base_fee,
                        got: bf
                    })
                );
                assert_eq!(self.s.state_root(), root, "rejected env mutated state");
            }
        }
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
        for r in &out.receipts {
            if let Some(a) = r.contract_address {
                self.contracts.push(a);
            }
            assert!(r.storage_deposit_charged <= 10u128.pow(21));
        }
        Rec {
            env,
            outputs,
            txs,
            root: out.state_root,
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
        for u in self.users.iter() {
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
        // Deposit ledger (M-2): per contract, locked == code record + Σ slot records.
        for c in &self.contracts {
            let code = deposit::code_record(s, c)
                .expect("ledger")
                .expect("code record");
            let mut sum = code.amount;
            let mut n = 0usize;
            for (k, _) in s.storage_of(c) {
                sum += deposit::slot_record(s, c, k)
                    .expect("ledger")
                    .expect("slot record")
                    .amount;
                n += 1;
            }
            assert_eq!(
                s.account(c).storage_deposit.0,
                sum,
                "deposit ledger of {c:?}"
            );
            assert_eq!(s.storage_of(&deposit::ledger_address(c)).count(), n + 1);
        }
    }

    fn skip(&mut self, n: u64) {
        for _ in 0..n {
            self.block(&[], Claim::Full, N, false, false);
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

/// Reorg `depth` blocks back: first replay them from the fork point and require every
/// state root to match bit for bit (and the tip to match the live state), then abandon
/// them for a one-block alternative branch built from `alt`.
fn reorg(c: &mut Chain, hist: &mut VecDeque<(Chain, Rec)>, depth: usize, alt: &[Op]) {
    let d = depth.min(hist.len());
    if d == 0 {
        return;
    }
    let start = hist.len() - d;
    let mut replay = hist[start].0.clone();
    for (_, rec) in hist.iter().skip(start) {
        let out = apply_block(&mut replay.s, &replay.p, &rec.env, &rec.outputs, &rec.txs)
            .expect("replay of an accepted block");
        assert_eq!(out.state_root, rec.root, "replay diverged");
    }
    assert_eq!(
        replay.s.state_root(),
        c.s.state_root(),
        "replayed tip differs"
    );
    // A block for the abandoned tip's height does not apply on the fork (stale parent).
    let fork = hist[start].0.clone();
    if d > 1 {
        let tip = &hist[hist.len() - 1].1;
        assert!(
            apply_block(
                &mut fork.s.clone(),
                &fork.p,
                &tip.env,
                &tip.outputs,
                &tip.txs
            )
            .is_err()
        );
    }
    *c = fork;
    hist.truncate(start);
    let pre = c.clone();
    let rec = c.block(alt, Claim::Full, N, false, false);
    hist.push_back((pre, rec));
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
        // Recent blocks with the chain before each (for reorgs); cleared by long skips.
        let mut hist: VecDeque<(Chain, Rec)> = VecDeque::new();
        for st in steps {
            match st {
                Step::Block { ops, claim, miner, wrong_base_fee, inject_invalid } => {
                    let pre = c.clone();
                    let rec = c.block(&ops, claim, miner, wrong_base_fee, inject_invalid);
                    hist.push_back((pre, rec));
                    if hist.len() > 4 {
                        hist.pop_front();
                    }
                }
                Step::Skip(n) => {
                    c.skip(n);
                    hist.clear();
                }
                Step::Reorg { depth, alt } => reorg(&mut c, &mut hist, depth, &alt),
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
        false,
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
            false,
            false,
        );
    }
    c.check();
    let before = c.s.account(&c.users[0].addr).balance.0;
    c.block(&[Op::Claim { who: 0 }], Claim::Full, N, false, false);
    assert!(
        c.s.account(&c.users[0].addr).balance.0 > before,
        "staker earned"
    );
    c.block(
        &[Op::Unstake { who: 0, all: true }],
        Claim::Full,
        N,
        false,
        false,
    );
    c.block(&[Op::Withdraw { who: 0 }], Claim::Full, N, false, false);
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
        false,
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
        false,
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
        c.block(&ops, claim, (i % 5) as usize, false, false);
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
