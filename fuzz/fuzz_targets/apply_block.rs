#![no_main]
//! Full block application (`bbc_runtime::apply_block`) over a short chain of hostile
//! blocks on top of `apply_genesis` (T4), with contracts (deploy, storage put / delete /
//! reverting put, some above their signed `max_storage_deposit`) and reorgs.
//!
//! Properties, for every block:
//! * `Err` ⇒ state root unchanged (block application is atomic);
//! * `Ok` ⇒ supply grows by exactly `settlement.minted` (≤ the block subsidy), coinbase
//!   outputs never exceed subsidy + pool release + tips, never pay a reserved address,
//!   the miner-pool account equals the stored pool record, the vault hook ran exactly
//!   once (vault height == block height), heights are consecutive, and
//!   Σ fees in == Δpool + vault inflow + (paid − minted) (nothing burned, tips once);
//! * `Ok` ⇒ the env's base fee is the parent-derived one (review M-3: a producer cannot
//!   pick a lower base fee to move value into tips) and its vault delays are the chain's;
//! * `Ok` ⇒ no receipt charged more storage deposit than its tx signed (M-1), and every
//!   contract's locked deposit == its code record + Σ slot records, one record per slot
//!   (M-2);
//! * reorg: replaying the accepted blocks since a fork point on the fork's state gives
//!   bit-identical state roots, then the chain continues on the fork (an alternative
//!   branch), where every property above keeps holding.
use arbitrary::Arbitrary;
use bbc_consensus::coinbase::max_coinbase;
use bbc_consensus::emission::block_reward;
use bbc_consensus::{is_reserved_address, miner_pool_address, vault_address};
use bbc_crypto::sig::signing::MlDsa65Keypair;
use bbc_crypto::sig::{SigScheme, contexts};
use bbc_runtime::block::load_pool;
use bbc_runtime::genesis::apply_genesis;
use bbc_runtime::vault::load_state;
use bbc_runtime::{BlockEnv, apply_block, deposit, modules, next_env};
use bbc_state::{MemoryState, StateView, StateWrite};
use bbc_types::params::ChainParams;
use bbc_types::{Action, Address, Amount, Hash32, SignedTx, TxBody, Witness};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const GENESIS: Hash32 = Hash32([7; 32]);

struct User {
    kp: MlDsa65Keypair,
    pk: Vec<u8>,
    addr: Address,
}

fn users() -> &'static [User; 3] {
    static U: OnceLock<[User; 3]> = OnceLock::new();
    U.get_or_init(|| {
        [11u8, 12, 13].map(|s| {
            // Public test-only seeds.
            let kp = MlDsa65Keypair::from_seed(&[s; 32]);
            let pk = kp.public_key();
            let addr = Address::from_public_key(SigScheme::MlDsa65, &pk);
            User { kp, pk, addr }
        })
    })
}

/// put(key u8, len u16 LE) writes `len` zero bytes; del(key) removes; putrev reverts.
fn contract_code() -> &'static [u8] {
    static C: OnceLock<Vec<u8>> = OnceLock::new();
    C.get_or_init(|| {
        wat::parse_str(
            r#"(module
  (import "bbc" "input_read" (func $iread (param i32)))
  (import "bbc" "storage_write" (func $sw (param i32 i32 i32 i32)))
  (import "bbc" "storage_remove" (func $rm (param i32 i32)))
  (import "bbc" "revert" (func $rev (param i32 i32)))
  (memory (export "memory") 2 2)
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
    })
}

#[derive(Arbitrary, Debug, Clone, Copy)]
enum Who {
    User(u8),
    Pool,
    Vault,
    Other(u8),
}

#[derive(Arbitrary, Debug)]
enum Kind {
    Transfer {
        to: Who,
        amount: u64,
    },
    Vault {
        method: u8,
        amount: u64,
    },
    Deploy {
        salt: u8,
    },
    Put {
        c: u8,
        key: u8,
        len: u16,
        revert: bool,
    },
    Del {
        c: u8,
        key: u8,
    },
}

#[derive(Arbitrary, Debug)]
struct TxSpec {
    sender: u8,
    nonce_skew: i8,
    kind: Kind,
    gas_limit: u32,
    max_fee: u16,
    tip: u16,
    /// Signed `max_storage_deposit` = value << 30 (None: generous).
    cap: Option<u32>,
}

#[derive(Arbitrary, Debug)]
enum Amt {
    Max,
    MaxPlus(u64),
    Fraction(u8),
    Raw(u128),
}

#[derive(Arbitrary, Debug)]
enum BaseFee {
    Derived,
    Raw(u16),
    Delta(i8),
}

#[derive(Arbitrary, Debug)]
struct BlockSpec {
    height_skew: i8,
    base_fee: BaseFee,
    /// Wrong vault delays in the env (must be rejected).
    bad_delays: bool,
    miner: Who,
    txs: Vec<TxSpec>,
    outputs: Vec<(Who, Amt)>,
    /// Before this block: reorg back `1 + x % accepted` blocks (replay check, then fork).
    reorg: Option<u8>,
}

#[derive(Arbitrary, Debug)]
struct Input {
    allocs: [u64; 3],
    blocks: Vec<BlockSpec>,
}

/// One accepted block plus the chain before it.
struct Rec {
    pre: MemoryState,
    pre_h: u64,
    pre_contracts: usize,
    env: BlockEnv,
    outputs: Vec<(Address, u128)>,
    txs: Vec<SignedTx>,
    root: Hash32,
}

fn addr(w: Who) -> Address {
    match w {
        Who::User(i) => users()[usize::from(i % 3)].addr,
        Who::Pool => miner_pool_address(),
        Who::Vault => vault_address(),
        Who::Other(b) => Address([b; 32]),
    }
}

fn tx(state: &MemoryState, chain: u32, contracts: &[Address], t: &TxSpec) -> SignedTx {
    let u = &users()[usize::from(t.sender % 3)];
    let acct = state.account(&u.addr);
    let pick = |c: u8| {
        contracts
            .get(usize::from(c) % contracts.len().max(1))
            .copied()
            .unwrap_or(Address([0x5c; 32]))
    };
    let (action, gas_cap) = match &t.kind {
        Kind::Vault { method, amount } => (
            Action::Native {
                module: modules::VAULT,
                method: u32::from(method % 5),
                args: if method % 5 < 2 {
                    (u128::from(*amount) << 20).to_le_bytes().to_vec()
                } else {
                    vec![]
                },
            },
            400_000,
        ),
        Kind::Transfer { to, amount } => (
            Action::Transfer {
                to: addr(*to),
                amount: Amount(u128::from(*amount)),
            },
            400_000,
        ),
        Kind::Deploy { salt } => (
            Action::DeployContract {
                code: contract_code().to_vec(),
                init_args: vec![],
                salt: [*salt; 32],
            },
            8_000_000,
        ),
        Kind::Put {
            c,
            key,
            len,
            revert,
        } => {
            let mut args = vec![*key];
            args.extend_from_slice(&(len % 5_000).to_le_bytes());
            (
                Action::CallContract {
                    contract: pick(*c),
                    value: Amount::ZERO,
                    entry: if *revert {
                        b"putrev".to_vec()
                    } else {
                        b"put".to_vec()
                    },
                    args,
                },
                4_000_000,
            )
        }
        Kind::Del { c, key } => (
            Action::CallContract {
                contract: pick(*c),
                value: Amount::ZERO,
                entry: b"del".to_vec(),
                args: vec![*key],
            },
            2_000_000,
        ),
    };
    let body = TxBody {
        chain_id: chain,
        sender: u.addr,
        nonce: acct
            .nonce
            .saturating_add_signed(i64::from(t.nonce_skew % 2)),
        valid_until: u64::MAX,
        gas_limit: u64::from(t.gas_limit) % gas_cap,
        max_fee_per_gas: u128::from(t.max_fee),
        max_priority_fee_per_gas: u128::from(t.tip.min(t.max_fee)),
        action,
        max_storage_deposit: t.cap.map_or(10u128.pow(21), |c| u128::from(c) << 30),
    };
    let sig =
        u.kp.sign_deterministic(body.signing_message(&GENESIS).as_bytes(), contexts::TX)
            .unwrap_or_default();
    SignedTx {
        body,
        witness: Witness {
            scheme: 1,
            public_key: acct.auth_key.is_none().then(|| u.pk.clone()),
            signature: sig,
        },
    }
}

fn check_deposits(s: &MemoryState, contracts: &[Address]) {
    for c in contracts {
        let mut sum = deposit::code_record(s, c)
            .expect("ledger")
            .expect("code record")
            .amount;
        let mut n = 0usize;
        for (k, _) in s.storage_of(c) {
            sum += deposit::slot_record(s, c, k)
                .expect("ledger")
                .expect("slot record")
                .amount;
            n += 1;
        }
        assert_eq!(s.account(c).storage_deposit.0, sum, "deposit ledger");
        assert_eq!(s.storage_of(&deposit::ledger_address(c)).count(), n + 1);
    }
}

fuzz_target!(|i: Input| {
    // Floor 100 so u16 fee caps can pay the parent-derived base fee.
    let mut p = ChainParams::regtest();
    p.min_base_fee = 100;
    let mut s = MemoryState::default();
    let allocs: Vec<_> = users()
        .iter()
        .zip(i.allocs)
        .map(|(u, a)| (u.addr, u128::from(a % 1_000_000_000_000) << 40))
        .collect();
    apply_genesis(&mut s, &p, &allocs).expect("genesis");
    let mut h = 0u64;
    let mut contracts: Vec<Address> = Vec::new();
    let mut hist: Vec<Rec> = Vec::new();
    for b in i.blocks.iter().take(6) {
        if let Some(x) = b.reorg {
            if !hist.is_empty() {
                let d = 1 + usize::from(x) % hist.len();
                let start = hist.len() - d;
                let mut r = hist[start].pre.clone();
                for rec in &hist[start..] {
                    let out = apply_block(&mut r, &p, &rec.env, &rec.outputs, &rec.txs)
                        .expect("replay of an accepted block");
                    assert_eq!(out.state_root, rec.root, "replay diverged");
                }
                assert_eq!(r.state_root(), s.state_root(), "replayed tip differs");
                let mut tail = hist.split_off(start);
                let fork = tail.swap_remove(0);
                s = fork.pre;
                h = fork.pre_h;
                contracts.truncate(fork.pre_contracts);
            }
        }
        let derived = next_env(&s, &p, GENESIS, 0, Address([0; 32])).expect("parent record");
        assert_eq!(derived.height, h + 1, "parent record height");
        let height = h
            .saturating_add(1)
            .saturating_add_signed(i64::from(b.height_skew % 2));
        let base_fee = match b.base_fee {
            BaseFee::Derived => derived.base_fee,
            BaseFee::Raw(x) => u128::from(x),
            BaseFee::Delta(d) => derived.base_fee.saturating_add_signed(i128::from(d)),
        };
        let env = BlockEnv {
            chain_id: p.chain_id,
            genesis_id: GENESIS,
            height,
            timestamp: height,
            base_fee,
            miner: addr(b.miner),
            vault_warmup_blocks: p.vault_warmup_blocks,
            vault_unbonding_blocks: if b.bad_delays {
                p.vault_unbonding_blocks / 2
            } else {
                p.vault_unbonding_blocks
            },
        };
        // Sign against a probe that tracks nonces so most txs are plausible.
        let mut probe = s.clone();
        let mut txs = Vec::new();
        for t in b.txs.iter().take(4) {
            let t = tx(&probe, p.chain_id, &contracts, t);
            let _ = bbc_runtime::apply_tx(&mut probe, &env, &t);
            txs.push(t);
        }
        let pool = load_pool(&s).expect("pool record");
        let outputs: Vec<(Address, u128)> = b
            .outputs
            .iter()
            .take(3)
            .map(|(w, a)| {
                let max = block_reward(&p, height)
                    .saturating_add(pool.next_release(&p).unwrap_or(0))
                    .saturating_add(1_000_000_000_000);
                let v = match a {
                    Amt::Max => max,
                    Amt::MaxPlus(x) => max.saturating_add(u128::from(*x)),
                    Amt::Fraction(f) => max / u128::from(f.saturating_add(1)),
                    Amt::Raw(r) => *r,
                };
                (addr(*w), v)
            })
            .collect();

        let root = s.state_root();
        let supply = s.total_native().expect("supply");
        let pool_bal = pool.balance();
        let pre = s.clone();
        match apply_block(&mut s, &p, &env, &outputs, &txs) {
            Err(_) => assert_eq!(s.state_root(), root, "rejected block mutated state"),
            Ok(out) => {
                assert_eq!(height, h + 1, "non-consecutive height accepted");
                assert_eq!(
                    env.base_fee, derived.base_fee,
                    "non-derived base fee accepted"
                );
                assert!(!b.bad_delays, "wrong vault delays accepted");
                assert!(!is_reserved_address(&env.miner));
                assert!(outputs.iter().all(|(a, _)| !is_reserved_address(a)));
                let st = &out.settlement;
                assert!(st.minted <= block_reward(&p, height));
                let max = max_coinbase(&p, height, &out.fees, pool_bal).expect("max");
                assert!(st.paid_to_outputs <= max, "coinbase overpaid");
                assert_eq!(s.total_native().expect("supply"), supply + st.minted);
                let rec = load_pool(&s).expect("pool");
                assert_eq!(s.account(&miner_pool_address()).balance.0, rec.balance());
                assert_eq!(rec, out.pool);
                assert_eq!(load_state(&s).expect("vault").height, height);
                let fees_in = out.fees.base_fees() + out.fees.tips();
                assert_eq!(
                    pool_bal + fees_in + st.minted,
                    rec.balance() + st.vault_inflow + st.paid_to_outputs,
                    "fee flow"
                );
                assert_eq!(out.state_root, s.state_root());
                let pre_contracts = contracts.len();
                for (r, t) in out.receipts.iter().zip(&txs) {
                    assert!(
                        r.storage_deposit_charged <= t.body.max_storage_deposit,
                        "deposit above the signed cap"
                    );
                    if let Some(a) = r.contract_address {
                        contracts.push(a);
                    }
                }
                check_deposits(&s, &contracts);
                hist.push(Rec {
                    pre,
                    pre_h: h,
                    pre_contracts,
                    env,
                    outputs,
                    txs,
                    root: out.state_root,
                });
                h = height;
            }
        }
    }
});
