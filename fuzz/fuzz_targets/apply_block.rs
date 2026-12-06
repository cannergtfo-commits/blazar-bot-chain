#![no_main]
//! Full block application (`bbc_runtime::apply_block`) over a short chain of hostile
//! blocks on top of `apply_genesis` (T4).
//!
//! Properties, for every block:
//! * `Err` ⇒ state root unchanged (block application is atomic);
//! * `Ok` ⇒ supply grows by exactly `settlement.minted` (≤ the block subsidy), coinbase
//!   outputs never exceed subsidy + pool release + tips, never pay a reserved address,
//!   the miner-pool account equals the stored pool record, the vault hook ran exactly
//!   once (vault height == block height), heights are consecutive, and
//!   Σ fees in == Δpool + vault inflow + (paid − minted) (nothing burned, tips once).
use arbitrary::Arbitrary;
use bbc_consensus::coinbase::max_coinbase;
use bbc_consensus::emission::block_reward;
use bbc_consensus::{is_reserved_address, miner_pool_address, vault_address};
use bbc_crypto::sig::signing::MlDsa65Keypair;
use bbc_crypto::sig::{SigScheme, contexts};
use bbc_runtime::block::load_pool;
use bbc_runtime::genesis::apply_genesis;
use bbc_runtime::vault::load_state;
use bbc_runtime::{BlockEnv, apply_block, modules};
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

#[derive(Arbitrary, Debug, Clone, Copy)]
enum Who {
    User(u8),
    Pool,
    Vault,
    Other(u8),
}

#[derive(Arbitrary, Debug)]
struct TxSpec {
    sender: u8,
    nonce_skew: i8,
    to: Who,
    amount: u64,
    gas_limit: u32,
    max_fee: u16,
    tip: u16,
    vault: Option<(u8, u64)>,
}

#[derive(Arbitrary, Debug)]
enum Amt {
    Max,
    MaxPlus(u64),
    Fraction(u8),
    Raw(u128),
}

#[derive(Arbitrary, Debug)]
struct BlockSpec {
    height_skew: i8,
    base_fee: u16,
    miner: Who,
    txs: Vec<TxSpec>,
    outputs: Vec<(Who, Amt)>,
}

#[derive(Arbitrary, Debug)]
struct Input {
    allocs: [u64; 3],
    blocks: Vec<BlockSpec>,
}

fn addr(w: Who) -> Address {
    match w {
        Who::User(i) => users()[usize::from(i % 3)].addr,
        Who::Pool => miner_pool_address(),
        Who::Vault => vault_address(),
        Who::Other(b) => Address([b; 32]),
    }
}

fn tx(state: &MemoryState, chain: u32, t: &TxSpec) -> SignedTx {
    let u = &users()[usize::from(t.sender % 3)];
    let acct = state.account(&u.addr);
    let action = match t.vault {
        Some((m, a)) => Action::Native {
            module: modules::VAULT,
            method: u32::from(m % 5),
            args: if m % 5 < 2 {
                (u128::from(a) << 20).to_le_bytes().to_vec()
            } else {
                vec![]
            },
        },
        None => Action::Transfer {
            to: addr(t.to),
            amount: Amount(u128::from(t.amount)),
        },
    };
    let body = TxBody {
        chain_id: chain,
        sender: u.addr,
        nonce: acct
            .nonce
            .saturating_add_signed(i64::from(t.nonce_skew % 2)),
        valid_until: u64::MAX,
        gas_limit: u64::from(t.gas_limit % 400_000),
        max_fee_per_gas: u128::from(t.max_fee),
        max_priority_fee_per_gas: u128::from(t.tip.min(t.max_fee)),
        action,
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

fuzz_target!(|i: Input| {
    let p = ChainParams::regtest();
    let mut s = MemoryState::default();
    let allocs: Vec<_> = users()
        .iter()
        .zip(i.allocs)
        .map(|(u, a)| (u.addr, u128::from(a % 1_000_000_000_000) << 40))
        .collect();
    apply_genesis(&mut s, &p, &allocs).expect("genesis");
    let mut h = 0u64;
    for b in i.blocks.iter().take(6) {
        let height = h
            .saturating_add(1)
            .saturating_add_signed(i64::from(b.height_skew % 2));
        let env = BlockEnv {
            chain_id: p.chain_id,
            genesis_id: GENESIS,
            height,
            timestamp: height,
            base_fee: u128::from(b.base_fee),
            miner: addr(b.miner),
        };
        // Sign against a probe that tracks nonces so most txs are plausible.
        let mut probe = s.clone();
        let mut txs = Vec::new();
        for t in b.txs.iter().take(4) {
            let t = tx(&probe, p.chain_id, t);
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
        match apply_block(&mut s, &p, &env, &outputs, &txs) {
            Err(_) => assert_eq!(s.state_root(), root, "rejected block mutated state"),
            Ok(out) => {
                assert_eq!(height, h + 1, "non-consecutive height accepted");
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
                h = height;
            }
        }
    }
});
