#![no_main]
//! Coinbase maturity ledger (SPEC §4.6, BUG-1 fix @ 5e650aa) driven through the public
//! block API (`apply_genesis` + `apply_block` + `apply_tx`) against an independent model.
//! Security review of e2e-suite @ 5e650aa (security/e2e-maturity).
//!
//! Random maturity (0..=12, 0 = rule off), random coinbase splits (several outputs to the
//! same address, partial claims) and transfers of random fractions of the sender's
//! balance. Properties:
//! * every tx probe: `ImmatureCoinbase` ⇔ `balance ≥ needed ∧ balance − locked < needed`
//!   with `locked` from the model (exact `h + maturity` boundary, no off-by-one);
//! * a successful tx never leaves the sender below its model-locked amount;
//! * after every block: `locked_at(addr, h+1)` == model, no address is `violated`, the
//!   raw ledger holds only entries unlocking after `h` (pruned on time) and no due list
//!   for a height `≤ h` survives (bounded growth);
//! * replaying the same blocks on a fresh state gives a bit-identical state root
//!   (determinism of the ledger encoding and the due-list order).
use arbitrary::Arbitrary;
use bbc_consensus::coinbase::COINBASE_DUST_FLOOR;
use bbc_consensus::emission::block_reward;
use bbc_consensus::miner_pool_address;
use bbc_crypto::sig::signing::MlDsa65Keypair;
use bbc_crypto::sig::{SigScheme, contexts};
use bbc_runtime::block::load_pool;
use bbc_runtime::genesis::apply_genesis;
use bbc_runtime::{TxError, TxStatus, apply_block, apply_tx, maturity, next_env};
use bbc_state::{MemoryState, StateView, StateWrite};
use bbc_types::params::ChainParams;
use bbc_types::{Action, Address, Amount, Hash32, SignedTx, TxBody, Witness};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Coverage counters, printed when `MATURITY_FUZZ_STATS` is set: accepted blocks,
/// ImmatureCoinbase refusals, successful spends while something was locked, unlocks.
static STATS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

const GENESIS: Hash32 = Hash32([7; 32]);
const MINER: Address = Address([0xaa; 32]);
const SINK: Address = Address([9; 32]);
const GAS: u64 = 300_000;
const FEE: u128 = 150;
const FEE_MONEY: u128 = 1_000_000_000_000_000; // 0.001 BBC-scale: fees only

struct User {
    kp: MlDsa65Keypair,
    pk: Vec<u8>,
    addr: Address,
}

fn users() -> &'static [User; 3] {
    static U: OnceLock<[User; 3]> = OnceLock::new();
    U.get_or_init(|| {
        [41u8, 42, 43].map(|s| {
            // Public test-only seeds.
            let kp = MlDsa65Keypair::from_seed(&[s; 32]);
            let pk = kp.public_key();
            let addr = Address::from_public_key(SigScheme::MlDsa65, &pk);
            User { kp, pk, addr }
        })
    })
}

#[derive(Arbitrary, Debug, Clone)]
struct Out {
    to: u8,
    /// Share of the claim in 1/256ths.
    share: u8,
}

#[derive(Arbitrary, Debug, Clone)]
struct Tx {
    from: u8,
    to_user: Option<u8>,
    /// <200: fraction of the spendable amount; 200..=250: the exact boundary ±25 units
    /// (offset `plus`); >250: into the locked part or beyond the balance.
    frac: u8,
    plus: u8,
}

#[derive(Arbitrary, Debug, Clone)]
struct Blk {
    outs: Vec<Out>,
    txs: Vec<Tx>,
}

#[derive(Arbitrary, Debug)]
struct Input {
    maturity: u8,
    blocks: Vec<Blk>,
}

fn params(m: u64) -> ChainParams {
    let mut p = ChainParams::regtest();
    p.min_base_fee = 100;
    p.coinbase_maturity = m;
    p
}

fn sign(u: &User, nonce: u64, chain_id: u32, to: Address, amount: u128) -> SignedTx {
    let body = TxBody {
        chain_id,
        sender: u.addr,
        nonce,
        valid_until: 100_000,
        gas_limit: GAS,
        max_fee_per_gas: FEE,
        max_priority_fee_per_gas: 10,
        action: Action::Transfer {
            to,
            amount: Amount(amount),
        },
        max_storage_deposit: 0,
    };
    let sig =
        u.kp.sign_deterministic(body.signing_message(&GENESIS).as_bytes(), contexts::TX)
            .unwrap_or_default();
    SignedTx {
        body,
        witness: Witness {
            scheme: 1,
            public_key: (nonce == 0).then(|| u.pk.clone()),
            signature: sig,
        },
    }
}

#[derive(Default, Clone)]
struct Model {
    /// (address index, unlock height, amount)
    locks: Vec<(usize, u64, u128)>,
}

impl Model {
    fn locked(&self, i: usize, height: u64) -> u128 {
        self.locks
            .iter()
            .filter(|(j, h, _)| *j == i && *h > height)
            .map(|(_, _, v)| *v)
            .sum()
    }
}

/// Raw ledger of `a` as (unlock, amount) entries.
fn raw_ledger(s: &MemoryState, a: &Address) -> Vec<(u64, u128)> {
    let mut k = maturity::LEDGER_PREFIX.to_vec();
    k.extend_from_slice(&a.0);
    let b = s.storage(&miner_pool_address(), &k).unwrap_or_default();
    assert_eq!(b.len() % 24, 0, "ledger record length");
    b.chunks(24)
        .map(|c| {
            let mut h = [0u8; 8];
            h.copy_from_slice(&c[..8]);
            let mut v = [0u8; 16];
            v.copy_from_slice(&c[8..]);
            (u64::from_le_bytes(h), u128::from_le_bytes(v))
        })
        .collect()
}

fn due_exists(s: &MemoryState, height: u64) -> bool {
    let mut k = maturity::DUE_PREFIX.to_vec();
    k.extend_from_slice(&height.to_be_bytes());
    s.storage(&miner_pool_address(), &k).is_some()
}

type Accepted = Vec<(bbc_runtime::BlockEnv, Vec<(Address, u128)>, Vec<SignedTx>)>;

fn run(inp: &Input) -> Option<(MemoryState, Accepted, ChainParams)> {
    let us = users();
    let m = u64::from(inp.maturity % 13);
    let p = params(m);
    let mut s = MemoryState::default();
    let allocs: Vec<(Address, u128)> = us.iter().map(|u| (u.addr, FEE_MONEY)).collect();
    apply_genesis(&mut s, &p, &allocs).ok()?;
    let mut model = Model::default();
    let mut accepted: Accepted = Vec::new();
    for b in inp.blocks.iter().take(40) {
        let h = maturity::current_height(&s);
        let env = next_env(&s, &p, GENESIS, h.saturating_mul(30), MINER).ok()?;
        assert_eq!(env.height, h, "current_height == executing height");
        // --- probe the txs one by one against the model ---
        let mut probe = s.clone();
        let mut txs = Vec::new();
        let mut tips = 0u128;
        for t in b.txs.iter().take(4) {
            let fi = usize::from(t.from) % us.len();
            let u = &us[fi];
            let bal = probe.account(&u.addr).balance.0;
            let locked = model.locked(fi, env.height);
            let spendable = bal.saturating_sub(locked);
            let max_fee = u128::from(GAS) * FEE;
            // amounts around the spendable boundary, sometimes above
            let base = spendable.saturating_sub(max_fee);
            // under the spendable amount, exactly around the boundary (±25 units), or
            // reaching into the locked part / beyond the balance
            let amount = match t.frac {
                0..200 => base / 200 * u128::from(t.frac),
                200..=250 => (base + u128::from(t.plus % 50)).saturating_sub(25),
                _ => base.saturating_add(bal.saturating_sub(base) / 5 * u128::from(t.frac - 250)),
            };
            let to = t
                .to_user
                .map_or(SINK, |j| us[usize::from(j) % us.len()].addr);
            let nonce = probe.account(&u.addr).nonce;
            let tx = sign(u, nonce, p.chain_id, to, amount);
            let needed = max_fee + amount;
            let r = apply_tx(&mut probe, &env, &tx);
            let expect_immature = bal >= needed && bal - locked < needed;
            match &r {
                Err(TxError::ImmatureCoinbase { locked: l, .. }) => {
                    assert!(
                        expect_immature,
                        "spurious ImmatureCoinbase h={} bal={bal} locked={locked} needed={needed}",
                        env.height
                    );
                    assert_eq!(*l, locked, "reported locked amount");
                    STATS[1].fetch_add(1, Relaxed);
                }
                _ => assert!(
                    !expect_immature,
                    "missed ImmatureCoinbase h={} bal={bal} locked={locked} needed={needed}: {r:?}",
                    env.height
                ),
            }
            if let Ok(rc) = r {
                let after = probe.account(&u.addr).balance.0;
                assert!(after >= locked, "tx left sender below its lock");
                if locked > 0 {
                    STATS[2].fetch_add(1, Relaxed);
                }
                if rc.status == TxStatus::Success {
                    tips += rc.tip;
                }
                txs.push(tx);
            }
        }
        // --- coinbase split ---
        let pool = load_pool(&s).ok()?;
        let claim = block_reward(&p, env.height)
            .saturating_add(pool.next_release(&p)?)
            .saturating_add(tips);
        let mut outs: Vec<(Address, u128)> = Vec::new();
        let mut idx = Vec::new();
        for o in b.outs.iter().take(4) {
            let i = usize::from(o.to) % us.len();
            let v = claim / 256 * u128::from(o.share);
            outs.push((us[i].addr, v));
            idx.push((i, v));
        }
        let before = s.clone();
        match apply_block(&mut s, &p, &env, &outs, &txs) {
            Ok(_) => {
                if m > 0 {
                    for (i, v) in idx {
                        if v > 0 {
                            model.locks.push((i, env.height + m, v));
                        }
                    }
                }
                accepted.push((env.clone(), outs, txs));
                STATS[0].fetch_add(1, Relaxed);
            }
            Err(_) => {
                // atomic: nothing changed
                assert_eq!(
                    s.state_root(),
                    before.state_root(),
                    "failed block mutated state"
                );
                // reasons: dust output, over the cap, or the tx set — skip the block
                let total: u128 = outs.iter().map(|(_, v)| *v).sum();
                let dust = outs.iter().any(|(_, v)| *v < COINBASE_DUST_FLOOR);
                assert!(
                    dust || total > claim || !txs.is_empty() || outs.len() > 1,
                    "valid single-output block refused at h={}",
                    env.height
                );
                continue;
            }
        }
        // --- post-block invariants ---
        let h = env.height;
        let n = model.locks.len();
        model.locks.retain(|(_, u, _)| *u > h);
        STATS[3].fetch_add((n - model.locks.len()) as u64, Relaxed);
        for (i, u) in us.iter().enumerate() {
            assert_eq!(
                maturity::locked_at(&s, &u.addr, h + 1),
                model.locked(i, h + 1),
                "locked_at vs model, h={h}"
            );
            assert!(!maturity::violated(&s, &u.addr), "violated after block {h}");
            let led = raw_ledger(&s, &u.addr);
            assert!(
                led.iter().all(|(un, _)| *un > h),
                "ledger not pruned at {h}"
            );
            assert!(
                led.windows(2).all(|w| w[0].0 < w[1].0),
                "ledger not sorted/merged"
            );
            assert!(led.len() as u64 <= m, "ledger longer than maturity");
        }
        for old in h.saturating_sub(3)..=h {
            assert!(
                !due_exists(&s, old),
                "due list for past height {old} survives"
            );
        }
    }
    Some((s, accepted, p))
}

fuzz_target!(|data: &[u8]| {
    let mut u = arbitrary::Unstructured::new(data);
    let Ok(inp) = Input::arbitrary(&mut u) else {
        return;
    };
    let Some((s, accepted, p)) = run(&inp) else {
        return;
    };
    // determinism: replay on a fresh state
    let us = users();
    let mut r = MemoryState::default();
    let allocs: Vec<(Address, u128)> = us.iter().map(|u| (u.addr, FEE_MONEY)).collect();
    apply_genesis(&mut r, &p, &allocs).expect("genesis");
    for (env, outs, txs) in &accepted {
        apply_block(&mut r, &p, env, outs, txs).expect("replay");
    }
    assert_eq!(r.state_root(), s.state_root(), "replay root differs");
    if std::env::var_os("MATURITY_FUZZ_STATS").is_some() {
        let v: Vec<u64> = STATS.iter().map(|a| a.load(Relaxed)).collect();
        eprintln!(
            "stats blocks={} immature={} spend_while_locked={} unlocked={}",
            v[0], v[1], v[2], v[3]
        );
    }
});
