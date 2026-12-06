//! SPEC §4.8.2 block-stuffing simulation (R-FE-M2, head of security condition 3).
//!
//! A miner with hashrate share `h` that also owns a share `s` of the effective vault stake
//! fills its own blocks with its own zero-tip transactions up to `fill × gas_limit`. It
//! pays `gas × base_fee` per stuffed unit and recovers part of it:
//! * **immediate** (old rule): the miner half of its own block's base fee, at once;
//! * **smoothed** (R-FE-M2): the miner half goes to the keyless pool and is released to
//!   *future* miners, so it gets back only its hashrate share `h` of it;
//! * in both cases `s` of the vault half (miner-also-staker).
//!
//! Stuffing also raises the base fee (EIP-1559 +12.5%/full block), so organic users pay
//! more; the miner earns its share of that. Organic demand is iso-elastic,
//! `d(B) = target · (B*/B)^ε` capped at the gas limit and zero above `16 B*` (ε < 1 means
//! a higher base fee raises organic spend, the case that makes stuffing pay).
//!
//! Real consensus code drives both regimes: `next_base_fee`, `BlockFees` (per-tx split)
//! and, for the smoothed regime, `MinerPool::settle`. Block winners come from a fixed-seed
//! PRNG shared by the honest and stuffing runs, so differences are due to the strategy
//! only. Metric: `Δ = payoff(stuff) − payoff(honest)`, in % of the honest payoff, where
//! payoff = fee revenue (+ `h · pool_end` expected future releases, smoothed regime) +
//! `s · vault inflow` − stuffing spend. Subsidy and tips are identical in all runs and
//! omitted.
//!
//! CI runs a small grid with assertions; the full table for SPEC §4.8.2 is
//! `cargo test --release -p bbc-consensus --test fee_stuffing_sim -- --ignored --nocapture`.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]

use bbc_consensus::coinbase::BlockFees;
use bbc_consensus::emission::block_reward;
use bbc_consensus::fees::next_base_fee;
use bbc_consensus::miner_pool::MinerPool;
use bbc_types::Address;
use bbc_types::params::ChainParams;

const B_STAR: u128 = 20_000_000_000; // equilibrium base fee: 20 gwei-equivalent per gas
const START: u64 = 200_000; // past the slow start
const ATTACKER: Address = Address([0xa7; 32]);
const OTHER: Address = Address([0x0e; 32]);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Regime {
    Immediate,
    Smoothed,
}

#[derive(Clone, Copy, Debug, Default)]
struct Outcome {
    /// Base-fee revenue the attacker received (or, smoothed, released + h·pool_end).
    fee_rev: f64,
    /// Total vault inflow during the measured window.
    vault_in: f64,
    /// Attacker's stuffing spend.
    spend: f64,
    /// Mean base fee over the window, in units of B*.
    mean_base: f64,
}

impl Outcome {
    fn payoff(&self, s: f64) -> f64 {
        self.fee_rev + s * self.vault_in - self.spend
    }
}

struct Rng(u64);
impl Rng {
    fn next_f64(&mut self) -> f64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11) as f64 / (1u64 << 53) as f64
    }
}

fn organic_gas(p: &ChainParams, base: u128, eps: f64) -> u64 {
    if base > 16 * B_STAR {
        return 0;
    }
    let target = (p.block_gas_limit / p.gas_elasticity) as f64;
    let d = target * (B_STAR as f64 / base as f64).powf(eps);
    (d as u64).min(p.block_gas_limit)
}

/// One run. `fill = None` is the honest attacker (never stuffs).
fn run(regime: Regime, h: f64, eps: f64, fill: Option<f64>, warmup: u64, blocks: u64) -> Outcome {
    let p = ChainParams::mainnet();
    let mut rng = Rng(0x0BBC_5EED_0000_0001);
    let mut base = B_STAR;
    let mut pool = MinerPool::GENESIS;
    // Fast-forward the pool state to START - 1 with honest settlement (only height matters).
    for ht in 1..START {
        let outs = [(OTHER, block_reward(&p, ht))];
        let outs: &[(Address, u128)] = if outs[0].1 >= 100_000_000_000_000 {
            &outs
        } else {
            &[]
        };
        pool = pool.settle(&p, ht, outs, &BlockFees::ZERO).unwrap().1;
    }
    let mut o = Outcome::default();
    let mut base_sum = 0f64;
    for i in 0..(warmup + blocks) {
        let ht = START + i;
        let measuring = i >= warmup;
        let attacker = rng.next_f64() < h;
        let organic = organic_gas(&p, base, eps);
        let stuff = match (attacker && measuring, fill) {
            (true, Some(f)) => {
                let want = (p.block_gas_limit as f64 * f) as u64;
                want.saturating_sub(organic)
            }
            _ => 0,
        };
        let used = organic + stuff;
        // Per-tx split: organic flow and the attacker's stuffing are separate txs.
        let fees = BlockFees::from_txs([
            (u128::from(organic) * base, 0),
            (u128::from(stuff) * base, 0),
        ])
        .unwrap();
        let miner_rev = match regime {
            Regime::Immediate => fees.miner_half(),
            Regime::Smoothed => {
                let rel = pool.next_release(&p).unwrap();
                let who = if attacker { ATTACKER } else { OTHER };
                let pay = block_reward(&p, ht) + rel;
                let (s, next) = pool.settle(&p, ht, &[(who, pay)], &fees).unwrap();
                assert_eq!(s.pool_released, rel);
                pool = next;
                rel
            }
        };
        if measuring {
            if attacker {
                o.fee_rev += miner_rev as f64;
            }
            o.vault_in += fees.vault_half() as f64;
            o.spend += (u128::from(stuff) * base) as f64;
            base_sum += base as f64 / B_STAR as f64;
        }
        base = next_base_fee(&p, base, used);
    }
    if regime == Regime::Smoothed {
        // Expected future releases to the attacker from what is still pooled.
        o.fee_rev += h * pool.balance() as f64;
    }
    o.mean_base = base_sum / blocks as f64;
    o
}

struct Row {
    h: f64,
    s: f64,
    eps: f64,
    best_imm: (f64, f64, f64), // (fill, Δ%, recovery per unit spent)
    best_smo: (f64, f64, f64),
}

fn grid(hs: &[f64], ss: &[f64], epss: &[f64], fills: &[f64], warm: u64, n: u64) -> Vec<Row> {
    let mut rows = Vec::new();
    for &h in hs {
        for &eps in epss {
            let mut per = Vec::new();
            for regime in [Regime::Immediate, Regime::Smoothed] {
                let honest = run(regime, h, eps, None, warm, n);
                let stuffed: Vec<(f64, Outcome)> = fills
                    .iter()
                    .map(|&f| (f, run(regime, h, eps, Some(f), warm, n)))
                    .collect();
                per.push((honest, stuffed));
            }
            for &s in ss {
                let best = |(honest, stuffed): &(Outcome, Vec<(f64, Outcome)>)| {
                    stuffed
                        .iter()
                        .map(|(f, o)| {
                            let d = o.payoff(s) - honest.payoff(s);
                            let pct = 100.0 * d / honest.payoff(s);
                            let rec = (d + o.spend) / o.spend.max(1.0);
                            (*f, pct, rec)
                        })
                        .fold(
                            (0.0, f64::NEG_INFINITY, 0.0),
                            |a, b| if b.1 > a.1 { b } else { a },
                        )
                };
                rows.push(Row {
                    h,
                    s,
                    eps,
                    best_imm: best(&per[0]),
                    best_smo: best(&per[1]),
                });
            }
        }
    }
    rows
}

fn print(rows: &[Row]) {
    println!(
        "| h | s | ε | immediate: best fill, Δ%, recovered/spent | smoothed: best fill, Δ%, recovered/spent |"
    );
    println!("|---|---|---|---|---|");
    for r in rows {
        println!(
            "| {:.2} | {:.2} | {:.2} | {:.2}, {:+.2}%, {:.3} | {:.2}, {:+.2}%, {:.3} |",
            r.h,
            r.s,
            r.eps,
            r.best_imm.0,
            r.best_imm.1,
            r.best_imm.2,
            r.best_smo.0,
            r.best_smo.1,
            r.best_smo.2
        );
    }
}

/// CI-sized grid with the properties the SPEC relies on.
#[test]
fn smoothing_reduces_stuffing_payoff() {
    let rows = grid(
        &[0.1, 0.3],
        &[0.0, 0.3],
        &[0.5, 1.0],
        &[0.75, 1.0],
        2_880,
        6_000,
    );
    print(&rows);
    for r in &rows {
        // Smoothing never makes stuffing more attractive, and recovers strictly less.
        assert!(
            r.best_smo.1 <= r.best_imm.1 + 1e-9,
            "h={} s={} eps={}",
            r.h,
            r.s,
            r.eps
        );
        assert!(r.best_smo.2 < r.best_imm.2);
    }
}

/// Pure self-dealing with no base-fee uplift (ε = 1: organic spend is constant): the
/// recovered fraction per unit spent is ~(1 + s)/2 immediate vs ~(h + s)/2 smoothed.
#[test]
fn recovery_matches_closed_form() {
    for (h, s) in [(0.1, 0.0), (0.3, 0.0), (0.3, 0.3)] {
        let rows = grid(&[h], &[s], &[1.0], &[1.0], 2_880, 6_000);
        let r = &rows[0];
        let imm = r.best_imm.2;
        let smo = r.best_smo.2;
        assert!(
            (imm - (1.0 + s) / 2.0).abs() < 0.06,
            "imm {imm} h={h} s={s}"
        );
        assert!((smo - (h + s) / 2.0).abs() < 0.06, "smo {smo} h={h} s={s}");
    }
}

/// Full table for SPEC §4.8.2 (slow in debug; run with --release --ignored --nocapture).
#[test]
#[ignore = "long-running; generates the SPEC §4.8.2 table"]
fn full_table() {
    let rows = grid(
        &[0.10, 0.25, 0.40],
        &[0.0, 0.25, 0.50],
        &[0.25, 0.5, 1.0],
        &[0.55, 0.6, 0.8, 1.0],
        14_400,
        40_000,
    );
    print(&rows);
}
