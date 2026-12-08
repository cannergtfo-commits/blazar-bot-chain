//! Pre-beta audit @ e6f8064: dudect-style timing test of hedged ML-DSA-65 signing
//! (`MlDsa65Keypair::sign`, the production path). Welch's t-test between two input
//! classes, interleaved at random, with dudect's percentile cropping. |t| > 4.5 flags a
//! timing difference. Run in release: `cargo test --release --test pre_beta_dudect --
//! --ignored --nocapture` (BBC_DUDECT_N samples per class, default 20,000).
//! Hedged signing draws fresh `rnd` per call, so the rejection-loop count is the same
//! random variable for both classes; a class-dependent mean is what this detects.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation
)]

use bbc_crypto::sig::contexts;
use bbc_crypto::sig::signing::MlDsa65Keypair;
use bbc_crypto::tagged_hash;
use std::time::Instant;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn welch(a: &[f64], b: &[f64]) -> f64 {
    let m = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
    let var = |v: &[f64], mu: f64| {
        v.iter().map(|x| (x - mu) * (x - mu)).sum::<f64>() / (v.len() as f64 - 1.0)
    };
    let (ma, mb) = (m(a), m(b));
    let (va, vb) = (var(a, ma), var(b, mb));
    (ma - mb) / (va / a.len() as f64 + vb / b.len() as f64).sqrt()
}

/// t statistics for the raw data and for samples below the 50/75/90/95th percentile of the
/// pooled distribution (dudect cropping).
fn report(name: &str, a: &[f64], b: &[f64]) -> f64 {
    let mut pooled: Vec<f64> = a.iter().chain(b).copied().collect();
    pooled.sort_by(|x, y| x.partial_cmp(y).unwrap());
    let mut worst = welch(a, b).abs();
    let mut line = format!("{name}: n={}+{} raw t={:.2}", a.len(), b.len(), welch(a, b));
    for p in [50usize, 75, 90, 95] {
        let cut = pooled[pooled.len() * p / 100];
        let fa: Vec<f64> = a.iter().copied().filter(|x| *x <= cut).collect();
        let fb: Vec<f64> = b.iter().copied().filter(|x| *x <= cut).collect();
        let t = welch(&fa, &fb);
        worst = worst.max(t.abs());
        line += &format!(" p{p} t={t:.2}");
    }
    let med = |v: &[f64]| {
        let mut s = v.to_vec();
        s.sort_by(|x, y| x.partial_cmp(y).unwrap());
        s[s.len() / 2]
    };
    line += &format!(
        " median_us A={:.1} B={:.1} max|t|={worst:.2}",
        med(a) / 1e3,
        med(b) / 1e3
    );
    eprintln!("DUDECT {line}");
    worst
}

fn n() -> usize {
    std::env::var("BBC_DUDECT_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20_000)
}

fn seed(i: u64) -> [u8; 32] {
    *tagged_hash("pba/dudect-seed", &[&i.to_le_bytes()]).as_bytes() // public test seeds
}

/// Class A: one fixed key. Class B: 256 other keys (rotating). Same fixed message.
#[test]
#[ignore = "timing test; run in release with --ignored --nocapture"]
fn dudect_sign_fixed_vs_random_key() {
    let fixed = MlDsa65Keypair::from_seed(&seed(0));
    let pool: Vec<MlDsa65Keypair> = (1..=256)
        .map(|i| MlDsa65Keypair::from_seed(&seed(i)))
        .collect();
    let msg = [0x5Au8; 32];
    for k in pool.iter().take(16) {
        k.sign(&msg, contexts::TX).unwrap(); // warm-up
    }
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let (mut a, mut b) = (Vec::with_capacity(n()), Vec::with_capacity(n()));
    while a.len() < n() || b.len() < n() {
        let r = rng.next();
        let class_a = (r & 1 == 0 && a.len() < n()) || b.len() >= n();
        let k = if class_a {
            &fixed
        } else {
            &pool[(r >> 8) as usize % pool.len()]
        };
        let t0 = Instant::now();
        let s = k.sign(&msg, contexts::TX).unwrap();
        let dt = t0.elapsed().as_nanos() as f64;
        std::hint::black_box(s);
        if class_a { a.push(dt) } else { b.push(dt) }
    }
    let worst = report("sign fixed-vs-random KEY", &a, &b);
    eprintln!(
        "DUDECT verdict key: {}",
        if worst > 4.5 {
            "DIFFERENCE (investigate)"
        } else {
            "no evidence of leakage"
        }
    );
}

/// Class A: fixed message. Class B: random messages. Same key.
#[test]
#[ignore = "timing test; run in release with --ignored --nocapture"]
fn dudect_sign_fixed_vs_random_message() {
    let k = MlDsa65Keypair::from_seed(&seed(0));
    let fixed = [0u8; 32];
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let (mut a, mut b) = (Vec::with_capacity(n()), Vec::with_capacity(n()));
    for _ in 0..64 {
        k.sign(&fixed, contexts::TX).unwrap();
    }
    while a.len() < n() || b.len() < n() {
        let r = rng.next();
        let class_a = (r & 1 == 0 && a.len() < n()) || b.len() >= n();
        let mut m = fixed;
        if !class_a {
            for (i, c) in m.chunks_mut(8).enumerate() {
                c.copy_from_slice(&rng.next().wrapping_add(i as u64).to_le_bytes());
            }
        }
        let t0 = Instant::now();
        let s = k.sign(&m, contexts::TX).unwrap();
        let dt = t0.elapsed().as_nanos() as f64;
        std::hint::black_box(s);
        if class_a { a.push(dt) } else { b.push(dt) }
    }
    let worst = report("sign fixed-vs-random MSG", &a, &b);
    eprintln!(
        "DUDECT verdict msg: {}",
        if worst > 4.5 {
            "DIFFERENCE (investigate)"
        } else {
            "no evidence of leakage"
        }
    );
}
