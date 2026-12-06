//! Gate-B review (review-fedaba3.md, item 6): ProgPoW verification cost and the
//! old-epoch cache-build DoS surface.
//!
//! * `final_hash_is_checkable_from_the_claimed_mix_without_an_epoch_context` shows the
//!   cheap pre-check is sound for 0.9.4 (final = Keccak-f800(hash_init ‖ mix)): a node can
//!   reject a header whose claimed mix does not meet the target **before** building any
//!   light cache. Recommended (R-FE-M1) as the first PoW step.
//! * The ignored `measure_*` tests print build/verify costs for the proposed parameters.

use bbc_pow::progpow::{self, BBC, keccak_f800_progpow};
use std::time::Instant;

fn words(b: &[u8; 32]) -> [u32; 8] {
    let mut w = [0u32; 8];
    for (i, x) in w.iter_mut().enumerate() {
        *x = u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
    }
    w
}

fn bytes(w: &[u32; 8]) -> [u8; 32] {
    let mut b = [0u8; 32];
    for (i, x) in w.iter().enumerate() {
        b[4 * i..4 * i + 4].copy_from_slice(&x.to_le_bytes());
    }
    b
}

/// Keccak-f800(header ‖ nonce) with the 0.9.4 (published-vector) layout: no padding.
fn hash_init(header: &[u8; 32], nonce: u64) -> [u32; 8] {
    let mut st = [0u32; 25];
    st[..8].copy_from_slice(&words(header));
    st[8] = nonce as u32;
    st[9] = (nonce >> 32) as u32;
    keccak_f800_progpow(st)
}

/// The cheap check: final hash from hash_init and the *claimed* mix only.
fn final_from_claimed_mix(header: &[u8; 32], nonce: u64, mix: &[u8; 32]) -> [u8; 32] {
    let mut st = [0u32; 25];
    st[..8].copy_from_slice(&hash_init(header, nonce));
    st[8..16].copy_from_slice(&words(mix));
    bytes(&keccak_f800_progpow(st))
}

#[test]
fn final_hash_is_checkable_from_the_claimed_mix_without_an_epoch_context() {
    for (height, nonce, hdr) in [
        (0u64, 0u64, [7u8; 32]),
        (3, 1, [9; 32]),
        (14_999, 0x1234_5678_9abc_def0, [0xA5; 32]),
    ] {
        let r = progpow::evaluate(&BBC, height, &hdr, nonce).expect("evaluate");
        assert_eq!(bytes(&hash_init(&hdr, nonce)), r.hash_init);
        assert_eq!(
            final_from_claimed_mix(&hdr, nonce, &r.mix_hash),
            r.final_hash
        );
    }
}

#[test]
#[ignore = "measurement: run with --release --ignored --nocapture"]
fn measure_light_cache_build_and_verify() {
    let t = Instant::now();
    let ctx = progpow::context_for(&BBC, 0).expect("ctx");
    let build = t.elapsed();
    let t = Instant::now();
    let n = 20u64;
    for nonce in 0..n {
        let _ = progpow::hash(&ctx, 1, &[3u8; 32], nonce);
    }
    let per = t.elapsed() / n as u32;
    let t = Instant::now();
    for nonce in 0..10_000u64 {
        let _ = final_from_claimed_mix(&[3u8; 32], nonce, &[0u8; 32]);
    }
    let pre = t.elapsed() / 10_000;
    println!(
        "BBC epoch-0 light cache build {build:?}; light verify {per:?}/header; claimed-mix pre-check {pre:?}"
    );
    // Thrash: 4 distinct epochs cycle through a 3-slot FIFO, so every call rebuilds.
    let t = Instant::now();
    for h in [15_000u64, 30_000, 45_000, 0] {
        let _ = progpow::evaluate(&BBC, h, &[1u8; 32], 0).expect("eval");
    }
    println!("4 epoch switches (cache thrash) {:?}", t.elapsed());
}

// ---------------------------------------------------------------------------------------
// Re-check ca0fc54 (R-FE-M1): epoch cache behaviour under a hostile flood.

mod cache_flood {
    use bbc_pow::progpow::{BBC, EpochCache, ProgPowConfig, bbc_config};
    use bbc_types::params::PROGPOW_BBC_PROPOSED;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    /// Same algorithm, cheap sizes, so builds take milliseconds.
    pub fn tiny() -> ProgPowConfig {
        let mut p = PROGPOW_BBC_PROPOSED;
        p.cache_bytes_init = 1 << 20;
        p.cache_bytes_growth = 1 << 10;
        p.dataset_bytes_init = 1 << 28;
        bbc_config(p)
    }

    /// Spawn `n` flooders requesting distinct off-window epochs in a loop.
    pub fn flood(c: &Arc<EpochCache>, cfg: ProgPowConfig, n: u32, stop: &Arc<AtomicBool>) -> Vec<std::thread::JoinHandle<()>> {
        (0..n)
            .map(|t| {
                let (c, stop) = (Arc::clone(c), Arc::clone(stop));
                std::thread::spawn(move || {
                    let (base, mut k) = (200 + t * 200, 0u32); // all valid (<= max_epoch 2047), off the tip window
                    while !stop.load(Ordering::Relaxed) {
                        let _ = c.get(&cfg, base + k % 150);
                        k += 1;
                    }
                })
            })
            .collect()
    }

    pub fn latency(c: &EpochCache, cfg: &ProgPowConfig, epoch: u32) -> Duration {
        let t = Instant::now();
        let _ = c.get(cfg, epoch);
        t.elapsed()
    }

    pub fn real_cfg() -> ProgPowConfig {
        BBC
    }
}

/// A *built*, pinned tip epoch must stay a pure cache hit however hard distinct off-window
/// epochs are hammered (hits must not queue behind the global build lock or be evicted).
#[test]
fn pinned_built_tip_epoch_is_never_delayed_or_evicted_by_a_flood() {
    use cache_flood::*;
    use bbc_pow::progpow::EpochCache;
    use std::sync::Arc;
    let cfg = tiny();
    let c = Arc::new(EpochCache::new(4));
    c.pin_tip_window(100);
    for e in [99, 100, 101] {
        c.get(&cfg, e).expect("build tip window");
    }
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hs = flood(&c, cfg, 6, &stop);
    std::thread::sleep(std::time::Duration::from_millis(100));
    let mut worst = std::time::Duration::ZERO;
    let builds_before = c.builds();
    for i in 0..300 {
        worst = worst.max(latency(&c, &cfg, 99 + (i % 3)));
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for h in hs {
        h.join().expect("flooder");
    }
    let held = c.cached_epochs();
    assert!(held.contains(&99) && held.contains(&100) && held.contains(&101), "tip window evicted: {held:?}");
    assert!(c.builds() > builds_before + 10, "flood did not actually build");
    assert!(worst < std::time::Duration::from_millis(250), "tip hit delayed {worst:?}");
}

/// Measurement with the real 48 MiB cache: head-of-line delay for a *miss* in the pinned
/// window (e.g. tip+1 at an epoch boundary) while off-window builds are queued.
#[test]
#[ignore = "measurement: ~30 s, needs ~300 MiB"]
fn measure_tip_miss_behind_flooded_build_lock() {
    use cache_flood::*;
    use bbc_pow::progpow::EpochCache;
    use std::sync::Arc;
    let cfg = real_cfg();
    for flooders in [0u32, 4, 8] {
        let c = Arc::new(EpochCache::new(4));
        c.pin_tip_window(100);
        c.get(&cfg, 100).expect("tip");
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hs = flood(&c, cfg, flooders, &stop);
        std::thread::sleep(std::time::Duration::from_millis(300));
        let d = latency(&c, &cfg, 101); // pinned-window epoch, not yet built
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for h in hs {
            h.join().expect("flooder");
        }
        println!("{flooders} flooders: tip+1 miss latency {d:?}, total builds {}", c.builds());
    }
}

/// `verify` (pre-check first) must accept exactly what the plain recompute-and-compare
/// rule accepts: the reorder only changes *which* error is reported for bad headers.
#[test]
fn precheck_reorder_does_not_change_acceptance() {
    use bbc_crypto::Hash32;
    use bbc_pow::{PowAlgorithm, PowError, ProgPow094};
    use bbc_types::header::HEADER_VERSION;
    use bbc_types::{BlockHeader, U256};
    let algo = ProgPow094::default();
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut accepted = 0;
    for i in 0..60u64 {
        let mut h = BlockHeader {
            version: HEADER_VERSION,
            chain_id: 1,
            height: next() % 20_000,
            prev_id: Hash32([i as u8; 32]),
            timestamp: next(),
            tx_root: Hash32::ZERO,
            state_root: Hash32::ZERO,
            receipts_root: Hash32::ZERO,
            target: U256::MAX >> (next() % 3),
            base_fee: 0,
            gas_used: 0,
            gas_limit: 0,
            nonce: next(),
            mix_hash: Hash32::ZERO,
        };
        // The preimage covers `target`, so evaluate per target (easy ones mostly accept,
        // a very hard one is insufficient work).
        let mut cases = Vec::new();
        for t in [h.target, U256::MAX >> 48] {
            h.target = t;
            let out = algo.evaluate(&h.pow_preimage_hash(), h.height, h.nonce).expect("eval");
            let mut bad = out.mix_hash;
            bad.0[0] ^= 1;
            cases.push((out.mix_hash, t, out));
            cases.push((bad, t, out));
        }
        for (mix, target, out) in cases {
            h.mix_hash = mix;
            h.target = target;
            let reference_ok = mix == out.mix_hash && out.value <= target;
            let v = algo.verify(&h);
            assert_eq!(v.is_ok(), reference_ok, "height {} mix_ok {} value<=target {}", h.height, mix == out.mix_hash, out.value <= target);
            if reference_ok {
                accepted += 1;
                assert_eq!(v, Ok(out.value));
            } else {
                assert!(matches!(v, Err(PowError::BadMix | PowError::InsufficientWork)), "{v:?}");
            }
        }
    }
    assert!(accepted >= 20, "vacuous: only {accepted} acceptances");
}
