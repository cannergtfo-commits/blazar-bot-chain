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

    /// Cache size for the pinned-hit flood test. Big enough that one build takes tens of
    /// milliseconds even in release (so a hit that queued behind the build lock would show
    /// up against the 250 ms bound), small enough for a 2-core runner.
    pub const FLOOD_BUILD_BYTES: u64 = 4 << 20;

    pub fn flood_cfg() -> ProgPowConfig {
        let mut p = PROGPOW_BBC_PROPOSED;
        p.cache_bytes_init = FLOOD_BUILD_BYTES;
        p.cache_bytes_growth = 1 << 10;
        p.dataset_bytes_init = 1 << 28;
        bbc_config(p)
    }

    /// Spawn `n` flooders requesting distinct off-window epochs in a loop.
    pub fn flood(
        c: &Arc<EpochCache>,
        cfg: ProgPowConfig,
        n: u32,
        stop: &Arc<AtomicBool>,
    ) -> Vec<std::thread::JoinHandle<()>> {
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

/// Hits on a *built*, pinned tip epoch must stay pure cache hits however hard distinct
/// off-window epochs are hammered: they must not queue behind the global build lock and
/// must not be evicted.
///
/// The flood is only meaningful while it is actually building, and how fast that happens
/// depends on the machine (a 2-core CI runner builds far fewer contexts per second than a
/// workstation). So the observation window is **condition-driven, not time-driven**: lookups
/// continue until the flood has completed `MIN_BUILDS` builds *and* at least `MIN_LOOKUPS`
/// lookups were made, or a generous deadline expires, in which case the test FAILS with an
/// explicit message (it never passes vacuously). The pinned-epoch property is checked
/// across that whole window, on every lookup: each hit must be fast, and the pinned epochs
/// must still be resident (checked periodically while the flood runs, and at the end).
#[test]
fn pinned_built_tip_epoch_is_never_delayed_or_evicted_by_a_flood() {
    use bbc_pow::progpow::EpochCache;
    use cache_flood::*;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    const MIN_BUILDS: u64 = 12;
    const MIN_LOOKUPS: u32 = 300;
    const DEADLINE: Duration = Duration::from_secs(90);
    // Unchanged from the original test: a pinned hit only needs the state mutex, so even a
    // loaded 2-core runner stays orders of magnitude below this; a hit that queued behind
    // the build lock would wait for whole builds (see `FLOOD_BUILD_BYTES`).
    const HIT_BOUND: Duration = Duration::from_millis(250);

    let cfg = flood_cfg();
    let c = Arc::new(EpochCache::new(4));
    c.pin_tip_window(100);
    for e in [99, 100, 101] {
        c.get(&cfg, e).expect("build tip window");
    }
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let builds_before = c.builds();
    let hs = flood(&c, cfg, 6, &stop);
    // Lookups run on a probe thread so a hit that is *blocked* (e.g. starved behind the
    // build lock) turns into a clear failure after `HARD_STALL` instead of hanging the run.
    const HARD_STALL: Duration = Duration::from_secs(10);
    let (req_tx, req_rx) = std::sync::mpsc::channel::<u32>();
    let (rsp_tx, rsp_rx) = std::sync::mpsc::channel::<Duration>();
    let probe = {
        let (c, cfg) = (Arc::clone(&c), cfg);
        std::thread::spawn(move || {
            while let Ok(e) = req_rx.recv() {
                if rsp_tx.send(latency(&c, &cfg, e)).is_err() {
                    break;
                }
            }
        })
    };
    let start = Instant::now();
    let (mut worst, mut lookups, mut resident_checks) = (Duration::ZERO, 0u32, 0u32);
    let mut violation: Option<String> = None;
    let mut timed_out = false;
    loop {
        let built = c.builds() - builds_before;
        if built >= MIN_BUILDS && lookups >= MIN_LOOKUPS {
            break;
        }
        if start.elapsed() > DEADLINE {
            timed_out = true;
            break;
        }
        req_tx.send(99 + (lookups % 3)).expect("probe alive");
        let Ok(d) = rsp_rx.recv_timeout(HARD_STALL) else {
            violation = Some(format!(
                "tip hit blocked for more than {HARD_STALL:?} (lookup {})",
                lookups + 1
            ));
            break;
        };
        worst = worst.max(d);
        lookups += 1;
        if d >= HIT_BOUND && violation.is_none() {
            violation = Some(format!(
                "tip hit delayed {d:?} (lookup {lookups}, {built} flood builds so far)"
            ));
        }
        if lookups % 8 == 0 {
            resident_checks += 1;
            let held = c.cached_epochs();
            if ![99, 100, 101].iter().all(|e| held.contains(e)) && violation.is_none() {
                violation = Some(format!("tip window evicted: {held:?} (lookup {lookups})"));
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let builds_in_window = c.builds() - builds_before;
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for h in hs {
        h.join().expect("flooder");
    }
    drop(req_tx);
    if violation.is_none() {
        probe.join().expect("probe");
    }
    let held = c.cached_epochs();
    assert!(
        violation.is_none(),
        "pinned-epoch property violated: {} (worst hit {worst:?}, {lookups} lookups, {builds_in_window} flood builds)",
        violation.unwrap_or_default()
    );
    assert!(
        [99, 100, 101].iter().all(|e| held.contains(e)),
        "tip window evicted at end: {held:?}"
    );
    assert!(
        !timed_out,
        "flood only completed {builds_in_window} of {MIN_BUILDS} builds in {DEADLINE:?} ({lookups} lookups): \
         the flood is not building, so the property was not exercised (not passing vacuously)"
    );
    assert!(
        resident_checks >= 30,
        "too few residency checks: {resident_checks}"
    );
    println!(
        "ok: {lookups} hits, worst {worst:?}, {builds_in_window} flood builds in {:?}, {resident_checks} residency checks",
        start.elapsed()
    );
}

/// Measurement with the real 48 MiB cache: head-of-line delay for a *miss* in the pinned
/// window (e.g. tip+1 at an epoch boundary) while off-window builds are queued.
#[test]
#[ignore = "measurement: ~30 s, needs ~300 MiB"]
fn measure_tip_miss_behind_flooded_build_lock() {
    use bbc_pow::progpow::EpochCache;
    use cache_flood::*;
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
        println!(
            "{flooders} flooders: tip+1 miss latency {d:?}, total builds {}",
            c.builds()
        );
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
            let out = algo
                .evaluate(&h.pow_preimage_hash(), h.height, h.nonce)
                .expect("eval");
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
            assert_eq!(
                v.is_ok(),
                reference_ok,
                "height {} mix_ok {} value<=target {}",
                h.height,
                mix == out.mix_hash,
                out.value <= target
            );
            if reference_ok {
                accepted += 1;
                assert_eq!(v, Ok(out.value));
            } else {
                assert!(
                    matches!(v, Err(PowError::BadMix | PowError::InsufficientWork)),
                    "{v:?}"
                );
            }
        }
    }
    assert!(accepted >= 20, "vacuous: only {accepted} acceptances");
}
