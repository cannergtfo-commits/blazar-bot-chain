//! Security re-check of wave2-t6-miner @ 8b559f8 (HoS, 2026-12-06): launch clamp
//! (95839bf), CUDA DAG item count, and the worst-case kernel time bound that the 250 ms
//! launch-target question depends on. `finding_*` tests pin residual gaps; they pass
//! while the gap exists and are to be flipped when it is fixed.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use bbc_gpu_ffi::results::SearchHits;
use bbc_miner_gpu::host::dag_geometry;
use bbc_miner_gpu::layout::{
    LAUNCH_MAX, LAUNCH_MIN, LAUNCH_QUANTUM, LAUNCH_TARGET, LaunchSizer, chunked_search,
};
use bbc_pow::progpow::{BBC, ENTRY_BYTES};
use std::time::Duration;

fn run(start: u64, count: u64, sizer: &mut LaunchSizer, took: Duration) -> Vec<(u64, u32)> {
    let mut seen = Vec::new();
    chunked_search(sizer, start, count, |s, h| {
        seen.push((s, h));
        let _ = took;
        Ok(SearchHits::default())
    })
    .unwrap();
    seen
}

/// Launch boundaries: contiguous from `start`, each a non-zero multiple of the quantum no
/// larger than LAUNCH_MAX, never wrapping the nonce space, and covering `[start, start +
/// count)` with an overshoot below one quantum (the clamp), for sizer states from fresh to
/// fully grown and counts around every boundary.
#[test]
fn launch_clamp_covers_exactly_and_never_overshoots_a_quantum() {
    let q = u64::from(LAUNCH_QUANTUM);
    let mut grown = LaunchSizer::default();
    for _ in 0..64 {
        let h = grown.hashes();
        grown.record(h, Duration::from_micros(1));
    }
    assert_eq!(grown.hashes(), LAUNCH_MAX);
    let counts = [
        1u64,
        2,
        255,
        256,
        257,
        q * 3 - 1,
        q * 3,
        u64::from(LAUNCH_MIN) - 1,
        u64::from(LAUNCH_MIN),
        u64::from(LAUNCH_MIN) + 1,
        u64::from(LAUNCH_MAX) - 1,
        u64::from(LAUNCH_MAX),
        u64::from(LAUNCH_MAX) + 1,
        3 * u64::from(LAUNCH_MAX) / 2 + 1,
        10 * u64::from(LAUNCH_MAX) + 77,
    ];
    for start in [0u64, 1, 12345, 1 << 40, u64::MAX / 2] {
        for sizer0 in [LaunchSizer::default(), grown] {
            for &count in &counts {
                let mut sz = sizer0;
                let seen = run(start, count, &mut sz, Duration::ZERO);
                assert!(!seen.is_empty());
                assert_eq!(seen[0].0, start);
                let mut total = 0u64;
                for (i, &(s, h)) in seen.iter().enumerate() {
                    assert!(h > 0 && u64::from(h) % q == 0 && h <= LAUNCH_MAX, "h={h}");
                    assert_eq!(s, start + total, "contiguous");
                    total += u64::from(h);
                    if i + 1 < seen.len() {
                        assert!(total < count, "launch after the range was covered");
                    }
                }
                assert!(total >= count, "start={start} count={count}: {total}");
                assert!(
                    total < count + q,
                    "overshoot {} for count {count}",
                    total - count
                );
            }
        }
    }
}

/// Top of the nonce space: a range that reaches u64::MAX never launches across the wrap.
#[test]
fn launch_clamp_respects_the_top_of_the_nonce_space() {
    for back in [0u64, 1, 100, 255, 256, 257, 1023, 5000, 1 << 23] {
        let start = u64::MAX - back;
        let mut sz = LaunchSizer::default();
        for _ in 0..64 {
            let h = sz.hashes();
            sz.record(h, Duration::from_micros(1));
        }
        for count in [1u64, 300, 1 << 20, u64::from(u32::MAX), 1 << 40] {
            let mut seen = Vec::new();
            let r = chunked_search(&mut sz, start, count, |s, h| {
                assert!(s.checked_add(u64::from(h)).is_some(), "wrapped: {s} + {h}");
                seen.push((s, h));
                Ok(SearchHits::default())
            });
            assert!(r.is_ok());
        }
    }
}

/// R3-L1 (LOW, robustness, API only): `count` within one quantum of u64::MAX makes
/// `next_multiple_of` overflow: a panic with overflow checks on, and in release a wrapped
/// `left` of 0 so every launch is cut to 256 hashes (a ~4000x slowdown, no unsafety). The
/// miner never passes such a count (chunks are <= 2^32), but `chunked_search` is `pub`.
/// FIXED on wave2-t6-followup: `left` is clamped to LAUNCH_MAX before rounding; flipped
/// to assert no panic and a full-size first launch.
#[test]
fn chunked_search_count_near_u64_max_does_not_overflow() {
    for count in [u64::MAX, u64::MAX - 10, u64::MAX - 255, u64::MAX - 256] {
        let r = std::panic::catch_unwind(|| {
            let mut sz = LaunchSizer::default();
            for _ in 0..10 {
                let h = sz.hashes();
                sz.record(h, Duration::from_micros(1));
            }
            let want = sz.hashes();
            let mut first = 0u32;
            let _ = chunked_search(&mut sz, 0, count, |_, h| {
                first = h;
                Err(bbc_gpu_ffi::GpuError::Invalid("stop".into()))
            });
            (first, want)
        });
        match r {
            Err(_) => panic!("count {count}: overflow panic (R3-L1 regressed)"),
            Ok((first, want)) => assert_eq!(first, want, "count {count}: launch cut short"),
        }
    }
}

/// A cut launch is not fed to the sizer, and full launches keep adapting.
#[test]
fn cut_launch_does_not_move_the_sizer() {
    let mut sz = LaunchSizer::default();
    for _ in 0..10 {
        let h = sz.hashes();
        sz.record(h, Duration::from_micros(1));
    }
    let before = sz.hashes();
    let _ = run(0, 300, &mut sz, Duration::ZERO);
    // 300 -> one cut launch of 512; nothing recorded.
    assert_eq!(sz.hashes(), before);
}

/// Sizer model: starts at LAUNCH_MIN (the first launch precedes any measurement), grows at
/// most 2x per launch, shrinks at once to the measured target, never leaves
/// LAUNCH_MIN..=LAUNCH_MAX. Simulated against GPUs from 0.05 to 200 MH/s with a stalled
/// launch (thermal throttle / TDR-adjacent spike) in the middle: the worst launch time is
/// bounded by max(target, 2 * previous time) except when the rate collapses mid-launch.
#[test]
fn sizer_worst_case_launch_time_is_bounded_by_measurement() {
    let target = LAUNCH_TARGET.as_secs_f64();
    for rate_mh in [0.05f64, 0.5, 2.0, 5.0, 18.0, 60.0, 200.0] {
        let rate = rate_mh * 1e6;
        let mut sz = LaunchSizer::default();
        let first = f64::from(sz.hashes()) / rate;
        let mut worst_steady = 0f64;
        let mut prev = first;
        for i in 0..200 {
            let h = sz.hashes();
            assert!((LAUNCH_MIN..=LAUNCH_MAX).contains(&h));
            // Throttle: rate drops 4x for launches 100..120.
            let r = if (100..120).contains(&i) {
                rate / 4.0
            } else {
                rate
            };
            let t = f64::from(h) / r;
            if i > 30 && !(100..121).contains(&i) {
                worst_steady = worst_steady.max(t);
            }
            // growth bound: a launch is at most 2x the previous hash count
            assert!(
                t <= prev.max(1e-9) * 2.0 * (rate / r) * 1.01 + 1e-6 || t <= target * 1.05,
                "{rate_mh} MH/s i={i}: t={t} prev={prev}"
            );
            prev = t;
            sz.record(h, Duration::from_secs_f64(t));
        }
        // Steady state sits at the target when the cap allows it, else at the cap.
        let cap_time = f64::from(LAUNCH_MAX) / rate;
        assert!(
            worst_steady <= target.max(cap_time.min(target)) * 1.1 + 0.001,
            "{rate_mh}: {worst_steady}"
        );
    }
}

/// R3-I1: LAUNCH_MAX is a hash count, not a time. At 250 ms targets it only binds above
/// ~16.8 MH/s; below that the measurement alone limits the launch. Documented so a future
/// change of LAUNCH_TARGET / LAUNCH_MAX is made knowingly: the 2 s Windows TDR needs
/// 4 * 2^20 hashes / rate < 2 s only for rates above 2.1 MH/s, so adaptation (not the cap)
/// is the safety on slow GPUs.
#[test]
fn launch_max_is_a_hash_count_not_a_time_cap() {
    let slow_rate = 1.0e6; // 1 MH/s iGPU class
    let cap_time = f64::from(LAUNCH_MAX) / slow_rate;
    assert!(
        cap_time > 2.0,
        "the cap alone would not protect a 1 MH/s device"
    );
    // ...but a slow device never gets there: a measured 1024-hash launch caps growth.
    let mut sz = LaunchSizer::default();
    for _ in 0..40 {
        let h = sz.hashes();
        sz.record(h, Duration::from_secs_f64(f64::from(h) / slow_rate));
    }
    assert!(f64::from(sz.hashes()) / slow_rate <= LAUNCH_TARGET.as_secs_f64() * 1.05);
}

/// CUDA DAG items are `4 * entries`, which the buffer holds exactly; `bytes / 64` overshoots
/// by 0 or 128 bytes (2 items) because the ethash size is an odd multiple of 128 B.
/// Checked for every epoch the BBC parameters reach (and the first 3000 epochs of the
/// parameters' growth): no overflow, items fit the buffer, the tail is < one entry.
#[test]
fn dag_items_bound_matches_buffer_for_every_epoch() {
    let cfg = BBC;
    let mut odd = 0;
    for epoch in 0u32..3000 {
        let Ok((bytes, entries, items)) = dag_geometry(&cfg, epoch) else {
            break;
        };
        let ours = entries.checked_mul(4).expect("4 * entries overflows u32");
        assert!(u64::from(ours) * 64 <= bytes, "epoch {epoch}");
        assert!(bytes - u64::from(ours) * 64 < ENTRY_BYTES, "epoch {epoch}");
        assert!(ours <= items && items - ours <= 2, "epoch {epoch}");
        assert!(entries >= 64, "epoch {epoch}");
        if ours != items {
            odd += 1;
        }
    }
    assert!(odd > 0, "expected odd-128-byte epochs (ethash sizes)");
}
