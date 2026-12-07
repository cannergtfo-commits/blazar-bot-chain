//! T6 follow-up re-check (2843932): the launch-time safety state machine.
//!
//! Arbitrary backend, `BBC_LAUNCH_MS` text, and a stream of (hashes, duration) feedback
//! including slow, zero and absurd durations. Properties: never panics; hashes always in
//! `LAUNCH_MIN..=LAUNCH_MAX` and a quantum multiple; the target stays within
//! `LAUNCH_TARGET_FLOOR..=LAUNCH_MS_MAX` and OpenCL never above 100 ms; the target never
//! rises; a launch over `LAUNCH_SLOW` (via `record` or `observe`) always resets hashes to
//! `LAUNCH_MIN`, halves the target (floored) and counts a trip; a launch at or below
//! `LAUNCH_SLOW` never changes `slow_trips`; `chunked_search` over any range (even to
//! u64::MAX, aborted after a few launches) never panics and its first launch never exceeds
//! the sizer's size.
#![no_main]
use arbitrary::Arbitrary;
use bbc_gpu_ffi::GpuError;
use bbc_miner_gpu::layout::{
    LAUNCH_MAX, LAUNCH_MIN, LAUNCH_MS_MAX, LAUNCH_QUANTUM, LAUNCH_SLOW, LAUNCH_TARGET_FLOOR,
    LAUNCH_TARGET_OPENCL, LaunchBackend, LaunchSizer, chunked_search, launch_target,
};
use libfuzzer_sys::fuzz_target;
use std::time::Duration;

#[derive(Arbitrary, Debug)]
struct In {
    cuda: bool,
    env: Option<String>,
    feed: Vec<(u32, u64, bool)>,
    start: u64,
    count: u64,
    launches: u8,
}

fuzz_target!(|i: In| {
    let backend = if i.cuda {
        LaunchBackend::Cuda
    } else {
        LaunchBackend::OpenCl
    };
    let t0 = launch_target(backend, i.env.as_deref());
    assert!(t0 >= LAUNCH_TARGET_FLOOR && t0 <= Duration::from_millis(LAUNCH_MS_MAX));
    if !i.cuda {
        assert!(t0 <= LAUNCH_TARGET_OPENCL, "env raised the OpenCL target");
    }
    let mut sz = LaunchSizer::new(t0);
    let mut last_target = sz.target();
    for (h, us, observe_only) in i.feed.iter().take(128) {
        let took = Duration::from_micros(*us);
        let trips = sz.slow_trips();
        let slow = took > LAUNCH_SLOW;
        if *observe_only {
            assert_eq!(sz.observe(took), slow);
        } else {
            sz.record(*h, took);
        }
        if slow {
            assert_eq!(sz.hashes(), LAUNCH_MIN, "slow launch did not reset the size");
            assert_eq!(sz.slow_trips(), trips.saturating_add(1));
            let want = (last_target / 2).max(LAUNCH_TARGET_FLOOR);
            assert_eq!(sz.target(), want, "target not halved (floored)");
        } else {
            assert_eq!(sz.slow_trips(), trips, "trip without a slow launch");
        }
        assert!((LAUNCH_MIN..=LAUNCH_MAX).contains(&sz.hashes()));
        assert_eq!(sz.hashes() % LAUNCH_QUANTUM, 0);
        assert!(sz.target() <= last_target, "target rose");
        assert!(sz.target() >= LAUNCH_TARGET_FLOOR);
        last_target = sz.target();
    }
    let want_first = sz.hashes();
    let mut n = 0u8;
    let mut first: Option<u32> = None;
    let _ = chunked_search(&mut sz, i.start, i.count, |s, h| {
        assert!(h > 0 && h % LAUNCH_QUANTUM == 0 && h <= LAUNCH_MAX);
        assert!(s.checked_add(u64::from(h)).is_some(), "wrapped");
        first.get_or_insert(h);
        n = n.saturating_add(1);
        if n >= i.launches % 8 + 1 {
            return Err(GpuError::Invalid("stop".into()));
        }
        Ok(Default::default())
    });
    if let Some(f) = first {
        assert!(f <= want_first.max(LAUNCH_QUANTUM));
    }
});
