//! `chunked_search` / `LaunchSizer` (T6 re-check): arbitrary ranges, sizer feedback and
//! hit patterns. Properties: no panic (counts are capped at 2^36 only to bound the run
//! time; R3-L1, the u64::MAX overflow, is fixed), contiguous quantum-multiple launches, never wraps the nonce space,
//! overshoot below one quantum, hits inside the range and at most MAX_HITS.
#![no_main]
use arbitrary::Arbitrary;
use bbc_gpu_ffi::results::SearchHits;
use bbc_miner_gpu::layout::{
    LAUNCH_MAX, LAUNCH_MIN, LAUNCH_QUANTUM, LaunchSizer, MAX_HITS, chunked_search,
};
use libfuzzer_sys::fuzz_target;
use std::time::Duration;

#[derive(Arbitrary, Debug)]
struct In {
    start: u64,
    count: u64,
    feed: Vec<(u32, u32)>,
    hits: Vec<u64>,
}

fuzz_target!(|i: In| {
    let mut sz = LaunchSizer::default();
    for (h, us) in i.feed.iter().take(64) {
        sz.record(*h, Duration::from_micros(u64::from(*us)));
        assert!((LAUNCH_MIN..=LAUNCH_MAX).contains(&sz.hashes()));
    }
    let count = i.count.min(1 << 36);
    let mut total = 0u64;
    let mut n = 0usize;
    let r = chunked_search(&mut sz, i.start, count, |s, h| {
        assert!(h > 0 && h % LAUNCH_QUANTUM == 0 && h <= LAUNCH_MAX);
        assert!(s.checked_add(u64::from(h)).is_some(), "wrapped");
        assert_eq!(s, i.start.wrapping_add(total), "not contiguous");
        total += u64::from(h);
        n += 1;
        assert!(n < 1 << 22, "runaway");
        Ok(SearchHits {
            nonces: i.hits.iter().copied().take(300).collect(),
            total: 0,
        })
    })
    .expect("no error from the closure");
    assert!(r.len() <= MAX_HITS);
    let end = i.start.saturating_add(count);
    assert!(r.iter().all(|x| *x >= i.start && *x < end));
    let room = u64::MAX - i.start;
    if count <= room {
        assert!(
            total < count.saturating_add(u64::from(LAUNCH_QUANTUM))
                || r.len() >= MAX_HITS
                || count == 0
        );
    }
});
