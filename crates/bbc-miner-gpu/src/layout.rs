//! Device-independent sizing: how the DAG is split across OpenCL buffers, and how big each
//! kernel launch is (R-T6-L4: no single launch may run long enough to trip the Windows
//! display-driver watchdog, TDR, which resets the GPU after 2 s by default).

use bbc_gpu_ffi::GpuError;
use bbc_gpu_ffi::results::SearchHits;
use std::time::{Duration, Instant};

/// Bytes per DAG entry.
pub const ENTRY_BYTES: u64 = 256;
/// Entries that part 0 must hold (the 16 KiB prefix every kernel copies to fast memory).
pub const MIN_PART0_ENTRIES: u32 = 64;

/// DAG split for OpenCL: `parts` buffers of `2^part_shift` entries (last may be shorter).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DagLayout {
    /// log2 of entries per part (<= 31).
    pub part_shift: u32,
    /// Number of buffers.
    pub parts: u32,
}

/// Fewest power-of-two parts of `entries` such that no buffer exceeds `max_alloc_bytes`
/// (`CL_DEVICE_MAX_MEM_ALLOC_SIZE`), at most `max_parts` buffers and part 0 holding at
/// least [`MIN_PART0_ENTRIES`].
pub fn dag_layout(
    entries: u32,
    max_alloc_bytes: u64,
    max_parts: u32,
) -> Result<DagLayout, GpuError> {
    if entries < MIN_PART0_ENTRIES {
        return Err(GpuError::Invalid(format!(
            "DAG of {entries} entries is too small"
        )));
    }
    for shift in (6..=31u32).rev() {
        let per = 1u64 << shift;
        let largest = per.min(u64::from(entries));
        let parts = u64::from(entries).div_ceil(per);
        if largest.saturating_mul(ENTRY_BYTES) <= max_alloc_bytes {
            if parts > u64::from(max_parts) {
                break;
            }
            let parts = u32::try_from(parts).map_err(|_| GpuError::Invalid("parts".into()))?;
            return Ok(DagLayout {
                part_shift: shift,
                parts,
            });
        }
    }
    Err(GpuError::NoDevice(format!(
        "the {} MiB DAG does not fit in {max_parts} buffers of at most {} MiB \
         (CL_DEVICE_MAX_MEM_ALLOC_SIZE)",
        u64::from(entries).saturating_mul(ENTRY_BYTES) >> 20,
        max_alloc_bytes >> 20
    )))
}

/// DAG items per generation launch (short launches; each item is ~512 Keccak/FNV rounds).
pub const DAG_ITEMS_PER_LAUNCH: u32 = 1 << 16;
/// Nonces per debug launch.
pub const DEBUG_NONCES_PER_LAUNCH: usize = 4096;
/// Search launch granularity (hashes); a multiple of every work-group's hashes (<= 64).
pub const LAUNCH_QUANTUM: u32 = 256;
/// Smallest search launch.
pub const LAUNCH_MIN: u32 = 1024;
/// Largest search launch (~0.25 s at 18 MH/s; the sizer normally stays near the target).
pub const LAUNCH_MAX: u32 = 1 << 22;
/// Target wall time of one search launch.
pub const LAUNCH_TARGET: Duration = Duration::from_millis(100);
/// Most candidates one [`chunked_search`] returns.
pub const MAX_HITS: usize = 256;

/// Adaptive search-launch size: starts small, grows at most 2x per launch towards
/// [`LAUNCH_TARGET`], shrinks immediately if a launch ran long.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaunchSizer {
    hashes: u32,
}

impl Default for LaunchSizer {
    fn default() -> Self {
        Self { hashes: LAUNCH_MIN }
    }
}

fn quantize(h: u64) -> u32 {
    let h = h.clamp(u64::from(LAUNCH_MIN), u64::from(LAUNCH_MAX));
    let q = u64::from(LAUNCH_QUANTUM);
    u32::try_from(h.saturating_sub(h.checked_rem(q).unwrap_or(0))).unwrap_or(LAUNCH_MIN)
}

impl LaunchSizer {
    /// Hashes for the next launch.
    pub fn hashes(&self) -> u32 {
        self.hashes
    }

    /// Feed back how long a launch of `hashes` took.
    pub fn record(&mut self, hashes: u32, took: Duration) {
        let us = took.as_micros().max(1);
        let ideal = u128::from(hashes)
            .saturating_mul(LAUNCH_TARGET.as_micros())
            .checked_div(us)
            .unwrap_or(0);
        let ideal = u64::try_from(ideal).unwrap_or(u64::MAX);
        let grow = u64::from(self.hashes).saturating_mul(2);
        self.hashes = quantize(ideal.min(grow));
    }
}

/// Search `[start, start + count)` in launches sized by `sizer`, calling
/// `launch(start, hashes)` (hashes a multiple of [`LAUNCH_QUANTUM`]). The last launch is
/// cut to the rest of the range and may run past `count` by less than one quantum; nonces
/// outside the range are dropped. Returns up to [`MAX_HITS`]
/// candidates.
pub fn chunked_search(
    sizer: &mut LaunchSizer,
    start: u64,
    count: u64,
    mut launch: impl FnMut(u64, u32) -> Result<SearchHits, GpuError>,
) -> Result<Vec<u64>, GpuError> {
    let mut hits = Vec::new();
    let mut done = 0u64;
    while done < count && hits.len() < MAX_HITS {
        let h = sizer.hashes();
        let s = start.wrapping_add(done);
        // Never let a launch wrap the nonce space.
        let room = u64::MAX.saturating_sub(s).saturating_add(1);
        let h = if u64::from(h) > room {
            u32::try_from(room.min(u64::from(LAUNCH_QUANTUM))).unwrap_or(LAUNCH_QUANTUM)
        } else {
            h
        };
        let h = h.max(1).next_multiple_of(LAUNCH_QUANTUM).min(LAUNCH_MAX);
        // The last launch of a range is cut to what is left (rounded up to the quantum):
        // a full-size launch there would hash up to ~100 ms of nonces that are dropped
        // and never counted (RTX 2070 Super, CUDA: 16.4 -> 17.3 MH/s with the cut).
        let left = count
            .saturating_sub(done)
            .next_multiple_of(u64::from(LAUNCH_QUANTUM));
        let full = u64::from(h) <= left;
        let h = if full {
            h
        } else {
            u32::try_from(left).unwrap_or(h).max(LAUNCH_QUANTUM)
        };
        if s.checked_add(u64::from(h)).is_none() {
            break; // top of the nonce space: the caller moves to new work
        }
        let t = Instant::now();
        let r = launch(s, h)?;
        if full {
            // A cut launch is dominated by fixed overhead; it would shrink the sizer.
            sizer.record(h, t.elapsed());
        }
        let end = start.saturating_add(count);
        hits.extend(
            r.nonces
                .into_iter()
                .filter(|n| *n >= start && *n < end)
                .take(MAX_HITS.saturating_sub(hits.len())),
        );
        done = done.saturating_add(u64::from(h));
    }
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    #[test]
    fn layout_fits_every_cap() {
        let bbc_e0 = 12_582_912u32; // 3 GiB / 256
        assert_eq!(
            dag_layout(bbc_e0, 8 * GIB, 16),
            Ok(DagLayout {
                part_shift: 31,
                parts: 1
            })
        );
        // NVIDIA 8 GB: 2047 MiB max alloc -> 2 x 1 GiB parts? 2^22 entries = 1 GiB.
        let l = dag_layout(bbc_e0, 2047 << 20, 16).unwrap();
        assert_eq!(
            l,
            DagLayout {
                part_shift: 22,
                parts: 3
            }
        );
        let l = dag_layout(bbc_e0, 512 << 20, 16).unwrap();
        assert_eq!(
            l,
            DagLayout {
                part_shift: 21,
                parts: 6
            }
        );
        // Largest supported epoch (~11 GiB) with 1 GiB allocations.
        let big = u32::try_from(11 * GIB / 256).unwrap();
        assert_eq!(dag_layout(big, GIB, 16).map(|l| l.parts), Ok(11));
        assert!(dag_layout(bbc_e0, 128 << 20, 16).is_err()); // 24 parts
        assert!(dag_layout(bbc_e0, 0, 16).is_err());
        assert!(dag_layout(63, GIB, 16).is_err());
        for cap_mib in [16u64, 100, 255, 256, 257, 1000, 2047, 4096] {
            if let Ok(l) = dag_layout(bbc_e0, cap_mib << 20, 16) {
                let per = (1u64 << l.part_shift).min(u64::from(bbc_e0));
                assert!(per * ENTRY_BYTES <= cap_mib << 20);
                assert!(u64::from(l.parts) * (1u64 << l.part_shift) >= u64::from(bbc_e0));
                assert!(l.parts <= 16 && per >= 64);
            }
        }
    }

    #[test]
    fn sizer_grows_gradually_and_shrinks_fast() {
        let mut s = LaunchSizer::default();
        assert_eq!(s.hashes(), LAUNCH_MIN);
        // Very fast device: doubles each step, never jumps.
        for _ in 0..40 {
            let h = s.hashes();
            s.record(h, Duration::from_micros(1));
            assert!(s.hashes() <= h * 2);
            assert_eq!(s.hashes() % LAUNCH_QUANTUM, 0);
        }
        assert_eq!(s.hashes(), LAUNCH_MAX);
        // A launch that took 2 s drops straight to the 100 ms size.
        s.record(LAUNCH_MAX, Duration::from_secs(2));
        assert_eq!(s.hashes(), LAUNCH_MAX / 20 / 256 * 256);
        // 18 MH/s steady state: ~1.8M hashes per 100 ms.
        let mut s = LaunchSizer::default();
        for _ in 0..50 {
            let h = s.hashes();
            s.record(h, Duration::from_secs_f64(f64::from(h) / 18e6));
        }
        assert!(
            (1_700_000..=1_850_000).contains(&s.hashes()),
            "{}",
            s.hashes()
        );
        // Slow device never goes below the minimum.
        s.record(LAUNCH_MIN, Duration::from_secs(10));
        assert_eq!(s.hashes(), LAUNCH_MIN);
    }

    #[test]
    fn chunked_search_covers_range_and_filters() {
        let mut s = LaunchSizer::default();
        let mut seen = Vec::new();
        let hits = chunked_search(&mut s, 1000, 5000, |st, h| {
            seen.push((st, h));
            assert_eq!(h % LAUNCH_QUANTUM, 0);
            Ok(SearchHits {
                nonces: vec![st, st + u64::from(h) - 1],
                total: 2,
            })
        })
        .unwrap();
        assert_eq!(seen.first().map(|x| x.0), Some(1000));
        let covered: u64 = seen.iter().map(|x| u64::from(x.1)).sum();
        assert!(covered >= 5000 && covered < 5000 + u64::from(LAUNCH_QUANTUM));
        assert!(hits.iter().all(|n| (1000..6000).contains(n)));
        // Contiguous launches.
        for w in seen.windows(2) {
            assert_eq!(w[0].0 + u64::from(w[0].1), w[1].0);
        }
        // A grown sizer does not overshoot a short range, and the cut launch leaves the
        // sizer as it was.
        let mut big = LaunchSizer::default();
        for _ in 0..40 {
            let h = big.hashes();
            big.record(h, Duration::from_micros(1));
        }
        let before = big.hashes();
        let mut launched = 0u64;
        chunked_search(&mut big, 0, 3 * u64::from(before) / 2 + 1, |_, h| {
            launched += u64::from(h);
            Ok(SearchHits::default())
        })
        .unwrap();
        assert!(launched < 3 * u64::from(before) / 2 + 1 + u64::from(LAUNCH_QUANTUM));
        assert_eq!(big.hashes(), before);
        // Hit cap.
        let hits = chunked_search(&mut s, 0, 1 << 30, |st, _| {
            Ok(SearchHits {
                nonces: (st..st + 64).collect(),
                total: 64,
            })
        })
        .unwrap();
        assert_eq!(hits.len(), MAX_HITS);
        // Top of the nonce space: no wrap-around.
        let r = chunked_search(&mut s, u64::MAX - 10, 100, |st, h| {
            assert!(st.checked_add(u64::from(h)).is_some());
            Ok(SearchHits::default())
        });
        assert_eq!(r, Ok(vec![]));
    }
}
