//! Device-independent sizing: how the DAG is split across OpenCL buffers, and how big each
//! kernel launch is (R-T6-L4: no single launch may run long enough to trip the Windows
//! display-driver watchdog, TDR, which resets the GPU after 2 s by default).

use bbc_gpu_ffi::GpuError;
use bbc_gpu_ffi::results::SearchHits;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

/// Live GPU usage percent (10..=100). 100 keeps the original launch sizes.
static GPU_USAGE: AtomicU8 = AtomicU8::new(100);

/// Set the live GPU usage used to scale search launches. Values are clamped to 10..=100.
pub fn set_gpu_usage(pct: u8) {
    GPU_USAGE.store(pct.clamp(10, 100), Ordering::Relaxed);
}

/// Current GPU usage percent used by [`chunked_search`].
#[must_use]
pub fn gpu_usage() -> u8 {
    GPU_USAGE.load(Ordering::Relaxed).clamp(10, 100)
}

/// Scale a launch size by usage. At 100% the input is returned unchanged. Below 100%
/// the result is at least [`LAUNCH_MIN`] and never larger than `hashes`.
#[must_use]
pub fn scale_launch_hashes(hashes: u32, usage: u8) -> u32 {
    let usage = usage.clamp(10, 100);
    if usage >= 100 {
        return hashes;
    }
    let scaled = u64::from(hashes)
        .saturating_mul(u64::from(usage))
        .checked_div(100)
        .unwrap_or(u64::from(LAUNCH_MIN));
    let scaled = scaled
        .max(u64::from(LAUNCH_MIN))
        .min(u64::from(hashes.max(1)));
    quantize(scaled)
}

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
    // Parts hold a power-of-two number of entries, so the usable size of one buffer is the
    // largest power of two of entries that fits the cap, not the cap itself.
    let usable = (6..=31u32)
        .rev()
        .map(|sh| (1u64 << sh).saturating_mul(ENTRY_BYTES))
        .find(|b| *b <= max_alloc_bytes)
        .unwrap_or(0);
    Err(GpuError::NoDevice(format!(
        "the {} MiB DAG does not fit: DAG buffers hold a power-of-two number of entries, so \
         with CL_DEVICE_MAX_MEM_ALLOC_SIZE {} MiB each buffer can use only {} MiB, and at \
         most {max_parts} buffers hold {} MiB",
        u64::from(entries).saturating_mul(ENTRY_BYTES) >> 20,
        max_alloc_bytes >> 20,
        usable >> 20,
        usable.saturating_mul(u64::from(max_parts)) >> 20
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
/// Largest search launch (~0.23 s at 18 MH/s). A hash count, not a time: on slow devices
/// the measured adaptation (and the [`LAUNCH_SLOW`] trip) is the safety, not this cap.
pub const LAUNCH_MAX: u32 = 1 << 22;
/// Default target wall time of one search launch, and the OpenCL target (OpenCL gained
/// nothing from longer launches on the RTX 2070 Super, and integrated GPUs share the
/// display).
pub const LAUNCH_TARGET: Duration = Duration::from_millis(100);
/// OpenCL launch target.
pub const LAUNCH_TARGET_OPENCL: Duration = LAUNCH_TARGET;
/// CUDA launch target: fewer, longer launches recover the per-launch overhead (HoS
/// re-check 8b559f8: allowed for CUDA only, with the [`LAUNCH_SLOW`] safety).
pub const LAUNCH_TARGET_CUDA: Duration = Duration::from_millis(250);
/// A launch slower than this trips the session safety: the next launch drops to
/// [`LAUNCH_MIN`] and the target is halved for the rest of the session (a throttled or
/// contended GPU must not creep back towards the 2 s Windows TDR at 2x per launch).
pub const LAUNCH_SLOW: Duration = Duration::from_secs(1);
/// The target never halves below this.
pub const LAUNCH_TARGET_FLOOR: Duration = Duration::from_millis(10);
/// Environment variable overriding the launch target in milliseconds (`BBC_LAUNCH_MS`),
/// clamped to [`LAUNCH_MS_MIN`]..=[`LAUNCH_MS_MAX`]. OpenCL never goes above
/// [`LAUNCH_TARGET_OPENCL`] (the override can only lower it there).
pub const ENV_LAUNCH_MS: &str = "BBC_LAUNCH_MS";
/// Lowest `BBC_LAUNCH_MS`.
pub const LAUNCH_MS_MIN: u64 = 50;
/// Highest `BBC_LAUNCH_MS`.
pub const LAUNCH_MS_MAX: u64 = 250;
/// Most candidates one [`chunked_search`] returns.
pub const MAX_HITS: usize = 256;
/// Diagnostics: with `BBC_LAUNCH_LOG=1`, every search launch writes one JSON line to stderr
/// (`{"event":"launch","hashes":..,"us":..,"full":..,"target_ms":..,"slow_trips":..}`), for
/// checking launch lengths against the TDR budget on real cards. Off by default.
pub const ENV_LAUNCH_LOG: &str = "BBC_LAUNCH_LOG";

fn launch_log_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var(ENV_LAUNCH_LOG).is_ok_and(|v| v == "1"))
}

/// Which device API a sizer is for (selects the default launch target).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaunchBackend {
    /// CUDA ([`LAUNCH_TARGET_CUDA`]).
    Cuda,
    /// OpenCL ([`LAUNCH_TARGET_OPENCL`]).
    OpenCl,
}

/// Launch target for `backend` with an optional `BBC_LAUNCH_MS` value (`launch_ms`, as
/// given). An unparsable value is ignored (the default applies); a number is clamped to
/// `LAUNCH_MS_MIN..=LAUNCH_MS_MAX`, and on OpenCL additionally to at most
/// [`LAUNCH_TARGET_OPENCL`].
pub fn launch_target(backend: LaunchBackend, launch_ms: Option<&str>) -> Duration {
    let default = match backend {
        LaunchBackend::Cuda => LAUNCH_TARGET_CUDA,
        LaunchBackend::OpenCl => LAUNCH_TARGET_OPENCL,
    };
    let Some(ms) = launch_ms.and_then(|v| v.trim().parse::<u64>().ok()) else {
        return default;
    };
    let t = Duration::from_millis(ms.clamp(LAUNCH_MS_MIN, LAUNCH_MS_MAX));
    match backend {
        LaunchBackend::Cuda => t,
        LaunchBackend::OpenCl => t.min(LAUNCH_TARGET_OPENCL),
    }
}

/// Adaptive search-launch size: starts small, grows at most 2x per launch towards the
/// target, shrinks immediately if a launch ran long, and after a launch slower than
/// [`LAUNCH_SLOW`] restarts at [`LAUNCH_MIN`] with half the target for the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaunchSizer {
    hashes: u32,
    target: Duration,
    slow_trips: u32,
}

impl Default for LaunchSizer {
    /// [`LAUNCH_TARGET`] (100 ms).
    fn default() -> Self {
        Self::new(LAUNCH_TARGET)
    }
}

fn quantize(h: u64) -> u32 {
    let h = h.clamp(u64::from(LAUNCH_MIN), u64::from(LAUNCH_MAX));
    let q = u64::from(LAUNCH_QUANTUM);
    u32::try_from(h.saturating_sub(h.checked_rem(q).unwrap_or(0))).unwrap_or(LAUNCH_MIN)
}

impl LaunchSizer {
    /// A sizer aiming at `target` per launch (clamped to
    /// `LAUNCH_TARGET_FLOOR..=LAUNCH_MS_MAX ms`).
    pub fn new(target: Duration) -> Self {
        Self {
            hashes: LAUNCH_MIN,
            target: target.clamp(LAUNCH_TARGET_FLOOR, Duration::from_millis(LAUNCH_MS_MAX)),
            slow_trips: 0,
        }
    }

    /// A sizer for `backend`, honouring `BBC_LAUNCH_MS` from the environment.
    pub fn for_backend(backend: LaunchBackend) -> Self {
        let v = std::env::var(ENV_LAUNCH_MS).ok();
        Self::new(launch_target(backend, v.as_deref()))
    }

    /// Hashes for the next launch.
    pub fn hashes(&self) -> u32 {
        self.hashes
    }

    /// Current target per launch (halved by each slow trip).
    pub fn target(&self) -> Duration {
        self.target
    }

    /// How many launches exceeded [`LAUNCH_SLOW`] this session.
    pub fn slow_trips(&self) -> u32 {
        self.slow_trips
    }

    /// Session safety, applied to every launch (full or cut): a launch slower than
    /// [`LAUNCH_SLOW`] drops the next one to [`LAUNCH_MIN`] and halves the target.
    /// Returns whether it tripped.
    pub fn observe(&mut self, took: Duration) -> bool {
        if took <= LAUNCH_SLOW {
            return false;
        }
        self.hashes = LAUNCH_MIN;
        self.target = self
            .target
            .checked_div(2)
            .unwrap_or(LAUNCH_TARGET_FLOOR)
            .max(LAUNCH_TARGET_FLOOR);
        self.slow_trips = self.slow_trips.saturating_add(1);
        true
    }

    /// Feed back how long a full launch of `hashes` took.
    pub fn record(&mut self, hashes: u32, took: Duration) {
        if self.observe(took) {
            return;
        }
        let us = took.as_micros().max(1);
        let ideal = u128::from(hashes)
            .saturating_mul(self.target.as_micros())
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
    launch: impl FnMut(u64, u32) -> Result<SearchHits, GpuError>,
) -> Result<Vec<u64>, GpuError> {
    chunked_search_counted(sizer, start, count, launch).map(|(hits, _)| hits)
}

/// Work that did not fit in one search's result limits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SearchOverflow {
    /// Candidates found but dropped by a launch result limit or MAX_HITS.
    pub dropped: u64,
    /// Nonces not searched because the search reached MAX_HITS.
    pub skipped_nonces: u64,
}

impl SearchOverflow {
    /// Rate-limited warning for callers that log to standard error.
    pub fn warn_stderr(&self) {
        use std::sync::Mutex;
        static LAST: Mutex<(Option<Instant>, SearchOverflow)> = Mutex::new((
            None,
            SearchOverflow {
                dropped: 0,
                skipped_nonces: 0,
            },
        ));
        let mut g = LAST
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.1.add(*self);
        if !g.1.is_empty() && g.0.is_none_or(|t| t.elapsed() >= Duration::from_secs(10)) {
            eprintln!(
                "warning: GPU result overflow: dropped {} candidate(s), skipped {} nonce(s)",
                g.1.dropped, g.1.skipped_nonces
            );
            g.0 = Some(Instant::now());
            g.1 = SearchOverflow::default();
        }
    }
}

impl SearchOverflow {
    /// Add another search's overflow.
    pub fn add(&mut self, other: Self) {
        self.dropped = self.dropped.saturating_add(other.dropped);
        self.skipped_nonces = self.skipped_nonces.saturating_add(other.skipped_nonces);
    }

    /// Whether anything was dropped or skipped.
    pub fn is_empty(&self) -> bool {
        self.dropped == 0 && self.skipped_nonces == 0
    }
}

/// Like chunked_search, and also report dropped candidates and skipped nonces.
pub fn chunked_search_counted(
    sizer: &mut LaunchSizer,
    start: u64,
    count: u64,
    mut launch: impl FnMut(u64, u32) -> Result<SearchHits, GpuError>,
) -> Result<(Vec<u64>, SearchOverflow), GpuError> {
    let mut hits = Vec::new();
    let mut overflow = SearchOverflow::default();
    let mut done = 0u64;
    while done < count && hits.len() < MAX_HITS {
        let usage = gpu_usage();
        let raw = sizer.hashes();
        let h = if usage >= 100 {
            raw
        } else {
            scale_launch_hashes(raw, usage)
        };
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
        // R3-L1: clamp before rounding, so a count near u64::MAX cannot overflow.
        let left = count
            .saturating_sub(done)
            .min(u64::from(LAUNCH_MAX))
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
        let took = t.elapsed();
        if full && usage >= 100 {
            sizer.record(h, took);
        } else {
            // A cut launch is dominated by fixed overhead and would shrink the sizer, so
            // it does not adapt it; it still trips the slow-launch safety. Scaled
            // (usage < 100) launches also skip adaptation so returning to 100% restores
            // the previous full-speed size.
            sizer.observe(took);
        }
        if launch_log_enabled() {
            eprintln!(
                "{{\"event\":\"launch\",\"hashes\":{h},\"us\":{},\"full\":{full},\"target_ms\":{},\"slow_trips\":{}}}",
                took.as_micros(),
                sizer.target().as_millis(),
                sizer.slow_trips()
            );
        }
        let end = start.saturating_add(count);
        let recorded = u64::try_from(r.nonces.len()).unwrap_or(u64::MAX);
        let device_dropped = u64::from(r.total).saturating_sub(recorded);
        overflow.dropped = overflow.dropped.saturating_add(device_dropped);
        for n in r.nonces {
            if n >= start && n < end {
                if hits.len() < MAX_HITS {
                    hits.push(n);
                } else {
                    overflow.dropped = overflow.dropped.saturating_add(1);
                }
            }
        }
        done = done.saturating_add(u64::from(h));
    }
    if hits.len() >= MAX_HITS && done < count {
        overflow.skipped_nonces = count.saturating_sub(done);
    }
    Ok((hits, overflow))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    const GIB: u64 = 1 << 30;

    fn usage_guard() -> MutexGuard<'static, ()> {
        static LOCK: Mutex<()> = Mutex::new(());
        let g = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        set_gpu_usage(100);
        g
    }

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
        // The error names the usable (power-of-two) buffer size, not just the cap.
        let e = dag_layout(bbc_e0, 48 << 20, 16).unwrap_err().to_string();
        assert!(e.contains("48 MiB each buffer can use only 32 MiB"), "{e}");
        assert!(e.contains("16 buffers hold 512 MiB"), "{e}");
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
        // A launch that took 0.9 s drops straight to the 100 ms size (over 1 s would trip
        // the slow-launch safety instead: see below).
        s.record(LAUNCH_MAX, Duration::from_millis(900));
        assert_eq!(s.hashes(), LAUNCH_MAX / 9 / 256 * 256);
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
    fn overflow_counts_device_and_host_drops() {
        assert_eq!(crate::kernel::KernelConfig::default().max_results(), 64);
        let mut s = LaunchSizer::default();
        let (hits, overflow) = chunked_search_counted(&mut s, 1000, 256, |st, _| {
            Ok(SearchHits {
                nonces: vec![st, st + 1],
                total: 5,
            })
        })
        .unwrap();
        assert_eq!(hits, vec![1000, 1001]);
        assert_eq!(
            overflow,
            SearchOverflow {
                dropped: 3,
                skipped_nonces: 0
            }
        );

        let (hits, overflow) = chunked_search_counted(&mut s, 0, 1 << 20, |st, _| {
            Ok(SearchHits {
                nonces: (st..st + 100).collect(),
                total: 100,
            })
        })
        .unwrap();
        assert_eq!(hits.len(), MAX_HITS);
        assert_eq!(overflow.dropped, 44);
        assert!(overflow.skipped_nonces > 0);

        // Padding nonces past the requested range are filtered, not overflow.
        let (hits, overflow) = chunked_search_counted(&mut s, 10, 3, |_, _| {
            Ok(SearchHits {
                nonces: vec![10, 14],
                total: 2,
            })
        })
        .unwrap();
        assert_eq!(hits, vec![10]);
        assert!(overflow.is_empty());
    }

    #[test]
    fn chunked_search_covers_range_and_filters() {
        let _g = usage_guard();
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

    #[test]
    fn launch_target_per_backend_and_override() {
        use LaunchBackend::{Cuda, OpenCl};
        assert_eq!(launch_target(Cuda, None), Duration::from_millis(250));
        assert_eq!(launch_target(OpenCl, None), Duration::from_millis(100));
        // Override clamped to 50..=250; OpenCL can only be lowered.
        for (v, cuda, ocl) in [
            ("150", 150, 100),
            (" 80 ", 80, 80),
            ("1", 50, 50),
            ("0", 50, 50),
            ("50", 50, 50),
            ("250", 250, 100),
            ("251", 250, 100),
            ("100000", 250, 100),
            ("18446744073709551615", 250, 100),
        ] {
            assert_eq!(
                launch_target(Cuda, Some(v)),
                Duration::from_millis(cuda),
                "{v}"
            );
            assert_eq!(
                launch_target(OpenCl, Some(v)),
                Duration::from_millis(ocl),
                "{v}"
            );
        }
        // Garbage is ignored.
        for v in ["", "abc", "-5", "1.5", "99999999999999999999999"] {
            assert_eq!(launch_target(Cuda, Some(v)), LAUNCH_TARGET_CUDA, "{v:?}");
            assert_eq!(
                launch_target(OpenCl, Some(v)),
                LAUNCH_TARGET_OPENCL,
                "{v:?}"
            );
        }
        assert_eq!(LaunchSizer::default().target(), LAUNCH_TARGET);
        assert_eq!(
            LaunchSizer::new(Duration::ZERO).target(),
            LAUNCH_TARGET_FLOOR
        );
        assert_eq!(
            LaunchSizer::new(Duration::from_secs(5)).target(),
            Duration::from_millis(LAUNCH_MS_MAX)
        );
        assert_eq!(LAUNCH_MAX, 1 << 22);
    }

    #[test]
    fn cuda_sizer_settles_at_250ms_or_the_cap() {
        // 18 MH/s: 250 ms would be 4.5M hashes, above LAUNCH_MAX (2^22, ~233 ms).
        let mut s = LaunchSizer::new(LAUNCH_TARGET_CUDA);
        for _ in 0..60 {
            let h = s.hashes();
            s.record(h, Duration::from_secs_f64(f64::from(h) / 18e6));
        }
        assert_eq!(s.hashes(), LAUNCH_MAX);
        // 5 MH/s: ~1.25M hashes per launch.
        let mut s = LaunchSizer::new(LAUNCH_TARGET_CUDA);
        for _ in 0..60 {
            let h = s.hashes();
            s.record(h, Duration::from_secs_f64(f64::from(h) / 5e6));
        }
        let t = f64::from(s.hashes()) / 5e6;
        assert!((0.22..=0.26).contains(&t), "{t}");
    }

    #[test]
    fn slow_launch_drops_to_min_and_halves_target_for_the_session() {
        let mut s = LaunchSizer::new(LAUNCH_TARGET_CUDA);
        for _ in 0..40 {
            let h = s.hashes();
            s.record(h, Duration::from_micros(1));
        }
        assert_eq!(s.hashes(), LAUNCH_MAX);
        // Exactly 1 s does not trip; just over does.
        let mut t = s;
        t.record(LAUNCH_MAX, LAUNCH_SLOW);
        assert_eq!(t.slow_trips(), 0);
        assert_eq!(t.target(), LAUNCH_TARGET_CUDA);
        s.record(LAUNCH_MAX, LAUNCH_SLOW + Duration::from_millis(1));
        assert_eq!(s.hashes(), LAUNCH_MIN);
        assert_eq!(s.target(), Duration::from_millis(125));
        assert_eq!(s.slow_trips(), 1);
        // It grows back only towards the halved target.
        for _ in 0..60 {
            let h = s.hashes();
            s.record(h, Duration::from_secs_f64(f64::from(h) / 4e6));
        }
        let t = f64::from(s.hashes()) / 4e6;
        assert!(t <= 0.125 * 1.05, "{t}");
        // Repeated trips halve again, down to the floor.
        for _ in 0..20 {
            s.observe(Duration::from_secs(3));
        }
        assert_eq!(s.target(), LAUNCH_TARGET_FLOOR);
        assert_eq!(s.hashes(), LAUNCH_MIN);
    }

    /// Throttle model (HoS condition 2/5): a card running at 18 MH/s suddenly drops 8x
    /// (TDR-adjacent at a 250 ms target). One launch may run long before it is measured;
    /// after it, no launch of the session exceeds 1 s even at the throttled rate.
    #[test]
    fn throttled_gpu_never_runs_two_long_launches() {
        for drop in [2.0f64, 4.0, 8.0, 16.0, 40.0] {
            let mut s = LaunchSizer::new(LAUNCH_TARGET_CUDA);
            let fast = 18e6;
            let mut long = 0;
            for i in 0..400 {
                let rate = if i < 100 { fast } else { fast / drop };
                let h = s.hashes();
                let t = f64::from(h) / rate;
                if t > LAUNCH_SLOW.as_secs_f64() {
                    long += 1;
                }
                s.record(h, Duration::from_secs_f64(t));
            }
            assert!(long <= 1, "drop {drop}: {long} launches over 1 s");
            if long == 1 {
                assert!(s.target() <= Duration::from_millis(125));
            }
        }
    }

    #[test]
    fn cut_launch_trips_the_safety_but_does_not_adapt() {
        let _g = usage_guard();
        let mut s = LaunchSizer::new(LAUNCH_TARGET_CUDA);
        for _ in 0..40 {
            let h = s.hashes();
            s.record(h, Duration::from_micros(1));
        }
        let before = s.hashes();
        // A quick cut launch (short range) leaves the sizer alone.
        chunked_search(&mut s, 0, 300, |_, _| Ok(SearchHits::default())).unwrap();
        assert_eq!(s.hashes(), before);
        // A cut launch slower than LAUNCH_SLOW still trips the safety.
        chunked_search(&mut s, 0, 300, |_, _| {
            std::thread::sleep(LAUNCH_SLOW + Duration::from_millis(20));
            Ok(SearchHits::default())
        })
        .unwrap();
        assert_eq!(s.hashes(), LAUNCH_MIN);
        assert_eq!(s.slow_trips(), 1);
        assert_eq!(s.target(), LAUNCH_TARGET_CUDA / 2);
    }

    /// R3-L1: a count within 255 of u64::MAX neither overflows nor shrinks the launch.
    #[test]
    fn chunked_search_count_near_u64_max_is_clamped() {
        let _g = usage_guard();
        for count in [
            u64::MAX,
            u64::MAX - 1,
            u64::MAX - 10,
            u64::MAX - 255,
            u64::MAX - 256,
        ] {
            let mut sz = LaunchSizer::default();
            for _ in 0..10 {
                let h = sz.hashes();
                sz.record(h, Duration::from_micros(1));
            }
            let want = sz.hashes();
            let mut first = 0u32;
            let r = chunked_search(&mut sz, 0, count, |_, h| {
                first = h;
                Err(GpuError::Invalid("stop".into()))
            });
            assert!(r.is_err());
            assert_eq!(first, want, "count {count}");
        }
    }

    #[test]
    fn launch_hashes_scale_with_usage_and_stay_full_at_100() {
        let _g = usage_guard();
        assert_eq!(scale_launch_hashes(LAUNCH_MAX, 100), LAUNCH_MAX);
        assert_eq!(scale_launch_hashes(LAUNCH_MIN, 30), LAUNCH_MIN);
        let half = scale_launch_hashes(LAUNCH_MAX, 50);
        assert!(half < LAUNCH_MAX, "{half}");
        assert!(half >= LAUNCH_MIN, "{half}");
        assert_eq!(half % LAUNCH_QUANTUM, 0);
        set_gpu_usage(50);
        let mut s = LaunchSizer::new(LAUNCH_TARGET_CUDA);
        for _ in 0..40 {
            let h = s.hashes();
            s.record(h, Duration::from_micros(1));
        }
        let full = s.hashes();
        let mut seen = 0u32;
        chunked_search(&mut s, 0, u64::from(full), |_, h| {
            seen = h;
            Ok(SearchHits::default())
        })
        .unwrap();
        set_gpu_usage(100);
        assert!(seen < full, "scaled launch {seen} should be below {full}");
        assert!(seen >= LAUNCH_MIN);
        assert_eq!(
            s.hashes(),
            full,
            "scaled launches must not shrink the sizer"
        );
    }
}
