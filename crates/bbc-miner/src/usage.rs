//! GPU usage, duty-cycle pacing and live miner control.
//!
//! At 100% the miner keeps its original full-speed path (no extra sleep, no smaller
//! batches). Below 100% it hashes a scaled batch, then waits so average GPU occupancy
//! tracks the requested percent. The wait returns immediately when a new template
//! arrives, the usage/pause setting changes, or the miner is asked to stop.

use crate::MinerError;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Lowest GPU usage the miner accepts (percent).
pub const GPU_USAGE_MIN: u8 = 10;
/// Full-speed GPU usage (percent). Default.
pub const GPU_USAGE_MAX: u8 = 100;
/// Default GPU usage: full speed, zero pacing overhead.
pub const GPU_USAGE_DEFAULT: u8 = GPU_USAGE_MAX;
/// Light preset shown in the miner app.
pub const GPU_USAGE_LIGHT: u8 = 30;
/// Balanced preset shown in the miner app.
pub const GPU_USAGE_BALANCED: u8 = 65;
/// Nonces hashed in one paced GPU slice before an idle gap (about one short launch).
pub const GPU_PACE_PIECE: u64 = 1 << 18;
/// How often an idle wait re-checks work, usage and stop.
pub const PACE_SLICE: Duration = Duration::from_millis(50);

/// Clamp a requested GPU usage into [`GPU_USAGE_MIN`]..=[`GPU_USAGE_MAX`].
#[must_use]
pub fn clamp_gpu_usage(n: u8) -> u8 {
    n.clamp(GPU_USAGE_MIN, GPU_USAGE_MAX)
}

/// Parse `--gpu-usage`. Values outside 10..=100 are usage errors.
pub fn parse_gpu_usage(v: &str) -> Result<u8, MinerError> {
    let n: u16 = v
        .parse()
        .map_err(|_| MinerError::Usage(format!("--gpu-usage: bad number {v:?}")))?;
    if n < u16::from(GPU_USAGE_MIN) || n > u16::from(GPU_USAGE_MAX) {
        return Err(MinerError::Usage(format!(
            "--gpu-usage must be {GPU_USAGE_MIN}..={GPU_USAGE_MAX} (got {n})"
        )));
    }
    u8::try_from(n).map_err(|_| MinerError::Usage(format!("--gpu-usage: bad number {v:?}")))
}

/// Scale a full-speed batch by usage. At 100% the input is returned unchanged.
#[must_use]
pub fn scale_batch(full: u64, usage: u8) -> u64 {
    let usage = clamp_gpu_usage(usage);
    if usage >= GPU_USAGE_MAX {
        return full.max(1);
    }
    full.saturating_mul(u64::from(usage))
        .checked_div(u64::from(GPU_USAGE_MAX))
        .unwrap_or(1)
        .max(1)
}

/// Idle time after a busy slice so `busy / (busy + idle) ≈ usage / 100`.
/// At 100% this is zero (no artificial sleep).
#[must_use]
pub fn idle_after(busy: Duration, usage: u8) -> Duration {
    let usage = clamp_gpu_usage(usage);
    if usage >= GPU_USAGE_MAX || busy.is_zero() {
        return Duration::ZERO;
    }
    let idle_pct = u64::from(GPU_USAGE_MAX.saturating_sub(usage));
    busy.saturating_mul(u32::try_from(idle_pct).unwrap_or(0))
        .checked_div(u32::from(usage))
        .unwrap_or(Duration::ZERO)
}

/// Why an interruptible wait returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaceWake {
    /// The idle interval finished.
    Elapsed,
    /// Usage, pause, template or stop changed; the caller should re-check.
    Interrupted,
}

/// Sleep up to `idle`, waking at least every [`PACE_SLICE`] to poll `interrupted`.
/// Returns immediately when `idle` is zero or `interrupted` is already true.
pub fn interruptible_wait(idle: Duration, mut interrupted: impl FnMut() -> bool) -> PaceWake {
    if idle.is_zero() {
        return if interrupted() {
            PaceWake::Interrupted
        } else {
            PaceWake::Elapsed
        };
    }
    let deadline = Instant::now()
        .checked_add(idle)
        .unwrap_or_else(Instant::now);
    loop {
        if interrupted() {
            return PaceWake::Interrupted;
        }
        let now = Instant::now();
        if now >= deadline {
            return PaceWake::Elapsed;
        }
        let left = deadline.saturating_duration_since(now);
        std::thread::sleep(left.min(PACE_SLICE));
    }
}

/// Process-wide live controls. The miner app writes JSON lines to the child's stdin;
/// the CLI can do the same with `--control-stdin`.
#[derive(Debug)]
pub struct LiveControl {
    gpu_usage: AtomicU8,
    paused: AtomicBool,
    stop: AtomicBool,
    generation: AtomicU64,
}

impl LiveControl {
    /// Full speed, not paused.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            gpu_usage: AtomicU8::new(GPU_USAGE_DEFAULT),
            paused: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            generation: AtomicU64::new(0),
        }
    }

    /// Current GPU usage percent.
    #[must_use]
    pub fn gpu_usage(&self) -> u8 {
        clamp_gpu_usage(self.gpu_usage.load(Ordering::Relaxed))
    }

    /// Whether mining is paused.
    #[must_use]
    pub fn paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    /// Whether a stop was requested (live control, not process kill).
    #[must_use]
    pub fn stop_requested(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// Monotonic generation; bumped on every live change so waiters wake.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    /// Set GPU usage (clamped) and wake waiters.
    pub fn set_gpu_usage(&self, usage: u8) {
        self.gpu_usage
            .store(clamp_gpu_usage(usage), Ordering::Relaxed);
        self.bump();
        bbc_miner_gpu::layout::set_gpu_usage(self.gpu_usage());
    }

    /// Pause or resume hashing and wake waiters.
    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Relaxed);
        self.bump();
    }

    /// Ask the mine loop to exit at the next wake.
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        self.bump();
    }

    fn bump(&self) {
        self.generation.fetch_add(1, Ordering::Relaxed);
    }
}

impl Default for LiveControl {
    fn default() -> Self {
        Self::new()
    }
}

/// Shared live control for this miner process.
pub static LIVE: LiveControl = LiveControl::new();

/// Apply one stdin control line. Unknown or malformed lines are ignored.
pub fn apply_control_line(line: &str) {
    apply_control_line_to(&LIVE, line);
}

/// Apply one control line to `ctl`.
pub fn apply_control_line_to(ctl: &LiveControl, line: &str) {
    let line = line.trim();
    if line.is_empty() {
        return;
    }
    let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
        return;
    };
    if let Some(n) = v.get("gpu_usage").and_then(serde_json::Value::as_u64) {
        let usage = u8::try_from(n).unwrap_or(GPU_USAGE_MAX);
        ctl.set_gpu_usage(usage);
    }
    if let Some(p) = v.get("paused").and_then(serde_json::Value::as_bool) {
        ctl.set_paused(p);
    }
    if v.get("stop").and_then(serde_json::Value::as_bool) == Some(true) {
        ctl.request_stop();
    }
}

/// JSON line the miner app writes to the child stdin.
#[must_use]
pub fn control_line(gpu_usage: u8, paused: bool) -> String {
    format!(
        "{{\"gpu_usage\":{},\"paused\":{}}}",
        clamp_gpu_usage(gpu_usage),
        paused
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::thread;

    #[test]
    fn usage_is_clamped_to_10_100() {
        assert_eq!(clamp_gpu_usage(0), 10);
        assert_eq!(clamp_gpu_usage(9), 10);
        assert_eq!(clamp_gpu_usage(10), 10);
        assert_eq!(clamp_gpu_usage(65), 65);
        assert_eq!(clamp_gpu_usage(100), 100);
        assert_eq!(clamp_gpu_usage(255), 100);
    }

    #[test]
    fn parse_gpu_usage_accepts_range_and_rejects_the_rest() {
        assert_eq!(parse_gpu_usage("10").unwrap(), 10);
        assert_eq!(parse_gpu_usage("30").unwrap(), 30);
        assert_eq!(parse_gpu_usage("100").unwrap(), 100);
        assert!(parse_gpu_usage("9").is_err());
        assert!(parse_gpu_usage("0").is_err());
        assert!(parse_gpu_usage("101").is_err());
        assert!(parse_gpu_usage("nope").is_err());
        assert!(parse_gpu_usage("").is_err());
    }

    #[test]
    fn batch_scaling_is_identity_at_full_speed() {
        assert_eq!(scale_batch(10_000, 100), 10_000);
        assert_eq!(scale_batch(10_000, 50), 5_000);
        assert_eq!(scale_batch(10_000, 30), 3_000);
        assert_eq!(scale_batch(10_000, 10), 1_000);
        assert_eq!(scale_batch(1, 10), 1);
        assert_eq!(scale_batch(0, 100), 1);
    }

    #[test]
    fn idle_is_zero_at_full_speed_and_tracks_duty_cycle() {
        let busy = Duration::from_millis(100);
        assert_eq!(idle_after(busy, 100), Duration::ZERO);
        assert_eq!(idle_after(busy, 50), Duration::from_millis(100));
        assert_eq!(idle_after(busy, 25), Duration::from_millis(300));
        assert_eq!(idle_after(Duration::ZERO, 30), Duration::ZERO);
    }

    #[test]
    fn interruptible_wait_returns_early_when_flag_flips() {
        let flag = Arc::new(AtomicBool::new(false));
        let f2 = Arc::clone(&flag);
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            f2.store(true, Ordering::Relaxed);
        });
        let t0 = Instant::now();
        let wake = interruptible_wait(Duration::from_millis(800), || flag.load(Ordering::Relaxed));
        assert_eq!(wake, PaceWake::Interrupted);
        assert!(
            t0.elapsed() < Duration::from_millis(400),
            "wait slept {:?}, expected an early wakeup",
            t0.elapsed()
        );
    }

    #[test]
    fn interruptible_wait_notices_a_template_change() {
        let changed = Arc::new(AtomicBool::new(false));
        let c2 = Arc::clone(&changed);
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            c2.store(true, Ordering::Relaxed);
        });
        let t0 = Instant::now();
        let wake = interruptible_wait(Duration::from_secs(2), || changed.load(Ordering::Relaxed));
        assert_eq!(wake, PaceWake::Interrupted);
        assert!(t0.elapsed() < Duration::from_millis(400));
    }

    #[test]
    fn live_control_clamps_and_wakes() {
        let ctl = LiveControl::new();
        assert_eq!(ctl.gpu_usage(), 100);
        let gen0 = ctl.generation();
        apply_control_line_to(&ctl, r#"{"gpu_usage":65,"paused":true}"#);
        assert_eq!(ctl.gpu_usage(), 65);
        assert!(ctl.paused());
        assert!(ctl.generation() > gen0);
        apply_control_line_to(&ctl, r#"{"gpu_usage":3}"#);
        assert_eq!(ctl.gpu_usage(), 10);
        apply_control_line_to(&ctl, "not-json");
        assert_eq!(ctl.gpu_usage(), 10);
        apply_control_line_to(&ctl, r#"{"paused":false}"#);
        assert!(!ctl.paused());
    }
}
