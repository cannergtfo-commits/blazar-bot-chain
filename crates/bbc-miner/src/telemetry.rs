//! JSON-lines telemetry for agents (`--json`).
//!
//! One JSON object per line on stdout. Every line has `v` (schema version), `ts_ms` (Unix
//! milliseconds) and `event`; the per-event fields are fixed by
//! `crates/bbc-miner/telemetry.schema.json` and checked in tests. Text the node sends
//! (error messages) is passed through as data only and truncated.

use serde::Serialize;
use std::io::Write;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// `mine --log-file`: every event is also appended here as a JSON line (size-rotated).
static LOG_FILE: OnceLock<Mutex<bbc_logfile::RotatingFile>> = OnceLock::new();

/// Also write every event to `path` (JSON lines, rotated at `max_bytes`, `keep` old
/// files). Once per process.
pub fn log_to_file(path: &str, max_bytes: u64, keep: u32) -> std::io::Result<()> {
    let f = bbc_logfile::RotatingFile::open(path, max_bytes, keep)?;
    LOG_FILE
        .set(Mutex::new(f))
        .map_err(|_| std::io::Error::other("log file already set"))
}

fn to_log_file(e: &Event) {
    if let Some(m) = LOG_FILE.get() {
        let mut line = to_line(e);
        line.push('\n');
        let mut f = m.lock().unwrap_or_else(|p| p.into_inner());
        let _ = f.write_all(line.as_bytes());
        let _ = f.flush();
    }
}

/// Telemetry schema version.
pub const SCHEMA_VERSION: u32 = 1;

/// The JSON Schema for telemetry lines.
pub const SCHEMA: &str = include_str!("../telemetry.schema.json");

/// One per-check line of `selftest`.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Check {
    /// Check name.
    pub name: String,
    /// Passed?
    pub ok: bool,
    /// Short detail.
    pub detail: String,
}

/// Telemetry events.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    /// Miner started.
    Start {
        /// Miner version.
        version: String,
        /// `cpu`, `cuda` or `opencl`.
        backend: String,
        /// Worker threads (CPU) or devices (GPU).
        threads: u64,
        /// `testnet` or `regtest`.
        network: String,
        /// `progpow-0.9.4-bbc` or `dev-sha3`.
        algo: String,
        /// Payout address (bech32m).
        payout: String,
        /// Node URL.
        rpc: String,
    },
    /// New work template.
    Job {
        /// Template id (hex).
        template: String,
        /// Height.
        height: u64,
        /// ProgPoW epoch (null for dev PoW).
        epoch: Option<u64>,
        /// ProgPoW period (null for dev PoW).
        period: Option<u64>,
        /// Target (hex, big-endian).
        target: String,
    },
    /// Periodic hashrate report.
    Hashrate {
        /// Total hashes since start.
        hashes: u64,
        /// Seconds in this window.
        seconds: f64,
        /// Hashes per second in this window.
        hashrate: f64,
        /// Active GPU usage percent (omitted on the CPU backend).
        #[serde(skip_serializing_if = "Option::is_none")]
        gpu_usage: Option<u8>,
        /// Whether GPU hashing is paused (omitted on the CPU backend).
        #[serde(skip_serializing_if = "Option::is_none")]
        paused: Option<bool>,
    },
    /// A solution was found and re-verified locally.
    Found {
        /// Template id.
        template: String,
        /// Height.
        height: u64,
        /// Nonce (decimal string: exact for 64-bit values).
        nonce: String,
        /// Mix digest (hex).
        mix: String,
    },
    /// Node's answer to a submission.
    Submit {
        /// Template id.
        template: String,
        /// Nonce (decimal string).
        nonce: String,
        /// `accepted`, `stale` or `invalid`.
        status: String,
    },
    /// An error. `fatal` errors end the process with `exit_code`.
    Error {
        /// Machine-readable kind.
        kind: String,
        /// Human message.
        message: String,
        /// Retry delay when the miner will retry.
        retry_ms: Option<u64>,
        /// Whether the process exits.
        fatal: bool,
        /// Exit code when fatal.
        exit_code: Option<i32>,
    },
    /// Benchmark result.
    Bench {
        /// Algorithm.
        algo: String,
        /// Backend.
        backend: String,
        /// Device description (GPU name, or `cpu` for the CPU backend).
        device: String,
        /// Threads.
        threads: u64,
        /// Height (epoch/period selection).
        height: u64,
        /// Parameter set label (`bbc`, `ref` or `custom:...`).
        params: String,
        /// Seconds spent building the epoch context (light cache / DAG).
        setup_seconds: f64,
        /// Hashes evaluated.
        hashes: u64,
        /// Seconds hashing.
        seconds: f64,
        /// Hashes per second.
        hashrate: f64,
        /// Seconds to switch to the next ProgPoW period in the same epoch (kernel
        /// recompile + one tiny search, no DAG rebuild); `None` for non-ProgPoW algos.
        #[serde(skip_serializing_if = "Option::is_none")]
        period_switch_seconds: Option<f64>,
    },
    /// One self-test check.
    Check(Check),
    /// Self-test or kernel-check summary.
    Summary {
        /// Which command.
        command: String,
        /// All checks passed?
        ok: bool,
        /// Passed checks.
        passed: u64,
        /// Failed checks.
        failed: u64,
    },
    /// Miner stopped.
    Stop {
        /// Why.
        reason: String,
        /// Total hashes.
        hashes: u64,
        /// Solutions found.
        found: u64,
        /// Solutions the node accepted.
        accepted: u64,
    },
}

#[derive(Serialize)]
struct Line<'a> {
    v: u32,
    ts_ms: u64,
    #[serde(flatten)]
    event: &'a Event,
}

/// Serialise one event line (no trailing newline).
pub fn to_line(e: &Event) -> String {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    serde_json::to_string(&Line {
        v: SCHEMA_VERSION,
        ts_ms,
        event: e,
    })
    .unwrap_or_else(|_| "{\"v\":1,\"ts_ms\":0,\"event\":\"error\",\"kind\":\"internal\",\"message\":\"serialize\",\"retry_ms\":null,\"fatal\":false,\"exit_code\":null}".to_string())
}

/// Output sink: JSON lines or human text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Out {
    /// Emit JSON lines.
    pub json: bool,
}

impl Out {
    /// Emit `e` (JSON to stdout, or a human line: errors to stderr).
    pub fn emit(&self, e: &Event) {
        to_log_file(e);
        if self.json {
            let mut o = std::io::stdout().lock();
            let _ = writeln!(o, "{}", to_line(e));
            let _ = o.flush();
            return;
        }
        let text = human(e);
        if matches!(e, Event::Error { .. }) {
            eprintln!("{text}");
        } else {
            println!("{text}");
        }
    }
}

fn human(e: &Event) -> String {
    match e {
        Event::Start {
            version,
            backend,
            threads,
            network,
            algo,
            payout,
            rpc,
        } => format!(
            "bbc-miner {version}: {algo} on {network} via {rpc}, backend {backend} x{threads}, payout {payout}"
        ),
        Event::Job {
            height,
            epoch,
            period,
            target,
            ..
        } => format!(
            "new job: height {height} epoch {} period {} target {}..",
            epoch.map_or("-".into(), |x| x.to_string()),
            period.map_or("-".into(), |x| x.to_string()),
            target.get(..16).unwrap_or(target)
        ),
        Event::Hashrate {
            hashrate,
            hashes,
            gpu_usage,
            paused,
            ..
        } => {
            let mut line = format!("hashrate {hashrate:.1} H/s ({hashes} hashes total)");
            if let Some(u) = gpu_usage {
                line.push_str(&format!(", GPU usage {u}%"));
            }
            if *paused == Some(true) {
                line.push_str(", paused");
            }
            line
        }
        Event::Found { height, nonce, .. } => {
            format!("FOUND block at height {height}, nonce {nonce}")
        }
        Event::Submit { status, nonce, .. } => format!("submitted nonce {nonce}: {status}"),
        Event::Error {
            kind,
            message,
            retry_ms,
            ..
        } => match retry_ms {
            Some(ms) => format!("error ({kind}): {message}; retrying in {ms} ms"),
            None => format!("error ({kind}): {message}"),
        },
        Event::Bench {
            algo,
            backend,
            device,
            threads,
            params,
            setup_seconds,
            hashes,
            seconds,
            hashrate,
            ..
        } => format!(
            "{algo} [{params}] {backend} ({device}) x{threads}: {hashes} hashes in {seconds:.2}s = {hashrate:.1} H/s (setup {setup_seconds:.2}s)"
        ),
        Event::Check(c) => format!(
            "[{}] {}: {}",
            if c.ok { "ok" } else { "FAIL" },
            c.name,
            c.detail
        ),
        Event::Summary {
            command,
            ok,
            passed,
            failed,
        } => {
            format!(
                "{command}: {} ({passed} passed, {failed} failed)",
                if *ok { "OK" } else { "FAILED" }
            )
        }
        Event::Stop {
            reason,
            hashes,
            found,
            accepted,
        } => {
            format!("stopped ({reason}): {hashes} hashes, {found} found, {accepted} accepted")
        }
    }
}
