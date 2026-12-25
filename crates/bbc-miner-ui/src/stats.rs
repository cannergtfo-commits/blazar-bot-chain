//! Live miner statistics, built from the miner's `--json` telemetry lines
//! (`crates/bbc-miner/telemetry.schema.json`). Text from the node is data: every string
//! that reaches the UI is made printable and truncated here.

use serde_json::Value;
use std::collections::VecDeque;

/// Hashrate windows kept for smoothing.
const WINDOWS: usize = 6;

/// Statistics of one mining run.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Stats {
    /// `cpu`, `cuda` or `opencl` (from the `start` event).
    pub backend: String,
    /// Worker threads (CPU) or devices (GPU).
    pub threads: u64,
    /// `testnet` or `regtest`.
    pub network: String,
    /// PoW algorithm name.
    pub algo: String,
    /// Latest job height.
    pub height: Option<u64>,
    /// Latest job target (hex).
    pub target: Option<String>,
    /// Hashes since start.
    pub hashes: u64,
    /// Solutions found.
    pub found: u64,
    /// Blocks the node accepted.
    pub accepted: u64,
    /// Solutions answered `stale` (another block won the race).
    pub stale: u64,
    /// Solutions answered `invalid`.
    pub invalid: u64,
    /// Last non-fatal or fatal error text.
    pub last_error: Option<String>,
    /// The miner is retrying after an error (node unreachable, busy).
    pub retrying: bool,
    /// Active GPU usage percent, when the miner reports it.
    pub gpu_usage: Option<u8>,
    /// Whether GPU hashing is paused.
    pub paused: bool,
    windows: VecDeque<(f64, f64)>,
}

/// Make node- or process-supplied text safe to show: control characters become `?`,
/// at most `max` characters.
pub fn clean(s: &str, max: usize) -> String {
    s.chars()
        .take(max)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn text(v: &Value, k: &str, max: usize) -> String {
    clean(v.get(k).and_then(Value::as_str).unwrap_or(""), max)
}

impl Stats {
    /// Smoothed hashrate over the last few reports, in hashes per second.
    pub fn hashrate(&self) -> f64 {
        let (h, s) = self
            .windows
            .iter()
            .fold((0.0_f64, 0.0_f64), |(h, s), (wh, ws)| (h + wh, s + ws));
        if s > 0.0 { h / s } else { 0.0 }
    }

    /// Apply one telemetry event. Returns a human-readable log line for events worth
    /// showing (`None` for the periodic hashrate reports).
    pub fn apply(&mut self, ev: &Value) -> Option<(&'static str, String)> {
        let kind = ev.get("event").and_then(Value::as_str)?;
        match kind {
            "start" => {
                self.backend = text(ev, "backend", 16);
                self.threads = ev.get("threads").and_then(Value::as_u64).unwrap_or(0);
                self.network = text(ev, "network", 16);
                self.algo = text(ev, "algo", 40);
                self.retrying = false;
                Some((
                    "info",
                    format!(
                        "Miner started: {} x{} on {} ({})",
                        self.backend, self.threads, self.network, self.algo
                    ),
                ))
            }
            "job" => {
                let first = self.height.is_none();
                self.height = ev.get("height").and_then(Value::as_u64);
                self.target = Some(text(ev, "target", 66));
                self.retrying = false;
                let h = self.height.unwrap_or(0);
                first.then(|| ("info", format!("Connected to the node. Mining block {h}.")))
            }
            "hashrate" => {
                let h = ev
                    .get("hashes")
                    .and_then(Value::as_u64)
                    .unwrap_or(self.hashes);
                let secs = ev.get("seconds").and_then(Value::as_f64).unwrap_or(0.0);
                let rate = ev.get("hashrate").and_then(Value::as_f64).unwrap_or(0.0);
                self.hashes = h;
                if secs.is_finite()
                    && rate.is_finite()
                    && secs > 0.0
                    && rate >= 0.0
                    && (rate * secs).is_finite()
                {
                    if self.windows.len() >= WINDOWS {
                        self.windows.pop_front();
                    }
                    self.windows.push_back((rate * secs, secs));
                }
                self.retrying = false;
                if let Some(u) = ev.get("gpu_usage").and_then(Value::as_u64) {
                    self.gpu_usage = u8::try_from(u).ok();
                }
                if let Some(p) = ev.get("paused").and_then(Value::as_bool) {
                    self.paused = p;
                }
                None
            }
            "found" => {
                self.found = self.found.saturating_add(1);
                let h = ev.get("height").and_then(Value::as_u64).unwrap_or(0);
                Some((
                    "ok",
                    format!("Found a solution for block {h}. Submitting..."),
                ))
            }
            "submit" => {
                let status = text(ev, "status", 16);
                match status.as_str() {
                    "accepted" => {
                        self.accepted = self.accepted.saturating_add(1);
                        Some(("ok", "Block accepted by the node.".into()))
                    }
                    "stale" => {
                        self.stale = self.stale.saturating_add(1);
                        Some((
                            "warn",
                            "Block was stale (another block arrived first).".into(),
                        ))
                    }
                    "invalid" => {
                        self.invalid = self.invalid.saturating_add(1);
                        Some(("error", "Node rejected the block as invalid.".into()))
                    }
                    other => Some(("warn", format!("Unknown submit status: {other}"))),
                }
            }
            "error" => {
                let msg = text(ev, "message", 240);
                self.last_error = Some(msg.clone());
                let fatal = ev.get("fatal").and_then(Value::as_bool).unwrap_or(false);
                self.retrying = !fatal && ev.get("retry_ms").is_some_and(|r| !r.is_null());
                let line = if self.retrying {
                    format!("{msg} (retrying)")
                } else {
                    msg
                };
                Some((if fatal { "error" } else { "warn" }, line))
            }
            "stop" => {
                self.accepted = ev
                    .get("accepted")
                    .and_then(Value::as_u64)
                    .unwrap_or(self.accepted);
                Some((
                    "info",
                    format!("Miner stopped ({}).", text(ev, "reason", 40)),
                ))
            }
            _ => None,
        }
    }
}

/// Plain-language meaning of a `bbc-miner` exit code (`crate::error::exit`).
pub fn exit_message(code: i32) -> &'static str {
    match code {
        0 => "Mining stopped.",
        2 => "Internal usage error. Please report this.",
        3 => {
            "Configuration problem: wrong network, address, or the node is on a different chain. Check your settings and the node."
        }
        4 => "Cannot reach the node. Start your BBC node (with mining enabled) and try again.",
        5 => {
            "The node refused the work. Enable `rpc_allow_writes = true` on your own node and make sure the node and miner versions match."
        }
        6 => "The proof-of-work self-check failed. Do not mine; report this.",
        7 => {
            "That GPU backend is not available (not built into this app, no driver, or no device). Use the CPU or install the driver."
        }
        _ => "The miner stopped unexpectedly. See the log.",
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use bbc_miner::telemetry::{Event, to_line};

    fn ev(e: &Event) -> Value {
        serde_json::from_str(&to_line(e)).unwrap()
    }

    #[test]
    fn real_telemetry_lines_drive_the_counters() {
        let mut s = Stats::default();
        s.apply(&ev(&Event::Start {
            version: "0.0.1".into(),
            backend: "cpu".into(),
            threads: 4,
            network: "regtest".into(),
            algo: "dev-sha3".into(),
            payout: "rbbc1x".into(),
            rpc: "http://127.0.0.1:8645/rpc".into(),
        }));
        assert_eq!((s.backend.as_str(), s.threads), ("cpu", 4));
        let l = s.apply(&ev(&Event::Job {
            template: "00".into(),
            height: 7,
            epoch: None,
            period: None,
            target: "ff".into(),
        }));
        assert!(l.is_some(), "first job is logged");
        assert!(
            s.apply(&ev(&Event::Job {
                template: "01".into(),
                height: 8,
                epoch: None,
                period: None,
                target: "ee".into(),
            }))
            .is_none()
        );
        assert_eq!((s.height, s.target.as_deref()), (Some(8), Some("ee")));
        for (hashes, seconds, hashrate) in [(100, 2.0, 50.0), (400, 3.0, 100.0)] {
            assert!(
                s.apply(&ev(&Event::Hashrate {
                    hashes,
                    seconds,
                    hashrate,
                    gpu_usage: None,
                    paused: None,
                }))
                .is_none()
            );
        }
        // (50*2 + 100*3) / 5 = 80
        assert!((s.hashrate() - 80.0).abs() < 1e-9, "{}", s.hashrate());
        assert_eq!(s.hashes, 400);
        s.apply(&ev(&Event::Found {
            template: "01".into(),
            height: 8,
            nonce: "5".into(),
            mix: "00".into(),
        }));
        for st in ["accepted", "stale", "invalid", "accepted"] {
            s.apply(&ev(&Event::Submit {
                template: "01".into(),
                nonce: "5".into(),
                status: st.into(),
            }));
        }
        assert_eq!((s.found, s.accepted, s.stale, s.invalid), (1, 2, 1, 1));
    }

    #[test]
    fn errors_retry_flag_and_sanitising() {
        let mut s = Stats::default();
        let l = s
            .apply(&ev(&Event::Error {
                kind: "transport".into(),
                message: "node \u{1b}[31mdown\nnow".into(),
                retry_ms: Some(500),
                fatal: false,
                exit_code: None,
            }))
            .unwrap();
        assert_eq!(l.0, "warn");
        assert!(s.retrying);
        assert!(!l.1.contains('\u{1b}') && !l.1.contains('\n'), "{}", l.1);
        s.apply(&ev(&Event::Error {
            kind: "x".into(),
            message: "boom".into(),
            retry_ms: None,
            fatal: true,
            exit_code: Some(4),
        }));
        assert!(!s.retrying);
        assert_eq!(s.last_error.as_deref(), Some("boom"));
        // A job after an error clears the retry state.
        s.retrying = true;
        s.apply(&ev(&Event::Job {
            template: "0".into(),
            height: 1,
            epoch: None,
            period: None,
            target: "ff".into(),
        }));
        assert!(!s.retrying);
    }

    #[test]
    fn hostile_and_malformed_lines_are_harmless() {
        let mut s = Stats::default();
        for raw in [
            r#"{"event":"hashrate","hashes":1,"seconds":-1.0,"hashrate":1e308}"#,
            r#"{"event":"hashrate","hashes":"x","seconds":null}"#,
            r#"{"event":"submit","status":"<script>alert(1)</script>"}"#,
            r#"{"event":"nope"}"#,
            r#"{"no_event":1}"#,
            r#"[1,2,3]"#,
        ] {
            let v: Value = serde_json::from_str(raw).unwrap();
            let _ = s.apply(&v);
        }
        assert_eq!(s.hashrate(), 0.0);
        assert_eq!(clean(&"é".repeat(1000), 5).chars().count(), 5);
    }

    #[test]
    fn exit_codes_have_messages() {
        for c in [0, 2, 3, 4, 5, 6, 7, 99] {
            assert!(!exit_message(c).is_empty());
        }
    }
}
