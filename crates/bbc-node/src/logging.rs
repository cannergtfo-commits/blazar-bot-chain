//! Structured logging: the `tracing` facade plus a small built-in subscriber (text or
//! JSON lines on stderr; stdout keeps the one JSON start-up status line).
//!
//! * Configured by `[log]` in the node TOML (`filter`, `format`), overridden by the
//!   environment: `BBC_LOG` (filter) and `BBC_LOG_FORMAT` (`text` | `json`).
//! * Output: stderr by default (systemd / journald, or a terminal). With `log.file` set,
//!   lines go to that file instead, rotated by size (`max_file_mb`, default 10; `keep_files`
//!   older files, default 5, so at most ~60 MB). A relative `file` is inside `data_dir`.
//! * Filter syntax: comma-separated `level` or `target=level` directives
//!   (`off|error|warn|info|debug|trace`), longest target prefix wins, e.g.
//!   `info,bbc_node::net=debug`. Bounded: at most 32 directives, 512 bytes.
//! * Targets: `bbc_node` (start-up), `bbc_node::net` (peers, handshakes, bans),
//!   `bbc_node::chain` (tip, reorgs, invalid blocks, sync progress, mempool evictions),
//!   `bbc_node::snapshot` (state snapshot save / load), `bbc_rpc` (rate-limit reports, at most
//!   one line per 10 s).
//! * Secrets are never logged: no node key seed, no admin token, no config dumps
//!   (`NodeConfig`'s `Debug` redacts the seed). Peer-controlled data is never logged as
//!   free text: only our own enums, numbers, addresses and ids. Every string value is
//!   length-capped and control characters are escaped, so a log line cannot be forged.
//! * Noisy remote-triggerable events (handshake failures, refused connections,
//!   evictions) go through a [`Budget`] so a flood cannot fill the disk; the next line
//!   that gets through reports how many were suppressed.

use serde::Deserialize;
use std::fmt::Write as _;
use std::io::Write;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};

/// Environment variable overriding `log.filter`.
pub const ENV_FILTER: &str = "BBC_LOG";
/// Environment variable overriding `log.format`.
pub const ENV_FORMAT: &str = "BBC_LOG_FORMAT";
/// Max filter string length.
const MAX_FILTER: usize = 512;
/// Max filter directives.
const MAX_DIRECTIVES: usize = 32;
/// Max characters of one logged string value.
const MAX_VALUE: usize = 512;
/// Max fields logged per event.
const MAX_FIELDS: usize = 32;

/// `[log]` section of the node config.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct LogConfig {
    /// Filter directives (see the module docs). Default `info`.
    pub filter: String,
    /// `text` (default) or `json`.
    pub format: String,
    /// Log file (`None`, default: stderr). Relative paths are inside `data_dir`.
    pub file: Option<std::path::PathBuf>,
    /// Rotate the log file when it would pass this many MiB (1..=1024, default 10).
    pub max_file_mb: u64,
    /// Rotated files kept next to it (`file.1` .. `file.N`; 0..=100, default 5).
    pub keep_files: u32,
}

impl Default for LogConfig {
    fn default() -> Self {
        LogConfig {
            filter: "info".into(),
            format: "text".into(),
            file: None,
            max_file_mb: bbc_logfile::DEFAULT_MAX_BYTES / (1024 * 1024),
            keep_files: bbc_logfile::DEFAULT_KEEP,
        }
    }
}

/// Output format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// `ts LEVEL target: message key=value ...`
    Text,
    /// One JSON object per line.
    Json,
}

impl LogConfig {
    /// Parsed format.
    pub fn parsed_format(&self) -> Result<Format, &'static str> {
        match self.format.as_str() {
            "text" => Ok(Format::Text),
            "json" => Ok(Format::Json),
            _ => Err("log.format (text or json)"),
        }
    }

    /// Validate both fields.
    pub fn validate(&self) -> Result<(), &'static str> {
        self.parsed_format()?;
        Filter::parse(&self.filter)?;
        if !(1..=1024).contains(&self.max_file_mb) {
            return Err("log.max_file_mb (1..=1024)");
        }
        if self.keep_files > bbc_logfile::MAX_KEEP {
            return Err("log.keep_files (0..=100)");
        }
        if self.file.as_ref().is_some_and(|f| f.as_os_str().is_empty()) {
            return Err("log.file (empty path)");
        }
        Ok(())
    }

    /// This config with the `BBC_LOG` / `BBC_LOG_FORMAT` environment overrides applied.
    pub fn with_env(&self) -> LogConfig {
        let mut c = self.clone();
        if let Ok(f) = std::env::var(ENV_FILTER) {
            c.filter = f;
        }
        if let Ok(f) = std::env::var(ENV_FORMAT) {
            c.format = f;
        }
        c
    }
}

/// Parsed filter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    default: LevelFilter,
    directives: Vec<(String, LevelFilter)>,
}

fn parse_level(s: &str) -> Option<LevelFilter> {
    Some(match s.trim().to_ascii_lowercase().as_str() {
        "off" => LevelFilter::OFF,
        "error" => LevelFilter::ERROR,
        "warn" => LevelFilter::WARN,
        "info" => LevelFilter::INFO,
        "debug" => LevelFilter::DEBUG,
        "trace" => LevelFilter::TRACE,
        _ => return None,
    })
}

impl Filter {
    /// Parse `level,target=level,...`.
    pub fn parse(s: &str) -> Result<Filter, &'static str> {
        if s.len() > MAX_FILTER {
            return Err("log.filter too long");
        }
        let mut f = Filter {
            default: LevelFilter::INFO,
            directives: Vec::new(),
        };
        for d in s.split(',').map(str::trim).filter(|d| !d.is_empty()) {
            if f.directives.len() >= MAX_DIRECTIVES {
                return Err("log.filter: too many directives");
            }
            match d.split_once('=') {
                None => f.default = parse_level(d).ok_or("log.filter: bad level")?,
                Some((t, l)) => {
                    let t = t.trim();
                    if t.is_empty()
                        || !t
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
                    {
                        return Err("log.filter: bad target");
                    }
                    let l = parse_level(l).ok_or("log.filter: bad level")?;
                    f.directives.push((t.to_string(), l));
                }
            }
        }
        Ok(f)
    }

    /// Level filter for `target` (longest matching directive, else the default).
    pub fn level_for(&self, target: &str) -> LevelFilter {
        let mut best: Option<(usize, LevelFilter)> = None;
        for (t, l) in &self.directives {
            let hit = target == t
                || (target.starts_with(t.as_str())
                    && target.get(t.len()..).is_some_and(|r| r.starts_with("::")));
            if hit && best.is_none_or(|(n, _)| t.len() > n) {
                best = Some((t.len(), *l));
            }
        }
        best.map_or(self.default, |(_, l)| l)
    }

    /// Whether an event at `level` for `target` is logged.
    pub fn enabled(&self, target: &str, level: &Level) -> bool {
        self.level_for(target) >= *level
    }

    fn max(&self) -> LevelFilter {
        self.directives
            .iter()
            .map(|(_, l)| *l)
            .fold(self.default, std::cmp::max)
    }
}

/// One recorded field value.
#[derive(Clone, Debug, PartialEq)]
enum Val {
    S(String),
    U(u64),
    I(i64),
    B(bool),
    F(f64),
}

/// Characters that can reorder or hide text, or render as a line break, without being
/// Unicode `Cc` (N7, R4). By category rather than a hand list: outside ASCII only
/// alphanumeric characters pass (std's Unicode tables); symbols, combining marks, format
/// and separator characters (bidi controls, zero-width, U+2028/9, variation selectors,
/// tag characters, BOM, ...) are escaped. The letters that render blank (Hangul and
/// Khmer fillers) are also escaped.
fn is_deceptive(ch: char) -> bool {
    if ch.is_ascii() {
        return false;
    }
    if matches!(
        u32::from(ch),
        0x115F | 0x1160 | 0x17B4 | 0x17B5 | 0x3164 | 0xFFA0
    ) {
        return true;
    }
    !ch.is_alphanumeric()
}

/// Cap and de-fang a string (control, bidi, invisible and line-separator characters
/// escaped as `\u{..}`, length bounded).
fn clean(s: &str) -> String {
    let mut out = String::new();
    for (n, ch) in s.chars().enumerate() {
        if n >= MAX_VALUE {
            out.push('…');
            break;
        }
        if ch.is_control() || is_deceptive(ch) {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(ch));
        } else {
            out.push(ch);
        }
    }
    out
}

#[derive(Default)]
struct Fields {
    message: Option<String>,
    kv: Vec<(&'static str, Val)>,
}

impl Fields {
    fn push(&mut self, f: &Field, v: Val) {
        if f.name() == "message" {
            if let Val::S(s) = v {
                self.message = Some(s);
            }
            return;
        }
        if self.kv.len() < MAX_FIELDS {
            self.kv.push((f.name(), v));
        }
    }
}

impl Visit for Fields {
    fn record_debug(&mut self, f: &Field, v: &dyn std::fmt::Debug) {
        let mut s = String::new();
        let _ = write!(s, "{v:?}");
        self.push(f, Val::S(clean(&s)));
    }
    fn record_str(&mut self, f: &Field, v: &str) {
        self.push(f, Val::S(clean(v)));
    }
    fn record_u64(&mut self, f: &Field, v: u64) {
        self.push(f, Val::U(v));
    }
    fn record_i64(&mut self, f: &Field, v: i64) {
        self.push(f, Val::I(v));
    }
    fn record_bool(&mut self, f: &Field, v: bool) {
        self.push(f, Val::B(v));
    }
    fn record_f64(&mut self, f: &Field, v: f64) {
        self.push(f, Val::F(v));
    }
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ` (UTC) for `d` since the Unix epoch.
pub fn rfc3339(d: Duration) -> String {
    let secs = d.as_secs();
    let ms = d.subsec_millis();
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (hh, mm, ss) = (rem / 3_600, (rem % 3_600) / 60, rem % 60);
    // Civil from days (H. Hinnant), for dates after 1970.
    let z = days.saturating_add(719_468);
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = doe
        .saturating_sub(doe / 1_460)
        .saturating_add(doe / 36_524)
        .saturating_sub(doe / 146_096)
        / 365;
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe / 4)
            .saturating_sub(yoe / 100),
    );
    let mp = doy.saturating_mul(5).saturating_add(2) / 153;
    let day = doy
        .saturating_sub(mp.saturating_mul(153).saturating_add(2) / 5)
        .saturating_add(1);
    let month = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let year = yoe
        .saturating_add(era.saturating_mul(400))
        .saturating_add(u64::from(month <= 2));
    format!("{year:04}-{month:02}-{day:02}T{hh:02}:{mm:02}:{ss:02}.{ms:03}Z")
}

fn needs_quotes(s: &str) -> bool {
    s.is_empty()
        || s.chars()
            .any(|c| c.is_whitespace() || c == '"' || c == '=' || c == '\\')
}

/// Format one event line (no trailing newline).
fn format_line(fmt: Format, ts: Duration, level: &Level, target: &str, fields: &Fields) -> String {
    let msg = fields.message.as_deref().unwrap_or("");
    match fmt {
        Format::Text => {
            let mut s = format!("{} {:>5} {}: {}", rfc3339(ts), level.as_str(), target, msg);
            for (k, v) in &fields.kv {
                let _ = match v {
                    Val::S(x) if needs_quotes(x) => write!(s, " {k}={x:?}"),
                    Val::S(x) => write!(s, " {k}={x}"),
                    Val::U(x) => write!(s, " {k}={x}"),
                    Val::I(x) => write!(s, " {k}={x}"),
                    Val::B(x) => write!(s, " {k}={x}"),
                    Val::F(x) => write!(s, " {k}={x}"),
                };
            }
            s
        }
        Format::Json => {
            let mut m = serde_json::Map::new();
            m.insert("ts".into(), rfc3339(ts).into());
            m.insert("level".into(), level.as_str().into());
            m.insert("target".into(), target.into());
            m.insert("msg".into(), msg.into());
            for (k, v) in &fields.kv {
                let jv = match v {
                    Val::S(x) => serde_json::Value::from(x.as_str()),
                    Val::U(x) => serde_json::Value::from(*x),
                    Val::I(x) => serde_json::Value::from(*x),
                    Val::B(x) => serde_json::Value::from(*x),
                    Val::F(x) => serde_json::Value::from(*x),
                };
                // Reserved keys are never overwritten by a field.
                m.entry(*k).or_insert(jv);
            }
            serde_json::Value::Object(m).to_string()
        }
    }
}

/// The subscriber: filter + format + a locked writer.
pub struct Logger<W: Write + Send + 'static> {
    filter: Filter,
    format: Format,
    out: Mutex<W>,
}

impl<W: Write + Send + 'static> Logger<W> {
    /// New logger writing lines to `out`.
    pub fn new(filter: Filter, format: Format, out: W) -> Self {
        Logger {
            filter,
            format,
            out: Mutex::new(out),
        }
    }
}

impl<W: Write + Send + 'static> Subscriber for Logger<W> {
    fn register_callsite(&self, m: &'static Metadata<'static>) -> Interest {
        if self.filter.enabled(m.target(), m.level()) {
            Interest::sometimes()
        } else {
            Interest::never()
        }
    }
    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(self.filter.max())
    }
    fn enabled(&self, m: &Metadata<'_>) -> bool {
        m.is_event() && self.filter.enabled(m.target(), m.level())
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1) // spans are not used; events carry all context
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, e: &Event<'_>) {
        let m = e.metadata();
        let mut f = Fields::default();
        e.record(&mut f);
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let mut line = format_line(self.format, ts, m.level(), m.target(), &f);
        line.push('\n');
        let mut o = self.out.lock().unwrap_or_else(|p| p.into_inner());
        let _ = o.write_all(line.as_bytes());
        let _ = o.flush();
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

/// Where `cfg.file` points (relative paths are inside `data_dir`), if set.
pub fn log_path(cfg: &LogConfig, data_dir: Option<&std::path::Path>) -> Option<std::path::PathBuf> {
    let f = cfg.file.as_ref()?;
    Some(match data_dir {
        Some(d) if f.is_relative() => d.join(f),
        _ => f.clone(),
    })
}

/// The log sink for `cfg`: stderr, or the size-rotated `log.file`.
pub fn writer(
    cfg: &LogConfig,
    data_dir: Option<&std::path::Path>,
) -> Result<Box<dyn Write + Send>, String> {
    match log_path(cfg, data_dir) {
        None => Ok(Box::new(std::io::stderr())),
        Some(p) => {
            let max = cfg.max_file_mb.saturating_mul(1024 * 1024);
            bbc_logfile::RotatingFile::open(&p, max, cfg.keep_files)
                .map(|f| Box::new(f) as Box<dyn Write + Send>)
                .map_err(|e| format!("cannot open log file {}: {e}", p.display()))
        }
    }
}

/// Install the global logger (stderr, or `log.file` with rotation). Call once, before
/// the node starts.
pub fn init(cfg: &LogConfig, data_dir: Option<&std::path::Path>) -> Result<(), String> {
    let c = cfg.with_env();
    let filter = Filter::parse(&c.filter).map_err(str::to_string)?;
    let format = c.parsed_format().map_err(str::to_string)?;
    let out = writer(&c, data_dir)?;
    tracing::subscriber::set_global_default(Logger::new(filter, format, out))
        .map_err(|_| "logger already installed".to_string())
}

/// Token bucket for log lines of remote-triggerable events.
pub struct Budget {
    per_sec: f64,
    burst: f64,
    st: Mutex<(f64, Option<Instant>, u64)>,
}

impl Budget {
    /// `burst` lines at once, refilled at `per_sec`.
    pub const fn new(per_sec: f64, burst: f64) -> Self {
        Budget {
            per_sec,
            burst,
            st: Mutex::new((burst, None, 0)),
        }
    }

    /// `Some(suppressed since the last allowed line)` if a line may be logged now.
    pub fn allow_at(&self, now: Instant) -> Option<u64> {
        let mut st = self.st.lock().unwrap_or_else(|p| p.into_inner());
        let (tokens, last, suppressed) = &mut *st;
        if let Some(l) = *last {
            let dt = now.saturating_duration_since(l).as_secs_f64();
            *tokens = (*tokens + dt * self.per_sec).min(self.burst);
        }
        *last = Some(now);
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            Some(std::mem::take(suppressed))
        } else {
            *suppressed = suppressed.saturating_add(1);
            None
        }
    }

    /// [`Self::allow_at`] now.
    pub fn allow(&self) -> Option<u64> {
        self.allow_at(Instant::now())
    }
}

/// Budget for handshake failures and refused connections (remote-triggerable).
pub static CONN_BUDGET: Budget = Budget::new(2.0, 20.0);
/// Budget for mempool eviction lines (fee-paying floods).
pub static EVICT_BUDGET: Budget = Budget::new(2.0, 20.0);
/// Peer connected / disconnected lines (a peer that keeps reconnecting, or refuses us
/// right after the handshake, cannot flood the log).
pub static PEER_BUDGET: Budget = Budget::new(5.0, 50.0);

/// Log the start-up recovery outcome.
pub fn recovery(r: &crate::chain::Recovery, took: Duration, in_memory: bool) {
    for (h, why) in &r.rejected_snapshots {
        tracing::warn!(
            target: "bbc_node::snapshot",
            height = *h,
            reason = %why,
            "state snapshot rejected"
        );
    }
    let ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX);
    match r.snapshot {
        Some(h) => tracing::info!(
            target: "bbc_node::snapshot",
            snapshot_height = h,
            tail_replayed = r.replayed,
            height = r.height,
            headers_from_log = r.headers_from_log,
            headers_from_blocks = r.headers_from_blocks,
            pow_verified = r.pow_verified,
            ms,
            "state snapshot loaded"
        ),
        None if r.height == 0 && r.replayed == 0 && r.rejected_snapshots.is_empty() => {
            if in_memory {
                tracing::info!(
                    target: "bbc_node::snapshot",
                    "in-memory preflight check (no data_dir): starting at genesis"
                );
            } else {
                tracing::info!(target: "bbc_node::snapshot", "no stored chain: starting at genesis");
            }
        }
        None => tracing::info!(
            target: "bbc_node::snapshot",
            replayed = r.replayed,
            height = r.height,
            headers_from_log = r.headers_from_log,
            headers_from_blocks = r.headers_from_blocks,
            pow_verified = r.pow_verified,
            ms,
            "recovered by full replay (no usable snapshot)"
        ),
    }
    if r.truncated {
        tracing::warn!(
            target: "bbc_node::chain",
            height = r.height,
            "stored chain could not be fully restored (missing or invalid block); continuing from the last good block"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[derive(Clone, Default)]
    pub(crate) struct Buf(pub Arc<Mutex<Vec<u8>>>);
    impl Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn filter_parsing_and_precedence() {
        let f = Filter::parse("warn,bbc_node::net=debug,bbc_node=info").unwrap();
        assert!(f.enabled("bbc_node::net", &Level::DEBUG));
        assert!(f.enabled("bbc_node::net::x", &Level::DEBUG));
        assert!(!f.enabled("bbc_node::netx", &Level::DEBUG));
        assert!(f.enabled("bbc_node::chain", &Level::INFO));
        assert!(!f.enabled("bbc_node::chain", &Level::DEBUG));
        assert!(!f.enabled("quinn", &Level::INFO));
        assert!(f.enabled("quinn", &Level::WARN));
        assert_eq!(f.max(), LevelFilter::DEBUG);
        assert!(Filter::parse("off").unwrap().level_for("x") == LevelFilter::OFF);
        for bad in [
            "loud",
            "a=b",
            "=info",
            "a b=info",
            &"x=info,".repeat(40),
            &"a".repeat(600),
        ] {
            assert!(Filter::parse(bad).is_err(), "{bad}");
        }
        assert!(
            LogConfig {
                filter: "info".into(),
                format: "xml".into(),
                ..LogConfig::default()
            }
            .validate()
            .is_err()
        );
        for (mb, keep) in [(0, 5), (1025, 5), (10, 101)] {
            let c = LogConfig {
                max_file_mb: mb,
                keep_files: keep,
                ..LogConfig::default()
            };
            assert!(c.validate().is_err(), "{mb} {keep}");
        }
        let d = LogConfig::default();
        assert_eq!(
            (d.max_file_mb, d.keep_files, d.file.is_none()),
            (10, 5, true)
        );
    }

    #[test]
    fn log_file_is_relative_to_the_data_dir_and_rotates() {
        let c = LogConfig {
            file: Some("logs/node.log".into()),
            ..LogConfig::default()
        };
        let dir = std::env::temp_dir().join(format!("bbc-node-log-{}", std::process::id()));
        assert_eq!(log_path(&c, Some(&dir)), Some(dir.join("logs/node.log")));
        assert_eq!(log_path(&c, None), Some("logs/node.log".into()));
        let abs = std::env::temp_dir().join("x.log");
        let c2 = LogConfig {
            file: Some(abs.clone()),
            ..LogConfig::default()
        };
        assert_eq!(log_path(&c2, Some(&dir)), Some(abs));
        assert_eq!(log_path(&LogConfig::default(), Some(&dir)), None);
        // The sink writes there, rotating at max_file_mb.
        let c3 = LogConfig {
            max_file_mb: 1,
            keep_files: 2,
            ..c
        };
        let mut w = writer(&c3, Some(&dir)).unwrap();
        let line = format!("{}\n", "x".repeat(1023));
        for _ in 0..2_100 {
            w.write_all(line.as_bytes()).unwrap();
        }
        w.flush().unwrap();
        let p = dir.join("logs/node.log");
        assert!(p.exists() && dir.join("logs/node.log.1").exists());
        assert!(dir.join("logs/node.log.2").exists() && !dir.join("logs/node.log.3").exists());
        assert!(std::fs::metadata(&p).unwrap().len() <= 1024 * 1024);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn timestamps_are_rfc3339_utc() {
        assert_eq!(rfc3339(Duration::from_secs(0)), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            rfc3339(Duration::from_millis(1_767_225_600_123)),
            "2026-01-01T00:00:00.123Z"
        );
        assert_eq!(
            rfc3339(Duration::from_secs(951_782_400)),
            "2000-02-29T00:00:00.000Z"
        );
        assert_eq!(
            rfc3339(Duration::from_secs(1_798_761_599)),
            "2026-12-31T23:59:59.000Z"
        );
    }

    #[test]
    fn lines_are_structured_and_cannot_be_forged() {
        let buf = Buf::default();
        let lg = Logger::new(Filter::parse("info").unwrap(), Format::Text, buf.clone());
        tracing::subscriber::with_default(lg, || {
            tracing::info!(target: "bbc_node::net", peer = 3u64, reason = "evil\nINFO fake: line", "peer banned");
            tracing::debug!(target: "bbc_node::net", "hidden");
        });
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(
            out.contains(" INFO bbc_node::net: peer banned peer=3 reason="),
            "{out}"
        );
        assert!(out.contains("\\\\u{a}") || out.contains("\\u{a}"), "{out}");

        let buf = Buf::default();
        let lg = Logger::new(Filter::parse("debug").unwrap(), Format::Json, buf.clone());
        tracing::subscriber::with_default(lg, || {
            tracing::info!(target: "bbc_node::chain", depth = 2u64, msg = "x", level = "y", "reorg");
        });
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!(v["msg"], "reorg");
        assert_eq!(v["level"], "INFO");
        assert_eq!(v["depth"], 2);
        assert_eq!(v["target"], "bbc_node::chain");
    }

    #[test]
    fn budget_limits_and_reports_suppressed() {
        let b = Budget::new(1.0, 2.0);
        let t = Instant::now();
        assert_eq!(b.allow_at(t), Some(0));
        assert_eq!(b.allow_at(t), Some(0));
        assert_eq!(b.allow_at(t), None);
        assert_eq!(b.allow_at(t), None);
        assert_eq!(b.allow_at(t + Duration::from_secs(1)), Some(2));
    }

    #[test]
    fn clean_escapes_bidi_invisible_and_line_separators() {
        let c = clean("a\u{202E}b\u{2028}c\u{2029}d\u{200B}e\u{FEFF}f\u{2066}g\u{E0041}h\u{1}i");
        assert_eq!(
            c,
            "a\\u{202e}b\\u{2028}c\\u{2029}d\\u{200b}e\\u{feff}f\\u{2066}g\\u{e0041}h\\u{1}i"
        );
        assert_eq!(clean("héllo 世界"), "héllo 世界");
        assert_eq!(
            clean("a\u{34f}\u{fe0f}\u{3164}\u{0600}\u{180b}b"),
            "a\\u{34f}\\u{fe0f}\\u{3164}\\u{600}\\u{180b}b"
        );
    }
}
