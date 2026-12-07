//! Runs the miner as a child process of this same executable and watches it.
//!
//! The child is `bbc-miner-ui __miner mine --address ... --json`: it executes
//! `bbc_miner::cli::run`, i.e. exactly the `bbc-miner` binary's code (CPU/GPU backends,
//! template checks, DLL hardening). The UI reads its JSON telemetry from stdout and its
//! diagnostics from stderr. The child gets the public address only. Its stdin is a pipe
//! that the child watches: when this process dies for any reason the pipe closes and the
//! child exits, so a crashed or killed UI never leaves a miner running.

use crate::settings::Settings;
use crate::stats::{Stats, clean, exit_message};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Log lines kept.
pub const MAX_LOG_LINES: usize = 300;
/// Longest log line.
const MAX_LINE: usize = 300;

/// One log line shown in the UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogLine {
    /// Increasing sequence number.
    pub seq: u64,
    /// Unix seconds.
    pub ts: u64,
    /// `info`, `ok`, `warn` or `error`.
    pub level: &'static str,
    /// Text (printable, truncated).
    pub msg: String,
}

/// Run state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunState {
    /// Never started in this session.
    Idle,
    /// Child process running.
    Running,
    /// Ended; exit code if known (`None` when stopped by the user).
    Stopped(Option<i32>),
}

#[derive(Debug)]
struct Inner {
    child: Option<Child>,
    run_id: u64,
    state: RunState,
    started: Option<Instant>,
    stats: Stats,
    logs: VecDeque<LogLine>,
    seq: u64,
    message: Option<String>,
}

/// Snapshot for the API.
#[derive(Clone, Debug)]
pub struct Snapshot {
    /// Run state.
    pub state: RunState,
    /// Plain-language reason for the last stop.
    pub message: Option<String>,
    /// Seconds since start while running.
    pub uptime_secs: u64,
    /// Statistics of the current or last run.
    pub stats: Stats,
    /// Log lines.
    pub logs: Vec<LogLine>,
}

/// The miner supervisor. Cheap to clone (shared state).
#[derive(Clone, Debug)]
pub struct Supervisor {
    inner: Arc<Mutex<Inner>>,
    exe: std::path::PathBuf,
}

fn lock(m: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Inner {
    fn log(&mut self, level: &'static str, msg: &str) {
        self.seq = self.seq.saturating_add(1);
        if self.logs.len() >= MAX_LOG_LINES {
            self.logs.pop_front();
        }
        self.logs.push_back(LogLine {
            seq: self.seq,
            ts: now_secs(),
            level,
            msg: clean(msg, MAX_LINE),
        });
    }
}

impl Supervisor {
    /// New supervisor that spawns `exe` (normally `std::env::current_exe()`).
    pub fn new(exe: std::path::PathBuf) -> Self {
        let mut inner = Inner {
            child: None,
            run_id: 0,
            state: RunState::Idle,
            started: None,
            stats: Stats::default(),
            logs: VecDeque::new(),
            seq: 0,
            message: None,
        };
        inner.log(
            "info",
            "Ready. Choose a payout address and press Start mining.",
        );
        Supervisor {
            inner: Arc::new(Mutex::new(inner)),
            exe,
        }
    }

    /// Whether a miner process is running.
    pub fn is_running(&self) -> bool {
        lock(&self.inner).state == RunState::Running
    }

    /// Add an app-level log line.
    pub fn log(&self, level: &'static str, msg: &str) {
        lock(&self.inner).log(level, msg);
    }

    /// Start mining with `settings` (already validated by the caller).
    pub fn start(&self, settings: &Settings) -> Result<(), String> {
        let args = settings.miner_args()?;
        let mut g = lock(&self.inner);
        if g.state == RunState::Running {
            return Err("the miner is already running".into());
        }
        let mut cmd = Command::new(&self.exe);
        cmd.arg("__miner")
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // CREATE_NO_WINDOW: no extra console window for the child.
            cmd.creation_flags(0x0800_0000);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("could not start the miner: {e}"))?;
        g.run_id = g.run_id.saturating_add(1);
        let run_id = g.run_id;
        g.stats = Stats::default();
        g.started = Some(Instant::now());
        g.message = None;
        g.state = RunState::Running;
        let shown = match settings.backend.as_str() {
            "cpu" => format!("CPU, {} threads", threads_label(settings.threads)),
            b => format!("{b}, device {}", settings.device),
        };
        g.log(
            "info",
            &format!("Starting the miner ({shown}) on {}", settings.network),
        );
        if let Some(out) = child.stdout.take() {
            let me = self.clone();
            std::thread::spawn(move || me.read_stdout(run_id, out));
        }
        if let Some(err) = child.stderr.take() {
            let me = self.clone();
            std::thread::spawn(move || me.read_stderr(run_id, err));
        }
        g.child = Some(child);
        drop(g);
        let me = self.clone();
        std::thread::spawn(move || me.monitor(run_id));
        Ok(())
    }

    fn read_stdout(&self, run_id: u64, out: std::process::ChildStdout) {
        for line in BufReader::new(out.take(1 << 24))
            .lines()
            .map_while(Result::ok)
        {
            let mut g = lock(&self.inner);
            if g.run_id != run_id {
                return;
            }
            match serde_json::from_str::<serde_json::Value>(&line) {
                Ok(v) => {
                    if let Some((level, msg)) = g.stats.apply(&v) {
                        g.log(level, &msg);
                    }
                }
                Err(_) => g.log("info", &line),
            }
        }
    }

    fn read_stderr(&self, run_id: u64, err: std::process::ChildStderr) {
        for line in BufReader::new(err.take(1 << 22))
            .lines()
            .map_while(Result::ok)
        {
            let mut g = lock(&self.inner);
            if g.run_id != run_id {
                return;
            }
            g.log("warn", &line);
        }
    }

    /// Notice the child exiting by itself.
    fn monitor(&self, run_id: u64) {
        loop {
            std::thread::sleep(Duration::from_millis(250));
            let mut g = lock(&self.inner);
            if g.run_id != run_id || g.state != RunState::Running {
                return;
            }
            let status = match g.child.as_mut().map(Child::try_wait) {
                Some(Ok(Some(st))) => st,
                Some(Ok(None)) => continue,
                _ => {
                    g.child = None;
                    g.state = RunState::Stopped(None);
                    g.message = Some("The miner process disappeared.".into());
                    return;
                }
            };
            g.child = None;
            let code = status.code().unwrap_or(-1);
            g.state = RunState::Stopped(Some(code));
            let msg = exit_message(code);
            g.message = Some(msg.into());
            let level = if code == 0 { "info" } else { "error" };
            g.log(level, msg);
            return;
        }
    }

    /// Stop mining (kills the child). Safe to call when nothing runs.
    pub fn stop(&self) {
        let mut g = lock(&self.inner);
        if let Some(mut c) = g.child.take() {
            let _ = c.kill();
            let _ = c.wait();
            g.state = RunState::Stopped(None);
            g.message = Some("Mining stopped.".into());
            g.log("info", "Mining stopped.");
        }
    }

    /// Consistent view for the API.
    pub fn snapshot(&self) -> Snapshot {
        let g = lock(&self.inner);
        Snapshot {
            state: g.state.clone(),
            message: g.message.clone(),
            uptime_secs: if g.state == RunState::Running {
                g.started.map_or(0, |s| s.elapsed().as_secs())
            } else {
                0
            },
            stats: g.stats.clone(),
            logs: g.logs.iter().cloned().collect(),
        }
    }
}

fn threads_label(n: usize) -> String {
    if n == 0 { "all".into() } else { n.to_string() }
}

/// Entry point of the child (`bbc-miner-ui __miner <bbc-miner args>`): watch stdin so the
/// child ends with its parent, then run the real miner CLI.
pub fn run_child(args: &[String]) -> i32 {
    std::thread::spawn(|| {
        let mut buf = [0u8; 64];
        let mut stdin = std::io::stdin();
        loop {
            match std::io::Read::read(&mut stdin, &mut buf) {
                Ok(0) | Err(_) => std::process::exit(0),
                Ok(_) => {}
            }
        }
    });
    if !bbc_miner_gpu::host::harden_dll_search() {
        eprintln!("warning: {}", bbc_miner_gpu::host::DLL_HARDEN_FAILED);
    }
    bbc_miner::cli::run(args)
}

use std::io::Read as _;
