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
use std::io::{BufRead, BufReader, Read, Write};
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
    paused: bool,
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
    /// GPU hashing paused (live control).
    pub paused: bool,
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

/// Copy selected parent variables onto `cmd` after `env_clear`.
fn keep_env(cmd: &mut Command, keys: &[&str]) {
    for k in keys {
        if let Some(v) = std::env::var_os(k) {
            cmd.env(k, v);
        }
    }
}

/// Environment allowed through to a miner child after `env_clear`.
///
/// Includes GPU/library paths (`LD_LIBRARY_PATH`, `CUDA_*`, …) that the miner
/// needs. The `__wallet` helper uses the tighter [`apply_wallet_helper_env`].
pub(crate) fn apply_child_env(cmd: &mut Command) {
    cmd.env_clear();
    const KEEP: &[&str] = &[
        "PATH",
        "Path",
        "SystemRoot",
        "windir",
        "WINDIR",
        "TEMP",
        "TMP",
        "TMPDIR",
        "ComSpec",
        "COMSPEC",
        "HOME",
        "USERPROFILE",
        "USERNAME",
        "USER",
        "LOGNAME",
        "LD_LIBRARY_PATH",
        "DYLD_LIBRARY_PATH",
        "PATHEXT",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
    ];
    keep_env(cmd, KEEP);
    for (k, v) in std::env::vars_os() {
        let name = k.to_string_lossy();
        if name.starts_with("BBC_")
            || name.starts_with("CUDA_")
            || name.starts_with("NVIDIA_")
            || name.starts_with("OCL_")
            || name.starts_with("OPENCL_")
            || name.starts_with("XDG_")
        {
            cmd.env(k, v);
        }
    }
}

/// Tighter environment for the short-lived `__wallet` helper (MU2-c).
///
/// The helper briefly holds the seed, so it does not inherit `LD_LIBRARY_PATH`,
/// `DYLD_LIBRARY_PATH`, `XDG_*`, or GPU variables. Linux: `PATH`, `HOME`,
/// `TMPDIR`. Windows: those plus `SystemRoot`, `USERPROFILE`, `TEMP`/`TMP`,
/// `Path`, `PATHEXT`, and `ComSpec`.
pub(crate) fn apply_wallet_helper_env(cmd: &mut Command) {
    cmd.env_clear();
    const KEEP: &[&str] = &[
        "PATH",
        "Path",
        "HOME",
        "TMPDIR",
        "TEMP",
        "TMP",
        "SystemRoot",
        "windir",
        "WINDIR",
        "USERPROFILE",
        "ComSpec",
        "COMSPEC",
        "PATHEXT",
    ];
    keep_env(cmd, KEEP);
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
            paused: false,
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
        apply_child_env(&mut cmd);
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
        g.paused = false;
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
        self.send_control(settings.gpu_usage, false);
        let me = self.clone();
        std::thread::spawn(move || me.monitor(run_id));
        Ok(())
    }

    /// Push a live GPU usage / pause change to the running miner. No-op if idle.
    pub fn send_control(&self, gpu_usage: u8, paused: bool) {
        let line = bbc_miner::usage::control_line(gpu_usage, paused);
        let mut g = lock(&self.inner);
        g.paused = paused;
        if let Some(stdin) = g.child.as_mut().and_then(|c| c.stdin.as_mut()) {
            let _ = writeln!(stdin, "{line}");
            let _ = stdin.flush();
        }
    }

    /// Whether the running miner is paused.
    pub fn is_paused(&self) -> bool {
        lock(&self.inner).paused
    }

    fn read_stdout(&self, run_id: u64, out: std::process::ChildStdout) {
        drain_lines(out, |line| {
            let mut g = lock(&self.inner);
            if g.run_id != run_id {
                return false;
            }
            match serde_json::from_str::<serde_json::Value>(&line) {
                Ok(v) => {
                    if let Some((level, msg)) = g.stats.apply(&v) {
                        g.log(level, &msg);
                    }
                }
                Err(_) => g.log("info", &line),
            }
            true
        });
    }

    fn read_stderr(&self, run_id: u64, err: std::process::ChildStderr) {
        drain_lines(err, |line| {
            let mut g = lock(&self.inner);
            if g.run_id != run_id {
                return false;
            }
            g.log("warn", &line);
            true
        });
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
    /// The state lock is released before `wait()`, so a child stuck in a driver
    /// call cannot block the rest of the API.
    pub fn stop(&self) {
        let child = {
            let mut g = lock(&self.inner);
            let c = g.child.take();
            if c.is_some() {
                g.state = RunState::Stopped(None);
                g.paused = false;
                g.message = Some("Mining stopped.".into());
                g.log("info", "Mining stopped.");
            }
            c
        };
        if let Some(mut c) = child {
            let _ = c.kill();
            let _ = c.wait();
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
            paused: g.paused,
        }
    }
}

fn drain_lines(r: impl Read, mut on_line: impl FnMut(String) -> bool) {
    let mut reader = BufReader::new(r);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                if buf.len() > 4096 {
                    buf.truncate(4096);
                }
                while buf.last() == Some(&b'\n') || buf.last() == Some(&b'\r') {
                    buf.pop();
                }
                let line = String::from_utf8_lossy(&buf).into_owned();
                if !on_line(line) {
                    // Keep draining so the child cannot block on a full pipe.
                    let mut sink = [0u8; 8192];
                    loop {
                        match reader.read(&mut sink) {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {}
                        }
                    }
                }
            }
        }
    }
}

fn threads_label(n: usize) -> String {
    if n == 0 { "all".into() } else { n.to_string() }
}

/// Entry point of the child (`bbc-miner-ui __miner <bbc-miner args>`): watch stdin so the
/// child ends with its parent, apply live GPU usage / pause lines, then run the miner CLI.
pub fn run_child(args: &[String]) -> i32 {
    std::thread::spawn(|| {
        let stdin = std::io::stdin();
        let mut reader = BufReader::new(stdin);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => std::process::exit(0),
                Ok(_) => bbc_miner::usage::apply_control_line(&line),
            }
        }
    });
    if !bbc_miner_gpu::host::harden_dll_search() {
        eprintln!("warning: {}", bbc_miner_gpu::host::DLL_HARDEN_FAILED);
    }
    bbc_miner::cli::run(args)
}
