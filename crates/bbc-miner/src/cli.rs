//! Command line: `mine`, `bench`, `selftest`, `kernel`, `info`.
//!
//! Agent-friendly by design: `--json` gives one telemetry object per line on stdout,
//! exit codes are stable ([`crate::error::exit`]), and `info --json` describes the
//! binary (algorithm, networks, parameters, exit codes, compiled backends).

use crate::MinerError;
use crate::cpu::{CpuMiner, Outcome, Stats};
use crate::error::exit;
use crate::job::{Job, WorkPolicy, hex32, parse_hex32};
use crate::rpc::{RpcClient, parse_url};
use crate::telemetry::{Check, Event, Out};
use crate::usage::{
    self, GPU_PACE_PIECE, GPU_USAGE_DEFAULT, LIVE, PaceWake, idle_after, interruptible_wait,
    parse_gpu_usage, scale_batch,
};
use bbc_crypto::{Address, Hash32, Network};
use bbc_miner_gpu::host::{self, GpuMiner};
use bbc_miner_gpu::kernel::{self, Backend, KernelConfig};
use bbc_pow::progpow::{self, ProgPowConfig, ProgPowParams};
use bbc_pow::{PowAlgorithm, ProgPow094};
use bbc_types::params::{ChainParams, PowKind};
use bbc_types::{BlockHeader, U256};
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Usage text.
pub const USAGE: &str = "\
bbc-miner: Blazar Bot Chain miner (mainnet bbc1... only in a build that pins the mainnet genesis)

USAGE:
  bbc-miner mine --address <bbc1...|tbbc1...|rbbc1...> [--rpc http://127.0.0.1:8645/rpc]
                 [--backend cpu|cuda|opencl] [--device N] [--threads N]
                 [--gpu-usage 10..100] [--control-stdin]
                 [--max-blocks N] [--max-seconds S] [--poll-ms MS] [--max-retries N]
                 [--genesis-hash HEX] [--nvrtc PATH] [--json]
                 [--log-file PATH] [--log-max-mb N] [--log-keep N]
  bbc-miner bench [--algo progpow|dev] [--backend cpu|cuda|opencl] [--device N] [--nvrtc PATH]
                  [--threads N] [--seconds S] [--height H]
                  [--params bbc|ref|cnt_cache=12,cnt_math=20,cnt_dag=64,period=4,dag_mib=3072,cache_mib=48]
                  [--json]
  bbc-miner selftest [--threads N] [--json]
  bbc-miner kernel --backend cuda|opencl [--height H]      (print the generated kernel)
  bbc-miner kernel --check [--height H] [--cases N] [--json] (CPU check vs the verifier)
  bbc-miner devices --backend cuda|opencl [--nvrtc PATH] [--json]
  bbc-miner info [--json]
  bbc-miner --version | --help

--log-file: also append every event as a JSON line to PATH, rotated by size
(--log-max-mb, default 10; --log-keep older files, default 5).

--gpu-usage: GPU duty cycle, 10..=100 (default 100). 100 is full speed with no extra
sleep. Lower values scale each dispatch and pause between batches so the desktop stays
responsive. --control-stdin: read JSON lines from stdin (gpu_usage and paused fields)
to change usage or pause while mining.

The miner needs only a payout ADDRESS. It never asks for, reads or stores a private key.
--rpc must be a loopback address (plain HTTP); tunnel a remote node to localhost.
Every template is checked: network, chain id, genesis, algorithm, the header fields and
that every coinbase output (if any) pays --address. Height 0 is refused. An empty coinbase is accepted only when the block subsidy is below the dust floor, and any non-empty output below that floor (including zero) is refused. --nvrtc: absolute path to the CUDA 12 NVRTC
library or its directory (else BBC_NVRTC_PATH, then CUDA_PATH; see docs/MINING.md).
Exit codes: 0 ok, 2 usage, 3 config, 4 node unreachable, 5 node rejected, 6 pow/self-test,
7 backend unavailable.";

/// Parsed flags: `--name value` pairs and bare `--switch`es.
#[derive(Debug, Default)]
pub struct Flags {
    pairs: Vec<(String, String)>,
    switches: Vec<String>,
}

const SWITCHES: [&str; 5] = [
    "--json",
    "--allow-remote",
    "--check",
    "--help",
    "--control-stdin",
];

impl Flags {
    /// Parse `args` (after the subcommand).
    pub fn parse(args: &[String], allowed: &[&str]) -> Result<Flags, MinerError> {
        let mut f = Flags::default();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if !allowed.contains(&a.as_str()) {
                return Err(MinerError::Usage(format!("unknown flag {a}")));
            }
            if SWITCHES.contains(&a.as_str()) {
                f.switches.push(a.clone());
            } else {
                let v = it
                    .next()
                    .ok_or_else(|| MinerError::Usage(format!("{a} needs a value")))?;
                f.pairs.push((a.clone(), v.clone()));
            }
        }
        Ok(f)
    }
    /// Value of `--name`.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.pairs
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    /// Whether `--switch` was given.
    pub fn has(&self, name: &str) -> bool {
        self.switches.iter().any(|s| s == name)
    }
    /// Parsed number, or `default`.
    pub fn num<T: core::str::FromStr>(&self, name: &str, default: T) -> Result<T, MinerError> {
        match self.get(name) {
            None => Ok(default),
            Some(v) => v
                .parse()
                .map_err(|_| MinerError::Usage(format!("{name}: bad number {v:?}"))),
        }
    }
}

/// Network of a payout address, from its bech32m prefix. Mainnet (`bbc1...`) only in a
/// build that pins the mainnet genesis ([`bbc_types::params::mainnet_launched`]).
pub fn payout(addr: &str) -> Result<(Network, Address), MinerError> {
    for n in [Network::Testnet, Network::Regtest] {
        if let Ok(a) = Address::decode(addr, n) {
            return Ok((n, a));
        }
    }
    if let Ok(a) = Address::decode(addr, Network::Mainnet)
        && bbc_types::params::mainnet_launched()
    {
        return Ok((Network::Mainnet, a));
    }
    if Address::decode(addr, Network::Mainnet).is_ok() {
        return Err(MinerError::Config(
            "this is a mainnet (bbc1...) address, but BBC mainnet is not launched; mine on \
             testnet with a tbbc1... address"
                .into(),
        ));
    }
    Err(MinerError::Config(
        "payout address is not a valid BBC bech32m address (tbbc1... testnet, rbbc1... regtest)"
            .into(),
    ))
}

/// Network name used in telemetry and getwork.
pub fn network_name(n: Network) -> &'static str {
    match n {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Regtest => "regtest",
    }
}

/// Chain parameters for a mining network.
pub fn chain_params(n: Network) -> ChainParams {
    match n {
        Network::Regtest => ChainParams::regtest(),
        Network::Testnet => ChainParams::testnet(),
        // `payout` returns Mainnet only when this build pins the mainnet genesis.
        Network::Mainnet => ChainParams::mainnet(),
    }
}

/// Telemetry algorithm label.
pub fn algo_name(p: &ChainParams) -> &'static str {
    p.pow.algo_name()
}

fn backend_of(f: &Flags) -> Result<Option<Backend>, MinerError> {
    match f.get("--backend").unwrap_or("cpu") {
        "cpu" => Ok(None),
        "cuda" => Ok(Some(Backend::Cuda)),
        "opencl" => Ok(Some(Backend::OpenCl)),
        b => Err(MinerError::Usage(format!("unknown backend {b}"))),
    }
}

fn backend_name(b: Option<Backend>) -> &'static str {
    match b {
        None | Some(Backend::HostC) => "cpu",
        Some(Backend::Cuda) => "cuda",
        Some(Backend::OpenCl) => "opencl",
    }
}

fn gpu_err(e: host::GpuError) -> MinerError {
    MinerError::Backend(e.to_string())
}

/// Random nonce start, so several rigs paying the same address do not repeat work.
fn random_start() -> u64 {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    RandomState::new().hash_one((t, std::process::id()))
}

/// Parse `--params`.
pub fn parse_params(spec: &str) -> Result<ProgPowParams, MinerError> {
    let mut p = progpow::PROGPOW_BBC_PROPOSED;
    match spec {
        "bbc" => return Ok(p),
        "ref" => return Ok(progpow::PROGPOW_REFERENCE_0_9_4),
        _ => {}
    }
    let bad = |m: &str| MinerError::Usage(format!("--params: {m}"));
    for kv in spec.split(',') {
        let (k, v) = kv
            .split_once('=')
            .ok_or_else(|| bad("expected key=value"))?;
        let n: u64 = v.parse().map_err(|_| bad("bad number"))?;
        let n32 = u32::try_from(n).map_err(|_| bad("value too large"))?;
        match k {
            "cnt_cache" => p.cnt_cache = n32,
            "cnt_math" => p.cnt_math = n32,
            "cnt_dag" => p.cnt_dag = n32,
            "period" => p.period_length = n,
            "epoch_length" => p.epoch_length = n,
            "dag_mib" => p.dataset_bytes_init = n.checked_mul(1 << 20).ok_or_else(|| bad("dag"))?,
            "dag_growth_mib" => {
                p.dataset_bytes_growth = n.checked_mul(1 << 20).ok_or_else(|| bad("growth"))?;
            }
            "cache_mib" => {
                p.cache_bytes_init = n.checked_mul(1 << 20).ok_or_else(|| bad("cache"))?
            }
            _ => return Err(bad("unknown key")),
        }
    }
    progpow::check_params(&p).map_err(|_| bad("parameters out of the verifier's allowed range"))?;
    Ok(p)
}

/// Run the CLI; returns the process exit code.
pub fn run(args: &[String]) -> i32 {
    let json = args.iter().any(|a| a == "--json");
    let out = Out { json };
    let (cmd, rest) = match args.split_first() {
        Some((c, r)) => (c.as_str(), r),
        None => ("help", &[][..]),
    };
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return exit::OK;
    }
    let r = match cmd {
        "--version" | "-V" | "version" => {
            println!(
                "bbc-miner {} {}",
                env!("CARGO_PKG_VERSION"),
                bbc_types::params::build_info()
            );
            Ok(exit::OK)
        }
        "mine" => mine(rest, out),
        "bench" => bench(rest, out),
        "selftest" => selftest(rest, out),
        "kernel" => kernel_cmd(rest, out),
        "devices" => devices_cmd(rest, out),
        "info" => info(rest),
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(exit::OK)
        }
        c => Err(MinerError::Usage(format!("unknown command {c}"))),
    };
    match r {
        Ok(code) => code,
        Err(e) => {
            out.emit(&Event::Error {
                kind: e.kind().into(),
                message: e.to_string(),
                retry_ms: None,
                fatal: true,
                exit_code: Some(e.exit_code()),
            });
            if matches!(e, MinerError::Usage(_)) && !json {
                eprintln!("{USAGE}");
            }
            e.exit_code()
        }
    }
}

enum Engine {
    Cpu(CpuMiner),
    Gpu {
        dev: Box<dyn GpuMiner>,
        cfg: ProgPowConfig,
        verifier: Arc<dyn PowAlgorithm>,
    },
}

impl Engine {
    fn device(&self) -> String {
        match self {
            Engine::Cpu(_) => "cpu".into(),
            Engine::Gpu { dev, .. } => dev.name(),
        }
    }

    fn threads(&self) -> u64 {
        match self {
            Engine::Cpu(m) => u64::try_from(m.threads()).unwrap_or(1),
            Engine::Gpu { .. } => 1,
        }
    }

    /// Search `count` nonces; returns a re-verified solution if any.
    fn search(
        &mut self,
        job: &Job,
        start: u64,
        count: u64,
        stats: &Stats,
    ) -> Result<Option<crate::Solution>, MinerError> {
        match self {
            Engine::Cpu(m) => match m.search(job, start, count, &AtomicBool::new(false), stats)? {
                Outcome::Found(s) => Ok(Some(s)),
                Outcome::Exhausted | Outcome::Stopped => Ok(None),
            },
            Engine::Gpu { dev, cfg, verifier } => {
                dev.prepare(cfg, job.height).map_err(gpu_err)?;
                let hits = dev
                    .search(
                        &job.pow_preimage.0,
                        start,
                        count,
                        host::target_hi64(&job.target.to_be_bytes::<32>()),
                    )
                    .map_err(gpu_err)?;
                dev.take_overflow().warn_stderr();
                stats.hashes.fetch_add(count, Ordering::Relaxed);
                for nonce in hits {
                    // The GPU only proposes nonces; the CPU verifier decides.
                    let out = verifier.evaluate(&job.pow_preimage, job.height, nonce)?;
                    if let Some(s) = job.verify(verifier.as_ref(), nonce, &out.mix_hash) {
                        return Ok(Some(s));
                    }
                }
                Ok(None)
            }
        }
    }
}

/// GPU options from the environment plus `--nvrtc`.
fn gpu_options(f: &Flags) -> host::GpuOptions {
    host::GpuOptions {
        nvrtc_path: f.get("--nvrtc").map(std::path::PathBuf::from),
        ..host::GpuOptions::from_env()
    }
}

fn engine(f: &Flags, params: &ChainParams) -> Result<Engine, MinerError> {
    let verifier: Arc<dyn PowAlgorithm> = Arc::from(bbc_pow::verifier_for(params)?);
    match backend_of(f)? {
        None => Ok(Engine::Cpu(CpuMiner::new(
            verifier,
            f.num("--threads", 0usize)?,
        ))),
        Some(b) => {
            if params.pow != PowKind::ProgPow094 {
                return Err(MinerError::Config(
                    "GPU backends mine ProgPoW (testnet), not regtest dev PoW".into(),
                ));
            }
            let dev =
                host::open_with(b, f.num("--device", 0usize)?, &gpu_options(f)).map_err(gpu_err)?;
            Ok(Engine::Gpu {
                dev,
                cfg: progpow::bbc_config(params.progpow),
                verifier,
            })
        }
    }
}

fn job_event(job: &Job, params: &ChainParams) -> Event {
    let pp = params.pow == PowKind::ProgPow094;
    Event::Job {
        template: hex32(&job.template.0),
        height: job.height,
        epoch: pp.then(|| {
            job.height
                .checked_div(params.progpow.epoch_length)
                .unwrap_or(0)
        }),
        period: pp.then(|| kernel::prog_seed_of(&params.progpow, job.height)),
        target: hex32(&job.target.to_be_bytes::<32>()),
    }
}

fn mine(args: &[String], out: Out) -> Result<i32, MinerError> {
    let f = Flags::parse(
        args,
        &[
            "--address",
            "--rpc",
            "--backend",
            "--device",
            "--threads",
            "--gpu-usage",
            "--control-stdin",
            "--max-blocks",
            "--max-seconds",
            "--poll-ms",
            "--max-retries",
            "--allow-remote",
            "--genesis-hash",
            "--nvrtc",
            "--json",
            "--log-file",
            "--log-max-mb",
            "--log-keep",
        ],
    )?;
    if let Some(v) = f.get("--gpu-usage") {
        parse_gpu_usage(v)?;
    }
    if let Some(path) = f.get("--log-file") {
        let mb: u64 = f.num("--log-max-mb", 10u64)?;
        let keep: u32 = f.num("--log-keep", bbc_logfile::DEFAULT_KEEP)?;
        if !(1..=1024).contains(&mb) || keep > bbc_logfile::MAX_KEEP {
            return Err(MinerError::Usage(
                "--log-max-mb 1..=1024, --log-keep 0..=100".into(),
            ));
        }
        crate::telemetry::log_to_file(path, mb.saturating_mul(1024 * 1024), keep)
            .map_err(|e| MinerError::Config(format!("--log-file {path}: {e}")))?;
    } else if f.get("--log-max-mb").is_some() || f.get("--log-keep").is_some() {
        return Err(MinerError::Usage(
            "--log-max-mb / --log-keep need --log-file".into(),
        ));
    }
    if f.has("--allow-remote") {
        return Err(MinerError::Config(
            "--allow-remote was removed: getwork is plain HTTP and is only allowed to a \
             loopback address; tunnel a remote node to localhost instead (docs/MINING-RPC.md)"
                .into(),
        ));
    }
    let addr = f.get("--address").ok_or_else(|| {
        MinerError::Usage("--address is required (a payout address, never a key)".into())
    })?;
    let (net, payout_addr) = payout(addr)?;
    let params = chain_params(net);
    let rpc_url = f.get("--rpc").unwrap_or("http://127.0.0.1:8645/rpc");
    let client = RpcClient::new(parse_url(rpc_url)?, Duration::from_secs(10));
    let mut policy = WorkPolicy {
        network: network_name(net),
        payout_network: net,
        chain_id: params.chain_id,
        algo: algo_name(&params),
        epoch_length: params.progpow.epoch_length,
        payout: payout_addr,
        genesis: expected_genesis(net, f.get("--genesis-hash"))?,
    };
    let max_blocks: u64 = f.num("--max-blocks", 0)?;
    let max_secs: u64 = f.num("--max-seconds", 0)?;
    let poll = Duration::from_millis(f.num("--poll-ms", 2000u64)?.clamp(100, 60_000));
    let max_retries: u64 = f.num("--max-retries", u64::MAX)?;
    let gpu_usage = match f.get("--gpu-usage") {
        None => GPU_USAGE_DEFAULT,
        Some(v) => parse_gpu_usage(v)?,
    };
    LIVE.set_gpu_usage(gpu_usage);
    LIVE.set_paused(false);
    if f.has("--control-stdin") {
        spawn_control_stdin();
    }
    let mut eng = engine(&f, &params)?;
    let gpu = matches!(eng, Engine::Gpu { .. });
    out.emit(&Event::Start {
        version: env!("CARGO_PKG_VERSION").into(),
        backend: backend_name(backend_of(&f)?).into(),
        threads: eng.threads(),
        network: network_name(net).into(),
        algo: algo_name(&params).into(),
        payout: addr.into(),
        rpc: rpc_url.into(),
    });

    let stats = Stats::default();
    let started = Instant::now();
    let (mut found, mut accepted, mut invalid, mut failures) = (0u64, 0u64, 0u64, 0u64);
    let mut current: Option<Job> = None;
    let mut nonce = random_start();
    let mut chunk: u64 = eng.threads().saturating_mul(32);
    let (mut last_report, mut last_hashes) = (Instant::now(), 0u64);
    let stop = |reason: &str, s: &Stats, found, accepted| Event::Stop {
        reason: reason.into(),
        hashes: s.hashes(),
        found,
        accepted,
    };
    loop {
        if max_secs > 0 && started.elapsed() >= Duration::from_secs(max_secs) {
            out.emit(&stop("max_seconds", &stats, found, accepted));
            return Ok(exit::OK);
        }
        let job = match client.get_work(addr, &policy) {
            Ok(w) => {
                failures = 0;
                // Trust on first use: later templates must come from the same chain.
                policy.genesis.get_or_insert(w.genesis);
                w.job
            }
            Err(e) => {
                let retryable = match &e {
                    MinerError::Transport(_) => true,
                    // Method missing or params refused will not fix themselves.
                    MinerError::Rpc { code, .. } => *code != -32601 && *code != -32602,
                    _ => false,
                };
                failures = failures.saturating_add(1);
                if !retryable || failures > max_retries {
                    return Err(e);
                }
                let shift = u32::try_from(failures.min(6)).unwrap_or(6);
                let wait = 500u64.saturating_mul(1 << shift).min(30_000);
                out.emit(&Event::Error {
                    kind: e.kind().into(),
                    message: e.to_string(),
                    retry_ms: Some(wait),
                    fatal: false,
                    exit_code: None,
                });
                std::thread::sleep(Duration::from_millis(wait));
                continue;
            }
        };
        if current != Some(job) {
            out.emit(&job_event(&job, &params));
            current = Some(job);
            nonce = random_start();
        }
        if LIVE.stop_requested() {
            out.emit(&stop("signal", &stats, found, accepted));
            return Ok(exit::OK);
        }
        if gpu && LIVE.paused() {
            let _ = pace_until(
                Duration::from_millis(200),
                &client,
                addr,
                &policy,
                current.as_ref(),
                LIVE.generation(),
            );
            if last_report.elapsed() >= Duration::from_secs(10) {
                emit_hashrate(&out, &stats, &mut last_report, &mut last_hashes, gpu);
            }
            continue;
        }
        let usage = if gpu { LIVE.gpu_usage() } else { 100 };
        bbc_miner_gpu::layout::set_gpu_usage(usage);
        let t0 = Instant::now();
        let before = stats.hashes();
        let sol = if gpu && usage < 100 {
            search_paced(
                &mut eng, &job, &mut nonce, chunk, usage, &stats, &client, addr, &policy,
            )?
        } else {
            let sol = eng.search(&job, nonce, chunk, &stats)?;
            nonce = nonce.wrapping_add(chunk);
            sol
        };
        // Size the next chunk to about one poll interval. Paced GPU runs include idle
        // gaps in wall time, so keep the previous chunk instead of shrinking it.
        let done = stats.hashes().saturating_sub(before).max(1);
        let el = t0.elapsed().as_secs_f64().max(1e-3);
        let paced = gpu && usage < 100;
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss
        )]
        let next = (done as f64 / el * poll.as_secs_f64()) as u64;
        if !paced {
            chunk = next.clamp(eng.threads().max(1), 1 << 32);
        }
        if last_report.elapsed() >= Duration::from_secs(10) {
            emit_hashrate(&out, &stats, &mut last_report, &mut last_hashes, gpu);
        }
        if let Some(sol) = sol {
            found = found.saturating_add(1);
            out.emit(&Event::Found {
                template: hex32(&job.template.0),
                height: job.height,
                nonce: sol.nonce.to_string(),
                mix: hex32(&sol.mix.0),
            });
            let Some((status, uncertain)) = submit_with_retry(&client, &job, &sol, out)? else {
                continue; // could not deliver this one; keep mining (R-T6-L6)
            };
            out.emit(&Event::Submit {
                template: hex32(&job.template.0),
                nonce: sol.nonce.to_string(),
                status: status.clone(),
            });
            match status.as_str() {
                "accepted" => accepted = accepted.saturating_add(1),
                "invalid" if !counts_as_invalid(&status, uncertain) => {
                    // An earlier attempt may have delivered this solution already; a
                    // re-submitted duplicate is not evidence of a parameter mismatch.
                    out.emit(&Event::Error {
                        kind: "rpc".into(),
                        message: "node answered invalid to a re-sent solution whose first \
                                  attempt had an unknown outcome; not counted as a mismatch"
                            .into(),
                        retry_ms: None,
                        fatal: false,
                        exit_code: None,
                    });
                }
                "invalid" => {
                    invalid = invalid.saturating_add(1);
                    if invalid >= 3 {
                        return Err(MinerError::Pow(
                            "node rejected 3 locally verified solutions: chain parameters differ between miner and node".into(),
                        ));
                    }
                }
                _ => {}
            }
            if max_blocks > 0 && accepted >= max_blocks {
                out.emit(&stop("max_blocks", &stats, found, accepted));
                return Ok(exit::OK);
            }
        }
    }
}

fn spawn_control_stdin() {
    std::thread::spawn(|| {
        let stdin = std::io::stdin();
        let mut reader = std::io::BufReader::new(stdin);
        let mut line = String::new();
        loop {
            line.clear();
            match std::io::BufRead::read_line(&mut reader, &mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => usage::apply_control_line(&line),
            }
        }
    });
}

fn emit_hashrate(
    out: &Out,
    stats: &Stats,
    last_report: &mut Instant,
    last_hashes: &mut u64,
    gpu: bool,
) {
    let secs = last_report.elapsed().as_secs_f64();
    let h = stats.hashes();
    #[allow(clippy::cast_precision_loss)]
    let rate = h.saturating_sub(*last_hashes) as f64 / secs.max(1e-9);
    out.emit(&Event::Hashrate {
        hashes: h,
        seconds: secs,
        hashrate: rate,
        gpu_usage: gpu.then_some(LIVE.gpu_usage()),
        paused: gpu.then_some(LIVE.paused()),
    });
    *last_report = Instant::now();
    *last_hashes = h;
}

/// Wait `idle`, waking early on a new template, a live-control change, pause or stop.
fn pace_until(
    idle: Duration,
    client: &RpcClient,
    addr: &str,
    policy: &WorkPolicy<'_>,
    current: Option<&Job>,
    stamp: u64,
) -> PaceWake {
    let mut last_poll = Instant::now()
        .checked_sub(Duration::from_millis(200))
        .unwrap_or_else(Instant::now);
    interruptible_wait(idle, || {
        if LIVE.stop_requested() || LIVE.paused() || LIVE.generation() != stamp {
            return true;
        }
        if last_poll.elapsed() >= Duration::from_millis(100) {
            last_poll = Instant::now();
            if let Ok(w) = client.get_work(addr, policy)
                && current != Some(&w.job)
            {
                return true;
            }
        }
        false
    })
}

/// GPU search below 100%: scaled pieces, then a duty-cycle idle that yields to new work.
#[allow(clippy::too_many_arguments)]
fn search_paced(
    eng: &mut Engine,
    job: &Job,
    nonce: &mut u64,
    chunk: u64,
    usage: u8,
    stats: &Stats,
    client: &RpcClient,
    addr: &str,
    policy: &WorkPolicy<'_>,
) -> Result<Option<crate::Solution>, MinerError> {
    let mut left = chunk.max(1);
    let min_piece = u64::from(bbc_miner_gpu::layout::LAUNCH_MIN);
    while left > 0 {
        if LIVE.stop_requested() || LIVE.paused() || LIVE.gpu_usage() != usage {
            break;
        }
        let piece = scale_batch(GPU_PACE_PIECE.min(left), usage)
            .max(min_piece)
            .min(left);
        let t0 = Instant::now();
        let sol = eng.search(job, *nonce, piece, stats)?;
        *nonce = nonce.wrapping_add(piece);
        left = left.saturating_sub(piece);
        if sol.is_some() {
            return Ok(sol);
        }
        let idle = idle_after(t0.elapsed(), LIVE.gpu_usage());
        let stamp = LIVE.generation();
        if pace_until(idle, client, addr, policy, Some(job), stamp) == PaceWake::Interrupted {
            break;
        }
    }
    Ok(None)
}

/// Submit attempts per solution before giving up on it (the miner keeps running).
const SUBMIT_ATTEMPTS: u32 = 4;

/// Does a submit answer count towards the 3-`invalid` mismatch limit? Not when an earlier
/// attempt for the same solution had an unknown outcome (`uncertain`): the node may have
/// accepted it then, and its answer to the duplicate is then `stale` (docs/MINING-RPC.md)
/// or, from a node that does not follow that rule, `invalid`.
pub fn counts_as_invalid(status: &str, uncertain: bool) -> bool {
    status == "invalid" && !uncertain
}

/// `bbc_submitWork` with retries (R-T6-L6): transport errors and busy/unavailable/
/// rate-limited answers are retried with backoff; if the solution still cannot be
/// delivered it is dropped with a non-fatal error event and mining continues. A node that
/// refuses writes or does not know the method stays fatal (exit 5).
///
/// Retries are idempotent-safe: the same `(template, nonce, mix)` is re-sent, so a node
/// can only accept it once. Returns the status and whether an earlier attempt had an
/// unknown outcome (transport error or internal error after the request was sent), in
/// which case the solution may already have been accepted and an `invalid`/`stale` answer
/// is not counted against the node ([`counts_as_invalid`]).
fn submit_with_retry(
    client: &RpcClient,
    job: &Job,
    sol: &crate::Solution,
    out: Out,
) -> Result<Option<(String, bool)>, MinerError> {
    let mut attempt = 0u32;
    let mut uncertain = false;
    loop {
        attempt = attempt.saturating_add(1);
        let e = match client.submit_work(&job.template, sol) {
            Ok(st) => return Ok(Some((st, uncertain))),
            Err(e) => e,
        };
        if matches!(&e, MinerError::Transport(_))
            || matches!(&e, MinerError::Rpc { code, .. } if *code == -32603)
        {
            uncertain = true;
        }
        let fatal = matches!(&e, MinerError::Rpc { code, .. }
            if *code == WRITES_DISABLED || *code == -32601 || *code == -32602);
        if fatal {
            return Err(e);
        }
        let retryable = match &e {
            MinerError::Transport(_) => true,
            MinerError::Rpc { code, .. } => {
                matches!(*code, RATE_LIMITED | UNAVAILABLE | BUSY | -32603)
            }
            _ => false,
        };
        let again = retryable && attempt < SUBMIT_ATTEMPTS;
        let wait = 250u64.saturating_mul(1 << attempt.min(4));
        out.emit(&Event::Error {
            kind: e.kind().into(),
            message: format!(
                "submit failed ({e}){}",
                if again {
                    "; retrying"
                } else {
                    "; dropping this solution, mining continues"
                }
            ),
            retry_ms: again.then_some(wait),
            fatal: false,
            exit_code: None,
        });
        if !again {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(wait));
    }
}

/// bbc-rpc error codes the miner reacts to (docs/MINING-RPC.md).
const RATE_LIMITED: i64 = -32005;
/// Writes disabled on the node (fatal).
const WRITES_DISABLED: i64 = -32006;
/// Temporarily unavailable.
const UNAVAILABLE: i64 = -32007;
/// Busy.
const BUSY: i64 = -32008;

fn bench(args: &[String], out: Out) -> Result<i32, MinerError> {
    let f = Flags::parse(
        args,
        &[
            "--algo",
            "--backend",
            "--device",
            "--threads",
            "--seconds",
            "--height",
            "--params",
            "--json",
            "--nonces",
            "--nvrtc",
        ],
    )?;
    let secs: f64 = f.num("--seconds", 10.0f64)?.clamp(0.1, 3600.0);
    let height: u64 = f.num("--height", 0)?;
    let algo = f.get("--algo").unwrap_or("progpow");
    let label = f.get("--params").unwrap_or("bbc").to_string();
    let mut params = ChainParams::testnet();
    match algo {
        "progpow" => params.progpow = parse_params(&label)?,
        "dev" => params = ChainParams::regtest(),
        a => return Err(MinerError::Usage(format!("unknown algo {a}"))),
    }
    let backend = backend_of(&f)?;
    let mut eng = engine(&f, &params)?;
    let pre = Hash32(bbc_crypto::tagged_hash("BBC/v1/miner-bench", &[&height.to_le_bytes()]).0);
    let job = Job {
        template: pre,
        pow_preimage: pre,
        height,
        target: U256::ZERO.saturating_add(U256::from(1u8)),
    };
    // Setup (light cache or DAG + kernel) is measured separately from hashing.
    let t0 = Instant::now();
    let stats = Stats::default();
    eng.search(&job, 0, eng.threads(), &stats)?;
    let setup = t0.elapsed().as_secs_f64();
    let base = stats.hashes();
    let t1 = Instant::now();
    let mut start = eng.threads();
    let mut chunk = eng.threads().saturating_mul(4);
    while t1.elapsed().as_secs_f64() < secs {
        let c0 = Instant::now();
        eng.search(&job, start, chunk, &stats)?;
        start = start.wrapping_add(chunk);
        if c0.elapsed() < Duration::from_millis(500) {
            chunk = chunk.saturating_mul(2).min(1 << 30);
        }
    }
    let el = t1.elapsed().as_secs_f64();
    let hashes = stats.hashes().saturating_sub(base);
    #[allow(clippy::cast_precision_loss)]
    let rate = hashes as f64 / el.max(1e-9);
    // Period switch: the next ProgPoW period in the same epoch needs a fresh kernel
    // (GPU: NVRTC / OpenCL compile) but no DAG rebuild. Measured after the hashing
    // window so it does not disturb it; a tiny search forces the recompile.
    let period_switch_seconds = if algo == "progpow" {
        let next = height.saturating_add(params.progpow.period_length.max(1));
        let job2 = Job {
            height: next,
            ..job
        };
        let switch_stats = Stats::default();
        let c0 = Instant::now();
        eng.search(&job2, 0, eng.threads(), &switch_stats)?;
        Some(c0.elapsed().as_secs_f64())
    } else {
        None
    };
    out.emit(&Event::Bench {
        algo: algo_name(&params).into(),
        backend: backend_name(backend).into(),
        device: eng.device(),
        threads: eng.threads(),
        height,
        params: if algo == "dev" { "dev".into() } else { label },
        setup_seconds: setup,
        hashes,
        seconds: el,
        hashrate: rate,
        period_switch_seconds,
    });
    Ok(exit::OK)
}

/// Pinned BBC vector (block 0, nonce 0, header below); same as bbc-pow's `BBC_VECTORS[0]`.
const SELFTEST_HEADER: &str = "ffeeddccbbaa9988776655443322110000112233445566778899aabbccddeeff";
const SELFTEST_MIX: &str = "ddaa3c193a4f81da09aa623873d0ba429d974c89c0f6134aad15092e5209581c";
const SELFTEST_FINAL: &str = "83f711585fd3c53f4e49acc06fc8a68806ce4ca687da6be5a4b941be8948cd6d";

fn selftest(args: &[String], out: Out) -> Result<i32, MinerError> {
    let f = Flags::parse(args, &["--threads", "--json"])?;
    let threads: usize = f.num("--threads", 0)?;
    let mut checks: Vec<Check> = Vec::new();
    let mut add = |name: &str, ok: bool, detail: String| {
        let c = Check {
            name: name.into(),
            ok,
            detail,
        };
        out.emit(&Event::Check(c.clone()));
        checks.push(c);
    };

    // 1. The verifier reproduces the pinned BBC vector.
    let header = crate::job::parse_hex32("header", SELFTEST_HEADER)?;
    let r = progpow::evaluate(&progpow::BBC, 0, &header, 0)
        .map_err(|e| MinerError::Pow(e.to_string()))?;
    add(
        "progpow_bbc_vector",
        hex32(&r.mix_hash) == SELFTEST_MIX && hex32(&r.final_hash) == SELFTEST_FINAL,
        "block 0 nonce 0 vs pinned mix/final".into(),
    );

    // 2. Mine a real ProgPoW header at an easy target and verify it as a node would.
    let tp = ChainParams::testnet();
    let algo: Arc<dyn PowAlgorithm> = Arc::new(ProgPow094::for_params(&tp)?);
    let mut h = BlockHeader {
        version: bbc_types::header::HEADER_VERSION,
        chain_id: tp.chain_id,
        height: 1,
        prev_id: Hash32([0x5e; 32]),
        timestamp: 1_700_000_000,
        tx_root: Hash32::ZERO,
        state_root: Hash32::ZERO,
        receipts_root: Hash32::ZERO,
        target: U256::MAX.wrapping_shr(5),
        base_fee: tp.min_base_fee,
        gas_used: 0,
        gas_limit: tp.block_gas_limit,
        nonce: 0,
        mix_hash: Hash32::ZERO,
    };
    let job = Job {
        template: Hash32::ZERO,
        pow_preimage: h.pow_preimage_hash(),
        height: 1,
        target: h.target,
    };
    let m = CpuMiner::new(Arc::clone(&algo), threads);
    let t = Instant::now();
    let res = m.search(
        &job,
        random_start(),
        1 << 16,
        &AtomicBool::new(false),
        &Stats::default(),
    )?;
    let ok = match res {
        Outcome::Found(s) => {
            h.nonce = s.nonce;
            h.mix_hash = s.mix;
            algo.verify(&h).is_ok()
        }
        _ => false,
    };
    add(
        "progpow_cpu_mine_and_verify",
        ok,
        format!(
            "{} threads, {:.2}s, header verified by bbc-pow",
            m.threads(),
            t.elapsed().as_secs_f64()
        ),
    );

    // 3. A tampered header must fail.
    let mut bad = h.clone();
    bad.timestamp = bad.timestamp.wrapping_add(1);
    add(
        "tampered_header_rejected",
        algo.verify(&bad).is_err(),
        "timestamp+1".into(),
    );

    // 4. Regtest dev PoW round trip.
    let rp = ChainParams::regtest();
    let dev: Arc<dyn PowAlgorithm> = Arc::from(bbc_pow::verifier_for(&rp)?);
    let mut dh = h.clone();
    dh.chain_id = rp.chain_id;
    dh.target = U256::MAX.wrapping_shr(8);
    let dj = Job {
        template: Hash32::ZERO,
        pow_preimage: dh.pow_preimage_hash(),
        height: 1,
        target: dh.target,
    };
    let dres = CpuMiner::new(Arc::clone(&dev), threads).search(
        &dj,
        0,
        1 << 20,
        &AtomicBool::new(false),
        &Stats::default(),
    )?;
    let dok = matches!(dres, Outcome::Found(s) if { dh.nonce = s.nonce; dh.mix_hash = s.mix; dev.verify(&dh).is_ok() });
    add("dev_pow_mine_and_verify", dok, "regtest".into());

    // 5. The generated GPU kernel loop matches the verifier on the CPU.
    let (p, fl) = kernel_check(1, 4)?;
    add(
        "generated_kernel_matches_verifier",
        fl == 0,
        format!("{p} nonces emulated"),
    );

    let failed = u64::try_from(checks.iter().filter(|c| !c.ok).count()).unwrap_or(u64::MAX);
    let passed = u64::try_from(checks.len())
        .unwrap_or(0)
        .saturating_sub(failed);
    out.emit(&Event::Summary {
        command: "selftest".into(),
        ok: failed == 0,
        passed,
        failed,
    });
    Ok(if failed == 0 { exit::OK } else { exit::POW })
}

/// Emulate the generated kernel for `cases` nonces at `height` against bbc-pow; returns
/// `(passed, failed)`.
fn kernel_check(height: u64, cases: u64) -> Result<(u64, u64), MinerError> {
    let cfg = progpow::BBC;
    let src = kernel::kernel_source(
        Backend::Cuda,
        &cfg.params,
        kernel::prog_seed_of(&cfg.params, height),
        &KernelConfig::default(),
    )
    .map_err(gpu_err)?;
    let prog = bbc_miner_gpu::emulate::parse_loop(&src).map_err(|e| MinerError::Pow(e.0))?;
    let ctx = progpow::context_for(&cfg, height).map_err(|e| MinerError::Pow(e.to_string()))?;
    let header = bbc_crypto::tagged_hash("BBC/v1/kernel-check", &[&height.to_le_bytes()]).0;
    let (mut pass, mut fail) = (0u64, 0u64);
    let start = random_start();
    for i in 0..cases {
        let n = start.wrapping_add(i);
        let want = progpow::hash(&ctx, height, &header, n);
        let got = bbc_miner_gpu::emulate::emulate_hash(&ctx, &prog, &header, n)
            .map_err(|e| MinerError::Pow(e.0))?;
        if got == (want.mix_hash, want.final_hash) {
            pass = pass.saturating_add(1);
        } else {
            fail = fail.saturating_add(1);
        }
    }
    Ok((pass, fail))
}

fn kernel_cmd(args: &[String], out: Out) -> Result<i32, MinerError> {
    let f = Flags::parse(
        args,
        &["--backend", "--height", "--check", "--cases", "--json"],
    )?;
    let height: u64 = f.num("--height", 0)?;
    if f.has("--check") {
        let (p, fl) = kernel_check(height, f.num("--cases", 16u64)?.clamp(1, 1_000_000))?;
        out.emit(&Event::Check(Check {
            name: "generated_kernel_matches_verifier".into(),
            ok: fl == 0,
            detail: format!("height {height}: {p} matched, {fl} mismatched"),
        }));
        out.emit(&Event::Summary {
            command: "kernel-check".into(),
            ok: fl == 0,
            passed: p,
            failed: fl,
        });
        return Ok(if fl == 0 { exit::OK } else { exit::POW });
    }
    let b = match backend_of(&f)? {
        Some(b) => b,
        None => {
            return Err(MinerError::Usage(
                "kernel needs --backend cuda|opencl (or --check)".into(),
            ));
        }
    };
    let p = progpow::BBC.params;
    print!(
        "{}",
        kernel::kernel_source(
            b,
            &p,
            kernel::prog_seed_of(&p, height),
            &KernelConfig::default()
        )
        .map_err(gpu_err)?
    );
    Ok(exit::OK)
}

fn devices_cmd(args: &[String], _out: Out) -> Result<i32, MinerError> {
    let f = Flags::parse(args, &["--backend", "--nvrtc", "--json"])?;
    let b = backend_of(&f)?
        .ok_or_else(|| MinerError::Usage("devices needs --backend cuda|opencl".into()))?;
    let list = host::devices_with(b, &gpu_options(&f)).map_err(gpu_err)?;
    if f.has("--json") {
        println!(
            "{}",
            serde_json::json!({ "backend": backend_name(Some(b)), "devices": list })
        );
    } else if list.is_empty() {
        println!("no {} devices found", backend_name(Some(b)));
    } else {
        for (i, d) in list.iter().enumerate() {
            println!("{i}: {d}");
        }
    }
    Ok(if list.is_empty() {
        exit::BACKEND_UNAVAILABLE
    } else {
        exit::OK
    })
}

/// The genesis id the miner insists on. On mainnet in a build that pins it
/// ([`bbc_types::params::MAINNET_GENESIS_ID`]) that is the pinned id: `--genesis-hash` may
/// only repeat it, so a node on another genesis is never trusted. Otherwise `--genesis-hash`
/// if given, else the first template's genesis (trust on first use).
fn expected_genesis(net: Network, flag: Option<&str>) -> Result<Option<Hash32>, MinerError> {
    let given = flag
        .map(|g| parse_hex32("--genesis-hash", g).map(Hash32))
        .transpose()
        .map_err(|_| MinerError::Usage("--genesis-hash: expected 64 hex digits".into()))?;
    let pinned = if net == Network::Mainnet {
        bbc_types::params::mainnet_genesis_id()
    } else {
        None
    };
    match (pinned, given) {
        (Some(p), Some(g)) if p != g => Err(MinerError::Usage(format!(
            "--genesis-hash {} differs from the mainnet genesis this build pins ({})",
            g.to_hex(),
            p.to_hex()
        ))),
        (Some(p), _) => Ok(Some(p)),
        (None, g) => Ok(g),
    }
}

fn info(args: &[String]) -> Result<i32, MinerError> {
    let f = Flags::parse(args, &["--json"])?;
    let p = progpow::PROGPOW_BBC_PROPOSED;
    let v = serde_json::json!({
        "name": "bbc-miner",
        "version": env!("CARGO_PKG_VERSION"),
        "status": if bbc_types::params::mainnet_launched() {
            "beta mainnet, testnet and regtest"
        } else {
            "testnet/regtest only; mainnet genesis not pinned in this build"
        },
        "mainnet": bbc_types::params::mainnet_launched(),
        "algo": "progpow-0.9.4-bbc",
        "networks": { "mainnet": "bbc1", "testnet": "tbbc1", "regtest": "rbbc1 (dev-sha3 PoW)" },
        "progpow_params": {
            "epoch_length": p.epoch_length, "period_length": p.period_length,
            "cnt_dag": p.cnt_dag, "cnt_cache": p.cnt_cache, "cnt_math": p.cnt_math,
            "dag_bytes_init": p.dataset_bytes_init, "dag_bytes_growth": p.dataset_bytes_growth,
            "cache_bytes_init": p.cache_bytes_init, "max_epoch": p.max_epoch
        },
        "rpc": { "getwork": "bbc_getWork", "submit": "bbc_submitWork", "spec": "docs/MINING-RPC.md" },
        "telemetry_schema_version": crate::telemetry::SCHEMA_VERSION,
        "backends": {
            "cpu": true,
            "cuda": cfg!(feature = "cuda"),
            "opencl": cfg!(feature = "opencl")
        },
        "keys": "none: the miner only takes a payout address",
        "exit_codes": { "0": "ok", "2": "usage", "3": "config", "4": "node unreachable",
            "5": "node rejected", "6": "pow/self-test", "7": "backend unavailable" }
    });
    if f.has("--json") {
        println!("{v}");
    } else {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
    }
    Ok(exit::OK)
}

#[cfg(test)]
mod tests {
    #[test]
    fn expected_genesis_is_pinned_on_mainnet_when_the_build_has_one() {
        let g = "ab".repeat(32);
        // Not mainnet: the flag, else trust on first use.
        assert_eq!(
            super::expected_genesis(Network::Testnet, None).unwrap(),
            None
        );
        assert_eq!(
            super::expected_genesis(Network::Testnet, Some(&g)).unwrap(),
            Some(Hash32([0xab; 32]))
        );
        assert!(super::expected_genesis(Network::Testnet, Some("zz")).is_err());
        match bbc_types::params::mainnet_genesis_id() {
            // A launch build: the pinned id, and a different flag is refused.
            Some(p) => {
                assert_eq!(
                    super::expected_genesis(Network::Mainnet, None).unwrap(),
                    Some(p)
                );
                assert!(super::expected_genesis(Network::Mainnet, Some(&g)).is_err());
                assert_eq!(
                    super::expected_genesis(Network::Mainnet, Some(&p.to_hex())).unwrap(),
                    Some(p)
                );
            }
            None => assert_eq!(
                super::expected_genesis(Network::Mainnet, None).unwrap(),
                None
            ),
        }
    }

    use super::*;

    #[test]
    fn payout_networks() {
        let a = Address([9; 32]);
        assert_eq!(
            payout(&a.encode(Network::Testnet)).unwrap().0,
            Network::Testnet
        );
        assert_eq!(
            payout(&a.encode(Network::Regtest)).unwrap().0,
            Network::Regtest
        );
        let m = payout(&a.encode(Network::Mainnet));
        if bbc_types::params::mainnet_launched() {
            assert_eq!(m.unwrap().0, Network::Mainnet);
            assert_eq!(chain_params(Network::Mainnet), ChainParams::mainnet());
        } else {
            assert!(matches!(m, Err(MinerError::Config(_))));
        }
        assert!(payout("tbbc1notanaddress").is_err());
        assert!(payout("").is_err());
    }

    #[test]
    fn params_flag() {
        assert_eq!(parse_params("bbc").unwrap(), progpow::PROGPOW_BBC_PROPOSED);
        assert_eq!(
            parse_params("ref").unwrap(),
            progpow::PROGPOW_REFERENCE_0_9_4
        );
        let p = parse_params("cnt_cache=11,cnt_math=18,period=10,dag_mib=2560").unwrap();
        assert_eq!((p.cnt_cache, p.cnt_math, p.period_length), (11, 18, 10));
        assert_eq!(p.dataset_bytes_init, 2560 << 20);
        for bad in ["cnt_dag=0", "cnt_math=999", "x=1", "cnt_cache", "dag_mib=1"] {
            assert!(parse_params(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn flags() {
        let a: Vec<String> = ["--threads", "3", "--json"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let f = Flags::parse(&a, &["--threads", "--json"]).unwrap();
        assert_eq!(f.num("--threads", 0usize).unwrap(), 3);
        assert!(f.has("--json"));
        assert!(Flags::parse(&a, &["--json"]).is_err());
        assert!(Flags::parse(&["--threads".to_string()], &["--threads"]).is_err());
        let a: Vec<String> = ["--gpu-usage", "65", "--control-stdin"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let f = Flags::parse(&a, &["--gpu-usage", "--control-stdin"]).unwrap();
        assert_eq!(parse_gpu_usage(f.get("--gpu-usage").unwrap()).unwrap(), 65);
        assert!(f.has("--control-stdin"));
        assert!(parse_gpu_usage("9").is_err());
        assert!(parse_gpu_usage("101").is_err());
    }

    #[test]
    fn resent_solution_answers_do_not_count_as_mismatch() {
        assert!(counts_as_invalid("invalid", false));
        assert!(!counts_as_invalid("invalid", true));
        for st in ["accepted", "stale"] {
            assert!(!counts_as_invalid(st, false));
            assert!(!counts_as_invalid(st, true));
        }
    }
}
