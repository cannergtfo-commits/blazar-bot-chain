//! Launch-prep review of bbc-node's CLI and the release scripts at d18aa85
//! (security/launch-prep-audit). `finding_*` tests assert the CURRENT behaviour and print
//! numbers (--nocapture); flip the assertion when the finding is fixed.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_bbc-node");

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bbc-lp-node-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Start `bbc-node --config cfg [extra]` (loopback, no listen, no RPC, in memory), wait for
/// the "node started" log line and return the `max_reorg_depth=N` it logged.
fn started_depth(dir: &Path, cfg_body: &str, extra: &[&str]) -> u64 {
    let cfg = dir.join("node.toml");
    std::fs::write(
        &cfg,
        format!("p2p_bind = \"127.0.0.1:0\"\nrpc = false\nlisten = false\n{cfg_body}"),
    )
    .unwrap();
    let mut c = Command::new(BIN)
        .arg("--config")
        .arg(&cfg)
        .args(extra)
        .env_remove("BBC_LOG")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut err = c.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut s = String::new();
        let mut buf = [0u8; 4096];
        while let Ok(n) = err.read(&mut buf) {
            if n == 0 {
                break;
            }
            s.push_str(&String::from_utf8_lossy(&buf[..n]));
            if s.contains("node started") {
                let _ = tx.send(s.clone());
                break;
            }
        }
    });
    let out = rx.recv_timeout(Duration::from_secs(30));
    let _ = c.kill();
    let _ = c.wait();
    let out = out.expect("node did not start");
    let at = out.find("max_reorg_depth=").expect("depth in start log") + "max_reorg_depth=".len();
    out[at..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .unwrap()
}

/// LP-01: the claim is "`--network` raises max_reorg_depth to the network default", but the
/// code is `max(configured, default)`. The built-in config default is the REGTEST 1,000, so
/// a `--network testnet|mainnet` override of a config without the key (or of no config)
/// runs with 1,000, ten times the documented 100. An explicit stricter value (30) is
/// raised to 100 instead, i.e. silently weakened.
#[test]
fn finding_lp01_network_override_depth() {
    let d = tmp("depth");
    // Baseline: network in the file, key absent -> per-network default (100).
    assert_eq!(started_depth(&d, "network = \"testnet\"\n", &[]), 100);
    // Override of a regtest file (key absent): the struct default 1,000 survives.
    let a = started_depth(&d, "network = \"regtest\"\n", &["--network", "testnet"]);
    // Explicit stricter value is raised to 100 by the override.
    let b = started_depth(
        &d,
        "network = \"testnet\"\n[limits]\nmax_reorg_depth = 30\n",
        &["--network", "testnet"],
    );
    // Same file without the override keeps 30.
    let c = started_depth(
        &d,
        "network = \"testnet\"\n[limits]\nmax_reorg_depth = 30\n",
        &[],
    );
    println!(
        "override of regtest config: {a} (want 100); explicit 30 + override: {b}; explicit 30, no override: {c}"
    );
    // Fixed (LP-01): the override gives the network's default; explicit values stay.
    assert_eq!(a, 100);
    assert_eq!(b, 30);
    assert_eq!(c, 30);
    let _ = std::fs::remove_dir_all(&d);
}

/// Copy of scripts/pin-genesis.sh in a scratch tree with a fake params.rs (the real repo is
/// never touched). `--no-test --no-commit --no-build`: only the rewrite and rustfmt run;
/// the final `cargo run` has no workspace to run in and fails, which is ignored.
fn pin(root: &Path, args: &[&str]) -> String {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/pin-genesis.sh");
    let sdir = root.join("scripts");
    let pdir = root.join("crates/bbc-types/src");
    std::fs::create_dir_all(&sdir).unwrap();
    std::fs::create_dir_all(&pdir).unwrap();
    std::fs::copy(&script, sdir.join("pin-genesis.sh")).unwrap();
    let params = pdir.join("params.rs");
    if !params.exists() {
        std::fs::write(
            &params,
            "// PIN-GENESIS-MESSAGE: the next statement is rewritten by scripts/pin-genesis.sh.\npub const MAINNET_GENESIS_MESSAGE: Option<&str> = None;\n",
        )
        .unwrap();
    }
    let _ = Command::new("bash")
        .arg(sdir.join("pin-genesis.sh"))
        .args(args)
        .args(["--no-test", "--no-commit", "--no-build"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    std::fs::read_to_string(&params).unwrap()
}

/// LP-06: the first argument is always the headline, so `--help` / `-h` / `--out` pin
/// "--help". LP-07: a second run silently replaces an already pinned headline.
#[test]
fn finding_lp06_lp07_pin_genesis_script() {
    let d = tmp("pin");
    let s = pin(&d, &["--help"]);
    println!(
        "after `pin-genesis.sh --help`: {}",
        s.lines().last().unwrap()
    );
    assert!(
        s.contains("Some(\"--help\")"),
        "LP-06 fixed? a dash argument must be refused"
    );
    let s = pin(&d, &["Real headline"]);
    assert!(
        s.contains("Some(\"Real headline\")"),
        "LP-07 fixed? re-pin must need --force"
    );
    // Quoting: quotes and backslashes are escaped into a valid Rust literal; no injection.
    let d2 = tmp("pin2");
    let nasty = "a \"quoted\" \\ back $(touch /tmp/lp-pwned) `id` ; x";
    let s = pin(&d2, &[nasty]);
    println!("nasty headline literal: {}", s.lines().last().unwrap());
    assert!(s.contains(r#"Some("a \"quoted\" \\ back $(touch /tmp/lp-pwned) `id` ; x")"#));
    assert!(!Path::new("/tmp/lp-pwned").exists());
    // Non-ASCII / control bytes / edge spaces are refused (params.rs stays None).
    let d3 = tmp("pin3");
    for bad in [
        "caf\u{e9}",
        " lead",
        "trail ",
        "tab\there",
        &"x".repeat(129),
    ] {
        let s = pin(&d3, &[bad]);
        assert!(s.contains("= None;"), "{bad:?} must be refused");
    }
    for x in [d, d2, d3] {
        let _ = std::fs::remove_dir_all(x);
    }
    let _ = Instant::now();
}
