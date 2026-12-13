//! The `bbc-node` binary's command line: unknown options fail fast (exit 2) instead of
//! starting a default node, `--help` / `--version` / `--print-genesis` start nothing, and
//! `[log] file` writes the log there.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_bbc-node");

/// Run `bbc-node args`, failing the test if it is still running after 20 s (it started
/// a node).
fn run(args: &[&str]) -> Output {
    let mut c = Command::new(BIN)
        .args(args)
        .env_remove("BBC_LOG")
        .env_remove("BBC_LOG_FORMAT")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        if c.try_wait().unwrap().is_some() {
            return c.wait_with_output().unwrap();
        }
        if Instant::now() > end {
            let _ = c.kill();
            let _ = c.wait();
            panic!("bbc-node {args:?} kept running (it started a node)");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn unknown_options_and_stray_arguments_fail_fast() {
    for args in [
        &["--bogus"][..],
        &["--conifg", "node.toml"],
        &["--config"],
        &["--config=node.toml"],
        &["node.toml"],
        &["--network", "testnet", "--network", "regtest"],
        &["--network", "testnet", "--verbose"],
    ] {
        let o = run(args);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(o.stdout.is_empty(), "{args:?}: {}", text(&o.stdout));
        let e = text(&o.stderr);
        assert!(e.starts_with("error: "), "{args:?}: {e}");
        assert!(e.contains("USAGE"), "{args:?}: {e}");
    }
}

#[test]
fn help_and_version_print_and_exit() {
    for a in ["--help", "-h"] {
        let o = run(&[a]);
        assert_eq!(o.status.code(), Some(0));
        assert!(text(&o.stdout).contains("--print-genesis"));
    }
    for a in ["--version", "-V"] {
        let o = run(&[a]);
        assert_eq!(o.status.code(), Some(0));
        let t = text(&o.stdout);
        assert!(
            t.starts_with(&format!("bbc-node {} (commit ", env!("CARGO_PKG_VERSION"))),
            "{t}"
        );
        assert!(
            t.contains("mainnet pinned") || t.contains("mainnet unpinned"),
            "{t}"
        );
    }
}

/// A launch build pins the mainnet genesis id and it is the real one (scripts/pin-genesis.sh
/// derives it from the headline). A pre-pin build refuses mainnet.
#[test]
fn mainnet_pinned_genesis_id_is_the_real_one() {
    let o = run(&["--print-genesis", "--network", "mainnet"]);
    if !bbc_types::params::mainnet_launched() {
        assert_eq!(o.status.code(), Some(2));
        return;
    }
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        Some(v["timestamp"].as_u64().unwrap()),
        bbc_types::params::MAINNET_GENESIS_TIMESTAMP
    );
    assert_eq!(v["genesis_id"], v["pinned_genesis_id"], "{v}");
    assert_eq!(
        bbc_types::params::mainnet_genesis_id().map(|h| h.to_hex()),
        v["genesis_id"].as_str().map(str::to_string)
    );
}

#[test]
fn print_genesis_matches_the_pinned_networks() {
    let o = run(&["--print-genesis", "--network", "testnet"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    // The regenesised testnet (2026-12-08T00:00:00Z) the PCs and the seed run.
    assert_eq!(
        v["genesis_id"],
        "856d93485915d37333cda6e18bf3695462b8cc6d61c48525154093e75f740e5a"
    );
    assert_eq!(v["timestamp"], 1_796_688_000u64);
    assert!(v["message"].is_null());
    let o = run(&["--print-genesis"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["network"], "regtest");
    assert_eq!(
        v["genesis_id"],
        "945a5f3f6206f03ce58bce5ccb61231cfa5a65fbed7f8afd3b84e8371958ee0b"
    );
    let o = run(&["--print-genesis", "--network", "mainnet"]);
    if bbc_types::params::mainnet_launched() {
        assert_eq!(o.status.code(), Some(0));
        let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(
            Some(v["timestamp"].as_u64().unwrap()),
            bbc_types::params::MAINNET_GENESIS_TIMESTAMP
        );
        let m = bbc_types::params::MAINNET_GENESIS_MESSAGE.unwrap();
        assert_eq!(v["message"], m);
        assert_eq!(
            v["mix_hash"],
            bbc_types::params::genesis_message_commitment(m).to_hex()
        );
    } else {
        assert_eq!(o.status.code(), Some(2));
        assert!(text(&o.stderr).contains("mainnet is not launched"));
    }
}

#[test]
fn log_file_receives_the_log() {
    let dir = std::env::temp_dir().join(format!("bbc-node-cli-log-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("node.toml");
    let data = dir.join("data");
    std::fs::write(
        &cfg,
        format!(
            "network = \"regtest\"\ndata_dir = {:?}\np2p_bind = \"127.0.0.1:0\"\nrpc = false\nlisten = false\n[log]\nfile = \"logs/node.log\"\nmax_file_mb = 1\nkeep_files = 2\n",
            data.display().to_string()
        ),
    )
    .unwrap();
    let mut c = Command::new(BIN)
        .args(["--config", cfg.to_str().unwrap()])
        .env_remove("BBC_LOG")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let log = data.join("logs").join("node.log");
    let end = Instant::now() + Duration::from_secs(30);
    let mut seen = String::new();
    while Instant::now() < end {
        seen = std::fs::read_to_string(&log).unwrap_or_default();
        if seen.contains("node started") {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = c.kill();
    let o = c.wait_with_output().unwrap();
    assert!(seen.contains("node started"), "log: {seen}");
    // Nothing went to stderr: the file is the sink.
    assert!(!text(&o.stderr).contains("node started"));
    let _ = std::fs::remove_dir_all(&dir);
}
