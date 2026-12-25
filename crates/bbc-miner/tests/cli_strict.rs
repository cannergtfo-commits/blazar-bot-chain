//! `bbc-miner` command line: unknown commands / flags fail (exit 2) without mining,
//! `--help` / `--version` print and exit 0, `--log-file` writes rotated JSON lines.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_bbc-miner");

fn run(args: &[&str]) -> Output {
    let mut c = Command::new(BIN)
        .args(args)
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
            panic!("bbc-miner {args:?} kept running");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn strict_flags_help_and_version() {
    for args in [
        &["--bogus"][..],
        &["mine", "--adress", "x"],
        &["mine", "--address", "x", "--gpu-usage", "9"],
        &["mine", "--address", "x", "--gpu-usage", "101"],
        &["selftest", "--fast"],
        &["mine", "--log-keep", "3", "--address", "x"],
        &["frobnicate"],
    ] {
        let o = run(args);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
    }
    for args in [&["--help"][..], &["-h"], &["mine", "--help"], &[]] {
        let o = run(args);
        assert_eq!(o.status.code(), Some(0), "{args:?}");
        assert!(String::from_utf8_lossy(&o.stdout).contains("USAGE"));
    }
    for a in ["--version", "-V"] {
        let o = run(&[a]);
        assert_eq!(o.status.code(), Some(0));
        let t = String::from_utf8_lossy(&o.stdout).into_owned();
        assert!(
            t.starts_with(&format!("bbc-miner {} (commit ", env!("CARGO_PKG_VERSION"))),
            "{t}"
        );
        assert!(
            t.contains("mainnet pinned") || t.contains("mainnet unpinned"),
            "{t}"
        );
    }
}

#[test]
fn log_file_gets_json_lines() {
    let dir = std::env::temp_dir().join(format!("bbc-miner-log-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let log = dir.join("miner.jsonl");
    // A bad address fails after the log is opened: the error event lands in the file.
    let o = run(&[
        "mine",
        "--address",
        "tbbc1notanaddress",
        "--log-file",
        log.to_str().unwrap(),
        "--log-max-mb",
        "1",
        "--log-keep",
        "2",
    ]);
    assert_eq!(o.status.code(), Some(3));
    let s = std::fs::read_to_string(&log).unwrap();
    let v: serde_json::Value = serde_json::from_str(s.lines().next().unwrap()).unwrap();
    assert_eq!(v["event"], "error");
    let o = run(&[
        "mine",
        "--address",
        "x",
        "--log-file",
        log.to_str().unwrap(),
        "--log-max-mb",
        "0",
    ]);
    assert_eq!(o.status.code(), Some(2));
    let _ = std::fs::remove_dir_all(&dir);
}
