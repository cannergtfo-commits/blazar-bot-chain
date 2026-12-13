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

/// Copy of scripts/pin-genesis.sh in a scratch git repo with a fake params.rs (the real repo
/// is never touched) and a stub `cargo` that answers `run` with a fixed genesis id.
/// `--no-test --no-commit --no-build`: the rewrite, rustfmt and the diff guard run. The
/// helper commits the result afterwards (the script itself is run with --no-commit), so the
/// next call starts from a clean tree. Returns (exit success, params.rs after).
fn pin(root: &Path, args: &[&str]) -> (bool, String) {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/pin-genesis.sh");
    let sdir = root.join("scripts");
    let pdir = root.join("crates/bbc-types/src");
    let bin = root.join("stub-bin");
    let params = pdir.join("params.rs");
    let git = |a: &[&str]| {
        let o = Command::new("git")
            .current_dir(root)
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args(a)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "git {a:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    };
    if !params.exists() {
        std::fs::create_dir_all(&sdir).unwrap();
        std::fs::create_dir_all(&pdir).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::copy(&script, sdir.join("pin-genesis.sh")).unwrap();
        std::fs::write(
            &params,
            "// PIN-GENESIS-TIMESTAMP: the next statement is rewritten by scripts/pin-genesis.sh.\npub const MAINNET_GENESIS_TIMESTAMP: Option<u64> = Some(1_797_195_600);\n\n// PIN-GENESIS-MESSAGE: the next statement is rewritten by scripts/pin-genesis.sh.\npub const MAINNET_GENESIS_MESSAGE: Option<&str> = None;\n\n// PIN-GENESIS-ID: the next statement is rewritten by scripts/pin-genesis.sh.\npub const MAINNET_GENESIS_ID: Option<&str> = None;\n",
        )
        .unwrap();
        let stub = bin.join("cargo");
        std::fs::write(
            &stub,
            format!(
                "#!/bin/sh\necho '{{\"genesis_id\":\"{}\"}}'\n",
                "ab".repeat(32)
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        git(&["init", "-q"]);
        git(&["add", "-A"]);
        git(&["commit", "-qm", "base"]);
    }
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let o = Command::new("bash")
        .current_dir(root)
        .env("PATH", path)
        .arg(sdir.join("pin-genesis.sh"))
        .args(args)
        .args(["--no-test", "--no-commit", "--no-build"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let after = std::fs::read_to_string(&params).unwrap();
    // Keep the next call's tree clean (only if the script left a change).
    git(&["add", "-A"]);
    let _ = Command::new("git")
        .current_dir(root)
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-qm",
            "step",
        ])
        .output();
    (o.status.success(), after)
}

/// `--timestamp` is the third pin statement: written with the headline and id, refused when
/// it is stale, malformed or far ahead, and the diff guard still allows nothing else.
#[test]
fn pin_genesis_timestamp_option() {
    let d = tmp("pin-ts");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for bad in [now - 3600, now + 30 * 86_400] {
        let (ok, s) = pin(&d, &["Real headline", "--timestamp", &bad.to_string()]);
        assert!(!ok, "timestamp {bad} must be refused");
        assert!(
            s.contains("= None;") && s.contains("Some(1_797_195_600)"),
            "{s}"
        );
    }
    let (ok, _) = pin(&d, &["Real headline", "--timestamp", "12abc"]);
    assert!(!ok);
    let t = now + 300;
    let (ok, s) = pin(&d, &["Real headline", "--timestamp", &t.to_string()]);
    assert!(ok, "valid timestamp refused");
    let g = {
        let x = t.to_string();
        format!("{}_{}_{}", &x[..1], &x[1..4], &x[4..7]) + "_" + &x[7..]
    };
    assert!(
        s.contains(&format!("Option<u64> = Some({g});")),
        "timestamp not written: {s}"
    );
    assert!(s.contains("Some(\"Real headline\")"));
    let _ = std::fs::remove_dir_all(&d);
}

/// LP-06 / LP-07 (fixed): a dash argument is never the headline, a pinned headline needs
/// --force to change, and quoting stays inert.
#[test]
fn finding_lp06_lp07_pin_genesis_script() {
    let d = tmp("pin");
    for dash in ["--help", "-h", "--out", "-x", "--force"] {
        let (ok, s) = pin(&d, &[dash]);
        println!(
            "`pin-genesis.sh {dash}` ok={ok}: {}",
            s.lines()
                .find(|l| l.contains("MAINNET_GENESIS_MESSAGE"))
                .unwrap()
        );
        assert!(
            s.contains("= None;") && !s.contains("Some(\""),
            "{dash} must not pin"
        );
        if dash != "--help" && dash != "-h" {
            assert!(!ok, "{dash} must be refused");
        }
    }
    // A first pin works and sets both statements.
    let (ok, s) = pin(&d, &["Real headline"]);
    assert!(ok, "first pin");
    assert!(s.contains("Some(\"Real headline\")"));
    assert!(s.contains(&format!("\"{}\"", "ab".repeat(32))));
    // Re-pin without --force is refused; with --force it is allowed.
    let (ok, s) = pin(&d, &["Other headline"]);
    assert!(!ok, "re-pin must need --force");
    assert!(s.contains("Some(\"Real headline\")") && !s.contains("Other headline"));
    let (ok, s) = pin(&d, &["Other headline", "--force"]);
    assert!(ok && s.contains("Some(\"Other headline\")"));
    // A dirty tree is refused, and the file is left as it was.
    let params = d.join("crates/bbc-types/src/params.rs");
    let before = std::fs::read_to_string(&params).unwrap();
    std::fs::write(&params, format!("{before}// stray edit\n")).unwrap();
    let o = Command::new("bash")
        .current_dir(&d)
        .arg(d.join("scripts/pin-genesis.sh"))
        .args([
            "Third headline",
            "--force",
            "--no-test",
            "--no-commit",
            "--no-build",
        ])
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(
        std::fs::read_to_string(&params)
            .unwrap()
            .ends_with("// stray edit\n")
    );
    // Quoting: quotes and backslashes are escaped into a valid Rust literal; no injection.
    let d2 = tmp("pin2");
    let nasty = "a \"quoted\" \\ back $(touch /tmp/lp-pwned) `id` ; x";
    let (ok, s) = pin(&d2, &[nasty]);
    assert!(ok);
    println!(
        "nasty headline literal: {}",
        s.lines()
            .find(|l| l.contains("MAINNET_GENESIS_MESSAGE"))
            .unwrap()
    );
    assert!(s.contains(r#"Some("a \"quoted\" \\ back $(touch /tmp/lp-pwned) `id` ; x")"#));
    assert!(!Path::new("/tmp/lp-pwned").exists());
    // Non-ASCII / control bytes / edge spaces / leading dash are refused (params.rs stays None).
    let d3 = tmp("pin3");
    for bad in [
        "caf\u{e9}",
        " lead",
        "trail ",
        "tab\there",
        &"x".repeat(129),
    ] {
        let (ok, s) = pin(&d3, &[bad]);
        assert!(
            !ok && s.contains("MESSAGE: Option<&str> = None;"),
            "{bad:?} must be refused"
        );
    }
    for x in [d, d2, d3] {
        let _ = std::fs::remove_dir_all(x);
    }
    let _ = Instant::now();
}

mod lp16;
mod pinverify;
mod recheck;
