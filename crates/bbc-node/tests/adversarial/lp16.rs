//! LP-17..21 behavioural recheck at the LP-16 tip (security/lp16-send). The source-level
//! `finding_*` tests in recheck.rs were flipped by the fix commit; these run the real binary
//! and the real scripts.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use super::{pin, tmp};
use std::path::Path;
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_bbc-node");

/// LP-17/LP-19: a build whose mainnet is not fully pinned refuses `--network mainnet` and
/// writes nothing (no data dir, no CHAIN marker); `--print-genesis` needs timestamp+headline.
#[test]
fn lp17_lp19_unpinned_mainnet_refuses_and_leaves_nothing_on_disk() {
    let launched = bbc_types::params::mainnet_launched();
    let d = tmp("lp19");
    let data = d.join("data");
    std::fs::write(
        d.join("node.toml"),
        format!(
            "data_dir = {:?}\np2p_bind = \"127.0.0.1:0\"\nrpc = false\n",
            data.to_str().unwrap()
        ),
    )
    .unwrap();
    // A launched build would START a real mainnet node here (and block forever dialling the
    // seed), so the refusal check only runs on a not-yet-pinned build.
    if !launched {
        let o = Command::new(BIN)
            .args([
                "--config",
                d.join("node.toml").to_str().unwrap(),
                "--network",
                "mainnet",
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&o.stderr);
        println!("mainnet start: {:?} {err}", o.status.code());
        if !launched {
            assert!(!o.status.success());
            assert!(
                err.contains("not launched") || err.contains("not pinned"),
                "{err}"
            );
            assert!(!data.exists(), "refused start created the data dir");
        }
    }
    // --print-genesis: refused unless timestamp and headline are pinned
    let o = Command::new(BIN)
        .args(["--print-genesis", "--network", "mainnet"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let defined = bbc_types::params::mainnet_genesis_defined();
    assert_eq!(
        o.status.success(),
        defined,
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// LP-20: no bundle is tracked, and *.bundle is ignored.
#[test]
fn lp20_no_bundle_is_tracked_and_bundles_are_ignored() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let ls = Command::new("git")
        .current_dir(&root)
        .args(["ls-files"])
        .output()
        .unwrap();
    let files = String::from_utf8_lossy(&ls.stdout);
    for f in files.lines() {
        assert!(!f.ends_with(".bundle"), "tracked bundle {f}");
    }
    let big: Vec<_> = files
        .lines()
        .filter(|f| {
            std::fs::metadata(root.join(f))
                .map(|m| m.len() > 1_000_000)
                .unwrap_or(false)
        })
        .collect();
    println!("tracked files over 1 MB: {big:?}");
    let ci = Command::new("git")
        .current_dir(&root)
        .args(["check-ignore", "-q", "x/y.bundle"])
        .status()
        .unwrap();
    assert!(ci.success(), "*.bundle is not ignored");
}

fn run_pin(d: &Path, envs: &[(&str, &str)], args: &[&str]) -> (bool, String) {
    let bin = d.join("stub-bin");
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let mut c = Command::new("bash");
    c.current_dir(d)
        .env("PATH", path)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env_remove("GIT_AUTHOR_NAME")
        .env_remove("GIT_AUTHOR_EMAIL")
        .env_remove("EMAIL")
        .arg(d.join("scripts/pin-genesis.sh"))
        .args(args)
        .stdin(Stdio::null());
    for (k, v) in envs {
        c.env(k, v);
    }
    let o = c.output().unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn git(d: &Path, a: &[&str]) -> String {
    let o = Command::new("git")
        .current_dir(d)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(a)
        .output()
        .unwrap();
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// LP-21: pin-genesis.sh (commit mode) refuses without a git identity, and a commit that fails
/// (a failing pre-commit hook) leaves params.rs at HEAD, unstaged, the tree clean.
#[test]
fn lp21_failed_commit_restores_and_unstages() {
    let d = tmp("lp21");
    let _ = pin(&d, &["--help"]); // scaffolds the scratch repo (stub cargo, fake params.rs)
    let params = d.join("crates/bbc-types/src/params.rs");
    let before = std::fs::read_to_string(&params).unwrap();
    assert!(
        git(&d, &["status", "--porcelain"]).trim().is_empty(),
        "scratch tree not clean"
    );

    // no identity: refused up front, nothing written
    let (ok, err) = run_pin(&d, &[], &["Real headline", "--no-test", "--no-build"]);
    println!("no identity: ok={ok} {err}");
    assert!(!ok && err.contains("no git identity"), "{err}");
    assert_eq!(std::fs::read_to_string(&params).unwrap(), before);

    // identity but the commit fails
    git(&d, &["config", "user.name", "t"]);
    git(&d, &["config", "user.email", "t@t"]);
    let hook = d.join(".git/hooks/pre-commit");
    std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
    std::fs::write(&hook, "#!/bin/sh\necho hook says no >&2\nexit 1\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let (ok, err) = run_pin(&d, &[], &["Real headline", "--no-test", "--no-build"]);
    println!("failing commit: ok={ok} {err}");
    assert!(!ok);
    assert_eq!(
        std::fs::read_to_string(&params).unwrap(),
        before,
        "params.rs not restored"
    );
    assert!(
        git(&d, &["diff", "--cached", "--stat"]).trim().is_empty(),
        "edit left staged"
    );
    assert!(
        git(&d, &["status", "--porcelain"]).trim().is_empty(),
        "tree not clean"
    );

    // and the happy path commits exactly the params file
    std::fs::remove_file(&hook).unwrap();
    let (ok, err) = run_pin(&d, &[], &["Real headline", "--no-test", "--no-build"]);
    assert!(ok, "{err}");
    let files = git(&d, &["show", "--name-only", "--format=", "HEAD"]);
    assert_eq!(files.trim(), "crates/bbc-types/src/params.rs");
    let _ = std::fs::remove_dir_all(&d);
}
