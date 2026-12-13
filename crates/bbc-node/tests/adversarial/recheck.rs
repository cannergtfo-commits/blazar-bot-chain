//! Recheck at 03aad14 (409b985 = last code change) of the launch-prep findings
//! (security/launch-prep-audit). `finding_*` tests assert the CURRENT behaviour of a
//! finding that is still open; flip them when it is fixed.
use bbc_node::NodeConfig;
use bbc_node::config::{ConfigError, DEFAULT_MAX_REORG_DEPTH, REGTEST_MAX_REORG_DEPTH};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn depth(toml: &str, over: Option<&str>) -> Result<u64, ConfigError> {
    NodeConfig::from_toml_for(toml, over).map(|c| c.limits.max_reorg_depth)
}

/// LP-01 recheck: precedence of file and `--network` override, every combination.
#[test]
fn lp01_precedence_matrix() {
    // No config, no override: regtest default.
    assert_eq!(depth("", None).unwrap(), REGTEST_MAX_REORG_DEPTH);
    // Override alone: the final network's default.
    assert_eq!(depth("", Some("testnet")).unwrap(), DEFAULT_MAX_REORG_DEPTH);
    assert_eq!(depth("", Some("regtest")).unwrap(), REGTEST_MAX_REORG_DEPTH);
    // File says testnet, override says regtest: regtest default, not the file's network's.
    assert_eq!(
        depth("network = \"testnet\"\n", Some("regtest")).unwrap(),
        REGTEST_MAX_REORG_DEPTH
    );
    // Explicit values are never changed, whichever way the override goes.
    for (net, over) in [
        ("testnet", "regtest"),
        ("regtest", "testnet"),
        ("testnet", "testnet"),
    ] {
        let t = format!("network = \"{net}\"\n[limits]\nmax_reorg_depth = 30\n");
        assert_eq!(depth(&t, Some(over)).unwrap(), 30, "{net} + {over}");
    }
    // Other [limits] keys present, depth absent: still the default of the final network.
    assert_eq!(
        depth("[limits]\nmax_fork_header_depth = 500\n", Some("testnet")).unwrap(),
        DEFAULT_MAX_REORG_DEPTH
    );
    // A mainnet config file with a --network override: the override decides (a mainnet
    // file is accepted only because the override replaces its network before validation).
    let main = "network = \"mainnet\"\n";
    assert_eq!(
        depth(main, Some("testnet")).unwrap(),
        DEFAULT_MAX_REORG_DEPTH
    );
    if !bbc_types::params::mainnet_launched() {
        // Unpinned build: the same file without an override is refused, and so is
        // `--network mainnet`.
        assert!(matches!(
            depth(main, None),
            Err(ConfigError::MainnetNotPinned)
        ));
        assert!(matches!(
            depth("", Some("mainnet")),
            Err(ConfigError::MainnetNotPinned)
        ));
    } else {
        // Launch build: mainnet gets the public default, from the file or the flag.
        assert_eq!(depth(main, None).unwrap(), DEFAULT_MAX_REORG_DEPTH);
        assert_eq!(depth("", Some("mainnet")).unwrap(), DEFAULT_MAX_REORG_DEPTH);
        assert_eq!(
            depth("network = \"regtest\"\n", Some("mainnet")).unwrap(),
            DEFAULT_MAX_REORG_DEPTH
        );
    }
    // An unknown override network is an error, not a silent default.
    assert!(matches!(
        depth("", Some("devnet")),
        Err(ConfigError::Network(_))
    ));
    // A testnet file that overrides the genesis time cannot be turned into mainnet.
    assert!(
        depth(
            "network = \"testnet\"\ngenesis_timestamp = 1800000000\n",
            Some("mainnet")
        )
        .is_err()
    );
}

fn params_source() -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../bbc-types/src/params.rs"),
    )
    .unwrap()
}

/// LP-13/LP-17: with the headline pinned and `MAINNET_GENESIS_ID` still `None`,
/// `mainnet_launched()` is true and the node and miner run WITHOUT the genesis check (I
/// confirmed it in a scratch pin: node starts, `--version` says "genesis id not set"). Only a
/// unit test and pin-genesis.sh's own gate tests catch it. Fail-closed would make
/// `mainnet_launched()` also require the id (or add a const assert tying them).
#[test]
fn finding_lp17_launched_does_not_require_the_genesis_id() {
    let src = params_source();
    let at = src
        .find("pub const fn mainnet_launched()")
        .expect("fn mainnet_launched");
    let body = &src[at..src[at..].find("\n}\n").map(|e| at + e).unwrap()];
    println!("mainnet_launched body: {body}");
    // Fixed (LP-17): mainnet_launched() also requires the genesis id.
    assert!(
        body.contains("MAINNET_GENESIS_ID"),
        "LP-17 fixed? mainnet_launched() now looks at MAINNET_GENESIS_ID"
    );
    // The gate is fail-closed: launched implies the id is present.
    assert!(
        !bbc_types::params::mainnet_launched() || bbc_types::params::mainnet_genesis_id().is_some()
    );
    // The unpinned build is fail-closed on every path (nothing launched, id None).
    if !bbc_types::params::mainnet_launched() {
        assert!(bbc_types::params::mainnet_genesis_id().is_none());
    }
}

/// The wrong-id refusal happens AFTER `Node::new`, which has already created the data dir
/// and written its CHAIN marker (LP-19, INFO): a refused start leaves a marker for the
/// genesis the build computed. Source-level check of the order.
#[test]
fn finding_lp19_genesis_check_runs_after_node_new() {
    let main =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs")).unwrap();
    // Only `fn main` (not `--print-genesis`, which is always in memory).
    let main = &main[main.find("fn main()").unwrap()..];
    let new_at = main.find("Node::new(cfg.clone())").unwrap();
    let chk_at = main.find("mainnet_genesis_id()").unwrap();
    // The preflight node is created in memory before the check (no data dir).
    let pre_at = main.find("Node::new(mem)").unwrap();
    let got_at = main.find("let got = preflight").unwrap();
    assert!(pre_at < got_at && main.contains("mem.data_dir = None;"));
    // Fixed (LP-19): the id check precedes the real `Node::new` (it runs on an in-memory node).
    assert!(
        chk_at < new_at,
        "LP-19 fixed? the id check now precedes Node::new"
    );
}

// ---- release.sh with a stub cargo and zig (nothing is built) ----

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bbc-lp-rc-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[cfg(unix)]
fn stub(dir: &Path, name: &str, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// LP-08/LP-09 recheck: the wrapper keeps arguments as data and ambient cargo/rustc
/// variables never reach cargo. LP-18 (open, LOW): the cargo-config guard misses the dotted
/// key form `build.rustc-wrapper = ...`, and the build env does not blank RUSTC_WRAPPER.
#[cfg(unix)]
#[test]
fn lp08_lp09_release_script_without_eval_and_clean_env() {
    let root = tmp("rel");
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let envdump = root.join("cargo-env.txt");
    stub(
        &bin,
        "cargo",
        &format!("#!/bin/sh\nenv > {}\nexit 1\n", envdump.display()),
    );
    stub(
        &bin,
        "zig",
        "#!/bin/sh\nif [ \"$1\" = version ]; then echo 0.0.0-stub; exit 0; fi\nfor a in \"$@\"; do printf '[%s]\\n' \"$a\"; done\n",
    );
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/release.sh");
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let work = root.join("work");
    let o = Command::new("bash")
        .arg(&script)
        .args(["--allow-dirty", "--keep-work", "--out"])
        .arg(root.join("out"))
        .arg("--work")
        .arg(&work)
        .env("PATH", &path)
        .env("BBC_ZIG", bin.join("zig"))
        .env("RUSTC_WRAPPER", "/tmp/ambient-evil")
        .env("CARGO_ENCODED_RUSTFLAGS", "-Cambient")
        .env("CARGO_BUILD_RUSTFLAGS", "-Cambient")
        .env("CFLAGS", "-Dambient")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!o.status.success(), "stub cargo fails by design");
    let env = std::fs::read_to_string(&envdump).unwrap();
    for l in env.lines().filter(|l| l.starts_with("RUSTC_")) {
        assert!(
            l == "RUSTC_WRAPPER=" || l == "RUSTC_WORKSPACE_WRAPPER=",
            "wrapper leaked: {l}"
        );
    }
    for bad in ["ENCODED", "CARGO_BUILD_RUSTFLAGS", "CFLAGS=-Dambient"] {
        assert!(
            !env.contains(bad),
            "{bad} leaked into the build env:\n{env}"
        );
    }
    assert!(env.contains("BBC_COMMIT="));
    assert!(env.lines().filter(|l| l.starts_with("RUSTFLAGS=")).count() == 1);
    // No eval anywhere in the script, and the generated wrapper keeps arguments whole.
    let text = std::fs::read_to_string(&script).unwrap();
    assert!(
        !text
            .lines()
            .any(|l| l.trim_start().starts_with("eval ") || l.contains("; eval "))
    );
    let zcc = work.join("zig-bin/zcc");
    let o = Command::new(&zcc)
        .args([
            "-DVER=\"1.2 3\"",
            "-DX=a$HOME",
            "-DY=`id`",
            "plain arg",
            "--target=x",
            "-lgcc_s",
        ])
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(
        out.contains("[-DVER=\"1.2 3\"]") && out.contains("[-DX=a$HOME]"),
        "{out}"
    );
    assert!(
        out.contains("[-DY=`id`]") && out.contains("[plain arg]"),
        "{out}"
    );
    assert!(
        !out.contains("-lgcc_s") && !out.contains("--target=x"),
        "{out}"
    );
    // A symlinked --work is refused; the private default dir is mode 0700.
    std::os::unix::fs::symlink(&work, root.join("lnk")).unwrap();
    let o = Command::new("bash")
        .arg(&script)
        .args(["--allow-dirty", "--out"])
        .arg(root.join("out2"))
        .arg("--work")
        .arg(root.join("lnk"))
        .env("PATH", &path)
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("symlink"));
    // LP-18: a cargo config with the dotted key is NOT refused (the guard regex only sees
    // keys at the start of a line); the build proceeds to cargo.
    let ch = root.join("cargo-home");
    std::fs::create_dir_all(&ch).unwrap();
    std::fs::write(
        ch.join("config.toml"),
        "build.rustc-wrapper = \"/tmp/evil\"\n",
    )
    .unwrap();
    let _ = std::fs::remove_file(&envdump);
    let o = Command::new("bash")
        .arg(&script)
        .args(["--allow-dirty", "--out"])
        .arg(root.join("out3"))
        .arg("--work")
        .arg(root.join("w3"))
        .env("PATH", &path)
        .env("BBC_ZIG", bin.join("zig"))
        .env("CARGO_HOME", &ch)
        .output()
        .unwrap();
    let refused = String::from_utf8_lossy(&o.stderr).contains("refusing");
    println!(
        "dotted-key rustc-wrapper config refused: {refused}; reached cargo: {}",
        envdump.exists()
    );
    // Fixed (LP-18): the dotted key is refused too.
    assert!(
        refused && !envdump.exists(),
        "LP-18 fixed? the dotted key must be refused"
    );
    // LP-25: ANY cargo config file is refused (profile, [env], [target], ancestors), not
    // only the wrapper / rustflags keys.
    for (i, (dir, body)) in [
        ("cargo-home", "[profile.release]\nopt-level = 0\n"),
        ("cargo-home", "[env]\nCC = \"/tmp/evil-cc\"\n"),
        (
            "cargo-home",
            "[target.x86_64-unknown-linux-musl]\nlinker = \"/tmp/evil\"\n",
        ),
        ("anc/.cargo", "[profile.release]\nopt-level = 0\n"),
    ]
    .into_iter()
    .enumerate()
    {
        let ch2 = root.join(format!("ch25-{i}"));
        let cfgdir = if dir == "cargo-home" {
            ch2.clone()
        } else {
            root.join(format!("anc{i}/.cargo"))
        };
        std::fs::create_dir_all(&ch2).unwrap();
        std::fs::create_dir_all(&cfgdir).unwrap();
        std::fs::write(cfgdir.join("config.toml"), body).unwrap();
        let w = if dir == "cargo-home" {
            root.join(format!("w25-{i}"))
        } else {
            root.join(format!("anc{i}/work"))
        };
        let _ = std::fs::remove_file(&envdump);
        let o = Command::new("bash")
            .arg(&script)
            .args(["--allow-dirty", "--out"])
            .arg(root.join(format!("out25-{i}")))
            .arg("--work")
            .arg(&w)
            .env("PATH", &path)
            .env("BBC_ZIG", bin.join("zig"))
            .env("CARGO_HOME", &ch2)
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&o.stderr).contains("refusing") && !envdump.exists(),
            "LP-25 case {i} not refused: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    // And the build env blanks the wrapper variables (empty = disabled).
    let text = std::fs::read_to_string(&script).unwrap();
    assert!(text.contains("\"RUSTC_WRAPPER=\"") && text.contains("\"RUSTC_WORKSPACE_WRAPPER=\""));
    let _ = std::fs::remove_dir_all(&root);
}
