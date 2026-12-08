//! Supply chain pins for the ML-DSA verifiers.
//!
//! Gate-B review item 2 (RUSTSEC-2026-0173, proc-macro-error2, unmaintained): since the
//! pre-beta dual-verify change (docs/ML-DSA-PREMAINNET.md A), `libcrux-ml-dsa` is a
//! **normal** dependency of `bbc-crypto` and must be in the shipped graph. The advisory's
//! crate is reached only through libcrux's `[target.'cfg(hax)'.dependencies]` (the hax
//! verification toolchain), which no real target enables. cargo-audit ignores it with that
//! reason (.cargo/audit.toml); cargo-deny evaluates `[graph] targets` and needs no ignore.
//! These tests fail if that justification stops being true for any shipped target.

use std::process::Command;

/// Targets we ship or lint (keep in sync with deny.toml `[graph] targets`).
const SHIPPED_TARGETS: &[&str] = &[
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
    "x86_64-pc-windows-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
];

fn tree(target: &str) -> String {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let out = Command::new(env!("CARGO"))
        .args([
            "tree",
            "--locked",
            "--workspace",
            "--all-features",
            "--target",
            target,
            "-e",
            "normal,build",
            "--prefix",
            "none",
        ])
        .current_dir(root)
        .output()
        .expect("cargo tree");
    assert!(
        out.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let tree = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(tree.contains("bbc-node"), "unexpected cargo tree output");
    tree
}

#[test]
fn hax_toolchain_crates_never_reach_shipped_binaries() {
    for t in SHIPPED_TARGETS {
        let tree = tree(t);
        for banned in [
            "proc-macro-error2",
            "proc-macro-error-attr2",
            "hax-lib",
            "core-models",
            "crabgrind",
        ] {
            assert!(
                !tree.lines().any(|l| l.starts_with(banned)),
                "{banned} is in the shipped dependency graph for {t}"
            );
        }
    }
}

#[test]
fn dual_verify_second_verifier_is_in_the_shipped_graph() {
    for t in SHIPPED_TARGETS {
        let tree = tree(t);
        assert!(
            tree.lines()
                .any(|l| l.starts_with("libcrux-ml-dsa v0.0.12")),
            "libcrux-ml-dsa (dual-verify) missing from the graph for {t}"
        );
    }
}

#[test]
fn deny_toml_targets_match_this_list() {
    let deny = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../deny.toml"))
        .expect("deny.toml");
    for t in SHIPPED_TARGETS {
        assert!(deny.contains(&format!("\"{t}\"")), "deny.toml lacks {t}");
    }
    assert!(
        !deny.contains("RUSTSEC-2026-0173\""),
        "deny.toml must not need the RUSTSEC-2026-0173 ignore"
    );
}

/// docs/ML-DSA-PREMAINNET.md B: deterministic ML-DSA signing (`rnd = 0`) is test-only.
/// `sign_deterministic` exists only with bbc-crypto's `deterministic-signing` feature, and
/// no shipped package (node, miner, miner app, SDK) may enable it in its normal graph,
/// even with all of its own features on.
#[test]
fn shipped_packages_never_enable_deterministic_signing() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    for pkg in [
        "bbc-node",
        "bbc-miner",
        "bbc-miner-ui",
        "bbc-sdk",
        "bbc-mcp",
    ] {
        let out = Command::new(env!("CARGO"))
            .args([
                "tree",
                "--locked",
                "-p",
                pkg,
                "--all-features",
                "--target",
                "all",
                "-e",
                "normal,build,features",
                "--prefix",
                "none",
            ])
            .current_dir(root)
            .output()
            .expect("cargo tree");
        assert!(
            out.status.success(),
            "cargo tree failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let tree = String::from_utf8_lossy(&out.stdout);
        assert!(tree.contains("bbc-crypto"), "unexpected tree for {pkg}");
        assert!(
            !tree.contains("deterministic-signing"),
            "{pkg} enables bbc-crypto/deterministic-signing in its shipped graph"
        );
    }
}
