//! Gate-B review item 2: RUSTSEC-2026-0173 (proc-macro-error2, unmaintained) is ignored
//! globally in deny.toml/.cargo/audit.toml because it is reached only through the
//! libcrux-ml-dsa *dev*-dependency. An ignore is global, so pin the justification: fail
//! if the crate (or libcrux / hax) ever enters the normal or build graph of the workspace.

use std::process::Command;

#[test]
fn test_oracle_crates_never_reach_shipped_binaries() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let out = Command::new(env!("CARGO"))
        .args([
            "tree",
            "--locked",
            "--workspace",
            "--all-features",
            "--target",
            "all",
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
    let tree = String::from_utf8_lossy(&out.stdout);
    assert!(tree.contains("bbc-node"), "unexpected cargo tree output");
    for banned in ["proc-macro-error2", "libcrux", "hax-lib"] {
        assert!(
            !tree.lines().any(|l| l.starts_with(banned)),
            "{banned} is in the shipped dependency graph"
        );
    }
}
