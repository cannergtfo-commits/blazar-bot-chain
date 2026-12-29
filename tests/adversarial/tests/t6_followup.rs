//! Security re-check of wave2-t6-followup @ 2843932 (HoS, 2026-12-06): is manifest parsing
//! enough for check-unsafe.sh, and is the launch throttle sound. Defense-in-depth tests; no
//! exploit code (the "bypass" fixtures are inert files in a scratch copy).
//!
//! `finding_*` tests pin residual gaps: they PASS while the gap exists and must be flipped
//! (assert the fix) when it is closed.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use bbc_gpu_ffi::GpuError;
use bbc_gpu_ffi::results::SearchHits;
use bbc_gpu_ffi::source::{Backend as FfiBackend, Banner, LOOP_BEGIN, LOOP_END, Shape, assemble};
use bbc_miner_gpu::layout::{
    LAUNCH_MAX, LAUNCH_MIN, LAUNCH_MS_MAX, LAUNCH_MS_MIN, LAUNCH_QUANTUM, LAUNCH_SLOW,
    LAUNCH_TARGET_CUDA, LAUNCH_TARGET_FLOOR, LAUNCH_TARGET_OPENCL, LaunchBackend, LaunchSizer,
    chunked_search, launch_target,
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.file_name() == "target" {
            continue;
        }
        let t = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &t);
        } else {
            std::fs::copy(e.path(), t).unwrap();
        }
    }
}

const GPU: &str = "crates/bbc-miner-gpu";

fn scratch(tag: &str) -> PathBuf {
    let r = repo();
    let d = std::env::temp_dir().join(format!("bbc-t6f-cu-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::copy(r.join("Cargo.toml"), d.join("Cargo.toml")).unwrap();
    copy_dir(&r.join("scripts"), &d.join("scripts"));
    copy_dir(&r.join(".github"), &d.join(".github"));
    for e in std::fs::read_dir(r.join("crates")).unwrap() {
        let e = e.unwrap();
        let name = e.file_name();
        let dst = d.join("crates").join(&name);
        if name == "bbc-miner-gpu" || name == "bbc-gpu-ffi" {
            copy_dir(&e.path(), &dst);
        } else {
            std::fs::create_dir_all(dst.join("src")).unwrap();
            std::fs::copy(e.path().join("Cargo.toml"), dst.join("Cargo.toml")).unwrap();
        }
    }
    // The two allowlisted agent test crates and the pinned version build script.
    for t in ["tests/agent-vm", "tests/agent-regtest"] {
        copy_dir(&r.join(t), &d.join(t));
    }
    std::fs::copy(
        r.join("crates/bbc-types/build.rs"),
        d.join("crates/bbc-types/build.rs"),
    )
    .unwrap();
    d
}

fn passes_after(tag: &str, f: impl FnOnce(&Path)) -> bool {
    let d = scratch(tag);
    f(&d);
    let ok = Command::new("bash")
        .arg("scripts/check-unsafe.sh")
        .current_dir(&d)
        .output()
        .unwrap()
        .status
        .success();
    let _ = std::fs::remove_dir_all(&d);
    ok
}

fn write(p: &Path, text: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

fn append(p: &Path, text: &str) {
    let mut s = std::fs::read_to_string(p).unwrap_or_default();
    s.push_str(text);
    std::fs::write(p, s).unwrap();
}

/// An inert, lint-clean out-of-tree module.
const OUTSIDE: &str = "/// x\npub fn out() -> u32 { 7 }\n";

// ---------------------------------------------------------------------------------
// 1. Manifest parsing (the new tomllib check): quoting / table-shape variants stay caught.

#[test]
fn manifest_check_survives_toml_quoting_and_table_shapes() {
    let evil = |d: &Path| {
        write(
            &d.join("tools/evil/Cargo.toml"),
            "[package]\nname = \"evil\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
        );
        write(&d.join("tools/evil/src/lib.rs"), OUTSIDE);
    };
    let gpu = |d: &Path| d.join(GPU).join("Cargo.toml");
    for (tag, text) in [
        (
            "spaced-header",
            "\n[ dependencies . evil ]\npath = \"../../tools/evil\"\n",
        ),
        (
            "quoted-header",
            "\n[\"dependencies\".\"evil\"]\npath = \"../../tools/evil\"\n",
        ),
        (
            "build-deps",
            "\n[build-dependencies]\nevil = { path = \"../../tools/evil\" }\n",
        ),
        (
            "dev-underscore",
            "\n[dev_dependencies]\nevil = { path = \"../../tools/evil\" }\n",
        ),
        (
            "cfg-with-dots",
            "\n[target.'cfg(any(target_os = \"a.b\", unix))'.dev-dependencies]\nevil = { path = \"../../tools/evil\" }\n",
        ),
        ("package-build", "\n[package.metadata.x]\nbuild = 1\n"),
    ] {
        let ok = passes_after(tag, |d| {
            evil(d);
            append(&gpu(d), text);
        });
        // "package-build" is only metadata (inert): it may pass; every path form must fail.
        if tag != "package-build" {
            assert!(!ok, "{tag}: out-of-workspace path dep accepted");
        }
    }
    // Patch tables in every spelling.
    for (tag, text) in [
        (
            "quoted-patch",
            "\n[\"patch\".crates-io]\nsha3 = { path = \"tools/sha3\" }\n",
        ),
        (
            "dotted-patch",
            "\n[patch.crates-io.sha3]\npath = \"tools/sha3\"\n",
        ),
    ] {
        assert!(
            !passes_after(tag, |d| append(&d.join("Cargo.toml"), text)),
            "{tag}"
        );
    }
    // Inheritance: a workspace dependency whose path leaves crates/, inline or dotted.
    assert!(!passes_after("ws-inline", |d| {
        evil(d);
        let t = d.join("Cargo.toml");
        let s = std::fs::read_to_string(&t).unwrap();
        std::fs::write(
            &t,
            s.replacen(
                "bbc-crypto = {",
                "evil = { path = \"tools/evil\" }\nbbc-crypto = {",
                1,
            ),
        )
        .unwrap();
    }));
    // A build script named in the manifest, in or out of tree.
    for (tag, b) in [("build-in", "b.rs"), ("build-out", "../../tools/b.rs")] {
        assert!(!passes_after(tag, |d| {
            write(&d.join(GPU).join("b.rs"), "fn main() {}\n");
            write(&d.join("tools/b.rs"), "fn main() {}\n");
            let t = gpu(d);
            let s = std::fs::read_to_string(&t).unwrap();
            std::fs::write(
                &t,
                s.replacen("description", &format!("build = \"{b}\"\ndescription"), 1),
            )
            .unwrap();
        }));
    }
    // Garbage that tomllib rejects fails closed.
    assert!(!passes_after("bad-toml", |d| append(&gpu(d), "\n[[[\n")));
}

// ---------------------------------------------------------------------------------
// 2. Gaps manifest parsing cannot see (R4 findings). Each pins the current behaviour.

/// R4-M1 (FIXED on wave2-t6-followup, flipped): `#[path]` built by a macro (`#[$($a)*]`,
/// `#[$m]`) or hidden behind string literals containing `//` / `/*` used to pass the
/// attribute scan. Now (a) attributes are read after comments *and* string literals are
/// blanked, (b) no attribute may contain a macro fragment `$`, and (c) ci.sh runs the
/// dep-info cross-check (scripts/check-build-inputs.py depinfo; see
/// `ci_depinfo_check_follows_the_compiler`), which sees what rustc actually read.
#[test]
fn check_unsafe_catches_macro_forwarded_and_string_hidden_path_attr() {
    let cases: [(&str, &str); 6] = [
        (
            "macro-forward",
            "macro_rules! m { ($($a:tt)*) => { #[$($a)*] pub mod x; } }\nm!(path = \"../../../tools/x.rs\");\n",
        ),
        (
            "macro-meta",
            "macro_rules! m { ($a:meta) => { #[$a] pub mod x; } }\nm!(path = \"../../../tools/x.rs\");\n",
        ),
        (
            "macro-cfg-attr",
            "macro_rules! m { ($($a:tt)*) => { #[cfg_attr(all(), $($a)*)] pub mod x; } }\nm!(path = \"../../../tools/x.rs\");\n",
        ),
        (
            "string-slashes",
            "/// s\npub const S: &str = \"//\"; #[path = \"../../../tools/x.rs\"] pub mod x;\n",
        ),
        (
            "string-block-comment",
            "/// s\npub const A: &str = \"/*\";\n#[path = \"../../../tools/x.rs\"] pub mod x;\n/// s\npub const B: &str = \"*/\";\n",
        ),
        (
            "char-escapes",
            "/// s\npub const C: char = '\\u{22}'; #[path = \"../../../tools/x.rs\"] pub mod x;\n/// s\npub const D: &str = \"\\\"\";\n",
        ),
    ];
    for (tag, code) in cases {
        assert!(
            !passes_after(tag, |d| {
                write(&d.join("tools/x.rs"), OUTSIDE);
                append(&d.join(GPU).join("src/lib.rs"), code);
            }),
            "{tag}: hidden #[path] accepted"
        );
    }
    // The FFI crate too (where the SAFETY scan used to be escaped).
    assert!(!passes_after("ffi-macro-forward", |d| {
        write(&d.join("tools/x.rs"), OUTSIDE);
        append(
            &d.join("crates/bbc-gpu-ffi/src/lib.rs"),
            "macro_rules! m { ($($a:tt)*) => { #[$($a)*] pub mod x; } }\nm!(path = \"../../../tools/x.rs\");\n",
        );
    }));
    // The plain forms ARE caught, and strings with slashes alone are fine.
    assert!(!passes_after("plain-path", |d| {
        write(&d.join("tools/x.rs"), OUTSIDE);
        append(
            &d.join(GPU).join("src/lib.rs"),
            "#[path = \"../../../tools/x.rs\"] pub mod x;\n",
        );
    }));
    assert!(!passes_after("include-after-string", |d| {
        write(&d.join("tools/x.rs"), OUTSIDE);
        append(
            &d.join(GPU).join("src/lib.rs"),
            "/// s\npub const S: &str = \"//\"; include!(\"../../../tools/x.rs\");\n",
        );
    }));
    assert!(passes_after("string-slashes-clean", |d| append(
        &d.join(GPU).join("src/lib.rs"),
        "/// s\npub const S: &str = \"// /* #[path = x] */\";\n"
    )));
}

/// R4-M2 (FIXED, flipped): a `.cargo/config(.toml)` anywhere in the tree may only contain
/// the [term] / [net] tables (tomllib); everything else fails, including unparseable files.
#[test]
fn check_unsafe_rejects_cargo_config_source_and_tool_overrides() {
    for (tag, text) in [
        (
            "cfg-patch",
            "[patch.crates-io]\nsha3 = { path = \"/tmp/x\" }\n",
        ),
        ("cfg-paths", "paths = [\"/tmp/x\"]\n"),
        (
            "cfg-source",
            "[source.crates-io]\nreplace-with = \"v\"\n[source.v]\ndirectory = \"/tmp/x\"\n",
        ),
        (
            "cfg-linker",
            "[target.x86_64-unknown-linux-gnu]\nlinker = \"/tmp/x/l\"\nrunner = \"/tmp/x/r\"\n",
        ),
        ("cfg-rustdoc", "[build]\nrustdoc = \"/tmp/x/r\"\n"),
        ("cfg-alias", "[alias]\nbuild = \"run\"\n"),
        ("cfg-env", "[env]\nRUSTC_BOOTSTRAP = \"1\"\n"),
        (
            "cfg-quoted",
            "[\"build\"]\n\"rustc-wrapper\" = \"/tmp/w\"\n",
        ),
        ("cfg-garbage", "[[[ not toml\n"),
    ] {
        assert!(
            !passes_after(tag, |d| write(&d.join(".cargo/config.toml"), text)),
            "{tag}: Cargo config accepted"
        );
        assert!(
            !passes_after(&format!("{tag}-legacy"), |d| write(
                &d.join("crates/bbc-miner-gpu/.cargo/config"),
                text
            )),
            "{tag}: nested legacy .cargo/config accepted"
        );
    }
    assert!(passes_after("cfg-term", |d| write(
        &d.join(".cargo/config.toml"),
        "[term]\ncolor = \"never\"\n[net]\nretry = 3\n"
    )));
}

/// R4-L1 (FIXED, flipped): `workspace.members` must be exactly `["crates/*",
/// "tests/agent-vm", "tests/agent-regtest"]` and `default-members` inside crates/ (check-unsafe.sh, tomllib); ci.sh additionally runs
/// `scripts/check-build-inputs.py metadata` (cargo's own view of the members).
#[test]
fn check_unsafe_rejects_extra_workspace_members() {
    let evil = |d: &Path| {
        write(
            &d.join("tools/evil/Cargo.toml"),
            "[package]\nname = \"evil\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
        );
        write(&d.join("tools/evil/src/lib.rs"), OUTSIDE);
        write(&d.join("tools/evil/build.rs"), "fn main() {}\n");
    };
    for (tag, from, to) in [
        (
            "extra-member",
            "members = [\"crates/*\", \"tests/agent-vm\", \"tests/agent-regtest\"]",
            "members = [\"crates/*\", \"tests/agent-vm\", \"tests/agent-regtest\", \"tools/evil\"]",
        ),
        (
            "glob-member",
            "members = [\"crates/*\", \"tests/agent-vm\", \"tests/agent-regtest\"]",
            "members = [\"crates/*\", \"tests/agent-vm\", \"tests/agent-regtest\", \"tools/*\"]",
        ),
        (
            "default-member",
            "members = [\"crates/*\", \"tests/agent-vm\", \"tests/agent-regtest\"]",
            "members = [\"crates/*\", \"tests/agent-vm\", \"tests/agent-regtest\"]\ndefault-members = [\"tools/evil\"]",
        ),
    ] {
        assert!(
            !passes_after(tag, |d| {
                evil(d);
                let t = d.join("Cargo.toml");
                let s = std::fs::read_to_string(&t).unwrap();
                assert!(s.contains(from), "{tag}: mutation target missing");
                std::fs::write(&t, s.replacen(from, to, 1)).unwrap();
            }),
            "{tag}: extra workspace member accepted"
        );
    }
}

/// The cross-check the script should perform, proven on the real tree: `cargo metadata`
/// lists exactly the `crates/*` packages and the two allowlisted agent test crates as members,
/// every
/// path dependency resolves to one of them, and no dependency comes from git.
#[test]
fn cargo_metadata_agrees_with_the_crates_directory() {
    let r = repo();
    let out = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--offline",
            "--locked",
        ])
        .current_dir(&r)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let m: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut on_disk: Vec<String> = std::fs::read_dir(r.join("crates"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().join("Cargo.toml").is_file())
        .map(|e| {
            e.path()
                .join("Cargo.toml")
                .canonicalize()
                .unwrap()
                .display()
                .to_string()
        })
        .collect();
    for t in ["tests/agent-vm", "tests/agent-regtest"] {
        on_disk.push(
            r.join(t)
                .join("Cargo.toml")
                .canonicalize()
                .unwrap()
                .display()
                .to_string(),
        );
    }
    on_disk.sort();

    let mut listed: Vec<String> = m["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["manifest_path"].as_str().unwrap().to_string())
        .collect();
    listed.sort();
    assert_eq!(listed, on_disk, "workspace members differ from crates/*");
    let crates_dir = r.join("crates").display().to_string();
    for p in m["packages"].as_array().unwrap() {
        let manifest = p["manifest_path"].as_str().unwrap();
        assert!(manifest.starts_with(&crates_dir) || on_disk.iter().any(|x| x == manifest));
        for d in p["dependencies"].as_array().unwrap() {
            let src = d["source"].as_str().unwrap_or("");
            assert!(!src.starts_with("git+"), "git dependency {}", d["name"]);
            if let Some(path) = d["path"].as_str() {
                assert!(
                    path.starts_with(&crates_dir),
                    "path dep outside crates/: {path}"
                );
            }
        }
    }
}

#[test]
fn check_unsafe_scans_allowlisted_agent_tests_and_pins_build_script() {
    assert!(passes_after("allowlist-clean", |_| {}));
    for t in ["tests/agent-vm", "tests/agent-regtest"] {
        assert!(!passes_after("agent-build", |d| write(
            &d.join(t).join("build.rs"),
            "fn main() {}\n"
        )));
        assert!(!passes_after("agent-include", |d| write(
            &d.join(t).join("probe.rs"),
            "include!(\"../../tools/x.rs\");\n"
        )));
        assert!(!passes_after("agent-unsafe-lint", |d| write(
            &d.join(t).join("probe.rs"),
            "#![allow(unsafe_code)]\n"
        )));
        assert!(!passes_after("agent-lints", |d| {
            let m = d.join(t).join("Cargo.toml");
            let s = std::fs::read_to_string(&m).unwrap();
            std::fs::write(m, s.replace("[lints]\nworkspace = true", "")).unwrap();
        }));
        #[cfg(unix)]
        assert!(!passes_after("agent-symlink", |d| {
            std::os::unix::fs::symlink("Cargo.toml", d.join(t).join("link.rs")).unwrap();
        }));
    }
    // The allowed version script cannot be changed without reviewing and updating its pin.
    assert!(!passes_after("version-build-changed", |d| append(
        &d.join("crates/bbc-types/build.rs"),
        "// changed\n"
    )));
    for extra in ["--cap-lints allow", "-A unsafe_code"] {
        assert!(!passes_after("agent-flags", |d| append(
            &d.join("scripts/build-agent-contracts.sh"),
            &format!("export RUSTFLAGS=\"-C link-arg=--max-memory=4194304 {extra}\"\n")
        )));
    }
}

/// The dep-info cross-check (tests/adversarial/support/depinfo_check.py) flags every shape
/// above and passes a clean crate: it reads what rustc actually read.
#[test]
fn dep_info_cross_check_catches_what_the_scanner_misses() {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let check = repo().join("tests/adversarial/support/depinfo_check.py");
    let run = |tag: &str, lib: &str| -> bool {
        let d = std::env::temp_dir().join(format!("bbc-t6f-di-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        write(&d.join("crates/demo-crate/src/lib.rs"), lib);
        write(&d.join("tools/x.rs"), OUTSIDE);
        std::fs::create_dir_all(d.join("target")).unwrap();
        let o = Command::new(&rustc)
            .args([
                "--edition",
                "2024",
                "--crate-type",
                "lib",
                "--crate-name",
                "demo_crate",
            ])
            .args([
                "--emit",
                "dep-info=target/demo_crate-0.d",
                "-o",
                "target/libdemo.rlib",
            ])
            .arg("crates/demo-crate/src/lib.rs")
            .current_dir(&d)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let ok = Command::new("python3")
            .arg(&check)
            .arg(&d)
            .arg(d.join("target"))
            .output()
            .unwrap()
            .status
            .success();
        let _ = std::fs::remove_dir_all(&d);
        ok
    };
    assert!(run("clean", "pub fn f() {}\n"));
    assert!(!run(
        "macro",
        "macro_rules! m { ($($a:tt)*) => { #[$($a)*] pub mod x; } }\nm!(path = \"../../../tools/x.rs\");\npub fn f() -> u32 { x::out() }\n"
    ));
    assert!(!run(
        "string",
        "pub const S: &str = \"//\"; #[path = \"../../../tools/x.rs\"] pub mod x;\npub fn f() -> u32 { x::out() }\n"
    ));
    assert!(!run(
        "include",
        "include!(\"../../../tools/x.rs\");\npub fn f() -> u32 { out() }\n"
    ));
}

/// The production checks ci.sh runs (scripts/check-build-inputs.py), on a scratch cargo
/// workspace built for real: `depinfo` flags every out-of-crate source rustc read (macro
/// forwarded #[path], string-hidden #[path], include!), and `metadata` flags members and
/// path dependencies outside crates/. Clean trees pass both.
#[test]
fn ci_depinfo_and_metadata_checks_follow_cargo_and_rustc() {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let script = repo().join("scripts/check-build-inputs.py");
    let run = |tag: &str, lib: &str, edit: &dyn Fn(&Path)| -> (bool, bool) {
        let d = std::env::temp_dir().join(format!("bbc-t6f-ws-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        write(
            &d.join("Cargo.toml"),
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/*\"]\n",
        );
        write(
            &d.join("crates/demo/Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
        );
        write(&d.join("crates/demo/src/lib.rs"), lib);
        write(&d.join("crates/demo/tests/t.rs"), "#[test]\nfn t() {}\n");
        write(&d.join("tools/x.rs"), OUTSIDE);
        write(
            &d.join("scripts/check-build-inputs.py"),
            &std::fs::read_to_string(&script).unwrap(),
        );
        edit(&d);
        let tdir = d.join("target");
        let env = |c: &mut Command| {
            c.current_dir(&d)
                .env("CARGO_TARGET_DIR", &tdir)
                .env_remove("CARGO_BUILD_TARGET_DIR")
                .env_remove("RUSTFLAGS");
        };
        let mut b = Command::new(&cargo);
        b.args(["test", "--offline", "--workspace", "--no-run"]);
        env(&mut b);
        let o = b.output().unwrap();
        assert!(
            o.status.success(),
            "{tag}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        // The depinfo policy compares rustc's inputs with `git ls-files` (PB-03): the scratch
        // workspace is a git checkout with everything tracked, so only the out-of-crate
        // reads are what the check can flag here.
        write(&d.join(".gitignore"), "target/\n");
        for g in [&["init", "-q"][..], &["add", "-A"][..]] {
            let o = Command::new("git")
                .args(g)
                .current_dir(&d)
                .output()
                .unwrap();
            assert!(o.status.success(), "{tag}: git {g:?}");
        }
        let check = |what: &str| {
            let mut c = Command::new("python3");
            c.arg(d.join("scripts/check-build-inputs.py")).arg(what);
            env(&mut c);
            let o = c.output().unwrap();
            let out = String::from_utf8_lossy(&o.stdout).to_string();
            (o.status.success(), out)
        };
        let (meta, mo) = check("metadata");
        let (dep, dout) = check("depinfo");
        let _ = std::fs::remove_dir_all(&d);
        eprintln!("{tag}: metadata={meta} {mo}\n depinfo={dep} {dout}");
        (meta, dep)
    };
    let none = |_: &Path| {};
    assert_eq!(run("clean", "/// f\npub fn f() {}\n", &none), (true, true));
    for (tag, lib) in [
        (
            "macro",
            "macro_rules! m { ($($a:tt)*) => { #[$($a)*] pub mod x; } }\nm!(path = \"../../../tools/x.rs\");\n",
        ),
        (
            "string",
            "pub const S: &str = \"//\"; #[path = \"../../../tools/x.rs\"] pub mod x;\n",
        ),
        ("include", "include!(\"../../../tools/x.rs\");\n"),
    ] {
        assert_eq!(
            run(tag, lib, &none),
            (true, false),
            "{tag}: dep-info check missed it"
        );
    }
    // An extra member outside crates/ (and a path dependency on it).
    let extra = |d: &Path| {
        write(
            &d.join("Cargo.toml"),
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/*\", \"tools/evil\"]\n",
        );
        write(
            &d.join("tools/evil/Cargo.toml"),
            "[package]\nname = \"evil\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
        );
        write(&d.join("tools/evil/src/lib.rs"), OUTSIDE);
        write(
            &d.join("crates/demo/Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
             [dependencies]\nevil = { path = \"../../tools/evil\" }\n",
        );
    };
    assert!(!run("extra-member", "/// f\npub fn f() {}\n", &extra).0);
    // A path dependency that is not a member (excluded, so cargo resolves it as a plain
    // path source): the resolve check catches it.
    let patched = |d: &Path| {
        write(
            &d.join("Cargo.toml"),
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/*\"]\nexclude = [\"tools/evil\"]\n",
        );
        write(
            &d.join("tools/evil/Cargo.toml"),
            "[package]\nname = \"evil\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
        );
        write(&d.join("tools/evil/src/lib.rs"), OUTSIDE);
        write(
            &d.join("crates/demo/Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
             [dependencies]\nevil = { path = \"../../tools/evil\" }\n",
        );
    };
    assert!(!run("outside-path-dep", "/// f\npub fn f() {}\n", &patched).0);
}

// ---------------------------------------------------------------------------------
// 3. validate_loop shapes (R2-L2 fix): residual uninitialised-offset read.

fn loop_with(body: &str) -> String {
    format!(
        "{LOOP_BEGIN}: prog_seed=1 cnt_cache=1 cnt_math=1 */\n\
         PP_FN void bbc_progpow_loop(unsigned int *mix, PP_CDAG const unsigned int *c_dag,\n\
         unsigned int d0, unsigned int d1, unsigned int d2, unsigned int d3) {{\n\
         unsigned int data;\n    unsigned int offset;\n{body}\n\
         (void)data;\n    (void)offset;\n}}\n{LOOP_END}\n"
    )
}

const BANNER: Banner = Banner {
    prog_seed: 1,
    cnt_dag: 1,
    cnt_cache: 1,
    cnt_math: 1,
    period_length: 3,
};
const SHAPE: Shape = Shape {
    max_results: 4,
    group: 64,
    dag_parts: 1,
};

fn loop_ok(body: &str) -> bool {
    assemble(FfiBackend::Cuda, BANNER, &loop_with(body), SHAPE).is_ok()
}

/// More shapes the exact-shape validator must reject (read-only OOB, writes, side channels).
#[test]
fn loop_validator_rejects_more_unbounded_shapes() {
    for body in [
        "    mix[0] = c_dag[1];",
        "    mix[1] = mix[2];",
        "    data = mix[0] + mix[40];",
        "    data = mix[0] + mix[032];",
        "    offset = mix[0] % 4097u;\n    data = c_dag[offset];",
        "    offset = mix[0] % 4096u + 1u;\n    data = c_dag[offset];",
        "    offset = mix[-1] % 4096u;\n    data = c_dag[offset];",
        "    offset = mix[ 0] % 4096u;\n    data = c_dag[offset];",
        "    mix[0] = pp_rotl(mix[0], 0u) ^ data;",
        "    mix[0] = pp_rotl(mix[0], 32u) ^ data;",
        "    mix[0] = pp_rotl(mix[0], 5u) ^ c_dag[0];",
        "    while (1) {}",
        "    for (;;) {}",
        "    data = d0 / mix[0];",
        "    mix[0] = (mix[1] * 33u) + data;",
    ] {
        assert!(!loop_ok(body), "validator accepts {body:?}");
    }
    // Statements are line based: two statements on one line, or a split one, are rejected.
    assert!(!loop_ok(
        "    data = mix[0] + mix[1]; data = mix[2] + mix[3];"
    ));
    assert!(!loop_ok("    data = mix[0]\n    + mix[1];"));
}

/// R4-L2 (FIXED, flipped): a cache read must consume an `offset` assigned by
/// `offset = mix[R] % 4096u;` since the previous read; an uninitialised or reused offset is
/// rejected.
#[test]
fn loop_validator_rejects_cache_read_of_unassigned_offset() {
    assert!(
        !loop_ok("    data = c_dag[offset];"),
        "unassigned offset accepted"
    );
    assert!(!loop_ok(
        "    offset = mix[0] % 4096u;\n    data = c_dag[offset];\n    data = c_dag[offset];"
    ));
    assert!(loop_ok(
        "    offset = mix[0] % 4096u;\n    data = c_dag[offset];\n    offset = mix[1] % 4096u;\n    data = c_dag[offset];"
    ));
}

// ---------------------------------------------------------------------------------
// 4. Launch throttle.

#[test]
fn launch_targets_per_backend_and_env_clamp() {
    assert_eq!(LAUNCH_TARGET_CUDA, Duration::from_millis(250));
    assert_eq!(LAUNCH_TARGET_OPENCL, Duration::from_millis(100));
    for (env, cuda, ocl) in [
        (None, 250, 100),
        (Some("abc"), 250, 100),
        (Some(""), 250, 100),
        (Some("-5"), 250, 100),
        (Some("1e3"), 250, 100),
        (Some("99999999999999999999999999"), 250, 100),
        (Some("0"), 50, 50),
        (Some("1"), 50, 50),
        (Some("50"), 50, 50),
        (Some(" 120 "), 120, 100),
        (Some("250"), 250, 100),
        (Some("251"), 250, 100),
        (Some("18446744073709551615"), 250, 100),
    ] {
        assert_eq!(
            launch_target(LaunchBackend::Cuda, env),
            Duration::from_millis(cuda),
            "cuda {env:?}"
        );
        assert_eq!(
            launch_target(LaunchBackend::OpenCl, env),
            Duration::from_millis(ocl),
            "opencl {env:?}"
        );
    }
    assert_eq!((LAUNCH_MS_MIN, LAUNCH_MS_MAX), (50, 250));
}

#[test]
fn sizer_new_clamps_any_target() {
    for t in [
        Duration::ZERO,
        Duration::from_micros(1),
        Duration::from_secs(3600),
        Duration::MAX,
    ] {
        let s = LaunchSizer::new(t);
        assert!(
            s.target() >= LAUNCH_TARGET_FLOOR && s.target() <= Duration::from_millis(LAUNCH_MS_MAX)
        );
        assert_eq!(s.hashes(), LAUNCH_MIN, "first launch is the minimum");
    }
}

/// Threshold is strict (> 1 s), a trip resets the size and halves the target, the floor holds,
/// and nothing but a new sizer undoes it (fast launches, cut launches, huge/zero feedback).
#[test]
fn throttle_trips_halve_to_the_floor_and_never_recover() {
    let mut s = LaunchSizer::new(LAUNCH_TARGET_CUDA);
    assert!(!s.observe(LAUNCH_SLOW), "exactly 1 s is not slow");
    assert_eq!(s.slow_trips(), 0);
    s.record(1024, Duration::from_millis(1));
    assert!(s.hashes() > LAUNCH_MIN);
    let mut seen = vec![s.target()];
    for _ in 0..12 {
        assert!(s.observe(LAUNCH_SLOW + Duration::from_nanos(1)));
        assert_eq!(s.hashes(), LAUNCH_MIN);
        seen.push(s.target());
    }
    assert_eq!(seen[1], Duration::from_millis(125));
    assert_eq!(seen[2], Duration::from_micros(62_500));
    assert_eq!(*seen.last().unwrap(), LAUNCH_TARGET_FLOOR, "floor");
    assert!(seen.windows(2).all(|w| w[1] <= w[0]));
    assert_eq!(s.slow_trips(), 12);
    // Recovery attempts: lots of fast launches, zero and absurd durations.
    for h in [1024u32, 1 << 22, u32::MAX, 0] {
        for took in [
            Duration::ZERO,
            Duration::from_nanos(1),
            Duration::from_millis(1),
        ] {
            s.record(h, took);
            assert!(s.target() == LAUNCH_TARGET_FLOOR, "target recovered");
            assert!((LAUNCH_MIN..=LAUNCH_MAX).contains(&s.hashes()));
            assert_eq!(s.hashes() % LAUNCH_QUANTUM, 0);
        }
    }
    s.record(1024, Duration::MAX);
    assert_eq!(s.hashes(), LAUNCH_MIN);
    assert_eq!(s.slow_trips(), 13);
}

/// Deterministic pseudo-random feedback: invariants hold on every step.
#[test]
fn throttle_invariants_under_random_feedback() {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for backend in [LaunchBackend::Cuda, LaunchBackend::OpenCl] {
        let mut s = LaunchSizer::new(launch_target(backend, None));
        let mut prev = s.target();
        for _ in 0..20_000 {
            let r = next();
            let took = match r % 4 {
                0 => Duration::from_micros(r >> 40),
                1 => Duration::from_millis((r >> 50) % 2_000),
                2 => Duration::from_secs((r >> 60) % 4),
                _ => Duration::from_nanos(r >> 20),
            };
            let h = u32::try_from((r >> 8) & 0xFFFF_FFFF).unwrap();
            let before = s.slow_trips();
            s.record(h, took);
            assert_eq!(s.slow_trips() == before + 1, took > LAUNCH_SLOW);
            assert!(s.target() <= prev && s.target() >= LAUNCH_TARGET_FLOOR);
            prev = s.target();
            assert!((LAUNCH_MIN..=LAUNCH_MAX).contains(&s.hashes()));
            assert_eq!(s.hashes() % LAUNCH_QUANTUM, 0);
            if took > LAUNCH_SLOW {
                assert_eq!(s.hashes(), LAUNCH_MIN);
            }
        }
    }
}

/// Simulated device of `rate` hashes/s: after convergence a launch lasts about the target;
/// a sudden k-fold slowdown makes the *next* launch last about k * target (it is measured,
/// not predicted). TDR (2 s) is therefore reached by a sudden slowdown of 8x at 250 ms and
/// 20x at 100 ms, within a single launch; the 1 s trip then clamps everything after it.
/// Recorded as the quantitative basis of the "250 ms for CUDA" answer.
#[test]
fn sudden_slowdown_bounds_next_launch_by_k_times_target() {
    // A modest 3 MH/s card, so the hash cap (2^22) does not bind before the target does.
    let rate = 3_000_000f64;
    for (backend, target_ms) in [
        (LaunchBackend::Cuda, 250f64),
        (LaunchBackend::OpenCl, 100f64),
    ] {
        let mut s = LaunchSizer::new(launch_target(backend, None));
        for _ in 0..40 {
            let h = s.hashes();
            s.record(h, Duration::from_secs_f64(f64::from(h) / rate));
        }
        let t_stable = f64::from(s.hashes()) / rate * 1000.0;
        assert!(
            t_stable <= target_ms * 1.01 && t_stable >= target_ms * 0.7,
            "{backend:?}: stable launch {t_stable} ms vs target {target_ms}"
        );
        for k in [2f64, 4.0, 7.0] {
            let t_next = f64::from(s.hashes()) / (rate / k) * 1000.0;
            assert!(
                t_next <= k * target_ms * 1.01,
                "{backend:?} k={k}: {t_next} ms"
            );
            assert!(t_next < 2_000.0, "{backend:?} k={k} would hit the 2 s TDR");
        }
    }
    // A fast card is held by the hash cap, not the target: LAUNCH_MAX hashes at 18 MH/s.
    let fast = 18_000_000f64;
    let mut s = LaunchSizer::new(LAUNCH_TARGET_CUDA);
    for _ in 0..40 {
        let h = s.hashes();
        s.record(h, Duration::from_secs_f64(f64::from(h) / fast));
    }
    assert_eq!(s.hashes(), LAUNCH_MAX);
    assert!(f64::from(LAUNCH_MAX) / fast < 0.25);
}

/// First launch, cut launch, and the real timer: `chunked_search` times the launch closure
/// with `Instant` (monotonic) around the blocking call. A >1 s full launch and a >1 s *cut*
/// launch both trip the throttle; the very first launch is LAUNCH_MIN hashes.
#[test]
fn chunked_search_times_full_and_cut_launches_with_a_monotonic_timer() {
    let slow = |_s: u64, _h: u32| -> Result<SearchHits, GpuError> {
        std::thread::sleep(LAUNCH_SLOW + Duration::from_millis(50));
        Ok(SearchHits::default())
    };
    // Full: count == first launch.
    let mut s = LaunchSizer::new(LAUNCH_TARGET_CUDA);
    let mut first = 0;
    chunked_search(&mut s, 0, u64::from(LAUNCH_MIN), |a, h| {
        first = h;
        slow(a, h)
    })
    .unwrap();
    assert_eq!(first, LAUNCH_MIN, "first launch is the minimum size");
    assert_eq!(s.slow_trips(), 1);
    assert_eq!(s.target(), Duration::from_millis(125));
    assert_eq!(s.hashes(), LAUNCH_MIN);
    // Cut: the range is smaller than the launch, so the observe() path must also trip.
    let mut s = LaunchSizer::new(LAUNCH_TARGET_CUDA);
    s.record(1024, Duration::from_millis(1));
    s.record(2048, Duration::from_millis(1));
    assert!(s.hashes() > 1024);
    let mut h_seen = 0;
    chunked_search(&mut s, 0, 256, |a, h| {
        h_seen = h;
        slow(a, h)
    })
    .unwrap();
    assert_eq!(h_seen, 256, "launch cut to the range");
    assert_eq!(s.slow_trips(), 1, "a slow cut launch trips too");
    assert_eq!(s.hashes(), LAUNCH_MIN);
}

/// The sizer lives in the device object (one per miner process); nothing a node sends
/// (templates, targets, epochs) constructs a new one. `LaunchSizer::new` is the only reset,
/// and it is `pub`, so a caller that re-creates the device resets the throttle: pinned so a
/// future refactor that creates a sizer per job or per search is noticed.
#[test]
fn sizer_state_is_per_device_not_per_search() {
    let mut s = LaunchSizer::new(LAUNCH_TARGET_CUDA);
    s.observe(Duration::from_secs(2));
    let tripped = s;
    // Using the same sizer across many searches keeps the trip.
    for _ in 0..5 {
        chunked_search(&mut s, 0, 1 << 14, |_, _| Ok(SearchHits::default())).unwrap();
        assert_eq!(s.slow_trips(), 1);
        assert!(s.target() <= tripped.target());
    }
    // Source check: the only constructors outside layout.rs are the two device `open`s.
    let r = repo();
    for f in [
        "crates/bbc-miner-gpu/src/cuda.rs",
        "crates/bbc-miner-gpu/src/opencl.rs",
    ] {
        let src = std::fs::read_to_string(r.join(f)).unwrap();
        assert_eq!(src.matches("LaunchSizer::for_backend").count(), 1, "{f}");
        assert!(
            !src.contains("LaunchSizer::default") && !src.contains("LaunchSizer::new"),
            "{f}"
        );
    }
}
