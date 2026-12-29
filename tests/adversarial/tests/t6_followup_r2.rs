//! Security re-check of wave2-t6-followup @ a2ed50e (HoS, 2026-12-06): R4-M1/M2/L1/L2
//! fixes. Fresh lexer, config, allowlist and doctest probes. Defense-in-depth only;
//! the "bypass" fixtures are inert files in a scratch copy.
//!
//! `finding_*` tests pin residual gaps: they PASS while the gap exists and must be flipped
//! (assert the fix) when it is closed.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
use std::process::Command;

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
const OUTSIDE: &str = "/// x\npub fn out() -> u32 { 7 }\n";

fn scratch(tag: &str) -> PathBuf {
    let r = repo();
    let d = std::env::temp_dir().join(format!("bbc-t6fr2-cu-{}-{tag}", std::process::id()));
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

fn plant_path(d: &Path, prelude: &str) {
    write(&d.join("tools/x.rs"), OUTSIDE);
    append(
        &d.join(GPU).join("src/lib.rs"),
        &format!("{prelude}\n#[path = \"../../../tools/x.rs\"] pub mod x;\n"),
    );
}

/// Lexer cases the R4-M1 blanking pass must keep seeing a following #[path].
#[test]
fn check_unsafe_still_sees_path_after_raw_bytes_chars_and_lifetimes() {
    let cases: [(&str, &str); 11] = [
        ("raw-hash-quotes", "pub const S: &str = r#\" \" // /* \"#;"),
        ("raw-hash2", "pub const S: &str = r##\"foo\"#bar\"##;"),
        ("raw-embed-hash", "pub const S: &str = r#\"foo#\"#;"),
        ("byte-raw", "pub const S: &[u8] = br#\"// /* \" \"#;"),
        ("byte-string", "pub const S: &[u8] = b\"//\";"),
        ("char-escaped-quote", "pub const C: char = '\\'';"),
        ("byte-char-dquote", "pub const C: u8 = b'\"';"),
        ("c-string", "pub const S: &core::ffi::CStr = c\"//\";"),
        ("lifetime", "pub fn f<'a>(x: &'a u8) {}"),
        ("lifetime-static", "pub fn f(x: &'static u8) {}"),
        ("nested-block", "/* a /* b */ c */"),
    ];
    for (tag, prelude) in cases {
        assert!(
            !passes_after(tag, |d| plant_path(d, prelude)),
            "{tag}: #[path] hidden by the lexer"
        );
    }
    // cfg(windows) modules are still text-scanned on Linux.
    assert!(!passes_after("cfg-windows-include", |d| {
        write(&d.join("tools/x.rs"), OUTSIDE);
        append(
            &d.join(GPU).join("src/lib.rs"),
            "#[cfg(windows)] pub mod win;\n",
        );
        write(
            &d.join(GPU).join("src/win.rs"),
            "include!(\"../../../../tools/x.rs\");\n",
        );
    }));
    assert!(!passes_after("cfg-attr-windows-path", |d| {
        write(&d.join("tools/x.rs"), OUTSIDE);
        append(
            &d.join(GPU).join("src/lib.rs"),
            "#[cfg_attr(windows, path = \"../../../tools/x.rs\")] pub mod win;\n",
        );
    }));
    // include! of an allowlisted root manifest is still rejected by the text scan.
    assert!(!passes_after("include-root-manifest", |d| append(
        &d.join(GPU).join("src/lib.rs"),
        "include!(\"../../../Cargo.toml\");\n"
    )));
}

/// Config allowlist: top-level dotted keys are rejected; [term]/[net] documented keys pass.
#[test]
fn cargo_config_top_level_dotted_keys_are_rejected() {
    assert!(!passes_after("top-dotted-rustflags", |d| write(
        &d.join(".cargo/config.toml"),
        "build.rustflags = [\"--cfg=x\"]\n[term]\ncolor = \"never\"\n"
    )));
    assert!(passes_after("term-net", |d| write(
        &d.join(".cargo/config.toml"),
        "[term]\ncolor = \"never\"\nverbose = true\n[net]\nretry = 3\n"
    )));
    // [net] git-fetch-with-cli is a real Cargo key; allowed by the table allowlist.
    assert!(passes_after("net-git-cli", |d| write(
        &d.join(".cargo/config.toml"),
        "[net]\ngit-fetch-with-cli = true\n"
    )));
}

/// The dep-info allowlist is exact root files plus `crates/bbc-vm/tests/fixtures/*.wasm`
/// (include_bytes! data). A similarly named file outside that glob must not be exempt, and
/// rustc listing a path with `..` or a symlink is resolved before the inside-crate check.
#[test]
fn depinfo_allowlist_is_narrow_and_realpath_resolves_dotdot_and_symlinks() {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let check = repo().join("tests/adversarial/support/depinfo_check.py");
    let run = |tag: &str, setup: &dyn Fn(&Path)| -> bool {
        let d = std::env::temp_dir().join(format!("bbc-t6fr2-di-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        write(&d.join("crates/demo-crate/src/lib.rs"), "pub fn f() {}\n");
        setup(&d);
        std::fs::create_dir_all(d.join("target")).unwrap();
        let o = Command::new(&rustc)
            .args([
                "--edition",
                "2024",
                "--crate-type",
                "lib",
                "--crate-name",
                "demo_crate",
                "--emit",
                "dep-info=target/demo_crate-0.d",
                "-o",
                "target/libdemo.rlib",
                "crates/demo-crate/src/lib.rs",
            ])
            .current_dir(&d)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "{tag}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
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
    assert!(run("clean", &|_| {}));
    // A .wasm next to the crate (not in the bbc-vm fixtures glob) used via include_bytes
    // is still outside the crate and must fail the prototype (and would fail production
    // depinfo unless it matched DEPINFO_SHARED_GLOBS).
    assert!(
        !run("other-wasm", &|d| {
            write(&d.join("tools/x.wasm"), "not wasm");
            write(
                &d.join("crates/demo-crate/src/lib.rs"),
                "pub const W: &[u8] = include_bytes!(\"../../../tools/x.wasm\");\n",
            );
        }),
        "a wasm file outside the fixtures glob was allowlisted"
    );
    // `..` in the recorded path (include! of ../..) is realpath'd and rejected.
    assert!(!run("dotdot", &|d| {
        write(&d.join("tools/x.rs"), "pub fn out() -> u32 { 7 }\n");
        write(
            &d.join("crates/demo-crate/src/lib.rs"),
            "include!(\"../../../tools/x.rs\");\npub fn f() -> u32 { out() }\n",
        );
    }));
    #[cfg(unix)]
    assert!(!run("symlink", &|d| {
        write(&d.join("tools/x.rs"), "pub fn out() -> u32 { 7 }\n");
        std::os::unix::fs::symlink(
            d.join("tools/x.rs"),
            d.join("crates/demo-crate/src/linked.rs"),
        )
        .unwrap();
        write(
            &d.join("crates/demo-crate/src/lib.rs"),
            "mod linked;\npub fn f() -> u32 { linked::out() }\n",
        );
    }));
}

/// R4 residual (doctests): check-unsafe.sh blanks doc comments, so a rust doctest body
/// that `include!`s or `#[path]`s an out-of-tree file is not seen. rustdoc compiles that
/// body as a separate crate with no dep-info (confirmed: cargo test --doc succeeds and
/// rustc never writes a .d listing the included file). SECURITY.md says "text scan only"
/// covers doctests; that is inaccurate. Flip when fenced rust code in doc comments is
/// scanned (and/or doctest compiles pass -Funsafe_code for non-FFI crates).
#[test]
fn finding_check_unsafe_misses_doctest_include_and_path() {
    for (tag, body) in [
        (
            "doctest-include",
            "/// ```\n/// include!(\"../../../tools/x.rs\");\n/// ```\npub fn _dt() {}\n",
        ),
        (
            "doctest-no-run",
            "/// ```no_run\n/// include!(\"../../../tools/x.rs\");\n/// ```\npub fn _dt() {}\n",
        ),
        (
            "doctest-path",
            "/// ```\n/// #[path = \"../../../tools/x.rs\"] mod x;\n/// ```\npub fn _dt() {}\n",
        ),
    ] {
        assert!(
            passes_after(tag, |d| {
                write(&d.join("tools/x.rs"), "7\n");
                append(&d.join(GPU).join("src/lib.rs"), body);
            }),
            "{tag}: doctest include/path now caught - flip this test"
        );
    }
}

/// Dotted keys written under [term] are nested by TOML as term.<key>, so the top-level
/// allowlist lets them through. Cargo treats them as unused (`term.build`) and does not
/// apply them as rustflags (not a functional bypass). Flip if [term]/[net] grow an
/// exact-key allowlist.
#[test]
fn finding_cargo_config_ignores_unknown_keys_nested_under_term() {
    assert!(
        passes_after("term-nested-build", |d| write(
            &d.join(".cargo/config.toml"),
            "[term]\ncolor = \"never\"\nbuild.rustflags = [\"--cfg=x\"]\n"
        )),
        "term-nested dotted keys now rejected - flip this test"
    );
}
