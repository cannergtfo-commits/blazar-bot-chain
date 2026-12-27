//! Embed the source commit for `--version` when `BBC_COMMIT` is not already set
//! (release scripts set it). A plain `cargo build` then no longer prints `unknown`.

fn main() {
    println!("cargo:rerun-if-env-changed=BBC_COMMIT");
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    println!("cargo:rerun-if-changed=../../.git/index");
    if std::env::var_os("BBC_COMMIT").is_some() {
        return;
    }
    let out = std::process::Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output();
    let Ok(out) = out else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let Ok(s) = String::from_utf8(out.stdout) else {
        return;
    };
    let commit = s.trim();
    if commit.is_empty() || !commit.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return;
    }
    println!("cargo:rustc-env=BBC_COMMIT={commit}");
}
