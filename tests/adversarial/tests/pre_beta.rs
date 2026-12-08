//! Pre-beta hardening pins (docs/BETA-MAINNET-CHECKLIST.md).

use std::path::PathBuf;
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// HoS E6-b: the nginx njs client-key helper validates IPv4 too, so colon-less junk
/// never becomes its own rate key. Runs the script's own self-test under Node when Node
/// is installed (njs itself is not needed); skipped otherwise.
#[test]
fn njs_client_key_self_test_passes() {
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("SKIP: node not installed");
        return;
    }
    let dir = std::env::temp_dir().join(format!("bbc-njs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let m = dir.join("k.mjs");
    std::fs::copy(root().join("scripts/bbc-proxy-client-key.njs"), &m).expect("copy njs");
    let out = Command::new("node")
        .args([
            "--input-type=module",
            "-e",
            &format!(
                "import bbc from 'file://{}'; process.exit(bbc.self_test())",
                m.display()
            ),
        ])
        .output()
        .expect("node");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "njs self-test failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let src = std::fs::read_to_string(root().join("scripts/bbc-proxy-client-key.njs")).unwrap();
    assert!(
        src.contains("valid_ipv4(s) ? s : FALLBACK_KEY"),
        "E6-b IPv4 check missing"
    );
}
