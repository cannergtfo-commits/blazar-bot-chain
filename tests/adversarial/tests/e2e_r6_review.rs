//! Review of e2e-r6 @ 6617490 (E5-a canonical /64 script + njs, E4-f empty/
//! unparsable WARN, flake first-wait). Defense-in-depth only.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

fn script() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/bbc-proxy-client-key.py")
}

fn run(addr: &str) -> Result<String, String> {
    let out = std::process::Command::new("python3")
        .arg(script())
        .arg(addr)
        .output()
        .unwrap();
    if out.status.success() {
        Ok(String::from_utf8(out.stdout).unwrap().trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Extended table for the reference script: compressed, full, mapped, v4, zone-id,
/// uppercase, `::`, brackets. Malformed and hostile input must not succeed.
#[test]
fn proxy_client_key_script_table_and_hostile_input() {
    let ok = [
        ("2001:db8::1", "2001:0db8:0000:0000"),
        ("2001:db8:0:0:1::2", "2001:0db8:0000:0000"),
        ("2001:db8:1:2:3:4:5:6", "2001:0db8:0001:0002"),
        ("[2001:db8::1]", "2001:0db8:0000:0000"),
        ("2001:DB8::1", "2001:0db8:0000:0000"),
        ("::", "0000:0000:0000:0000"),
        ("::1", "0000:0000:0000:0000"),
        ("192.0.2.1", "192.0.2.1"),
        ("::ffff:192.0.2.1", "192.0.2.1"),
        ("::ffff:c000:201", "192.0.2.1"),
        ("::FFFF:192.0.2.1", "192.0.2.1"),
        // IPv4-compatible (nginx ngx_inet6_ntop may emit this). Python keys the /64.
        ("::192.0.2.1", "0000:0000:0000:0000"),
        ("fe80::1%eth0", "fe80:0000:0000:0000"),
        ("[fe80::1%eth0]", "fe80:0000:0000:0000"),
        ("  2001:db8::1  ", "2001:0db8:0000:0000"),
    ];
    for (addr, expect) in ok {
        assert_eq!(run(addr).as_deref(), Ok(expect), "{addr}");
    }
    for addr in [
        "not-an-ip",
        "localhost",
        "2001:db8::1::2",
        "gggg::1",
        "2001:db80000::1",
        "2001:db8:1:2:3:4:5:6:7",
        "192.0.2.01",
        "192.0.2.1;id",
        "192.0.2.1$(id)",
        "; rm -rf /",
        "$(touch /tmp/pwned-e2e6)",
        "2001:db8::1/64",
        &"a".repeat(10_000),
    ] {
        let r = run(addr);
        assert!(r.is_err(), "must reject {addr:?}: {r:?}");
        assert!(
            r.as_ref().unwrap_err().contains("ValueError"),
            "no shell, just ValueError: {addr:?} {r:?}"
        );
    }
    assert!(
        !std::path::Path::new("/tmp/pwned-e2e6").exists(),
        "injection must not run"
    );
}

/// The first-GetTxs wait is 5 s, then a 700 ms idle drain. The bound is still
/// `asked > 0 && asked <= 200 + 50*(secs+1)` (not loosened).
#[test]
fn flake_fix_does_not_weaken_the_tx_window_assertion() {
    let src = include_str!("node_ops_r3.rs");
    let fn_start = src
        .find("fn tx_request_window_is_bounded_by_the_tx_bucket")
        .expect("test present");
    let body = &src[fn_start..fn_start + 1800];
    assert!(
        body.contains("if first { 5_000 } else { 700 }"),
        "5 s first wait, 700 ms idle drain"
    );
    assert!(
        body.contains("asked > 0 && asked <= 200 + (50.0 * (secs + 1.0)) as usize"),
        "assertion must stay the token-bucket bound"
    );
    assert!(
        !body.contains("asked <= 5000") && !body.contains("asked < 5000"),
        "must not allow the whole Inv"
    );
}
