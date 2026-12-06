//! Security review of wave2-t6-miner @ f98e0a7 (bbc-miner, bbc-miner-gpu).
//! Defense-in-depth properties and pinned findings; no exploit code.
//!
//! `finding_*` tests pin current behaviour the review asks to change: when the fix
//! lands they fail, and should be flipped to assert the fixed behaviour.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use bbc_crypto::Hash32;
use bbc_crypto::address::{Address, Network};
use bbc_miner::MinerError;
use bbc_miner::cli::payout;
use bbc_miner::job::{Job, parse_hex32};
use bbc_miner::rpc::{MAX_RESPONSE, RpcClient, is_local, parse_url};
use bbc_miner_gpu::kernel::{Backend, KernelConfig, kernel_source};
use bbc_pow::progpow::PROGPOW_BBC_PROPOSED;
use bbc_pow::{DevSha3, PowAlgorithm};
use serde_json::json;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

// ---------------------------------------------------------------------------------
// 1. scripts/check-unsafe.sh: run it on a scratch copy of the lint-relevant tree.

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let t = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &t);
        } else {
            std::fs::copy(e.path(), t).unwrap();
        }
    }
}

/// Fresh scratch tree with the workspace manifest, every crate manifest, the GPU crate's
/// sources and the script. Returns its root.
fn scratch(tag: &str) -> PathBuf {
    let r = repo();
    let d = std::env::temp_dir().join(format!("bbc-t6-cu-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("scripts")).unwrap();
    std::fs::copy(r.join("Cargo.toml"), d.join("Cargo.toml")).unwrap();
    std::fs::copy(
        r.join("scripts/check-unsafe.sh"),
        d.join("scripts/check-unsafe.sh"),
    )
    .unwrap();
    for e in std::fs::read_dir(r.join("crates")).unwrap() {
        let e = e.unwrap();
        let name = e.file_name();
        let dst = d.join("crates").join(&name);
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::copy(e.path().join("Cargo.toml"), dst.join("Cargo.toml")).unwrap();
        if name == "bbc-miner-gpu" {
            copy_dir(&e.path().join("src"), &dst.join("src"));
        } else {
            std::fs::create_dir_all(dst.join("src")).unwrap();
        }
    }
    d
}

fn script_passes(root: &Path) -> bool {
    Command::new("bash")
        .arg("scripts/check-unsafe.sh")
        .current_dir(root)
        .output()
        .unwrap()
        .status
        .success()
}

const PROBE: &str = "pub fn _probe() -> u8 { let x = 7u8; unsafe { core::ptr::read(&x) } }\n";

fn with_module(tag: &str, header: &str) -> bool {
    let d = scratch(tag);
    let g = d.join("crates/bbc-miner-gpu/src");
    std::fs::write(g.join("probe.rs"), format!("{header}\n{PROBE}")).unwrap();
    let mut lib = std::fs::read_to_string(g.join("lib.rs")).unwrap();
    lib.push_str("pub mod probe;\n");
    std::fs::write(g.join("lib.rs"), lib).unwrap();
    let ok = script_passes(&d);
    let _ = std::fs::remove_dir_all(&d);
    ok
}

#[test]
fn check_unsafe_baseline_and_plain_allow_is_caught() {
    let d = scratch("base");
    assert!(script_passes(&d), "baseline tree must pass");
    let _ = std::fs::remove_dir_all(&d);
    assert!(
        !with_module("plain", "#![allow(unsafe_code)]"),
        "plain allow not caught"
    );
    assert!(
        !with_module("expect", "#![expect(unsafe_code)]"),
        "expect not caught"
    );
}

/// R-T6-M1: the override grep only matches `allow(unsafe_code` as the first lint name in
/// a single-line attribute under src/tests/benches/examples. Each of these compiles
/// (verified with cargo check in the review) and passes the script today.
#[test]
fn finding_check_unsafe_misses_allow_variants() {
    let variants = [
        ("list", "#![allow(dead_code, unsafe_code)]"),
        ("space", "#![allow( unsafe_code)]"),
        ("cfgattr", "#![cfg_attr(all(), allow(unsafe_code))]"),
        ("multiline", "#![allow(\n    unsafe_code\n)]"),
    ];
    let mut missed = Vec::new();
    for (tag, h) in variants {
        if with_module(tag, h) {
            missed.push(tag);
        }
    }
    eprintln!("check-unsafe.sh misses: {missed:?}");
    assert_eq!(
        missed.len(),
        variants.len(),
        "some variants are now caught: flip this test"
    );

    // Files outside the scanned directories: build.rs and a #[path] module.
    let d = scratch("buildrs");
    std::fs::write(
        d.join("crates/bbc-miner-gpu/build.rs"),
        format!("#![allow(unsafe_code)]\n{PROBE}fn main() {{}}\n"),
    )
    .unwrap();
    assert!(script_passes(&d), "build.rs is now scanned: flip this test");
    let _ = std::fs::remove_dir_all(&d);
    let d = scratch("path");
    let g = d.join("crates/bbc-miner-gpu");
    std::fs::create_dir_all(g.join("kernels")).unwrap();
    std::fs::write(
        g.join("kernels/x.rs"),
        format!("#![allow(unsafe_code)]\n{PROBE}"),
    )
    .unwrap();
    let mut lib = std::fs::read_to_string(g.join("src/lib.rs")).unwrap();
    lib.push_str("#[path = \"../kernels/x.rs\"]\npub mod x;\n");
    std::fs::write(g.join("src/lib.rs"), lib).unwrap();
    assert!(
        script_passes(&d),
        "#[path] modules are now checked: flip this test"
    );
    let _ = std::fs::remove_dir_all(&d);
}

// ---------------------------------------------------------------------------------
// 2. getwork parsing, network binding, local re-verification.

fn work() -> serde_json::Value {
    json!({
        "template": "11".repeat(32),
        "pow_preimage": "22".repeat(32),
        "height": 5,
        "target": "ff".repeat(32),
    })
}

/// R-T6-M3: `network` is optional; work without it is accepted for any payout network.
#[test]
fn finding_work_without_network_is_accepted_for_any_network() {
    assert!(Job::from_work(&work(), "testnet").is_ok());
    assert!(Job::from_work(&work(), "regtest").is_ok());
    let mut w = work();
    w["network"] = json!("regtest");
    assert!(Job::from_work(&w, "testnet").is_err());
    w["network"] = json!(null);
    assert!(
        Job::from_work(&w, "testnet").is_err(),
        "null network must not match"
    );
}

#[test]
fn malformed_work_is_rejected() {
    for (k, v) in [
        ("target", json!("00".repeat(32))),
        ("target", json!(format!("0x{}", "0".repeat(64)))),
        ("template", json!("1".repeat(65))),
        ("template", json!("é".repeat(32))),
        ("pow_preimage", json!(["x"])),
        ("height", json!(1.5)),
        ("height", json!("18446744073709551616")),
        ("height", json!(" 5")),
    ] {
        let mut w = work();
        w[k] = v.clone();
        assert!(Job::from_work(&w, "testnet").is_err(), "{k}={v} accepted");
    }
    for missing in ["template", "pow_preimage", "height", "target"] {
        let mut w = work();
        w.as_object_mut().unwrap().remove(missing);
        assert!(
            Job::from_work(&w, "testnet").is_err(),
            "missing {missing} accepted"
        );
    }
}

/// INFO: `u8::from_str_radix` accepts a leading '+', so non-canonical hex parses.
#[test]
fn finding_hex_accepts_plus_signs() {
    let s = "+1".repeat(32);
    assert_eq!(parse_hex32("x", &s).unwrap(), [1u8; 32]);
}

#[test]
fn candidates_are_reverified_before_submit() {
    let mut w = work();
    w["target"] = json!(format!("{}{}", "00", "ff".repeat(31)));
    let job = Job::from_work(&w, "regtest").unwrap();
    // Find a real DevSha3 solution, then check verify() rejects tampering.
    let mut found = None;
    for nonce in 0..100_000u64 {
        let o = DevSha3
            .evaluate(&job.pow_preimage, job.height, nonce)
            .unwrap();
        if o.value <= job.target {
            found = Some((nonce, o.mix_hash));
            break;
        }
    }
    let (nonce, mix) = found.expect("easy target");
    assert!(job.verify(&DevSha3, nonce, &mix).is_some());
    let mut bad = mix;
    bad.0[0] ^= 1;
    assert!(
        job.verify(&DevSha3, nonce, &bad).is_none(),
        "wrong mix accepted"
    );
    assert!(
        job.verify(&DevSha3, nonce.wrapping_add(1), &mix).is_none(),
        "wrong nonce accepted"
    );
    let mut hard = job;
    hard.target = bbc_types::U256::from_be_bytes([0; 32]);
    assert!(
        hard.verify(&DevSha3, nonce, &mix).is_none(),
        "over-target accepted"
    );
    let _ = Hash32([0; 32]);
}

// ---------------------------------------------------------------------------------
// 3. RPC transport against a hostile loopback "node".

fn serve_once(resp: Vec<u8>, drip: Option<Duration>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Ok((mut c, _)) = l.accept() {
            let _ = c.set_read_timeout(Some(Duration::from_millis(300)));
            let mut b = [0u8; 8192];
            let _ = c.read(&mut b);
            match drip {
                None => {
                    let _ = c.write_all(&resp);
                }
                Some(d) => {
                    for x in resp {
                        if c.write_all(&[x]).is_err() {
                            break;
                        }
                        std::thread::sleep(d);
                    }
                }
            }
        }
    });
    format!("http://{addr}/rpc")
}

fn http(body: &[u8]) -> Vec<u8> {
    let mut v = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    v.extend_from_slice(body);
    v
}

fn call(url: &str, timeout: Duration) -> Result<serde_json::Value, MinerError> {
    RpcClient::new(parse_url(url, false).unwrap(), timeout).call("bbc_getWork", json!({}))
}

#[test]
fn hostile_node_responses_fail_closed() {
    let t = Duration::from_secs(2);
    let big = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"{}\"}}",
        "a".repeat(MAX_RESPONSE)
    );
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("oversize body", http(big.as_bytes())),
        ("oversize chunked", {
            let mut v = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            for _ in 0..80 {
                v.extend_from_slice(format!("1000\r\n{}\r\n", "a".repeat(4096)).as_bytes());
            }
            v
        }),
        (
            "huge chunk size",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nab".to_vec(),
        ),
        ("not http", b"SSH-2.0-x\r\n\r\n{}".to_vec()),
        ("no head end", b"HTTP/1.1 200 OK\r\n".to_vec()),
        ("not json", http(b"<html>")),
        (
            "wrong id",
            http(br#"{"jsonrpc":"2.0","id":999,"result":{}}"#),
        ),
        ("deep json", http(&[b'['; 100_000])),
        ("empty", Vec::new()),
    ];
    for (name, resp) in cases {
        let r = call(&serve_once(resp, None), t);
        assert!(r.is_err(), "{name}: accepted {r:?}");
    }
    // An error message is truncated to 200 characters.
    let long = format!(
        r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":-1,"message":"{}"}}}}"#,
        "m".repeat(5000)
    );
    match call(&serve_once(http(long.as_bytes()), None), t) {
        Err(MinerError::Rpc { message, .. }) => assert!(message.chars().count() <= 200),
        r => panic!("unexpected {r:?}"),
    }
}

/// R-T6-L: the timeout is per read, not per request, so a node that dribbles bytes keeps
/// the miner waiting far longer than the configured timeout.
#[test]
fn finding_rpc_timeout_is_per_read_not_total() {
    let body = br#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
    let resp = http(body);
    let n = resp.len();
    let url = serve_once(resp, Some(Duration::from_millis(60)));
    let t0 = Instant::now();
    let _ = call(&url, Duration::from_millis(500));
    let el = t0.elapsed();
    eprintln!("{n} bytes dripped: call took {el:?} with a 500 ms timeout");
    assert!(
        el > Duration::from_secs(3),
        "a total deadline now exists: flip this test"
    );
}

// ---------------------------------------------------------------------------------
// 4. Host policy and payout addresses.

#[test]
fn url_and_host_policy() {
    for ok in [
        "http://127.0.0.1:1/rpc",
        "http://[::1]:1/",
        "http://10.1.2.3:1/",
        "http://[::ffff:127.0.0.1]:1/",
    ] {
        assert!(parse_url(ok, false).is_ok(), "{ok}");
    }
    for bad in [
        "http://1.1.1.1:1/",
        "http://[2001:db8::1]:1/",
        "http://100.64.0.1:1/", // CGNAT is not "local"
        "http://127.0.0.1:1/\r\nX: y",
        "http://127.0.0.1:1/a\tb",
        "HTTP://127.0.0.1/",
        "http://user@127.0.0.1/",
    ] {
        assert!(
            parse_url(bad, false).is_err(),
            "{bad} accepted without --allow-remote"
        );
    }
    let ip: IpAddr = "0.0.0.0".parse().unwrap();
    assert!(!is_local(&ip));
}

#[test]
fn payout_refuses_mainnet_and_garbage() {
    let a = Address([9; 32]);
    assert!(matches!(payout(&a.encode(Network::Testnet)), Ok((Network::Testnet, x)) if x == a));
    assert!(matches!(
        payout(&a.encode(Network::Regtest)),
        Ok((Network::Regtest, _))
    ));
    assert!(matches!(
        payout(&a.encode(Network::Mainnet)),
        Err(MinerError::Config(_))
    ));
    let upper = a.encode(Network::Mainnet).to_uppercase();
    assert!(payout(&upper).is_err(), "uppercase mainnet accepted");
    let mut t = a.encode(Network::Testnet);
    t.pop();
    t.push('q');
    assert!(payout(&t).is_err() || payout(&t).unwrap().1 != a);
    for junk in ["", "tbbc1", "0x1234", &"a".repeat(5000)] {
        assert!(payout(junk).is_err(), "{junk:.20} accepted");
    }
}

// ---------------------------------------------------------------------------------
// 5. Generated kernel source carries only numbers from params (no string injection).

#[test]
fn kernel_source_has_no_untrusted_text() {
    let p = PROGPOW_BBC_PROPOSED;
    for b in [Backend::Cuda, Backend::OpenCl] {
        for seed in [0u64, 3749, u64::MAX] {
            let kc = KernelConfig {
                max_results: u32::MAX,
                opencl_group: u32::MAX,
            };
            let s = kernel_source(b, &p, seed, &kc);
            assert!(!s.contains('@'));
            assert!(s.is_ascii());
            assert!(
                !s.contains("#include") || b == Backend::HostC,
                "{b:?} pulls a header"
            );
        }
    }
}

/// R-T6-L: `KernelConfig::opencl_group` near u32::MAX overflows `next_multiple_of(16)`:
/// a panic with overflow checks (found by fuzz/kernel_gen), and in release a work-group
/// size of 0 baked into the kernel. Only reachable through the public KernelConfig today
/// (the CLI uses the default), but it should be clamped/checked.
#[test]
fn finding_opencl_group_overflow_wraps_to_zero_in_release() {
    if cfg!(debug_assertions) {
        return; // overflow checks on: this is a panic instead (see fuzz/kernel_gen)
    }
    let kc = KernelConfig {
        max_results: 4,
        opencl_group: u32::MAX,
    };
    let s = kernel_source(Backend::OpenCl, &PROGPOW_BBC_PROPOSED, 0, &kc);
    assert!(
        s.contains("#define PP_GROUP 0u"),
        "group is now clamped: flip this test"
    );
}
