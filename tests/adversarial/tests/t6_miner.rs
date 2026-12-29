//! Security review of wave2-t6-miner @ f98e0a7 (bbc-miner, bbc-miner-gpu, bbc-gpu-ffi).
//! Defense-in-depth properties and pinned findings; no exploit code.
//!
//! The f98e0a7 `finding_*` tests have been flipped to assert the fixed behaviour
//! (R-T6-M1 check-unsafe bypasses, R-T6-M3 getwork binding, the LOW timeout / group
//! overflow / LAN getwork findings and the INFO hex '+' finding).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use bbc_consensus::coinbase::COINBASE_DUST_FLOOR;
use bbc_crypto::Hash32;
use bbc_crypto::address::{Address, Network};
use bbc_miner::MinerError;
use bbc_miner::cli::payout;
use bbc_miner::job::{Job, WorkPolicy, parse_hex32};
use bbc_miner::rpc::{MAX_RESPONSE, RpcClient, is_loopback, parse_url};
use bbc_miner_gpu::kernel::{Backend, KernelConfig, kernel_source};
use bbc_pow::progpow::PROGPOW_BBC_PROPOSED;
use bbc_pow::{DevSha3, PowAlgorithm};
use bbc_rpc::backend::Work;
use bbc_types::{BlockHeader, ChainParams, U256};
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
// 1. scripts/check-unsafe.sh (R-T6-M1): run it on a scratch copy of the policy-relevant
//    tree, then prove every bypass listed in the f98e0a7 review now fails it.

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

const FFI: &str = "crates/bbc-gpu-ffi";
const GPU: &str = "crates/bbc-miner-gpu";

/// Fresh scratch tree: workspace manifest, scripts, CI workflows, every crate manifest,
/// and the full sources of the FFI and GPU crates. Returns its root.
fn scratch(tag: &str) -> PathBuf {
    let r = repo();
    let d = std::env::temp_dir().join(format!("bbc-t6-cu-{}-{tag}", std::process::id()));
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

fn script_passes(root: &Path) -> bool {
    Command::new("bash")
        .arg("scripts/check-unsafe.sh")
        .current_dir(root)
        .output()
        .unwrap()
        .status
        .success()
}

/// Apply `f` to a fresh scratch tree and report whether the script still passes.
fn passes_after(tag: &str, f: impl FnOnce(&Path)) -> bool {
    let d = scratch(tag);
    f(&d);
    let ok = script_passes(&d);
    let _ = std::fs::remove_dir_all(&d);
    ok
}

fn append(p: &Path, text: &str) {
    let mut s = std::fs::read_to_string(p).unwrap_or_default();
    s.push_str(text);
    std::fs::write(p, s).unwrap();
}

fn write(p: &Path, text: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

const PROBE: &str = "pub fn _probe() -> u8 { let x = 7u8; unsafe { core::ptr::read(&x) } }\n";

/// Attribute spellings that tried to re-enable unsafe code in f98e0a7 (plus more).
const ATTR_VARIANTS: [(&str, &str); 9] = [
    ("plain", "#![allow(unsafe_code)]"),
    ("expect", "#![expect(unsafe_code)]"),
    ("list", "#![allow(dead_code, unsafe_code)]"),
    ("space", "#![allow( unsafe_code)]"),
    ("cfgattr", "#![cfg_attr(all(), allow(unsafe_code))]"),
    ("cfgexpect", "#![cfg_attr(all(), expect(unsafe_code))]"),
    ("multiline", "#![allow(\n    unsafe_code\n)]"),
    ("warn", "#![warn(unsafe_code)]"),
    ("rawident", "#![allow(r#unsafe_code)]"),
];

fn with_module(tag: &str, header: &str) -> bool {
    passes_after(tag, |d| {
        let g = d.join(GPU).join("src");
        write(&g.join("probe.rs"), &format!("{header}\n{PROBE}"));
        append(&g.join("lib.rs"), "pub mod probe;\n");
    })
}

/// rustc itself, with the workspace's `-F unsafe_code`, rejects each spelling (forbid
/// cannot be lowered by an attribute) and accepts the probe once unsafe is allowed.
fn rustc_accepts(tag: &str, src: &str, lint: &str) -> bool {
    let dir = std::env::temp_dir().join(format!("bbc-t6-rustc-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("p.rs"), src).unwrap();
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let out = Command::new(rustc)
        .args([
            "--edition",
            "2024",
            "--crate-type",
            "lib",
            "--emit",
            "metadata",
        ])
        .args([lint, "unsafe_code", "-o"])
        .arg(dir.join("p.rmeta"))
        .arg(dir.join("p.rs"))
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    out.status.success()
}

#[test]
fn check_unsafe_baseline_passes() {
    let d = scratch("base");
    assert!(script_passes(&d), "baseline tree must pass");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn check_unsafe_catches_every_attribute_variant() {
    for (tag, h) in ATTR_VARIANTS {
        assert!(!with_module(tag, h), "{tag}: {h:?} not caught");
        assert!(
            !rustc_accepts(tag, &format!("{h}\n{PROBE}"), "-F"),
            "{tag}: rustc -F unsafe_code accepted {h:?}"
        );
    }
    assert!(rustc_accepts("ok", PROBE, "-A"), "probe must be valid Rust");
    // Mentioning the lint anywhere in a non-FFI crate fails, also outside src/.
    assert!(!passes_after("kernels-dir", |d| write(
        &d.join(GPU).join("kernels/x.rs"),
        "#![allow(unsafe_code)]\n"
    )));
    assert!(!passes_after("item-attr", |d| append(
        &d.join(GPU).join("src/lib.rs"),
        "#[allow(unsafe_code)]\npub fn f() {}\n"
    )));
}

#[test]
fn check_unsafe_rejects_build_scripts() {
    for c in [GPU, FFI, "crates/bbc-types"] {
        assert!(
            !passes_after("buildrs", |d| write(
                &d.join(c).join("build.rs"),
                &format!("{PROBE}fn main() {{}}\n")
            )),
            "{c}/build.rs"
        );
        assert!(
            !passes_after("buildkey", |d| {
                let t = d.join(c).join("Cargo.toml");
                let s = std::fs::read_to_string(&t).unwrap();
                let s = s.replacen("[package]\n", "[package]\nbuild = \"gen/b.rs\"\n", 1);
                std::fs::write(t, s).unwrap();
            }),
            "{c}: build = key"
        );
    }
}

#[test]
fn check_unsafe_rejects_path_and_include() {
    let x = format!("#![allow(unsafe_code)]\n{PROBE}");
    let forms = [
        ("path", "#[path = \"../kernels/x.rs\"]\npub mod x;\n"),
        ("path-space", "# [ path=\"../kernels/x.rs\" ]\npub mod x;\n"),
        (
            "path-multi",
            "#[\n    path =\n    \"../kernels/x.rs\"\n]\npub mod x;\n",
        ),
        (
            "path-cfgattr",
            "#[cfg_attr(all(), path = \"../kernels/x.rs\")]\npub mod x;\n",
        ),
        ("include", "include!(\"../kernels/x.rs\");\n"),
        ("include-space", "include ! (\"../kernels/x.rs\");\n"),
        ("include-brace", "include!{\"../kernels/x.rs\"}\n"),
        (
            "include-qualified",
            "core::include!(\"../kernels/x.rs\");\n",
        ),
    ];
    for c in [GPU, FFI] {
        for (tag, form) in forms {
            assert!(
                !passes_after(tag, |d| {
                    write(&d.join(c).join("kernels/x.rs"), &x);
                    append(&d.join(c).join("src/lib.rs"), form);
                }),
                "{c}: {tag} not caught"
            );
        }
    }
    // Data includes stay allowed (the FFI crate embeds its kernel templates this way).
    assert!(passes_after("include-str", |d| append(
        &d.join(GPU).join("src/lib.rs"),
        "/// Data.\npub const X: &str = include_str!(\"lib.rs\");\n"
    )));
}

#[test]
fn check_unsafe_rejects_rustflags_overrides() {
    let configs = [
        ("[build]\nrustflags = [\"--cap-lints\", \"allow\"]\n"),
        ("[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-Aunsafe_code\"]\n"),
        ("[target.'cfg(all())']\nrustflags = \"-A unsafe-code\"\n"),
        ("[build]\nrustc-wrapper = \"/tmp/w.sh\"\n"),
        ("[build]\nrustc-workspace-wrapper = \"/tmp/w.sh\"\n"),
    ];
    for (i, cfg) in configs.iter().enumerate() {
        for at in [
            ".cargo/config.toml",
            ".cargo/config",
            "crates/bbc-miner-gpu/.cargo/config.toml",
        ] {
            assert!(
                !passes_after(&format!("cfg{i}"), |d| write(&d.join(at), cfg)),
                "{at}: {cfg:?} not caught"
            );
        }
    }
    assert!(!passes_after("profile-rustflags", |d| append(
        &d.join("Cargo.toml"),
        "\n[profile.dev]\nrustflags = [\"--cap-lints=allow\"]\n"
    )));
    for (tag, line) in [
        ("env-cap", "RUSTFLAGS=\"--cap-lints allow\" cargo build\n"),
        ("export-a", "export RUSTFLAGS=\"-A unsafe_code\"\n"),
        (
            "export-link",
            "export RUSTFLAGS=\"-C link-arg=--max-memory=4194304\"\n",
        ),
        (
            "encoded",
            "export CARGO_ENCODED_RUSTFLAGS=\"-Aunsafe_code\"\n",
        ),
        (
            "clippy-a",
            "cargo clippy --workspace -- -A clippy::undocumented_unsafe_blocks\n",
        ),
        (
            "rustc-cap",
            "cargo rustc -p bbc-miner-gpu -- --cap-lints=warn\n",
        ),
    ] {
        assert!(
            !passes_after(tag, |d| append(&d.join("scripts/ci.sh"), line)),
            "ci.sh {tag}: {line:?} not caught"
        );
    }
    assert!(!passes_after("workflow", |d| append(
        &d.join(".github/workflows/ci.yml"),
        "\nenv:\n  RUSTFLAGS: --cap-lints=allow\n"
    )));
}

#[test]
fn check_unsafe_pins_lint_tables_and_ffi_hygiene() {
    // A non-FFI crate that stops inheriting the workspace lints.
    assert!(!passes_after("no-inherit", |d| {
        let t = d.join("crates/bbc-types/Cargo.toml");
        let s = std::fs::read_to_string(&t).unwrap();
        std::fs::write(&t, s.replace("[lints]\nworkspace = true", "")).unwrap();
    }));
    assert!(!passes_after("own-table", |d| append(
        &d.join(GPU).join("Cargo.toml"),
        "\n[lints.rust]\nunsafe_code = \"allow\"\n"
    )));
    // The workspace itself relaxing unsafe_code.
    assert!(!passes_after("ws-relax", |d| {
        let t = d.join("Cargo.toml");
        let s = std::fs::read_to_string(&t).unwrap();
        std::fs::write(
            &t,
            s.replace("unsafe_code = \"forbid\"", "unsafe_code = \"deny\""),
        )
        .unwrap();
    }));
    // FFI tables drifting from workspace + documented deltas.
    for (from, to) in [
        // Whole lines only: the manifest comment also quotes these settings.
        (
            "\nundocumented_unsafe_blocks = \"deny\"\n",
            "\nundocumented_unsafe_blocks = \"warn\"\n",
        ),
        ("\nunsafe_op_in_unsafe_fn = \"deny\"\n", "\n"),
        ("\nunwrap_used = \"deny\"\n", "\nunwrap_used = \"allow\"\n"),
    ] {
        assert!(
            !passes_after("ffi-table", |d| {
                let t = d.join(FFI).join("Cargo.toml");
                let s = std::fs::read_to_string(&t).unwrap();
                assert!(s.contains(from), "{from}");
                std::fs::write(&t, s.replacen(from, to, 1)).unwrap();
            }),
            "ffi table {from:?} -> {to:?}"
        );
    }
    // FFI sources lowering the unsafe-documentation lints, or an undocumented unsafe.
    for attr in [
        "#![allow(clippy::undocumented_unsafe_blocks)]",
        "#![expect(unsafe_op_in_unsafe_fn)]",
        "#![cfg_attr(all(), allow(\n clippy::restriction))]",
        "#![allow(warnings)]",
    ] {
        assert!(
            !passes_after("ffi-attr", |d| {
                let l = d.join(FFI).join("src/lib.rs");
                let s = std::fs::read_to_string(&l).unwrap();
                std::fs::write(&l, format!("{attr}\n{s}")).unwrap();
            }),
            "ffi {attr:?}"
        );
    }
    assert!(!passes_after("ffi-nosafety", |d| append(
        &d.join(FFI).join("src/lib.rs"),
        "\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\nfn _p() -> u8 { let x = 7u8; unsafe { core::ptr::read(&x) } }\n"
    )));
}

// ---------------------------------------------------------------------------------
// 2. getwork parsing, chain binding (R-T6-M3), local re-verification.

const GENESIS: Hash32 = Hash32([0xab; 32]);

fn me() -> Address {
    Address([9; 32])
}

fn policy() -> WorkPolicy<'static> {
    let p = ChainParams::regtest();
    WorkPolicy {
        network: "regtest",
        payout_network: Network::Regtest,
        chain_id: p.chain_id,
        algo: p.pow.algo_name(),
        epoch_length: p.progpow.epoch_length,
        payout: me(),
        genesis: Some(GENESIS),
    }
}

fn work_paying(outs: &[(Address, u128)], target: U256) -> serde_json::Value {
    let p = ChainParams::regtest();
    let header = BlockHeader {
        version: 1,
        chain_id: p.chain_id,
        height: 5,
        prev_id: Hash32([1; 32]),
        timestamp: 1_800_000_000,
        tx_root: Hash32::ZERO,
        state_root: Hash32([3; 32]),
        receipts_root: Hash32([4; 32]),
        target,
        base_fee: 1_000_000_000,
        gas_used: 0,
        gas_limit: 30_000_000,
        nonce: 0,
        mix_hash: Hash32::ZERO,
    };
    let w = Work::build(
        &p,
        &GENESIS,
        &Hash32([0x11; 32]),
        header,
        outs,
        &[Hash32([7; 32]), Hash32([8; 32])],
    );
    serde_json::to_value(w).unwrap()
}

fn work() -> serde_json::Value {
    work_paying(
        &[(me(), COINBASE_DUST_FLOOR)],
        U256::from_be_bytes([0x7f; 32]),
    )
}

#[test]
fn work_binding_is_mandatory_and_checked() {
    assert!(Job::from_work(&work(), &policy()).is_ok());
    for k in [
        "version",
        "network",
        "chain_id",
        "genesis_hash",
        "algo",
        "epoch",
        "header",
        "coinbase",
        "coinbase_branch",
        "tx_count",
    ] {
        let mut w = work();
        w.as_object_mut().unwrap().remove(k);
        assert!(
            Job::from_work(&w, &policy()).is_err(),
            "missing {k} accepted"
        );
        let mut w = work();
        w[k] = json!(null);
        assert!(Job::from_work(&w, &policy()).is_err(), "null {k} accepted");
    }
    for (k, v) in [
        ("network", json!("testnet")),
        ("network", json!("mainnet")),
        ("chain_id", json!(1)),
        ("genesis_hash", json!("cd".repeat(32))),
        ("algo", json!("progpow-0.9.4")),
        ("version", json!(1)),
    ] {
        let mut w = work();
        w[k] = v.clone();
        assert!(Job::from_work(&w, &policy()).is_err(), "{k}={v} accepted");
    }
    // Same work on a payout for another network.
    let mut p = policy();
    p.network = "testnet";
    p.payout_network = Network::Testnet;
    assert!(Job::from_work(&work(), &p).is_err());
}

#[test]
fn header_and_payout_are_rebuilt_locally() {
    let thief = Address([6; 32]);
    let t = U256::from_be_bytes([0x7f; 32]);
    for (tag, w) in [
        ("pays someone else", work_paying(&[(thief, 5)], t)),
        (
            "splits the reward",
            work_paying(&[(me(), 1), (thief, 4)], t),
        ),
    ] {
        assert!(Job::from_work(&w, &policy()).is_err(), "{tag} accepted");
    }
    // TD-2: an empty coinbase at regtest height 5 (full subsidy) is refused.
    // "Every output pays --address" still holds vacuously only when the official
    // subsidy at this height is below the dust floor (testnet slow-start 1–3).
    let empty = Job::from_work(&work_paying(&[], t), &policy()).expect_err("must refuse");
    assert!(
        matches!(empty, MinerError::BadWork(ref m) if m.contains("dust floor")),
        "{empty:?}"
    );
    // Header fields that do not hash to the claimed pow_preimage.
    for (k, v) in [
        ("prev_id", json!("02".repeat(32))),
        ("timestamp", json!(1_800_000_001u64)),
        ("state_root", json!("05".repeat(32))),
        ("tx_root", json!("00".repeat(32))),
        ("height", json!(6)),
        ("chain_id", json!(1)),
        ("base_fee", json!("1")),
    ] {
        let mut w = work();
        w["header"][k] = v.clone();
        assert!(
            Job::from_work(&w, &policy()).is_err(),
            "header.{k}={v} accepted"
        );
    }
    // A coinbase output swapped after the template was built (branch no longer matches).
    let mut w = work();
    w["coinbase"]["outputs"][0]["address"] = json!(thief.encode(Network::Regtest));
    assert!(Job::from_work(&w, &policy()).is_err());
    let mut w = work();
    w["coinbase_branch"][0] = json!("00".repeat(32));
    assert!(Job::from_work(&w, &policy()).is_err());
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
        assert!(Job::from_work(&w, &policy()).is_err(), "{k}={v} accepted");
    }
    for missing in ["template", "pow_preimage", "height", "target"] {
        let mut w = work();
        w.as_object_mut().unwrap().remove(missing);
        assert!(
            Job::from_work(&w, &policy()).is_err(),
            "missing {missing} accepted"
        );
    }
}

/// Was INFO: `u8::from_str_radix` accepted a leading '+'. Now only hex digits parse.
#[test]
fn hex_rejects_plus_signs() {
    assert!(parse_hex32("x", &"+1".repeat(32)).is_err());
    assert!(parse_hex32("x", &"-1".repeat(32)).is_err());
    assert!(parse_hex32("x", &format!("0x{}", "aB".repeat(32))).is_ok());
}

#[test]
fn candidates_are_reverified_before_submit() {
    let mut t = [0xff; 32];
    t[0] = 0;
    let w = work_paying(&[(me(), COINBASE_DUST_FLOOR)], U256::from_be_bytes(t));
    let job = Job::from_work(&w, &policy()).unwrap().job;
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
    hard.target = U256::from_be_bytes([0; 32]);
    assert!(
        hard.verify(&DevSha3, nonce, &mix).is_none(),
        "over-target accepted"
    );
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
    RpcClient::new(parse_url(url).unwrap(), timeout).call("bbc_getWork", json!({}))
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

/// Was R-T6-L: the timeout was per read; a node dribbling bytes kept the miner waiting
/// far longer than configured. Now the deadline covers the whole request.
#[test]
fn rpc_timeout_is_per_request() {
    let body = br#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
    let resp = http(body);
    let n = resp.len();
    let url = serve_once(resp, Some(Duration::from_millis(60)));
    let t0 = Instant::now();
    let r = call(&url, Duration::from_millis(500));
    let el = t0.elapsed();
    eprintln!("{n} bytes dripped: call took {el:?} with a 500 ms timeout");
    assert!(r.is_err(), "dripped response accepted");
    assert!(
        el < Duration::from_millis(1500),
        "deadline not enforced: {el:?}"
    );
}

// ---------------------------------------------------------------------------------
// 4. Host policy (plain-HTTP getwork is loopback-only) and payout addresses.

#[test]
fn url_and_host_policy() {
    for ok in [
        "http://127.0.0.1:1/rpc",
        "http://127.8.9.10:1/",
        "http://[::1]:1/",
        "http://[::ffff:127.0.0.1]:1/",
    ] {
        assert!(parse_url(ok).is_ok(), "{ok}");
    }
    for bad in [
        "http://10.1.2.3:1/", // LAN: allowed in f98e0a7, refused now
        "http://192.168.1.10:1/",
        "http://172.16.0.1:1/",
        "http://169.254.1.1:1/",
        "http://[fe80::1]:1/",
        "http://[fd00::1]:1/",
        "http://[::ffff:10.0.0.1]:1/",
        "http://0.0.0.0:1/",
        "http://1.1.1.1:1/",
        "http://[2001:db8::1]:1/",
        "http://100.64.0.1:1/",
        "http://127.0.0.1:1/\r\nX: y",
        "http://127.0.0.1:1/a\tb",
        "HTTP://127.0.0.1/",
        "https://127.0.0.1/",
        "http://user@127.0.0.1/",
    ] {
        assert!(parse_url(bad).is_err(), "{bad} accepted");
    }
    for ip in ["0.0.0.0", "10.0.0.1", "::", "::ffff:10.0.0.1"] {
        let ip: IpAddr = ip.parse().unwrap();
        assert!(!is_loopback(&ip), "{ip}");
    }
}

#[test]
fn payout_refuses_mainnet_and_garbage() {
    let a = Address([9; 32]);
    assert!(matches!(payout(&a.encode(Network::Testnet)), Ok((Network::Testnet, x)) if x == a));
    assert!(matches!(
        payout(&a.encode(Network::Regtest)),
        Ok((Network::Regtest, _))
    ));
    if bbc_types::params::mainnet_launched() {
        assert!(matches!(
            payout(&a.encode(Network::Mainnet)),
            Ok((Network::Mainnet, x)) if x == a
        ));
    } else {
        assert!(matches!(
            payout(&a.encode(Network::Mainnet)),
            Err(MinerError::Config(_))
        ));
    }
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
            let s = kernel_source(b, &p, seed, &kc).unwrap();
            assert!(!s.contains('@'));
            assert!(s.is_ascii());
            assert!(!s.contains("#include"), "{b:?} pulls a header");
        }
    }
}

/// Was R-T6-L: `opencl_group` near u32::MAX overflowed `next_multiple_of(16)` (a panic
/// with overflow checks, a work-group size of 0 in release). Now clamped to 16..=1024 and rounded down to a multiple of 16.
#[test]
fn opencl_group_is_clamped() {
    for (g, want) in [
        (u32::MAX, 1024),
        (0, 16),
        (17, 16),
        (40, 32),
        (1023, 1008),
        (u32::MAX - 7, 1024),
    ] {
        let kc = KernelConfig {
            max_results: 4,
            opencl_group: g,
        };
        assert_eq!(kc.group(), want, "{g}");
        let s = kernel_source(Backend::OpenCl, &PROGPOW_BBC_PROPOSED, 0, &kc).unwrap();
        assert!(s.contains(&format!("#define PP_GROUP {want}u")), "{g}");
    }
}
