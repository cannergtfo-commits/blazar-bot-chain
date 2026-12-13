//! LP-16 review (security/lp16-send): `bbc-miner-ui send`. Hostile node figures, replay,
//! mainnet gate, key-material hygiene, no web path to signing. Local, made-up keys only.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    missing_docs
)]

use super::{EXE, PASSWORD, Ui};
use bbc_crypto::sig::signing::MlDsa65Keypair;
use bbc_crypto::{Address, Hash32, Network};
use bbc_miner_ui::send::{
    Confirmed, NodeRpc, Request, check_funds, confirm, fmt_bbc, make_plan, parse_bbc, sign_plan,
    summary, validate_flags,
};
use bbc_miner_ui::{settings, wallet};
use serde_json::{Value, json};
use std::io::Cursor;
use std::process::{Command, Stdio};

/// A node whose answers the test controls.
struct Node {
    network: &'static str,
    genesis: String,
    next_nonce: u64,
    state_nonce: u64,
    spendable: String,
    base_fee: String,
    tip: String,
    suggested: String,
    gas_first: u64,
    gas: u64,
}

impl Node {
    fn new(spendable: &str) -> Node {
        Node {
            network: "regtest",
            genesis: "22".repeat(32),
            next_nonce: 4,
            state_nonce: 4,
            spendable: spendable.into(),
            base_fee: "1000".into(),
            tip: "200".into(),
            suggested: "2200".into(),
            gas_first: 177_848,
            gas: 106_552,
        }
    }
}

impl NodeRpc for Node {
    fn call(&self, method: &str, _p: Value) -> Result<Value, String> {
        Ok(match method {
            "bbc_chainInfo" => json!({
                "network": self.network,
                "chain_id": u64::from(bbc_types::params::ChainParams::regtest().chain_id),
                "genesis_id": self.genesis, "best_height": 100,
            }),
            "bbc_getAccount" => json!({
                "next_nonce": self.next_nonce, "nonce": self.state_nonce,
                "spendable": self.spendable, "key_scheme": null,
            }),
            "bbc_estimateFee" => json!({
                "next_base_fee": self.base_fee, "tip_normal": self.tip,
                "max_fee_per_gas": self.suggested,
                "transfer_gas_first_spend": self.gas_first, "transfer_gas": self.gas,
            }),
            other => return Err(format!("unexpected {other}")),
        })
    }
}

fn kp() -> MlDsa65Keypair {
    MlDsa65Keypair::from_seed(&[5; 32])
}

fn req(amount: u128) -> Request {
    Request {
        network: Network::Regtest,
        from: bbc_sdk::sign::address(&kp()),
        to: Address([9; 32]),
        amount,
        fee_cap: None,
    }
}

const BIG: &str = "100000000000000000000000000000";

#[test]
fn hostile_node_figures_fail_closed() {
    // amount 0 / u128::MAX
    assert!(make_plan(&Node::new(BIG), &req(0)).is_err());
    assert!(make_plan(&Node::new(BIG), &req(u128::MAX)).is_err());
    // fee x gas overflows u128: refused as "too large", never wraps
    let mut n = Node::new(BIG);
    n.suggested = u128::MAX.to_string();
    let e = make_plan(&n, &req(1)).unwrap_err();
    println!("overflowing suggested fee: {e}");
    // base fee near u128::MAX with a normal suggestion
    let mut n = Node::new(BIG);
    n.base_fee = (u128::MAX - 5).to_string();
    n.tip = u128::MAX.to_string();
    let r = make_plan(&n, &req(1));
    println!("huge base_fee, normal suggested fee -> {r:?}");
    // gas zero from the node with a --fee cap: no divide-by-zero panic
    let mut n = Node::new(BIG);
    n.gas_first = 0;
    let mut r0 = req(1);
    r0.fee_cap = Some(10);
    assert!(make_plan(&n, &r0).is_err());
    // fee cap 0, below the base fee, and u128::MAX
    for cap in [0u128, 1, 177_848 * 999] {
        let mut r = req(1);
        r.fee_cap = Some(cap);
        assert!(make_plan(&Node::new(BIG), &r).is_err(), "cap {cap}");
    }
    let mut r = req(1);
    r.fee_cap = Some(u128::MAX);
    let _ = make_plan(&Node::new(BIG), &r); // must not panic; funds check decides
    // garbage fields
    for bad in [
        "",
        "-1",
        "1e3",
        "0x10",
        " 5",
        "99999999999999999999999999999999999999999",
    ] {
        let mut n = Node::new(bad);
        let _ = &mut n;
        assert!(make_plan(&n, &req(1)).is_err(), "spendable {bad:?}");
    }
}

#[test]
fn funds_boundary_is_exact() {
    let gas = 177_848u128;
    let need = 5 + gas * 2200;
    let ok = make_plan(&Node::new(&need.to_string()), &req(5)).unwrap();
    check_funds(&ok).unwrap();
    let e = make_plan(&Node::new(&(need - 1).to_string()), &req(5)).unwrap_err();
    assert!(e.contains("insufficient funds"), "{e}");
}

#[test]
fn signature_is_bound_to_chain_genesis_scheme_and_nonce() {
    let plan = make_plan(&Node::new(BIG), &req(5)).unwrap();
    let tx = sign_plan(&kp(), &plan).unwrap();
    let pk = kp().public_key();
    let s = bbc_crypto::SigScheme::MlDsa65;
    tx.verify_with_key(plan.chain_id, &plan.genesis_id, s, &pk)
        .unwrap();
    assert!(
        tx.verify_with_key(plan.chain_id + 1, &plan.genesis_id, s, &pk)
            .is_err()
    );
    assert!(
        tx.verify_with_key(plan.chain_id, &Hash32([9; 32]), s, &pk)
            .is_err()
    );
    // another key never verifies; a changed body never verifies
    let other = MlDsa65Keypair::from_seed(&[6; 32]).public_key();
    assert!(
        tx.verify_with_key(plan.chain_id, &plan.genesis_id, s, &other)
            .is_err()
    );
    let mut t2 = tx.clone();
    t2.body.nonce += 1;
    assert!(
        t2.verify_with_key(plan.chain_id, &plan.genesis_id, s, &pk)
            .is_err()
    );
    let mut t3 = tx.clone();
    t3.body.max_fee_per_gas += 1;
    assert!(
        t3.verify_with_key(plan.chain_id, &plan.genesis_id, s, &pk)
            .is_err()
    );
    // the body carries exactly the plan
    assert_eq!(tx.body.nonce, plan.nonce);
    assert_eq!(tx.body.chain_id, plan.chain_id);
    // a key that does not own `from` is refused before signing
    let stranger = MlDsa65Keypair::from_seed(&[8; 32]);
    assert!(sign_plan(&stranger, &plan).is_err());
}

#[test]
fn pending_tx_is_a_plain_refusal_shape_and_plan_keeps_both_nonces() {
    let mut n = Node::new(BIG);
    n.next_nonce = 6;
    n.state_nonce = 4;
    let p = make_plan(&n, &req(1)).unwrap();
    assert_eq!((p.nonce, p.state_nonce), (6, 4));
    // The refusal itself depends on the node's bbc_simulate (BadNonce); covered end to end
    // by send_e2e (a second send while the first is queued says "waiting to be mined").
}

#[test]
fn summary_has_no_secret_and_equals_the_plan() {
    let plan = make_plan(&Node::new(BIG), &req(5)).unwrap();
    let s = summary(&plan, 177_848);
    assert!(s.contains("rbbc1") && s.contains("Nonce:        4"));
    assert!(!s.to_lowercase().contains("seed") && !s.contains(PASSWORD));
    assert!(s.contains(&bbc_sdk::sign::address(&kp()).encode(Network::Regtest)));
    assert!(s.contains(&Address([9; 32]).encode(Network::Regtest)));
}

#[test]
fn mainnet_is_unreachable_until_the_genesis_is_fully_pinned() {
    if bbc_types::params::mainnet_launched() {
        // launch build: the node's genesis must equal the pin
        let mut r = req(1);
        r.network = Network::Mainnet;
        let mut n = Node::new(BIG);
        n.network = "mainnet";
        assert!(make_plan(&n, &r).is_err(), "wrong chain id/genesis refused");
        return;
    }
    assert!(settings::parse_network("mainnet").is_err());
    let main_addr = Address([3; 32]).encode(Network::Mainnet);
    // (parse_address itself decodes a bbc1 address for Mainnet; the gate is parse_network)
    assert!(settings::parse_address(&main_addr, Network::Testnet).is_err());
    // the library entry point too (a caller that skips parse_network)
    let mut r = req(1);
    r.network = Network::Mainnet;
    let mut n = Node::new(BIG);
    n.network = "mainnet";
    assert!(make_plan(&n, &r).is_err());
    // the binary
    let o = Command::new(EXE)
        .args([
            "send",
            "--network",
            "mainnet",
            "--to",
            &main_addr,
            "--amount",
            "1",
            "--yes",
        ])
        .args(["--confirm-network", "mainnet"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{text}");
    assert!(text.contains("not launched"), "{text}");
}

#[test]
fn confirmation_matrix() {
    let run = |net: Network, yes: bool, input: &str| {
        let mut i = Cursor::new(input.as_bytes().to_vec());
        let mut o = Vec::new();
        confirm(net, yes, &mut i, &mut o)
    };
    for (net, inp, want) in [
        (Network::Testnet, "yes\n", Confirmed::Yes),
        (Network::Testnet, "yes\r\n", Confirmed::Yes),
        (Network::Testnet, " yes \n", Confirmed::Yes),
        (Network::Testnet, "YES\n", Confirmed::No),
        (Network::Testnet, "y\n", Confirmed::No),
        (Network::Testnet, "yes please\n", Confirmed::No),
        (Network::Testnet, "", Confirmed::No),
        (Network::Testnet, "\n", Confirmed::No),
        (Network::Testnet, "no\nyes\n", Confirmed::No),
        (Network::Mainnet, "yes\nmainnet\n", Confirmed::Yes),
        (Network::Mainnet, "yes\n", Confirmed::No),
        (Network::Mainnet, "yes\nyes\n", Confirmed::No),
        (Network::Mainnet, "mainnet\nyes\n", Confirmed::No),
        (Network::Mainnet, "yes\nMAINNET\n", Confirmed::No),
    ] {
        assert_eq!(run(net, false, inp), want, "{net:?} {inp:?}");
    }
    // a password piped as the first line must never be taken as a confirmation
    assert_eq!(run(Network::Testnet, false, ""), Confirmed::No);
    // flags
    assert!(validate_flags(Network::Mainnet, true, None).is_err());
    assert!(validate_flags(Network::Mainnet, true, Some("testnet")).is_err());
    assert!(validate_flags(Network::Mainnet, true, Some("mainnet")).is_ok());
    assert!(validate_flags(Network::Testnet, true, Some("mainnet")).is_err());
    assert!(validate_flags(Network::Testnet, true, None).is_ok());
    assert!(validate_flags(Network::Mainnet, false, None).is_ok());
}

#[test]
fn amount_parser_never_panics_and_roundtrips() {
    let alphabet = b"0123456789.0123456789 -+eE,x_\t";
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut ok = 0u32;
    for _ in 0..300_000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let len = (x % 40) as usize;
        let mut s = String::new();
        let mut y = x;
        for _ in 0..len {
            y = y.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            s.push(alphabet[(y >> 33) as usize % alphabet.len()] as char);
        }
        if let Ok(v) = parse_bbc(&s) {
            ok += 1;
            assert_eq!(parse_bbc(&fmt_bbc(v)).unwrap(), v, "{s:?}");
            assert!(s.bytes().all(|b| b.is_ascii_digit() || b == b'.'), "{s:?}");
        }
    }
    println!("parse_bbc accepted {ok} of 300000 random strings");
    assert_eq!(
        parse_bbc("340282366920938463463.374607431768211455").unwrap(),
        u128::MAX
    );
    assert!(parse_bbc("340282366920938463463.374607431768211456").is_err());
}

// ---- the binary

fn send_bin(args: &[&str], stdin: &str) -> (i32, String, String) {
    use std::io::Write;
    let mut c = Command::new(EXE)
        .arg("send")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = c.stdin.take().unwrap().write_all(stdin.as_bytes()); // the child may exit first (EPIPE)
    let o = c.wait_with_output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn binary_refuses_remote_nodes_and_never_prompts_for_a_password_first() {
    let d = std::env::temp_dir().join(format!("bbc-lp16-bin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let fast = bbc_crypto::keystore::KdfParams {
        m_cost_kib: 8 * 1024,
        t_cost: 1,
        p_cost: 1,
    };
    let w = wallet::create_with(&d, Network::Regtest, PASSWORD, fast).unwrap();
    let to = Address([4; 32]).encode(Network::Regtest);
    let dd = d.to_str().unwrap();
    for url in [
        "http://8.8.8.8:8645/rpc",
        "http://[::ffff:8.8.8.8]:8645/",
        "http://127.0.0.1@8.8.8.8/",
        "http://0.0.0.0:1/rpc",
        "https://127.0.0.1:8645/rpc",
        "http://127.0.0.1:1/rpc", // loopback, nothing listening
    ] {
        let (code, out, err) = send_bin(
            &[
                "--network",
                "regtest",
                "--to",
                &to,
                "--amount",
                "1",
                "--yes",
                "--data-dir",
                dd,
                "--node-url",
                url,
                "--password-stdin",
            ],
            &format!("{PASSWORD}\n"),
        );
        println!("{url}: exit {code}: {}", err.trim());
        let all = format!("{out}{err}");
        assert_eq!(code, 1, "{url}: {all}");
        assert!(
            !all.contains("Wallet password"),
            "{url} asked for the password"
        );
        assert!(!all.contains(PASSWORD), "{url} echoed the password");
        assert!(!all.contains(&w.address) || !all.contains("seed"));
    }
    // there is no password option, and a hostile one is not echoed
    let (code, out, err) = send_bin(
        &[
            "--network",
            "regtest",
            "--to",
            &to,
            "--amount",
            "1",
            "--password",
            "hunter2hunter2",
        ],
        "",
    );
    assert_eq!(code, 1);
    assert!(err.contains("unknown option") || out.contains("unknown option"));
    let _ = std::fs::remove_dir_all(&d);
}

// ---- the web server has no signing path

#[test]
fn web_server_has_no_send_or_key_route() {
    let ui = Ui::start("lp16");
    for p in [
        "/api/send",
        "/api/wallet/send",
        "/api/wallet/sign",
        "/api/sign",
        "/api/tx",
        "/api/transfer",
        "/api/wallet/export",
        "/api/wallet/unlock",
        "/api/wallet/key",
        "/api/wallet/seed",
        "/api/keystore",
        "/api/wallet",
        "/api/wallets",
        "/api/rpc",
    ] {
        for r in [
            ui.get(p),
            ui.post(p, &json!({"to": "x", "amount": "1", "password": "x"})),
        ] {
            assert!(
                r.code == 404 || r.code == 405,
                "{p} answered {} {}",
                r.code,
                r.body
            );
        }
    }
    // the state JSON never carries keystore or seed material
    let st = ui.get("/api/state");
    let low = st.body.to_lowercase();
    assert!(!low.contains("seed") && !low.contains("keystore") && !low.contains("secret"));
}

// ---- source invariants of send.rs

fn send_src() -> String {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/send.rs");
    let s = std::fs::read_to_string(p).unwrap();
    s[..s.find("#[cfg(test)]").unwrap()].to_string()
}

#[test]
fn send_rs_keeps_secrets_out_of_output_argv_and_environment() {
    let src = send_src();
    assert!(
        !src.lines()
            .any(|l| !l.trim_start().starts_with("//") && l.contains("unsafe"))
    );
    assert!(
        !src.contains("env::var") && !src.contains("env::args"),
        "password from env/argv"
    );
    for (n, l) in src.lines().enumerate() {
        let t = l.trim();
        if t.starts_with("//") {
            continue;
        }
        let out = [
            "println!",
            "eprintln!",
            "format!",
            "write!",
            "panic!",
            "dbg!",
            "print!",
            "eprint!",
            "expect(",
        ]
        .iter()
        .any(|m| t.contains(m));
        if out {
            for w in ["password", "seed", "secret", "kp"] {
                // string literals may mention the words ("wrong password"); a `{word` argument may not
                assert!(
                    !t.contains(&format!("{{{w}"))
                        && !t.contains(&format!(", {w})"))
                        && !t.contains(&format!(" {w},")),
                    "send.rs:{}: output near secret `{w}`: {t}",
                    n + 1
                );
            }
        }
    }
    // secrets are dropped before the user is asked to confirm, and signing precedes confirm
    let run = &src[src.find("fn run_inner").unwrap()..];
    let (pw, kp, sign, confirm_at, submit) = (
        run.find("drop(password)").unwrap(),
        run.find("drop(kp)").unwrap(),
        run.find("sign_plan(").unwrap(),
        run.find("confirm(network").unwrap(),
        run.find("submit(&client").unwrap(),
    );
    assert!(pw < sign && sign < kp && kp < confirm_at && confirm_at < submit);
    // the key file is only opened after the plan (and after the node was reached)
    assert!(run.find("make_plan(").unwrap() < run.find("load_key(").unwrap());
}

/// LP-24 (INFO, finding_*: asserts CURRENT behaviour; flip when fixed): on the default-fee path
/// `make_plan` does not require `max_fee_per_gas >= base_fee` (only the `--fee` path does),
/// and when `expected_fee()` overflows the summary prints "0 BBC expected" instead of failing.
/// Needs a node that lies (the node is local and trusted by design, and `bbc_simulate` would
/// normally refuse such a tx), so INFO.
#[test]
fn finding_lp24_default_fee_path_accepts_a_suggestion_below_the_base_fee() {
    let mut n = Node::new(BIG);
    n.base_fee = (u128::MAX - 5).to_string();
    let plan = make_plan(&n, &req(1)).unwrap();
    println!(
        "max_fee_per_gas {} < base_fee {}; expected_fee {:?}",
        plan.max_fee_per_gas,
        plan.base_fee,
        plan.expected_fee()
    );
    assert!(plan.max_fee_per_gas < plan.base_fee);
    assert_eq!(plan.expected_fee(), None);
    let s = summary(&plan, 1);
    let line = s.lines().find(|l| l.contains("Network fee")).unwrap();
    println!("{line}");
    assert!(
        line.contains(" 0 BBC expected"),
        "summary shows a zero expected fee"
    );
}
