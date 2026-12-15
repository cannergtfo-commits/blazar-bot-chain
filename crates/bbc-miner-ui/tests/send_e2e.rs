//! End to end for `bbc-miner-ui send` (LP-16): the real binary against a real regtest node
//! (the actual `bbc-node` backend behind the actual `bbc-rpc` server, in this process).
//!
//! Mines to coinbase maturity, sends from a keystore wallet with the password on a pipe,
//! mines the transaction in, and checks balances, nonce and the on-chain key. Also checks
//! the refusals: wrong password, a "no", a dry run, insufficient and immature funds each
//! send nothing, and the password never shows in any output.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    missing_docs
)]

use bbc_crypto::keystore::KdfParams;
use bbc_crypto::{Address, Network};
use bbc_miner::rpc::{RpcClient, parse_url};
use bbc_miner_ui::wallet;
use serde_json::{Value, json};
use std::io::Write;
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const PASSWORD: &str = "Tr0ub4dor&3-unique-send-pass";
const FAST: KdfParams = KdfParams {
    m_cost_kib: 8 * 1024,
    t_cost: 1,
    p_cost: 1,
};
const UNIT: u128 = 1_000_000_000_000_000_000;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn start_node(rt: &tokio::runtime::Runtime, writes: bool) -> (Arc<bbc_node::Node>, String) {
    let port = free_port();
    let cfg = bbc_node::NodeConfig {
        network: "regtest".into(),
        p2p_bind: "127.0.0.1:0".parse().unwrap(),
        rpc_bind: format!("127.0.0.1:{port}").parse().unwrap(),
        rpc: false,
        rpc_allow_writes: writes,
        ..bbc_node::NodeConfig::default()
    };
    let sc = bbc_node::rpc::server_config(&cfg);
    let _guard = rt.enter();
    let node = bbc_node::Node::new(cfg).unwrap();
    let backend = Arc::new(bbc_node::rpc::NodeBackend::new(node.clone()));
    rt.spawn(async move {
        let _ = bbc_rpc::server::serve(backend, sc).await;
    });
    let t = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t.elapsed() < Duration::from_secs(20), "rpc did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    (node, format!("http://127.0.0.1:{port}/rpc"))
}

struct Run {
    code: i32,
    out: String,
}

/// Run `bbc-miner-ui send ...` with `stdin_text` on stdin.
fn send(data: &std::path::Path, url: &str, stdin_text: &str, extra: &[&str]) -> Run {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bbc-miner-ui"))
        .arg("send")
        .args(["--network", "regtest", "--data-dir"])
        .arg(data)
        .args(["--node-url", url, "--password-stdin"])
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The CLI may exit (wrong password, refusal) before it reads all of stdin: EPIPE is fine
    // (flaked in a full CI run); the exit code and output are what the test checks.
    if let Err(e) = child.stdin.take().unwrap().write_all(stdin_text.as_bytes()) {
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
    }
    let o = child.wait_with_output().unwrap();
    let out = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!out.contains(PASSWORD), "password leaked: {out}");
    Run {
        code: o.status.code().unwrap_or(-1),
        out,
    }
}

fn units(v: &Value, k: &str) -> u128 {
    v[k].as_str().unwrap().parse().unwrap()
}

fn acct(c: &RpcClient, a: &str) -> Value {
    c.call("bbc_getAccount", json!({ "address": a })).unwrap()
}

#[test]
fn send_mines_to_maturity_sends_and_the_balances_move() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (node, url) = start_node(&rt, true);
    let c = RpcClient::new(parse_url(&url).unwrap(), Duration::from_secs(30));
    let data = std::env::temp_dir().join(format!("bbc-send-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let me = wallet::create_with(&data, Network::Regtest, PASSWORD, FAST).unwrap();
    let me_addr = Address::decode(&me.address, Network::Regtest).unwrap();
    let friend = Address([0x42; 32]);
    let friend_text = friend.encode(Network::Regtest);
    let other = Address([0x43; 32]);

    // mine to maturity (regtest: 10 blocks) and a bit past it
    for _ in 0..16 {
        rt.block_on(node.mine_one(me_addr)).expect("mined");
    }
    let a0 = acct(&c, &me.address);
    let spendable0 = units(&a0, "spendable");
    assert!(spendable0 > 0 && units(&a0, "locked") > 0, "{a0}");
    assert_eq!(a0["next_nonce"], 0);

    // 1. refusals send nothing
    let to_args = ["--to", friend_text.as_str()];
    let r = send(
        &data,
        &url,
        "not the right password\n",
        &[&to_args[..], &["--amount", "1", "--yes"]].concat(),
    );
    assert_eq!(r.code, 1, "{}", r.out);
    assert!(r.out.contains("wrong password"), "{}", r.out);
    let r = send(
        &data,
        &url,
        &format!("{PASSWORD}\nno\n"),
        &[&to_args[..], &["--amount", "1"]].concat(),
    );
    assert_eq!(r.code, 3, "{}", r.out);
    assert!(r.out.contains("Type yes") && r.out.contains("nothing was sent"));
    let r = send(
        &data,
        &url,
        &format!("{PASSWORD}\n"),
        &[&to_args[..], &["--amount", "1", "--dry-run"]].concat(),
    );
    assert_eq!(r.code, 0, "{}", r.out);
    assert!(
        r.out.contains("Dry run") && r.out.contains(&friend_text),
        "{}",
        r.out
    );
    // more than is spendable (immature coinbase cannot be spent either)
    let total = units(&a0, "balance");
    assert!(total > spendable0);
    let too_much = format!("{}", (spendable0 / UNIT) + 1);
    let r = send(
        &data,
        &url,
        &format!("{PASSWORD}\n"),
        &[&to_args[..], &["--amount", too_much.as_str(), "--yes"]].concat(),
    );
    assert_eq!(r.code, 1, "{}", r.out);
    assert!(r.out.contains("insufficient funds"), "{}", r.out);
    // bad address, bad amount, other network's address
    for args in [
        vec!["--to", "rbbc1notanaddress", "--amount", "1", "--yes"],
        vec!["--to", friend_text.as_str(), "--amount", "1.5.5", "--yes"],
        vec!["--to", friend_text.as_str(), "--amount", "0", "--yes"],
    ] {
        let r = send(&data, &url, &format!("{PASSWORD}\n"), &args);
        assert_eq!(r.code, 1, "{args:?} {}", r.out);
    }
    let wrong_net = Address([0x42; 32]).encode(Network::Testnet);
    let r = send(
        &data,
        &url,
        &format!("{PASSWORD}\n"),
        &["--to", wrong_net.as_str(), "--amount", "1", "--yes"],
    );
    assert_eq!(r.code, 1, "{}", r.out);
    let a = acct(&c, &me.address);
    assert_eq!(a["next_nonce"], 0, "nothing was sent: {a}");
    assert!(a["key_scheme"].is_null());

    // 2. the real send (first spend: carries the public key), --yes
    let r = send(
        &data,
        &url,
        &format!("{PASSWORD}\n"),
        &[&to_args[..], &["--amount", "1.5", "--yes"]].concat(),
    );
    assert_eq!(r.code, 0, "{}", r.out);
    assert!(r.out.contains("first spend") && r.out.contains("Sent. Transaction id: "));
    let txid = r
        .out
        .split("Transaction id: ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    assert_eq!(txid.len(), 64);
    assert_eq!(acct(&c, &me.address)["next_nonce"], 1, "pending counts");

    // a second send while the first is still queued is refused with a plain message
    let r = send(
        &data,
        &url,
        &format!("{PASSWORD}\n"),
        &[&to_args[..], &["--amount", "1", "--yes"]].concat(),
    );
    assert_eq!(r.code, 1, "{}", r.out);
    assert!(r.out.contains("waiting to be mined"), "{}", r.out);

    // 3. mine it in (the block's reward goes to a third party, so the sender's balance
    // only moves by the transfer)
    rt.block_on(node.mine_one(other)).expect("mined");
    let receipt = c.call("bbc_getReceipt", json!({ "txid": txid })).unwrap();
    assert_eq!(receipt["status"], "success", "{receipt}");
    let a1 = acct(&c, &me.address);
    let spent = units(&a0, "balance") - units(&a1, "balance");
    assert!(spent > UNIT * 3 / 2, "the amount left: {spent}");
    assert!(
        spent < UNIT * 3 / 2 + UNIT / 100,
        "the fee is small: {spent}"
    );
    assert_eq!(a1["nonce"], 1);
    assert!(!a1["key_scheme"].is_null(), "key stored on chain: {a1}");
    assert_eq!(units(&acct(&c, &friend_text), "balance"), UNIT * 3 / 2);

    // 4. a second send (no public key now, cheaper gas), confirmed by typing yes
    let r = send(
        &data,
        &url,
        &format!("{PASSWORD}\nyes\n"),
        &[&to_args[..], &["--amount", "0.25"]].concat(),
    );
    assert_eq!(r.code, 0, "{}", r.out);
    assert!(!r.out.contains("first spend"), "{}", r.out);
    rt.block_on(node.mine_one(other)).expect("mined");
    assert_eq!(
        units(&acct(&c, &friend_text), "balance"),
        UNIT * 3 / 2 + UNIT / 4
    );
    assert_eq!(acct(&c, &me.address)["nonce"], 2);

    let _ = std::fs::remove_dir_all(&data);
    rt.shutdown_background();
}

#[test]
fn a_node_that_refuses_writes_gets_a_clear_message_and_nothing_is_sent() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (node, url) = start_node(&rt, false);
    let data = std::env::temp_dir().join(format!("bbc-send-e2e-ro-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let me = wallet::create_with(&data, Network::Regtest, PASSWORD, FAST).unwrap();
    let me_addr = Address::decode(&me.address, Network::Regtest).unwrap();
    for _ in 0..16 {
        rt.block_on(node.mine_one(me_addr)).expect("mined");
    }
    let to = Address([0x42; 32]).encode(Network::Regtest);
    let r = send(
        &data,
        &url,
        &format!("{PASSWORD}\n"),
        &["--to", to.as_str(), "--amount", "1", "--yes"],
    );
    assert_eq!(r.code, 1, "{}", r.out);
    assert!(r.out.contains("rpc_allow_writes"), "{}", r.out);
    let _ = std::fs::remove_dir_all(&data);
    rt.shutdown_background();
}
