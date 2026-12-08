//! End to end: the real `bbc-miner-ui` binary against a real regtest node (the actual
//! `bbc-node` backend behind the actual `bbc-rpc` HTTP server, in this process).
//!
//! The test plays the browser: it reads the private URL the program prints, then drives
//! only the HTTP API: create a wallet, point at the node, start the miner (a child process
//! running `bbc-miner`'s code), wait for blocks, and check the balance split into mature
//! and immature coinbase. It also checks the security properties over real sockets and that
//! no secret (password, key seed) shows up in any API answer, log or process output.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    missing_docs
)]

use bbc_crypto::keystore::decrypt_seed;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const PASSWORD: &str = "Tr0ub4dor&3-unique-test-pass";

// ------------------------------------------------------------------ a tiny HTTP client

fn http(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n");
    let mut has_host = false;
    for (k, v) in headers {
        has_host |= k.eq_ignore_ascii_case("host");
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_host {
        req.push_str(&format!("Host: 127.0.0.1:{port}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    if let Some(b) = body {
        req.push_str(b);
    }
    // The server may answer (413) before reading the whole body: ignore a late write error.
    let _ = s.write_all(req.as_bytes());
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let code: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    (code, body.to_string())
}

struct Ui {
    port: u16,
    token: String,
    child: Child,
    data: std::path::PathBuf,
    out: Arc<std::sync::Mutex<String>>,
}

impl Ui {
    fn start(tag: &str) -> Ui {
        let data = std::env::temp_dir().join(format!("bbc-ui-e2e-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        Ui::start_in(data)
    }

    fn start_in(data: std::path::PathBuf) -> Ui {
        let mut child = Command::new(env!("CARGO_BIN_EXE_bbc-miner-ui"))
            .args(["--no-browser", "--port", "0", "--data-dir"])
            .arg(&data)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let out = Arc::new(std::sync::Mutex::new(String::new()));
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut url = None;
        for l in lines.by_ref() {
            let l = l.unwrap();
            out.lock().unwrap().push_str(&format!("{l}\n"));
            if l.starts_with("http://127.0.0.1:") {
                url = Some(l);
                break;
            }
        }
        let o = out.clone();
        std::thread::spawn(move || {
            for l in lines.map_while(Result::ok) {
                o.lock().unwrap().push_str(&format!("{l}\n"));
            }
        });
        let o = out.clone();
        let mut err = child.stderr.take().unwrap();
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = err.read_to_string(&mut s);
            o.lock().unwrap().push_str(&s);
        });
        let url = url.expect("the program prints its URL");
        let rest = url.strip_prefix("http://127.0.0.1:").unwrap();
        let (port, frag) = rest.split_once("/#").unwrap();
        let port: u16 = port.parse().unwrap();
        let nonce = frag
            .strip_prefix("n=")
            .expect("launch URL must be /#n=<nonce>");
        let body = json!({ "nonce": nonce }).to_string();
        let (c, b) = http(
            port,
            "POST",
            "/api/session",
            &[("Content-Type", "application/json")],
            Some(&body),
        );
        assert_eq!(c, 200, "{b}");
        let v: Value = serde_json::from_str(&b).unwrap();
        let token = v["token"].as_str().expect("token").to_string();
        assert_eq!(token.len(), 64);
        assert!(
            !url.contains(&token),
            "session token must not be printed on the console"
        );
        Ui {
            port,
            token,
            child,
            data,
            out,
        }
    }

    /// Stop the program but keep the data folder.
    fn stop_keep_data(mut self) -> std::path::PathBuf {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // Drop must not delete the folder we hand back.
        std::mem::take(&mut self.data)
    }

    fn get(&self, path: &str) -> (u16, Value) {
        let (c, b) = http(
            self.port,
            "GET",
            path,
            &[("X-BBC-Token", &self.token)],
            None,
        );
        (c, serde_json::from_str(&b).unwrap_or(Value::Null))
    }

    fn post(&self, path: &str, body: Value) -> (u16, Value) {
        let (c, b) = http(
            self.port,
            "POST",
            path,
            &[
                ("X-BBC-Token", &self.token),
                ("Content-Type", "application/json"),
            ],
            Some(&body.to_string()),
        );
        (c, serde_json::from_str(&b).unwrap_or(Value::Null))
    }

    fn state(&self) -> Value {
        let (c, v) = self.get("/api/state");
        assert_eq!(c, 200, "{v}");
        v
    }

    fn wait(&self, what: &str, secs: u64, f: impl Fn(&Value) -> bool) -> Value {
        let t = Instant::now();
        loop {
            let s = self.state();
            if f(&s) {
                return s;
            }
            assert!(
                t.elapsed() < Duration::from_secs(secs),
                "timeout waiting for {what}; state: {s}"
            );
            std::thread::sleep(Duration::from_millis(300));
        }
    }
}

impl Drop for Ui {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.data);
    }
}

// ------------------------------------------------------------------ the node

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A real regtest node + RPC server (mining enabled) on a free loopback port.
fn start_node(rt: &tokio::runtime::Runtime) -> (Arc<bbc_node::Node>, String) {
    let port = free_port();
    let cfg = bbc_node::NodeConfig {
        network: "regtest".into(),
        p2p_bind: "127.0.0.1:0".parse().unwrap(),
        rpc_bind: format!("127.0.0.1:{port}").parse().unwrap(),
        rpc: false,
        rpc_allow_writes: true,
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
        assert!(
            t.elapsed() < Duration::from_secs(20),
            "node rpc did not start"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    (node, format!("http://127.0.0.1:{port}/rpc"))
}

// ------------------------------------------------------------------ tests

#[test]
fn ui_guard_over_real_sockets() {
    let ui = Ui::start("guard");
    let p = ui.port;
    let tok = ui.token.as_str();
    let (c, body) = http(p, "GET", "/", &[], None);
    assert_eq!(c, 200);
    assert!(body.contains("BBC Miner"));
    // DNS rebinding: wrong Host is refused for pages and for the API
    assert_eq!(
        http(p, "GET", "/", &[("Host", "evil.example")], None).0,
        403
    );
    assert_eq!(
        http(
            p,
            "GET",
            "/api/state",
            &[("Host", "rebind.evil.example"), ("X-BBC-Token", tok)],
            None
        )
        .0,
        403
    );
    // no token / wrong token / token in the query string
    assert_eq!(http(p, "GET", "/api/state", &[], None).0, 401);
    assert_eq!(
        http(p, "GET", "/api/state", &[("X-BBC-Token", "nope")], None).0,
        401
    );
    assert_eq!(
        http(p, "GET", &format!("/api/state?token={tok}"), &[], None).0,
        401
    );
    // CSRF shapes: wrong content type, cross-origin
    let b = "{}";
    assert_eq!(
        http(
            p,
            "POST",
            "/api/mine/stop",
            &[("X-BBC-Token", tok)],
            Some(b)
        )
        .0,
        415
    );
    assert_eq!(
        http(
            p,
            "POST",
            "/api/mine/stop",
            &[("X-BBC-Token", tok), ("Content-Type", "text/plain")],
            Some(b)
        )
        .0,
        415
    );
    assert_eq!(
        http(
            p,
            "POST",
            "/api/mine/stop",
            &[
                ("X-BBC-Token", tok),
                ("Content-Type", "application/json"),
                ("Origin", "http://evil.example")
            ],
            Some(b)
        )
        .0,
        403
    );
    assert_eq!(
        http(
            p,
            "POST",
            "/api/mine/stop",
            &[
                ("X-BBC-Token", tok),
                ("Content-Type", "application/json"),
                ("Sec-Fetch-Site", "cross-site")
            ],
            Some(b)
        )
        .0,
        403
    );
    // everything right works; unknown endpoints (no key / wallet-export API) do not exist
    assert_eq!(ui.post("/api/mine/stop", json!({})).0, 200);
    assert_eq!(ui.get("/api/keys").0, 404);
    assert_eq!(ui.get("/api/wallet/export").0, 404);
    assert_eq!(ui.post("/api/wallet/sign", json!({})).0, 404);
    // oversized body
    let big = "x".repeat(40_000);
    assert_eq!(
        http(
            p,
            "POST",
            "/api/settings",
            &[("X-BBC-Token", tok), ("Content-Type", "application/json")],
            Some(&big)
        )
        .0,
        413
    );
    // response headers
    let mut s = TcpStream::connect(("127.0.0.1", p)).unwrap();
    write!(
        s,
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    let low = raw.to_ascii_lowercase();
    assert!(
        low.contains("content-security-policy: default-src 'none'"),
        "{raw}"
    );
    assert!(low.contains("x-frame-options: deny") && low.contains("cache-control: no-store"));
    assert!(
        !low.contains("access-control-allow-origin"),
        "no CORS grant"
    );
    // The program printed a loopback URL only.
    assert!(ui.out.lock().unwrap().contains("http://127.0.0.1:"));
}

#[test]
fn settings_rules_mainnet_receive_only_and_persistence() {
    let ui = Ui::start("settings");
    if bbc_types::params::mainnet_launched() {
        // Launch build: mainnet is offered, bbc1 addresses are accepted on it.
        let mainnet = ui.state()["networks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["id"] == "mainnet")
            .unwrap()
            .clone();
        assert_eq!(mainnet["enabled"], true);
        let (c, v) = ui.post("/api/settings", json!({"network": "mainnet"}));
        assert_eq!(c, 200, "{v}");
        let main_addr = bbc_crypto::Address([9; 32]).encode(bbc_crypto::Network::Mainnet);
        let (c, v) = ui.post("/api/address", json!({ "address": main_addr }));
        assert_eq!(c, 200, "{v}");
        let t_addr = bbc_crypto::Address([9; 32]).encode(bbc_crypto::Network::Testnet);
        assert_eq!(ui.post("/api/address", json!({ "address": t_addr })).0, 400);
        return;
    }
    let (c, v) = ui.post("/api/settings", json!({"network": "mainnet"}));
    assert_eq!(c, 400);
    assert!(v["error"].as_str().unwrap().contains("not launched"), "{v}");
    let st = ui.state();
    let mainnet = st["networks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == "mainnet")
        .unwrap();
    assert_eq!(mainnet["enabled"], false);
    assert_eq!(st["settings"]["network"], "testnet");
    let main_addr = bbc_crypto::Address([9; 32]).encode(bbc_crypto::Network::Mainnet);
    let (c, v) = ui.post("/api/address", json!({ "address": main_addr }));
    assert_eq!(c, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("not launched"));
    let t_addr = bbc_crypto::Address([9; 32]).encode(bbc_crypto::Network::Testnet);
    let (c, v) = ui.post("/api/address", json!({ "address": t_addr }));
    assert_eq!(c, 200, "{v}");
    assert_eq!(v["address_mode"], "receive_only");
    assert!(v["wallet_file"].is_null());
    assert_eq!(
        ui.post("/api/address", json!({"address": "tbbc1junk"})).0,
        400
    );
    assert_eq!(
        ui.post("/api/address", json!({"address": t_addr, "extra": 1}))
            .0,
        400
    );
    assert_eq!(ui.post("/api/settings", json!({"backend": "metal"})).0, 400);
    let (c, v) = ui.post(
        "/api/settings",
        json!({"node_url": "http://192.0.2.7:8645/rpc"}),
    );
    assert_eq!(c, 400);
    assert!(v["error"].as_str().unwrap().contains("loopback"), "{v}");
    assert_eq!(ui.post("/api/settings", json!({"threads": 3})).0, 200);
    // devices: this build has no GPU backend
    let (c, v) = ui.get("/api/devices?backend=cuda");
    assert_eq!(c, 200);
    assert!(v["devices"].as_array().unwrap().is_empty());
    assert_eq!(v["backends"]["cpu"], true);
    // settings survive a restart
    let data = ui.stop_keep_data();
    let ui2 = Ui::start_in(data);
    let st = ui2.state();
    assert_eq!(st["settings"]["address"], t_addr.as_str());
    assert_eq!(st["settings"]["threads"], 3);
    // switching network drops an address that belongs to the other one; regtest is CPU only
    let (c, v) = ui2.post("/api/settings", json!({"network": "regtest"}));
    assert_eq!(c, 200, "{v}");
    assert!(v["settings"]["address"].is_null());
    assert_eq!(ui2.post("/api/settings", json!({"backend": "cuda"})).0, 400);
    // starting without an address is refused
    assert_eq!(ui2.post("/api/mine/start", json!({})).0, 409);
}

#[test]
fn mines_regtest_blocks_through_the_ui_and_shows_the_balance() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (node, node_url) = start_node(&rt);
    let ui = Ui::start("mine");

    // 1. regtest + our node + a new wallet
    let (c, v) = ui.post(
        "/api/settings",
        json!({"network": "regtest", "node_url": node_url, "threads": 2}),
    );
    assert_eq!(c, 200, "{v}");
    let (c, v) = ui.post(
        "/api/wallet/create",
        json!({"password": PASSWORD, "confirm": PASSWORD, "saved": true}),
    );
    assert_eq!(c, 200, "{v}");
    let address = v["settings"]["address"].as_str().unwrap().to_string();
    assert!(address.starts_with("rbbc1"), "{address}");
    assert_eq!(v["address_mode"], "wallet");
    let file = std::path::PathBuf::from(v["wallet_file"].as_str().unwrap());
    assert!(file.starts_with(&ui.data) && file.exists());
    let (c, v) = ui.post(
        "/api/wallet/create",
        json!({"password": "short", "confirm": "short", "saved": true}),
    );
    assert_eq!(c, 400, "{v}");
    assert_eq!(
        std::fs::read_dir(ui.data.join("wallets")).unwrap().count(),
        1
    );
    // the key file decrypts with the password
    let blob = std::fs::read(&file).unwrap();
    let seed = decrypt_seed(&blob, PASSWORD.as_bytes()).unwrap();
    let seed_hex: String = seed.expose().iter().map(|b| format!("{b:02x}")).collect();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // 2. the node is seen
    let st = ui.wait("node reachable", 30, |s| s["node"]["reachable"] == true);
    assert_eq!(st["node"]["maturity"], 10);
    assert_eq!(st["node"]["network"], "regtest");

    // 3. mine through the UI backend until there are mature and immature coins
    let (c, v) = ui.post("/api/mine/start", json!({}));
    assert_eq!(c, 200, "{v}");
    assert_eq!(
        ui.post("/api/settings", json!({"threads": 1})).0,
        409,
        "locked while mining"
    );
    assert_eq!(
        ui.post(
            "/api/wallet/create",
            json!({"password": PASSWORD, "confirm": PASSWORD, "saved": true})
        )
        .0,
        409
    );
    let st = ui.wait("14 accepted blocks and a balance", 180, |s| {
        s["miner"]["accepted"].as_u64().unwrap_or(0) >= 14
            && s["balance"]["mature"].as_str().is_some_and(|m| m != "0")
    });
    assert_eq!(st["miner"]["state"], "running");
    // (regtest blocks come in milliseconds, faster than the miner's first hashrate report;
    // the hashrate path is covered by the stats unit tests and the testnet run.)
    assert!(st["miner"]["difficulty"].as_f64().unwrap() >= 1.0);
    assert!(node.tip().0 >= 14, "node tip {}", node.tip().0);
    let parse = |k: &str| st["balance"][k].as_str().unwrap().parse::<f64>().unwrap();
    let (total, mature, immature) = (parse("total"), parse("mature"), parse("immature"));
    assert!(immature > 0.0, "{}", st["balance"]);
    assert!(mature > 0.0, "{}", st["balance"]);
    assert!(
        (total - mature - immature).abs() < 1e-6,
        "{}",
        st["balance"]
    );
    let reward: f64 = st["node"]["reward"].as_str().unwrap().parse().unwrap();
    assert!(reward > 0.0);
    let blocks = (total / reward).round();
    assert!(
        (total - blocks * reward).abs() < 1e-6 && blocks >= 14.0,
        "{total} {reward}"
    );
    assert_eq!(
        st["miner"]["rejected"].as_u64().unwrap(),
        st["miner"]["stale"].as_u64().unwrap() + st["miner"]["invalid"].as_u64().unwrap()
    );

    // 4. stop
    assert_eq!(ui.post("/api/mine/stop", json!({})).0, 200);
    let st = ui.wait("stopped", 20, |s| s["miner"]["state"] == "stopped");
    assert_eq!(st["miner"]["hashrate"], 0.0);
    let tip = node.tip().0;
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(node.tip().0, tip, "no more blocks after stop");

    // 5. no secret anywhere: API answers, logs, the program's own output, process arguments
    let everything = format!("{st}{}", ui.out.lock().unwrap());
    assert!(!everything.contains(PASSWORD), "password leaked");
    assert!(!everything.contains(&seed_hex), "seed leaked");
    let s = ui.get("/api/state").1.to_string();
    assert!(!s.contains(PASSWORD) && !s.contains(&seed_hex));
    if let Ok(o) = Command::new("ps").args(["-eo", "args"]).output() {
        let ps = String::from_utf8_lossy(&o.stdout).into_owned();
        assert!(!ps.contains(PASSWORD) && !ps.contains(&seed_hex));
    }
    drop(ui);
    rt.shutdown_background();
}

#[test]
fn miner_child_exits_when_its_parent_goes_away() {
    // The child watches its stdin pipe: closing it (the parent died) ends the miner.
    let mut child = Command::new(env!("CARGO_BIN_EXE_bbc-miner-ui"))
        .args(["__miner", "mine", "--address"])
        .arg(bbc_crypto::Address([3; 32]).encode(bbc_crypto::Network::Regtest))
        .args([
            "--rpc",
            "http://127.0.0.1:1/rpc",
            "--json",
            "--max-retries",
            "1000",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    assert!(
        child.try_wait().unwrap().is_none(),
        "still retrying the dead node"
    );
    drop(child.stdin.take());
    let t = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(10), "child did not exit");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn unreachable_node_is_reported_not_fatal() {
    let ui = Ui::start("nonode");
    let dead = format!("http://127.0.0.1:{}/rpc", free_port());
    assert_eq!(
        ui.post(
            "/api/settings",
            json!({"network": "regtest", "node_url": dead})
        )
        .0,
        200
    );
    let addr = bbc_crypto::Address([5; 32]).encode(bbc_crypto::Network::Regtest);
    assert_eq!(ui.post("/api/address", json!({"address": addr})).0, 200);
    assert_eq!(ui.post("/api/mine/start", json!({})).0, 200);
    let st = ui.wait("a node error", 40, |s| {
        s["miner"]["state"] == "stopped" || s["miner"]["retrying"] == true
    });
    assert_eq!(st["node"]["reachable"], false);
    ui.post("/api/mine/stop", json!({}));
}
