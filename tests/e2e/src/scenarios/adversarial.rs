//! Adversarial inputs through the public interfaces: forged / replayed / malformed txs,
//! malformed RPC, writes-off and remote-caller rules, bad PoW, rate limits.

use crate::chain::{BBC, Ctx, hash_of, solve};
use crate::client::codes;
use crate::http;
use crate::report::{Fail, Outcome, Pass, Skip};
use crate::scenarios::tx::reason;
use crate::wallet::{self, TxOpts, hex_tx};
use crate::{ensure, tri};
use bbc_crypto::sig::SigScheme;
use bbc_pow::{DevSha3, PowAlgorithm};
use bbc_types::encode::Canonical;
use bbc_types::{Action, Address, Amount, Hash32, Network, U256};
use serde_json::json;
use std::time::Duration;

fn rejected(r: &Result<String, Result<crate::client::RpcErr, String>>) -> bool {
    matches!(r, Err(Ok(e)) if e.code == codes::TX_REJECTED || e.code == codes::INVALID_PARAMS)
}

pub fn forged_txs(c: &mut Ctx) -> Outcome {
    let w1 = tri!(c.wallet("w1"));
    let w2 = tri!(c.wallet("w2"));
    let sink = c.kv_wallet("adv-sink");
    let to = tri!(Address::decode(&sink, Network::Regtest).map_err(|e| format!("{e:?}")));
    let r = c.rpc(0);
    let base = tri!(c.opts(0, w1));
    let xfer = || Action::Transfer {
        to,
        amount: Amount(1000),
    };
    let mut notes = Vec::new();
    let a1 = c.addr(w1);
    let (_, n_before) = tri!(r.nonce(&a1));

    // bad signature (one bit flipped)
    let mut t = tri!(c.sign(w1, &base, xfer()));
    t.witness.signature[100] ^= 0x01;
    let e = r.try_send_raw(&hex_tx(&t));
    ensure!(rejected(&e), "bit-flipped signature accepted: {e:?}");
    notes.push(format!("bad sig: {}", reason(&e)));
    // the same body with the good signature must still be accepted later (no reject-cache poisoning)
    let good = tri!(c.sign(w1, &base, xfer()));
    // wrong chain id (testnet id) — cross-chain replay
    let mut o = base;
    o.chain_id = bbc_types::params::TESTNET_CHAIN_ID;
    let t = tri!(c.sign(w1, &o, xfer()));
    let e = r.try_send_raw(&hex_tx(&t));
    ensure!(rejected(&e), "wrong chain id accepted: {e:?}");
    notes.push(format!("testnet chain_id: {}", reason(&e)));
    // right chain id, other genesis — fork replay
    let wl = &c.wallets[w1];
    let t = tri!(wl.sign_body(wallet::body(wl, &base, xfer()), &Hash32([7; 32]), false));
    let e = r.try_send_raw(&hex_tx(&t));
    ensure!(
        rejected(&e),
        "signature over another genesis accepted: {e:?}"
    );
    notes.push(format!("other genesis: {}", reason(&e)));
    // key substitution: fresh sender address, signed by w2's key with w2's public key
    let fresh = tri!(c.wallet("never-funded"));
    let mut body = wallet::body(&c.wallets[w2], &TxOpts { nonce: 0, ..base }, xfer());
    body.sender = c.wallets[fresh].addr;
    let t = tri!(c.wallets[w2].sign_body(body, &c.genesis, true));
    let e = r.try_send_raw(&hex_tx(&t));
    ensure!(rejected(&e), "key substitution accepted: {e:?}");
    notes.push(format!("foreign key for sender: {}", reason(&e)));
    // unknown / inactive signature scheme id
    let mut t = tri!(c.sign(w1, &base, xfer()));
    t.witness.scheme = 2;
    let e = r.try_send_raw(&hex_tx(&t));
    ensure!(rejected(&e), "inactive scheme accepted: {e:?}");
    notes.push(format!("scheme 2 (SLH-DSA, inactive): {}", reason(&e)));
    ensure!(
        SigScheme::from_id(2)
            .map(|s| !s.is_active())
            .unwrap_or(true),
        "scheme 2 active?"
    );
    // expired
    let mut o = base;
    o.valid_until = tri!(r.height()).saturating_sub(1);
    let t = tri!(c.sign(w1, &o, xfer()));
    let e = r.try_send_raw(&hex_tx(&t));
    ensure!(rejected(&e), "expired tx accepted: {e:?}");
    notes.push(format!("expired: {}", reason(&e)));
    // insufficient funds
    let bal = tri!(r.balance(&a1));
    let t = tri!(c.sign(
        w1,
        &base,
        Action::Transfer {
            to,
            amount: Amount(bal + 1)
        }
    ));
    let e = r.try_send_raw(&hex_tx(&t));
    ensure!(rejected(&e), "overspend accepted: {e:?}");
    notes.push(format!("overspend: {}", reason(&e)));
    // fee cap below base fee
    let mut o = base;
    o.max_fee = 1;
    o.tip = 0;
    let t = tri!(c.sign(w1, &o, xfer()));
    let e = r.try_send_raw(&hex_tx(&t));
    ensure!(rejected(&e), "max_fee below base fee accepted: {e:?}");
    notes.push(format!("max_fee < base fee: {}", reason(&e)));
    // trailing bytes / truncated encoding
    let mut raw = good.to_canonical_bytes();
    raw.push(0);
    let e = r.try_send_raw(&hex::encode(&raw));
    ensure!(
        matches!(&e, Err(Ok(x)) if x.code == codes::INVALID_PARAMS),
        "trailing byte accepted: {e:?}"
    );
    let raw = good.to_canonical_bytes();
    let e = r.try_send_raw(&hex::encode(&raw[..raw.len() - 1]));
    ensure!(
        matches!(&e, Err(Ok(x)) if x.code == codes::INVALID_PARAMS),
        "truncated tx accepted: {e:?}"
    );
    notes.push("trailing / truncated encodings: invalid params".into());
    // nothing above landed; the good one is still accepted
    let (_, n_mid) = tri!(r.nonce(&a1));
    ensure!(
        n_mid == n_before,
        "a forged tx entered the mempool (next_nonce {n_before} -> {n_mid})"
    );
    let id = tri!(r.send_raw(&hex_tx(&good)));
    // duplicate of a pending tx: idempotent (same txid, backend contract / TRACKS T7)
    let e = r.try_send_raw(&hex_tx(&good));
    ensure!(
        matches!(&e, Ok(x) if *x == id),
        "duplicate of a pending tx: {e:?} (want the same txid {id})"
    );
    let (_, n_dup) = tri!(r.nonce(&a1));
    ensure!(
        n_dup == n_before + 1,
        "duplicate entered the mempool twice (next_nonce {n_dup})"
    );
    notes.push("duplicate submission: same txid, one mempool entry".into());
    let ma = c.kv_wallet("miner-a");
    let m = tri!(c.mine_checked(0, &ma));
    ensure!(
        tri!(c.receipt_status(2, &id)) == "success",
        "good tx after forgeries"
    );
    // replay of the mined tx, on every node: same txid back, never included twice
    for &i in &c.active {
        let e = c.rpc(i).try_send_raw(&hex_tx(&good));
        ensure!(
            matches!(&e, Ok(x) if *x == id)
                || matches!(&e, Err(Ok(x)) if x.code == codes::TX_REJECTED),
            "mined tx replay on {}: {e:?}",
            c.net.nodes[i].name
        );
    }
    let m2 = tri!(c.mine_checked(0, &ma));
    let b2 = tri!(r.block(m2.height));
    ensure!(
        !b2["tx_ids"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x == id.as_str())),
        "replayed tx included again in block {}",
        m2.height
    );
    let (n_after, _) = tri!(r.nonce(&a1));
    ensure!(
        n_after == n_before + 1,
        "nonce advanced twice ({n_before} -> {n_after}) after block {}",
        m.height
    );
    notes.push("in-chain replay on all nodes: answered with the same txid, not re-included, nonce advanced once".into());
    Pass(notes.join("; "))
}

pub fn oversized(c: &mut Ctx) -> Outcome {
    let r = c.rpc(0);
    let max = bbc_types::tx::MAX_TX_BYTES;
    // 1. hex longer than MAX_TX_BYTES (fits the 512 KiB body only barely, or not)
    let big = "00".repeat(max + 1);
    let res = r.try_call("bbc_sendRawTransaction", json!([big]));
    let ok1 = match &res {
        Err(Ok(e)) => e.code == codes::INVALID_PARAMS,
        Err(Err(t)) => t.contains("413") || t.contains("Payload") || t.contains("malformed"),
        Ok(_) => false,
    };
    // the client maps a non-JSON 413 body to a transport error
    let raw413 = http::request("POST", &format!("{}/rpc", r.base), Some(format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"bbc_sendRawTransaction\",\"params\":[\"{big}\"]}}").as_bytes()), Duration::from_secs(20));
    let st = raw413.as_ref().map(|x| x.status).unwrap_or(0);
    ensure!(
        ok1 || st == 413 || st == 400,
        "oversized tx not refused: {res:?} / HTTP {st}"
    );
    // 2. a 1 MiB body
    let huge = vec![b' '; 1024 * 1024];
    let st2 = http::request(
        "POST",
        &format!("{}/rpc", r.base),
        Some(&huge),
        Duration::from_secs(20),
    )
    .map(|x| x.status)
    .unwrap_or(0);
    ensure!(st2 == 413, "1 MiB body: HTTP {st2}, want 413");
    // 3. a deploy with code past MAX_CODE_BYTES but under MAX_TX_BYTES is refused (contracts test)
    // 4. a block never exceeds the gas / byte limits: flood the mempool with 60 deploys of
    //    ~150 KiB each (9 MB > 2 MiB block bytes) and check the next block respects the cap.
    let w1 = tri!(c.wallet("w1"));
    let w5 = tri!(c.wallet("w5"));
    // fund w5 so the flood does not touch w1's later nonces
    let a5 = c.addr(w5);
    tri!(c.transfer(0, w1, &a5, 30 * BBC));
    let ma = c.kv_wallet("miner-a");
    tri!(c.mine_checked(0, &ma));
    let mut o = tri!(c.opts(0, w5));
    o.gas_limit = 12_000_000;
    o.max_storage_deposit = 0;
    let n0 = o.nonce;
    let mut sent = 0;
    let mut stop_reason = String::from("none");
    let filler = {
        let mut v =
            wat::parse_str(r#"(module (memory (export "memory") 1 1) (func (export "f")))"#)
                .unwrap_or_default();
        // a custom section padding the module to ~150 KiB (valid wasm, under MAX_CODE_BYTES)
        let pad = 150 * 1024;
        v.push(0);
        let mut len = Vec::new();
        let mut n = pad + 2;
        loop {
            let b = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                len.push(b);
                break;
            }
            len.push(b | 0x80);
        }
        v.extend_from_slice(&len);
        v.push(1);
        v.push(b'x');
        v.extend(std::iter::repeat_n(0u8, pad));
        v
    };
    for k in 0..16u64 {
        o.nonce = n0 + k;
        let mut salt = [0u8; 32];
        salt[..8].copy_from_slice(&k.to_le_bytes());
        let t = tri!(c.sign(
            w5,
            &o,
            Action::DeployContract {
                code: filler.clone(),
                init_args: vec![],
                salt
            }
        ));
        match r.try_send_raw(&hex_tx(&t)) {
            Ok(_) => sent += 1,
            Err(e) => {
                if sent == 0 {
                    return crate::report::Fail(format!("large deploy refused: {e:?}"));
                }
                stop_reason = match e {
                    Ok(r) => r
                        .data
                        .as_ref()
                        .and_then(|d| d["reason"].as_str().map(str::to_string))
                        .unwrap_or_else(|| r.message.clone()),
                    Err(t) => t,
                };
                break;
            }
        }
    }
    let m = tri!(c.mine_checked(0, &ma));
    let blk = tri!(r.block(m.height));
    let ntx = blk["tx_ids"].as_array().map(|a| a.len()).unwrap_or(0);
    let gas = blk["gas_used"].as_u64().unwrap_or(0);
    let bytes_est = ntx * (filler.len() + 4000);
    ensure!(gas <= c.params.block_gas_limit, "block gas {gas} > limit");
    ensure!(
        bytes_est <= c.params.max_block_bytes + 64 * 1024,
        "block carries ~{bytes_est} bytes > {}",
        c.params.max_block_bytes
    );
    ensure!(
        ntx < sent,
        "all {sent} large txs fit one block (limits not exercised)"
    );
    // drain the rest so later tests start clean
    for _ in 0..12 {
        let (_, next) = tri!(r.nonce(&a5));
        let (cur, _) = tri!(r.nonce(&a5));
        if next == cur {
            break;
        }
        tri!(c.mine_checked(0, &ma));
    }
    Pass(format!(
        "tx > MAX_TX_BYTES refused (HTTP {st}); 1 MiB body → 413; {sent} × {} KiB deploys queued (next refused: {stop_reason}), next block took {ntx} (gas {gas} ≤ 30M, ≈{} KiB ≤ 2 MiB), rest in later blocks",
        filler.len() / 1024,
        bytes_est / 1024
    ))
}

pub fn malformed_rpc(c: &mut Ctx) -> Outcome {
    let r = c.rpc(1);
    let url = format!("{}/rpc", r.base);
    let post = |body: &[u8]| http::request("POST", &url, Some(body), Duration::from_secs(20));
    let mut notes = Vec::new();
    let v = tri!(tri!(post(b"{not json")).json());
    ensure!(
        v["error"]["code"].as_i64() == Some(codes::PARSE_ERROR),
        "bad json: {v}"
    );
    let deep = format!("{}{}", "[".repeat(20_000), "]".repeat(20_000));
    let rr = tri!(post(deep.as_bytes()));
    ensure!(
        rr.status == 200 || rr.status == 400,
        "deeply nested json: HTTP {}",
        rr.status
    );
    let v = tri!(
        tri!(post(
            br#"{"jsonrpc":"2.0","id":1,"method":"bbc_noSuchMethod","params":[]}"#
        ))
        .json()
    );
    ensure!(
        v["error"]["code"].as_i64() == Some(codes::METHOD_NOT_FOUND),
        "unknown method: {v}"
    );
    let v = tri!(
        tri!(post(
            br#"{"jsonrpc":"2.0","id":1,"method":"bbc_getBlock","params":[{"x":1}]}"#
        ))
        .json()
    );
    ensure!(
        v["error"]["code"].as_i64() == Some(codes::INVALID_PARAMS),
        "wrong param type: {v}"
    );
    let v = tri!(
        tri!(post(
            br#"{"jsonrpc":"2.0","id":1,"method":"bbc_chainInfo","params":[1,2,3]}"#
        ))
        .json()
    );
    ensure!(
        v["error"]["code"].as_i64() == Some(codes::INVALID_PARAMS),
        "too many params: {v}"
    );
    let v = tri!(
        tri!(post(
            br#"{"jsonrpc":"2.0","id":1,"method":"bbc_getBalance","params":["tbbc1qqqq"]}"#
        ))
        .json()
    );
    ensure!(
        v["error"]["code"].as_i64() == Some(codes::INVALID_PARAMS),
        "bad address: {v}"
    );
    let v = tri!(
        tri!(post(
            br#"{"jsonrpc":"2.0","id":1,"method":"bbc_getBlock","params":[99999999]}"#
        ))
        .json()
    );
    ensure!(
        v["error"]["code"].as_i64() == Some(codes::NOT_FOUND),
        "missing block: {v}"
    );
    let v = tri!(
        tri!(post(
            br#"{"jsonrpc":"1.0","id":1,"method":"bbc_chainInfo"}"#
        ))
        .json()
    );
    ensure!(v.get("error").is_some(), "jsonrpc 1.0 accepted: {v}");
    let v = tri!(
        tri!(post(
            br#"{"jsonrpc":"2.0","id":1,"method":"admin_peers","params":[]}"#
        ))
        .json()
    );
    notes.push(format!(
        "admin_peers to loopback with rpc_peer_list: {}",
        if v.get("result").is_some() {
            "served"
        } else {
            "hidden"
        }
    ));
    // batches: a normal one works, an oversized one is refused, never a crash
    let batch: Vec<serde_json::Value> = (0..5)
        .map(|i| json!({"jsonrpc":"2.0","id":i,"method":"bbc_chainInfo"}))
        .collect();
    let v = tri!(
        tri!(post(
            serde_json::to_string(&batch).unwrap_or_default().as_bytes()
        ))
        .json()
    );
    ensure!(
        v.as_array().is_some_and(|a| a.len() == 5),
        "batch of 5: {v}"
    );
    let batch: Vec<serde_json::Value> = (0..2000)
        .map(|i| json!({"jsonrpc":"2.0","id":i,"method":"bbc_chainInfo"}))
        .collect();
    let rr = tri!(post(
        serde_json::to_string(&batch).unwrap_or_default().as_bytes()
    ));
    notes.push(format!(
        "2000-call batch: HTTP {} {}",
        rr.status,
        http::trunc(&rr.text()).chars().take(80).collect::<String>()
    ));
    // wrong content type
    let addr: std::net::SocketAddr = tri!(
        r.base
            .trim_start_matches("http://")
            .parse::<std::net::SocketAddr>()
            .map_err(|e| e.to_string())
    );
    let rr = tri!(http::raw(
        addr,
        "POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: 2",
        b"{}",
        Duration::from_secs(10)
    ));
    ensure!(rr.status == 415, "text/plain body: HTTP {}", rr.status);
    // DNS-rebinding guard: a foreign Host header is refused before any work
    let rr = tri!(http::raw(
        addr,
        "POST /rpc HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 2",
        b"{}",
        Duration::from_secs(10)
    ));
    ensure!(rr.status == 403, "foreign Host header: HTTP {}", rr.status);
    notes.push("foreign Host header: 403 (DNS-rebinding guard)".into());
    // REST: unknown path, bad address, bad height
    ensure!(tri!(r.rest("/v1/nope")).status == 404, "unknown REST path");
    ensure!(
        tri!(r.rest("/v1/accounts/notanaddress")).status == 400,
        "bad REST address"
    );
    ensure!(
        tri!(r.rest("/v1/blocks/-1")).status == 400,
        "bad REST height"
    );
    // garbage request line
    let rr = http::raw(addr, "GARBAGE\r\n\r\n", b"", Duration::from_secs(5));
    notes.push(format!(
        "garbage request line: {}",
        rr.map(|x| x.status.to_string()).unwrap_or_else(|e| e)
    ));
    ensure!(r.health(), "node unhealthy after malformed input");
    tri!(c.sync());
    Pass(format!(
        "parse error, 40k-deep nesting, unknown method, wrong types, extra params, bad address, missing block, jsonrpc 1.0, 415, REST 404/400 all answered correctly and the node stayed healthy; {}",
        notes.join("; ")
    ))
}

/// Edge node: RPC on a non-loopback interface, writes off, default rate limits.
pub fn edge_node(c: &mut Ctx, _ext_ip: &str) -> Outcome {
    // a writes-off relay node with the default RPC limits (loopback: the only bind allowed)
    let opts = crate::net::NodeOpts {
        writes: false,
        rpc_limits: None,
        ..Default::default()
    };
    let e = c.net.add("E-edge", opts);
    tri!(c.net.start(e, &[0]));
    c.kv.insert("edge".into(), e.to_string());
    let r = c.rpc(e);
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let want = tri!(c.rpc(0).tip());
    loop {
        if r.tip().ok() == Some(want.clone()) {
            break;
        }
        ensure!(
            std::time::Instant::now() < deadline,
            "edge node did not sync"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    let mut notes = Vec::new();
    // writes off: relay and work submission refused with WRITES_DISABLED
    let w1 = tri!(c.wallet("w1"));
    let sink = c.kv_wallet("edge-sink");
    let o = tri!(c.opts(0, w1));
    let t = tri!(c.sign(
        w1,
        &o,
        Action::Transfer {
            to: tri!(Address::decode(&sink, Network::Regtest).map_err(|e| format!("{e:?}"))),
            amount: Amount(1)
        }
    ));
    let er = tri!(r.call_err("bbc_sendRawTransaction", json!([hex_tx(&t)])));
    ensure!(
        er.code == codes::WRITES_DISABLED,
        "writes-off sendRawTransaction: {er}"
    );
    let er = tri!(r.call_err(
        "bbc_submitWork",
        json!(["00".repeat(32), 1, "00".repeat(32)])
    ));
    ensure!(
        er.code == codes::WRITES_DISABLED || er.code == codes::METHOD_NOT_FOUND,
        "writes-off submitWork: {er}"
    );
    let rest = tri!(crate::http::post_json(
        &format!("{}/v1/txs", r.base),
        &json!({"tx": hex_tx(&t)})
    ));
    ensure!(
        rest.status == 403,
        "writes-off REST POST /v1/txs: HTTP {}",
        rest.status
    );
    let er = r.try_call("bbc_getWork", json!([sink]));
    notes.push(format!(
        "getWork (loopback) with writes off: {}",
        match &er {
            Ok(_) => "template served (submitWork refused)".to_string(),
            Err(Ok(x)) => format!("{} {}", x.code, x.message),
            Err(Err(t)) => t.clone(),
        }
    ));
    // reads still work
    ensure!(
        tri!(r.balance(&c.addr(w1))) > 0,
        "read failed on the edge node"
    );
    // default limits (burst 100, 20/s per client)
    let mut limited = 0;
    for _ in 0..250 {
        if let Err(Ok(x)) = r.try_call("bbc_chainInfo", json!([]))
            && x.code == codes::RATE_LIMITED
        {
            limited += 1;
        }
    }
    let rr = crate::http::post_json(
        &format!("{}/rpc", r.base),
        &json!({"jsonrpc":"2.0","id":1,"method":"bbc_chainInfo"}),
    );
    let retry_after = rr
        .ok()
        .and_then(|x| x.header("retry-after").map(str::to_string));
    ensure!(
        limited >= 100,
        "only {limited} of 250 rapid calls rate limited (burst 100, 20/s)"
    );
    notes.push(format!(
        "{limited}/250 rapid calls → RATE_LIMITED (Retry-After {retry_after:?})"
    ));
    Pass(format!(
        "writes-off edge node (default limits) synced; sendRawTransaction / submitWork → WRITES_DISABLED, REST POST /v1/txs → 403; reads served; {}",
        notes.join("; ")
    ))
}

/// A non-loopback `rpc_bind` is refused at start-up (exit 2, config error, before the
/// status line).
pub fn public_bind_refused(c: &mut Ctx, ext_ip: &str) -> Outcome {
    if ext_ip.is_empty() {
        return Skip("no non-loopback IPv4 address on this host".into());
    }
    let dir = c.net.root.join("public-bind");
    tri!(crate::wallet::private_dir(&dir));
    let port = tri!(
        std::net::TcpListener::bind((ext_ip, 0))
            .and_then(|l| l.local_addr())
            .map_err(|e| e.to_string())
    )
    .port();
    let cfg = dir.join("node.toml");
    tri!(std::fs::write(&cfg, format!("network = \"regtest\"\np2p_bind = \"127.0.0.1:{}\"\nrpc_bind = \"{ext_ip}:{port}\"\n", crate::net::free_udp())).map_err(|e| e.to_string()));
    let mut child = tri!(
        std::process::Command::new(&c.net.bin)
            .arg("--config")
            .arg(&cfg)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let code = loop {
        if let Ok(Some(st)) = child.try_wait() {
            break st.code();
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Fail(format!("node with rpc_bind {ext_ip}:{port} kept running"));
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut out = String::new();
    let mut err = String::new();
    use std::io::Read;
    if let Some(mut o) = child.stdout.take() {
        let _ = o.read_to_string(&mut out);
    }
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut err);
    }
    let last = err.lines().last().unwrap_or("").to_string();
    ensure!(code == Some(2), "exit {code:?}: {last}");
    ensure!(
        out.trim().is_empty(),
        "node printed its status line and started before refusing the public RPC bind: `{}` then `{last}`",
        crate::http::trunc(out.trim())
    );
    Pass(format!(
        "rpc_bind = {ext_ip}:{port} refused at start-up, exit 2, no status line: {last}"
    ))
}

/// A transparent TCP proxy on `ext_ip` in front of `upstream` (adds no header). Returns the
/// front address and a stopper.
fn tcp_proxy(
    ext_ip: &str,
    upstream: std::net::SocketAddr,
) -> Result<(std::net::SocketAddr, impl FnOnce()), String> {
    let lst = std::net::TcpListener::bind((ext_ip, 0)).map_err(|e| e.to_string())?;
    let front = lst.local_addr().map_err(|e| e.to_string())?;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let st = stop.clone();
    lst.set_nonblocking(true).map_err(|e| e.to_string())?;
    let th = std::thread::spawn(move || {
        while !st.load(std::sync::atomic::Ordering::Relaxed) {
            match lst.accept() {
                Ok((down, _)) => {
                    let _ = down.set_nonblocking(false);
                    if let Ok(up) = std::net::TcpStream::connect(upstream) {
                        let (mut d2, mut u2) = match (down.try_clone(), up.try_clone()) {
                            (Ok(a), Ok(b)) => (a, b),
                            _ => continue,
                        };
                        let (mut d, mut u) = (down, up);
                        std::thread::spawn(move || {
                            let _ = std::io::copy(&mut d, &mut u);
                            let _ = u.shutdown(std::net::Shutdown::Write);
                        });
                        std::thread::spawn(move || {
                            let _ = std::io::copy(&mut u2, &mut d2);
                            let _ = d2.shutdown(std::net::Shutdown::Write);
                        });
                    }
                }
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    });
    Ok((front, move || {
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = th.join();
    }))
}

fn rpc_at(
    addr: std::net::SocketAddr,
    host: &str,
    extra: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<crate::http::Resp, String> {
    let body = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string();
    let head = format!(
        "POST /rpc HTTP/1.1\r\nHost: {host}\r\n{extra}Connection: close\r\nContent-Type: application/json\r\nContent-Length: {}",
        body.len()
    );
    http::raw(addr, &head, body.as_bytes(), Duration::from_secs(10))
}

fn served(r: &crate::http::Resp) -> bool {
    r.json().ok().is_some_and(|v| v.get("result").is_some())
}

/// Publishing a node behind a proxy (HoS E2R-a, BUG-6 / F2): a node in proxied-listener
/// mode (`rpc_trust_loopback = false` + `rpc_operator_bind`) behind a plain TCP proxy on a
/// non-loopback address. No remote caller may reach mining or admin methods, with or
/// without forwarding headers; the operator listener keeps them. Also records that the
/// default listener behind a header-less proxy is still local (why the mode is required).
pub fn behind_proxy(c: &mut Ctx, ext_ip: &str) -> Outcome {
    if ext_ip.is_empty() {
        return Skip("no non-loopback IPv4 address on this host".into());
    }
    let opts = crate::net::NodeOpts {
        proxied: true,
        ..Default::default()
    };
    let g = c.net.add("G-proxied", opts);
    tri!(c.net.start(g, &[0]));
    let upstream = c.net.nodes[g].rpc_addr;
    let Some(operator) = c.net.nodes[g].operator_addr else {
        return Fail("proxied node without an operator listener".into());
    };
    let pay = c.kv_wallet("miner-a");
    let (front, stop) = tri!(tcp_proxy(ext_ip, upstream));
    let foreign = rpc_at(front, &front.to_string(), "", "bbc_chainInfo", json!([]));
    let read = rpc_at(front, "127.0.0.1", "", "bbc_chainInfo", json!([]));
    let mut probes = Vec::new();
    for h in [
        "",
        "X-Forwarded-For: 198.51.100.7\r\n",
        "Forwarded: for=198.51.100.7\r\n",
        "X-Real-IP: 198.51.100.7\r\n",
        "Via: 1.1 proxy\r\n",
        "CF-Connecting-IP: 198.51.100.7\r\n",
    ] {
        for (m, p) in [("bbc_getWork", json!([pay])), ("admin_peers", json!([]))] {
            probes.push((
                h.trim_end().to_string(),
                m,
                rpc_at(front, "127.0.0.1", h, m, p),
            ));
        }
    }
    stop();
    // Default listener (node A) behind the same kind of proxy, header-less: still local.
    let (front_a, stop_a) = tri!(tcp_proxy(ext_ip, c.net.nodes[0].rpc_addr));
    let default_gw = rpc_at(front_a, "127.0.0.1", "", "bbc_getWork", json!([pay]));
    stop_a();
    let op_gw = rpc_at(operator, "127.0.0.1", "", "bbc_getWork", json!([pay]));
    let op_ap = rpc_at(operator, "127.0.0.1", "", "admin_peers", json!([]));
    c.net.stop(g);
    for (h, m, r) in probes {
        let r = tri!(r);
        let hdr = if h.is_empty() {
            "no forwarding header"
        } else {
            h.as_str()
        };
        ensure!(
            !served(&r),
            "E2R-a / BUG-6: proxied listener served {m} to a remote caller ({hdr}): {}",
            crate::http::trunc(&String::from_utf8_lossy(&r.body))
        );
    }
    let foreign = tri!(foreign);
    ensure!(
        foreign.status == 403,
        "proxied call with the public Host header: HTTP {}",
        foreign.status
    );
    ensure!(served(&tri!(read)), "reads via the proxy not served");
    let (op_gw, op_ap) = (tri!(op_gw), tri!(op_ap));
    ensure!(
        served(&op_gw) && served(&op_ap),
        "operator listener lost its privileges: getWork {} / admin_peers {}",
        crate::http::trunc(&String::from_utf8_lossy(&op_gw.body)),
        crate::http::trunc(&String::from_utf8_lossy(&op_ap.body))
    );
    let default_local = served(&tri!(default_gw));
    Pass(format!(
        "node in proxied-listener mode (rpc_trust_loopback = false) behind a TCP proxy on {front}: public Host → 403; reads served; getWork / admin_peers hidden with no header and with X-Forwarded-For / Forwarded / X-Real-IP / Via / CF-Connecting-IP; operator listener {operator} serves both. Default listener behind a header-less proxy: getWork {} (why NODE.md requires the mode)",
        if default_local {
            "still SERVED"
        } else {
            "hidden"
        }
    ))
}

pub fn bad_pow(c: &mut Ctx) -> Outcome {
    let r = c.rpc(0);
    let pay = c.kv_wallet("miner-a");
    let (h0, id0) = tri!(r.tip());
    let w = tri!(r.call("bbc_getWork", json!([pay])));
    let tpl = w["template"].as_str().unwrap_or("").to_string();
    let pre = tri!(hash_of(w["pow_preimage"].as_str().unwrap_or("")));
    let height = w["height"].as_u64().unwrap_or(0);
    let target = U256::from_be_bytes::<32>(
        tri!(hex::decode(w["target"].as_str().unwrap_or("")).map_err(|e| e.to_string()))
            .try_into()
            .unwrap_or([0; 32]),
    );
    // a nonce that misses the target, with its true mix
    let mut bad = None;
    for n in 0..1_000_000u64 {
        let o = tri!(
            DevSha3
                .evaluate(&pre, height, n)
                .map_err(|e| format!("{e:?}"))
        );
        if o.value > target {
            bad = Some((n, o.mix_hash.to_hex()));
            break;
        }
    }
    let Some((bn, bmix)) = bad else {
        return crate::report::Skip("target too easy to find a failing nonce".into());
    };
    let s1 = tri!(r.call("bbc_submitWork", json!([tpl, bn, bmix])));
    // a winning nonce with a forged mix
    let (gn, _) = tri!(solve(&w));
    let s2 = tri!(r.call("bbc_submitWork", json!([tpl, gn, "11".repeat(32)])));
    // unknown template
    let s3 = r.call(
        "bbc_submitWork",
        json!(["22".repeat(32), gn, "11".repeat(32)]),
    );
    ensure!(
        s1["status"] != "accepted" && s2["status"] != "accepted",
        "bad PoW accepted: {s1} {s2}"
    );
    ensure!(
        tri!(r.tip()) == (h0, id0.clone()),
        "tip moved after bad PoW"
    );
    // getWork pinned to the wrong chain / genesis is refused
    let e1 = tri!(r.call_err("bbc_getWork", json!([pay, "testnet"])));
    let e2 = tri!(r.call_err("bbc_getWork", json!([pay, null, 1])));
    let e3 = tri!(r.call_err("bbc_getWork", json!([pay, null, null, "33".repeat(32)])));
    ensure!(
        e1.code == codes::INVALID_PARAMS
            && e2.code == codes::INVALID_PARAMS
            && e3.code == codes::INVALID_PARAMS,
        "getWork chain pinning: {e1} {e2} {e3}"
    );
    // stale: mine on top, then submit the old (valid) solution
    let ma = c.kv_wallet("miner-b");
    tri!(c.mine_checked(0, &ma));
    let (gn2, gmix2) = tri!(solve(&w));
    let s4 = tri!(r.call("bbc_submitWork", json!([tpl, gn2, gmix2])));
    ensure!(
        s4["status"] == "stale",
        "old template after a new tip: {s4}"
    );
    Pass(format!(
        "submitWork: nonce above target → {}, forged mix → {}, unknown template → {}, old template after a new tip → stale; tip unchanged by bad work; getWork with wrong network / chain_id / genesis refused",
        s1["status"],
        s2["status"],
        s3.map(|v| v["status"].to_string()).unwrap_or_else(|e| e)
    ))
}
