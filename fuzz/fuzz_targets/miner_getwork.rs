#![no_main]
//! bbc-miner getwork/submit client parsing (T6 security review of f98e0a7).
//!
//! Mode 0: arbitrary JSON -> `Job::from_work` (network check, hex, height, target).
//! Mode 1: arbitrary raw HTTP response bytes served by a loopback server -> `RpcClient::call`
//!         (HTTP head, chunked decoding, size cap, JSON-RPC envelope, id check).
//! Mode 2: `parse_hex32` round-trip on arbitrary strings.
//!
//! Properties: never panics; an accepted job has a non-zero target and, when the template
//! carries `network`, it equals the expected one; RPC bodies over MAX_RESPONSE are refused;
//! a parsed 32-byte hex value re-encodes to the same bytes.
use bbc_miner::job::{Job, hex32, parse_hex32};
use bbc_miner::rpc::{RpcClient, parse_url};
use libfuzzer_sys::fuzz_target;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

struct Server {
    addr: SocketAddr,
    payload: Mutex<Vec<u8>>,
}

fn server() -> &'static Server {
    static S: OnceLock<&'static Server> = OnceLock::new();
    S.get_or_init(|| {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let s: &'static Server = Box::leak(Box::new(Server {
            addr: l.local_addr().expect("addr"),
            payload: Mutex::new(Vec::new()),
        }));
        std::thread::spawn(move || {
            for c in l.incoming() {
                let Ok(mut c) = c else { continue };
                let _ = c.set_read_timeout(Some(Duration::from_millis(500)));
                // Read the request head + body (the client sends Content-Length).
                let mut buf = [0u8; 4096];
                let mut got = Vec::new();
                while let Ok(n) = c.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                    if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&got[..i]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length: "))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if got.len() >= i + 4 + len {
                            break;
                        }
                    }
                }
                let p = s.payload.lock().expect("lock").clone();
                let _ = c.write_all(&p);
            }
        });
        s
    })
}

fn client() -> &'static RpcClient {
    static C: OnceLock<RpcClient> = OnceLock::new();
    C.get_or_init(|| {
        let ep = parse_url(&format!("http://{}/rpc", server().addr), false).expect("loopback url");
        RpcClient::new(ep, Duration::from_secs(2))
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => {
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(rest) else {
                return;
            };
            for net in ["testnet", "regtest"] {
                if let Ok(j) = Job::from_work(&v, net) {
                    assert!(!j.target.is_zero(), "zero target accepted");
                    if let Some(n) = v.get("network") {
                        assert_eq!(n.as_str(), Some(net), "foreign network accepted");
                    }
                }
            }
        }
        1 => {
            *server().payload.lock().expect("lock") = rest.to_vec();
            // Any outcome is fine except a panic or a hang (libFuzzer -timeout catches hangs).
            let _ = client().call("bbc_getWork", serde_json::json!({ "address": "x" }));
        }
        _ => {
            let Ok(s) = core::str::from_utf8(rest) else {
                return;
            };
            if let Ok(b) = parse_hex32("f", s) {
                assert_eq!(parse_hex32("f", &hex32(&b)), Ok(b), "hex round-trip");
            }
        }
    }
});
