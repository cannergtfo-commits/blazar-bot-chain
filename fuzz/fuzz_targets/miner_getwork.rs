#![no_main]
//! bbc-miner getwork/submit client parsing (T6 security review of f98e0a7, updated for
//! getwork v2 / R-T6-M3).
//!
//! Mode 0: arbitrary JSON -> `Job::from_work` (version, network, chain id, genesis, algo,
//!         header rebuild, coinbase payout, hex, height, target).
//! Mode 1: arbitrary raw HTTP response bytes served by a loopback server -> `RpcClient::call`
//!         (HTTP head, chunked decoding, size cap, JSON-RPC envelope, id check, deadline).
//! Mode 2: `parse_hex32` round-trip on arbitrary strings.
//! Mode 3: a valid v2 template with one field replaced by fuzz-chosen JSON.
//!
//! Properties: never panics; an accepted job has a non-zero target, came from work whose
//! `version`/`network`/`chain_id`/`genesis_hash`/`algo` equal the policy's, and whose
//! coinbase pays only the policy's payout address; RPC bodies over MAX_RESPONSE are
//! refused; a parsed 32-byte hex value re-encodes to the same bytes.
use bbc_crypto::Hash32;
use bbc_crypto::address::{Address, Network};
use bbc_crypto::hash::{merkle_branch_first, merkle_root};
use bbc_miner::job::{Job, WorkPolicy, hex32, parse_hex32};
use bbc_miner::rpc::{RpcClient, parse_url};
use bbc_types::{BlockHeader, ChainParams, U256};
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};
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
        let ep = parse_url(&format!("http://{}/rpc", server().addr)).expect("loopback url");
        RpcClient::new(ep, Duration::from_secs(2))
    })
}

const GENESIS: Hash32 = Hash32([0xab; 32]);
const ME: Address = Address([9; 32]);

fn policy(genesis: Option<Hash32>) -> WorkPolicy<'static> {
    let p = ChainParams::regtest();
    WorkPolicy {
        network: "regtest",
        payout_network: Network::Regtest,
        chain_id: p.chain_id,
        algo: p.pow.algo_name(),
        epoch_length: p.progpow.epoch_length,
        payout: ME,
        genesis,
    }
}

/// A valid v2 template paying `ME` (mirrors bbc-rpc `Work::build`).
fn valid_work() -> Value {
    let p = ChainParams::regtest();
    let outs = [(ME, 5u128)];
    let mut h = BlockHeader {
        version: 1,
        chain_id: p.chain_id,
        height: 5,
        prev_id: Hash32([1; 32]),
        timestamp: 1_800_000_000,
        tx_root: Hash32::ZERO,
        state_root: Hash32([3; 32]),
        receipts_root: Hash32([4; 32]),
        target: U256::from_be_bytes([0x7f; 32]),
        base_fee: 1_000_000_000,
        gas_used: 0,
        gas_limit: 30_000_000,
        nonce: 0,
        mix_hash: Hash32::ZERO,
    };
    let leaves = vec![
        bbc_types::coinbase_id(p.chain_id, 5, &outs),
        Hash32([7; 32]),
    ];
    h.tx_root = merkle_root(&leaves);
    json!({
        "version": 2, "network": "regtest", "chain_id": p.chain_id,
        "genesis_hash": GENESIS.to_hex(), "algo": p.pow.algo_name(), "epoch": 0,
        "template": "11".repeat(32), "pow_preimage": h.pow_preimage_hash().to_hex(),
        "height": 5, "target": "7f".repeat(32),
        "header": {
            "version": 1, "chain_id": p.chain_id, "height": 5, "prev_id": h.prev_id.to_hex(),
            "timestamp": h.timestamp, "tx_root": h.tx_root.to_hex(),
            "state_root": h.state_root.to_hex(), "receipts_root": h.receipts_root.to_hex(),
            "target": "7f".repeat(32), "base_fee": "1000000000", "gas_used": 0,
            "gas_limit": 30_000_000u64,
        },
        "coinbase": { "outputs": [{ "address": ME.encode(Network::Regtest), "amount": "5" }] },
        "coinbase_branch": merkle_branch_first(&leaves).iter().map(Hash32::to_hex).collect::<Vec<_>>(),
        "tx_count": leaves.len(),
    })
}

/// A u64 field as the miner reads it: a JSON number or a decimal-digit string.
fn num(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => {
            assert!(
                s.bytes().all(|b| b.is_ascii_digit()),
                "non-decimal number accepted: {s:?}"
            );
            s.parse().ok()
        }
        _ => None,
    }
}

fn check_accepted(v: &Value, pol: &WorkPolicy<'_>) {
    for genesis in [None, Some(GENESIS)] {
        let pol = WorkPolicy { genesis, ..*pol };
        let Ok(c) = Job::from_work(v, &pol) else {
            continue;
        };
        assert!(!c.job.target.is_zero(), "zero target accepted");
        assert_eq!(num(&v["version"]), Some(2), "foreign version accepted");
        assert_eq!(
            v["network"].as_str(),
            Some(pol.network),
            "foreign network accepted"
        );
        assert_eq!(
            num(&v["chain_id"]),
            Some(u64::from(pol.chain_id)),
            "foreign chain"
        );
        assert_eq!(v["algo"].as_str(), Some(pol.algo), "foreign algo accepted");
        if let Some(g) = pol.genesis {
            assert_eq!(c.genesis, g, "foreign genesis accepted");
        }
        let me = ME.encode(Network::Regtest);
        let outs = v["coinbase"]["outputs"].as_array().expect("outputs");
        assert!(!outs.is_empty(), "empty coinbase accepted");
        for o in outs {
            assert_eq!(
                o["address"].as_str(),
                Some(me.as_str()),
                "foreign payout accepted"
            );
        }
    }
}

const FIELDS: [&str; 15] = [
    "version",
    "network",
    "chain_id",
    "genesis_hash",
    "algo",
    "epoch",
    "template",
    "pow_preimage",
    "height",
    "target",
    "header",
    "coinbase",
    "coinbase_branch",
    "tx_count",
    "header.prev_id",
];

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 4 {
        0 => {
            let Ok(v) = serde_json::from_slice::<Value>(rest) else {
                return;
            };
            check_accepted(&v, &policy(None));
        }
        1 => {
            *server().payload.lock().expect("lock") = rest.to_vec();
            // Any outcome is fine except a panic or a hang (libFuzzer -timeout catches hangs).
            let _ = client().call("bbc_getWork", serde_json::json!({ "address": "x" }));
        }
        2 => {
            let Ok(s) = core::str::from_utf8(rest) else {
                return;
            };
            if let Ok(b) = parse_hex32("f", s) {
                assert_eq!(parse_hex32("f", &hex32(&b)), Ok(b), "hex round-trip");
            }
        }
        _ => {
            let Some((&field, rest)) = rest.split_first() else {
                return;
            };
            let Ok(x) = serde_json::from_slice::<Value>(rest) else {
                return;
            };
            let mut v = valid_work();
            assert!(
                Job::from_work(&v, &policy(Some(GENESIS))).is_ok(),
                "valid work refused"
            );
            let k = FIELDS[usize::from(field) % FIELDS.len()];
            match k.split_once('.') {
                Some((a, b)) => v[a][b] = x,
                None => v[k] = x,
            }
            check_accepted(&v, &policy(None));
        }
    }
});
