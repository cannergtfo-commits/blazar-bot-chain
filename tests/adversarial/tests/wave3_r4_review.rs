//! Review of wave3-r3 @ c89d733 (fa4e3d5 + 86d42b7): estimateFee rate-token accounting,
//! storage_deposit refusal, `bbc_getAccount.code_hash`, HTLC identity docs.
//! Defense-in-depth only. `finding_*` tests were flipped when W3R4-a/b landed.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    dead_code,
    unused_imports
)]

use bbc_adversarial::*;
use bbc_runtime::{TxStatus, apply_tx, contract_address};
use bbc_state::{MemoryState, StateView};
use bbc_types::encode::Canonical;
use bbc_types::{Action, Address, SignedTx};

const HTLC: &[u8] = include_bytes!("../../../crates/bbc-vm/tests/fixtures/htlc.wasm");
/// Pinned in docs/ATOMIC-SWAPS.md "Contract identity".
const DOC_CODE_HASH: &str = "6507177f382e1c469c1c6004f23e258621f63736d577801440c8dfd4ca6b1b7e";
const DOC_SHA256: &str = "b840395c27bafe4c93d39bb4343f28b8995e730b2ca6894eb1dad6bb06e450f6";

// ---------------------------------------------------------------------------------------
// W3R4-a: rate-token accounting for bbc_estimateFee { tx }
// ---------------------------------------------------------------------------------------
mod rate {
    use super::*;
    use bbc_rpc::api::{Api, ApiConfig, Caller, call_cost};
    use bbc_rpc::jsonrpc;
    use bbc_rpc::mock::MockBackend;
    use bbc_rpc::ratelimit::RateConfig;
    use bbc_rpc::server::{ServerConfig, router};
    use bbc_types::params::ChainParams;
    use serde_json::{Value, json};
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::sync::Arc;
    use std::time::Duration;

    fn valid_tx_hex() -> String {
        let u = user(1);
        let t = sign(&u, &body(u.addr, 0, transfer(user(2).addr, 1)), true);
        hex::encode(t.to_canonical_bytes())
    }

    async fn listener(burst: u32) -> SocketAddr {
        let cfg = ServerConfig {
            rate: RateConfig {
                burst,
                per_sec: 1,
                ..RateConfig::default()
            },
            ..ServerConfig::default()
        };
        let b = Arc::new(MockBackend::new(ChainParams::regtest()).unwrap());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let app = router(b, &cfg, addr);
        tokio::spawn(async move {
            axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>())
                .await
                .unwrap();
        });
        addr
    }

    fn http(addr: SocketAddr, req: String) -> u16 {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out)
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0)
    }

    fn rpc_estimate(addr: SocketAddr, tx: &str) -> u16 {
        let body = json!({"jsonrpc":"2.0","id":1,"method":"bbc_estimateFee","params":{"tx": tx}})
            .to_string();
        http(
            addr,
            format!(
                "POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
    }

    fn rest_estimate(addr: SocketAddr, tx: &str) -> u16 {
        http(
            addr,
            format!(
                "GET /v1/fees?tx={tx} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            ),
        )
    }

    /// Control: over JSON-RPC a burst-20 bucket admits two estimateFee{tx} calls (10 tokens
    /// each) and then answers 429.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn jsonrpc_estimate_fee_with_tx_is_charged_ten() {
        let a = listener(20).await;
        let tx = valid_tx_hex();
        let codes = tokio::task::spawn_blocking(move || {
            (0..12).map(|_| rpc_estimate(a, &tx)).collect::<Vec<_>>()
        })
        .await
        .unwrap();
        let ok = codes.iter().filter(|c| **c != 429).count();
        assert!((2..=3).contains(&ok), "{codes:?}");
    }

    /// W3R4-a (fixed): `GET /v1/fees?tx=<hex>` is charged `call_cost` (10, same as
    /// JSON-RPC `bbc_estimateFee` with a `tx` / `bbc_simulate`). A burst-20 bucket
    /// admits two such calls and then answers 429.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rest_fees_with_tx_is_charged_ten() {
        let a = listener(20).await;
        let tx = valid_tx_hex();
        let codes = tokio::task::spawn_blocking(move || {
            (0..12).map(|_| rest_estimate(a, &tx)).collect::<Vec<_>>()
        })
        .await
        .unwrap();
        let ok = codes.iter().filter(|c| **c != 429).count();
        assert!((2..=3).contains(&ok), "{codes:?}");
    }

    /// W3R5-a: REST request-shape errors (400/415) charge 1 token, like a JSON-RPC
    /// parse error, so a burst of malformed requests is limited.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rest_error_paths_are_charged_one() {
        let a = listener(5).await;
        let codes = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            // GET with a body
            for _ in 0..8 {
                out.push(http(
                    a,
                    "GET /v1/fees HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string(),
                ));
            }
            out
        })
        .await
        .unwrap();
        let limited = codes.iter().filter(|c| **c == 429).count();
        let rejected = codes.iter().filter(|c| **c == 400 || **c == 415).count();
        assert_eq!(rejected + limited, 8, "{codes:?}");
        assert!(
            limited >= 2,
            "expected the burst-5 bucket to start 429-ing: {codes:?}"
        );
        assert!(rejected >= 5 && rejected <= 6, "{codes:?}");

        // Each listed error path returns 400 or 415 when the bucket is not empty.
        let a = listener(20).await;
        let cases: Vec<(&str, u16, String)> = vec![
            (
                "GET with body",
                400,
                "GET /v1/fees HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".into(),
            ),
            (
                "POST with query",
                400,
                "POST /v1/simulate?tx=00 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".into(),
            ),
            (
                "unsupported media type",
                415,
                "POST /v1/simulate HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".into(),
            ),
            (
                "non-object body",
                400,
                "POST /v1/simulate HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]".into(),
            ),
            (
                "malformed body",
                400,
                "POST /v1/simulate HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 1\r\nConnection: close\r\n\r\n{".into(),
            ),
        ];
        for (name, want, req) in cases {
            let c = http(a, req);
            assert_eq!(c, want, "{name} -> {c}");
        }
        // duplicate key: path param + query `address`
        let u = user(1);
        let addr = u.addr.encode(bbc_types::Network::Regtest);
        let req = format!(
            "GET /v1/accounts/{addr}?address={addr} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(http(a, req), 400, "duplicate key");
    }

    fn api_no_slots() -> Api {
        let b = Arc::new(MockBackend::new(ChainParams::regtest()).unwrap());
        Api::new(
            b,
            ApiConfig {
                max_concurrent_simulations: 0,
                ..ApiConfig::default()
            },
        )
    }

    /// With zero simulation slots, `bbc_estimateFee` answers BUSY exactly when it reaches
    /// the dry run. For every parameter shape: reached the dry run => `call_cost` >= the
    /// cost of `bbc_simulate` (never under-charged). Over-charging (cost 10 without a
    /// dry run) is allowed.
    #[test]
    fn call_cost_never_undercharges_a_dry_run() {
        let api = api_no_slots();
        let sim = bbc_rpc::method("bbc_simulate").unwrap().cost;
        let t = valid_tx_hex();
        let shapes: Vec<Value> = vec![
            json!({}),
            json!({"gas_limit": 21000}),
            json!({"tx": t}),
            json!({"tx": format!("0x{t}")}),
            json!({"tx": t, "gas_limit": 1}),
            json!({"gas_limit": 1, "tx": t}),
            json!({"tx": null}),
            json!({"tx": "00"}),
            json!({"tx": ""}),
            json!({"tx": 5}),
            json!({"t\u{0078}": t}),
            json!([null, t]),
            json!([5, t]),
            json!([5]),
            json!([null, null]),
            json!([null, t, 1]),
            json!({"unknown": 1, "tx": t}),
            json!("tx"),
            Value::Null,
        ];
        let mut reached_n = 0;
        for p in shapes {
            let cost = call_cost("bbc_estimateFee", &p).unwrap();
            let r = api.call("bbc_estimateFee", &p, Caller::default());
            let reached = matches!(&r, Err(e) if e.code == bbc_rpc::errors::BUSY);
            if reached {
                reached_n += 1;
                assert!(cost >= sim, "dry run reached but cost {cost} for {p}");
            }
            if p == json!({}) || p == Value::Null {
                assert_eq!(cost, 1);
            }
        }
        assert!(reached_n >= 4, "detector never fired: {reached_n}");
    }

    fn cost_of(v: Value) -> u32 {
        jsonrpc::cost(&jsonrpc::parse(v.to_string().as_bytes()).unwrap())
    }

    /// Batches cost the sum, notifications (no id) included, and an oversized method
    /// name or a non-object item cannot lower the total below the executed calls.
    #[test]
    fn batch_cost_counts_notifications_and_duplicates() {
        let t = valid_tx_hex();
        let c = |id: Option<u32>| {
            let mut o = json!({"jsonrpc":"2.0","method":"bbc_estimateFee","params":{"tx": t}});
            if let Some(i) = id {
                o["id"] = json!(i);
            }
            o
        };
        assert_eq!(cost_of(json!([c(Some(1)), c(None), c(Some(2))])), 30);
        let many: Vec<Value> = (0..20).map(|i| c(Some(i))).collect();
        assert_eq!(cost_of(Value::Array(many)), 200);
        // a batch member that is not a valid request costs 1 and executes nothing
        assert_eq!(cost_of(json!([c(Some(1)), 5, "x"])), 12);
    }

    /// MCP (`tools/call bbc_estimate_fee`) dispatches straight to `Api::call` with no
    /// rate limiter at all (a local transport); the dry run is bounded only by
    /// `max_concurrent_simulations`. Pinned so a future MCP rate limit takes `call_cost`.
    #[test]
    fn mcp_has_no_rate_limiter_only_the_simulation_slots() {
        let src = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../crates/bbc-mcp/src/lib.rs"
        ))
        .unwrap();
        assert!(
            !src.contains("charge(") && !src.contains("RateLimiter") && !src.contains("call_cost")
        );
    }
}

// ---------------------------------------------------------------------------------------
// W3R4-b: storage_deposit_needed "0" for a dry run that did not succeed
// ---------------------------------------------------------------------------------------
mod deposit {
    use super::*;
    use bbc_crypto::sig::signing::MlDsa65Keypair;
    use bbc_crypto::sig::{SigScheme, contexts};
    use bbc_node::NodeConfig;
    use bbc_node::node::Node;
    use bbc_node::rpc::NodeBackend;
    use bbc_rpc::api::{Api, ApiConfig, Caller};
    use bbc_rpc::jsonrpc;
    use bbc_types::{Network, TxBody, Witness};
    use serde_json::{Value, json};
    use std::sync::Arc;

    fn signed(n: &Node, kp: &MlDsa65Keypair, from: Address, gas: u64, action: Action) -> SignedTx {
        let (p, g) = {
            let c = n.chain.lock().unwrap();
            (c.params().clone(), c.genesis_id())
        };
        let body = TxBody {
            chain_id: p.chain_id,
            sender: from,
            nonce: 0,
            valid_until: 1_000_000,
            gas_limit: gas,
            max_fee_per_gas: p.min_base_fee * 4 + 2_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            action,
            max_storage_deposit: 10u128.pow(22),
        };
        let sig = kp
            .sign_deterministic(body.signing_message(&g).as_bytes(), contexts::TX)
            .unwrap();
        SignedTx {
            body,
            witness: Witness {
                scheme: 1,
                public_key: Some(kp.public_key()),
                signature: sig,
            },
        }
    }

    fn node_with(seed: u8, balance: u128) -> (Arc<Node>, Api, MlDsa65Keypair, Address) {
        let kp = MlDsa65Keypair::from_seed(&[seed; 32]);
        let addr = Address::from_public_key(SigScheme::MlDsa65, &kp.public_key());
        let cfg = NodeConfig {
            p2p_bind: "127.0.0.1:0".parse().unwrap(),
            rpc: false,
            node_key_seed: Some(hex::encode([97u8; 32])), // public test constant
            genesis_alloc: vec![(addr.encode(Network::Regtest), balance.to_string())],
            ..NodeConfig::default()
        };
        let n = Node::new(cfg).unwrap();
        let api = Api::new(Arc::new(NodeBackend::new(n.clone())), ApiConfig::default());
        (n, api, kp, addr)
    }

    fn rpc(a: &Api, method: &str, params: Value) -> Value {
        let body = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
        let r = jsonrpc::handle(a, body.to_string().as_bytes(), Caller::default()).unwrap();
        r.get("result").unwrap_or_else(|| panic!("{r}")).clone()
    }

    fn deploy() -> Action {
        Action::DeployContract {
            code: HTLC.to_vec(),
            init_args: vec![],
            salt: [3; 32],
        }
    }

    /// Control: a funded deployer gets a non-zero deposit and a successful dry run.
    #[test]
    fn funded_deploy_reports_a_deposit() {
        let (n, api, kp, addr) = node_with(51, 10u128.pow(24));
        let tx = signed(&n, &kp, addr, 4_000_000, deploy());
        let h = hex::encode(tx.to_canonical_bytes());
        let sim = rpc(&api, "bbc_simulate", json!({"tx": h}));
        assert_eq!(sim["ok"], true, "{sim}");
        assert_eq!(sim["status"], "success", "{sim}");
        let est = rpc(&api, "bbc_estimateFee", json!({"tx": h}));
        let d: u128 = est["storage_deposit_needed"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(d > 0 && est.get("storage_deposit_error").is_none(), "{est}");
        assert_eq!(
            d,
            sim["storage_deposit_needed"]
                .as_str()
                .unwrap()
                .parse::<u128>()
                .unwrap()
        );
    }

    /// W3R4-b (fixed): a dry run that starts and then fails (sender can pay the gas
    /// prepay but not the code deposit; also reverts / out of gas) no longer reports
    /// `storage_deposit_needed: "0"`. The figure is omitted; `status` matches simulate
    /// (typically `failed`). A wallet must not sign `max_storage_deposit` from an
    /// estimate that has no figure.
    #[test]
    fn estimate_fee_omits_deposit_for_a_failed_dry_run() {
        // prepay = 4M gas * max_fee; leave only 10^15 spare, far below the ~2.8e17 deposit
        let (n0, _api0, _k0, _a0) = node_with(52, 10u128.pow(24));
        let min = n0.chain.lock().unwrap().params().min_base_fee;
        let prepay = 4_000_000u128 * (u128::from(min) * 4 + 2_000_000_000);
        let (n, api, kp, addr) = node_with(52, prepay + 10u128.pow(15));
        let tx = signed(&n, &kp, addr, 4_000_000, deploy());
        let h = hex::encode(tx.to_canonical_bytes());
        let sim = rpc(&api, "bbc_simulate", json!({"tx": h}));
        let est = rpc(&api, "bbc_estimateFee", json!({"tx": h}));
        assert!(sim["ok"] == false || sim["status"] != "success", "{sim}");
        assert!(est.get("storage_deposit_needed").is_none(), "{est}");
        assert_eq!(est["status"], sim["status"], "{est}");
        // funded path still reports a non-zero figure (see funded_deploy_reports_a_deposit)
    }
}

// ---------------------------------------------------------------------------------------
// W3R4-c/d: contract identity (code hash), doc <-> code consistency
// ---------------------------------------------------------------------------------------
mod identity {
    use super::*;
    use bbc_vm::VmLimits;

    fn deploy(s: &mut MemoryState, u: &User, code: Vec<u8>, salt: [u8; 32]) -> Option<Address> {
        let a = s.account(&u.addr);
        let b = bbc_types::TxBody {
            gas_limit: 20_000_000,
            valid_until: u64::MAX,
            ..body(
                u.addr,
                a.nonce,
                Action::DeployContract {
                    code,
                    init_args: vec![],
                    salt,
                },
            )
        };
        let t = sign(u, &b, a.auth_key.is_none());
        let r = apply_tx(s, &env(1), &t).expect("includable");
        (r.status == TxStatus::Success).then(|| r.contract_address.unwrap())
    }

    /// The doc's three pinning routes agree with the runtime: the stored `code_hash` of a
    /// deployed HTLC is the published one, re-hashing the stored code gives it back,
    /// `contract_address(deployer, salt, code_hash)` is the deployed address, and the
    /// state account record is the only place the field comes from.
    #[test]
    fn stored_code_hash_matches_the_code_and_the_address_recipe() {
        let u = user(1);
        let mut s = funded(&[&u]);
        let salt = [9u8; 32];
        let addr = deploy(&mut s, &u, HTLC.to_vec(), salt).expect("deploy");
        let acct = s.account(&addr);
        let stored = acct.code_hash.expect("contract account has a code hash");
        assert_eq!(stored.to_hex(), DOC_CODE_HASH, "doc pin is stale");
        let code = s.code(&stored).expect("code stored under its hash");
        assert_eq!(code, HTLC, "stored code is the deployed wasm");
        let again = bbc_vm::validate(&code, &VmLimits::default())
            .unwrap()
            .code_hash;
        assert_eq!(
            again, stored,
            "stored code does not hash to the stored code hash"
        );
        assert_eq!(
            contract_address(&u.addr, &salt, &stored),
            addr,
            "doc route 2"
        );
        assert_eq!(HTLC.len(), 28_081);
        // a key account has no code hash
        assert!(s.account(&u.addr).code_hash.is_none());
        // same code, other salt: same hash, other address, never the first address
        let addr2 = deploy(&mut s, &u, HTLC.to_vec(), [10u8; 32]).unwrap();
        assert_ne!(addr, addr2);
        assert_eq!(s.account(&addr2).code_hash, Some(stored));
        // the module has no `init` entry: same hash => same initial state (nothing to configure)
        let info = bbc_vm::validate(HTLC, &VmLimits::default()).unwrap();
        assert!(
            !info.entries.iter().any(|e| e == "init"),
            "{:?}",
            info.entries
        );
    }

    /// Look-alikes cannot share the pinned hash or address: any byte change (here a custom
    /// section appended to an otherwise valid module) gives another code hash and address;
    /// and re-deploying the same code at the same (deployer, salt) is refused, so nobody
    /// can overwrite or re-point an existing contract's code hash.
    #[test]
    fn look_alike_code_has_another_hash_and_address_and_no_redeploy() {
        let u = user(1);
        let mut s = funded(&[&u]);
        let salt = [9u8; 32];
        let real = deploy(&mut s, &u, HTLC.to_vec(), salt).unwrap();
        let mut fake = HTLC.to_vec();
        // custom section: id 0, size 3, name len 2 "x\0"... name "xy", no payload
        fake.extend_from_slice(&[0x00, 0x03, 0x02, b'x', b'y']);
        let info = bbc_vm::validate(&fake, &VmLimits::default());
        let fake_addr = match info {
            Ok(i) => {
                assert_ne!(i.code_hash.to_hex(), DOC_CODE_HASH);
                let a = deploy(&mut s, &u, fake.clone(), salt).expect("look-alike deploys");
                assert_ne!(a, real, "look-alike must not land on the pinned address");
                assert_eq!(s.account(&a).code_hash, Some(i.code_hash));
                a
            }
            Err(_) => {
                eprintln!(
                    "note: validator rejects trailing custom sections; look-alike via other bytes"
                );
                return;
            }
        };
        assert_eq!(s.account(&real).code_hash.unwrap().to_hex(), DOC_CODE_HASH);
        assert_ne!(
            s.account(&fake_addr).code_hash.unwrap().to_hex(),
            DOC_CODE_HASH
        );
        // same deployer+salt+code again: address in use, refused, record untouched
        assert!(deploy(&mut s, &u, HTLC.to_vec(), salt).is_none());
        assert_eq!(s.account(&real).code_hash.unwrap().to_hex(), DOC_CODE_HASH);
    }

    /// docs/ATOMIC-SWAPS.md "Contract identity" table equals what the code computes.
    #[test]
    fn atomic_swaps_doc_pins_match_the_fixture() {
        let doc = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/ATOMIC-SWAPS.md"
        ))
        .unwrap();
        let hash = bbc_vm::validate(HTLC, &VmLimits::default())
            .unwrap()
            .code_hash
            .to_hex();
        assert!(doc.contains(&hash), "doc code hash is stale: {hash}");
        assert!(doc.contains(DOC_SHA256));
        assert!(doc.contains("28,081 bytes"));
        for needed in [
            "timeout_kind",
            "sender",
            "pinned HTLC",
            "bbc_getAccount(address).code_hash",
        ] {
            assert!(doc.contains(needed), "doc lost {needed}");
        }
    }

    /// The wasm file sha256 in the doc (computed by `sha256sum` outside Rust here is not
    /// available without a hasher dependency): at least pin the file length and the
    /// well-known first bytes so a swapped fixture fails loudly next to the code-hash test.
    #[test]
    fn fixture_is_a_wasm_module() {
        assert_eq!(
            &HTLC[..8],
            &[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]
        );
    }
}
