//! Security review of e2e-r2 @ d5c885d (F1 arithmetic reorg re-check + per-sender pending
//! gas cap, F2 forwarding-header de-privileging, F3 all-sender re-check, balance lock
//! fields). Defense-in-depth checks only; no exploit payloads. `finding_*` tests PASS
//! while the documented gap exists; flip them when it is fixed. Flipped in e2e-r3 for
//! E2R-a/b/c/d/e/f.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::cast_precision_loss
)]

use bbc_rpc::api::ApiConfig;
use bbc_rpc::mock::MockBackend;
use bbc_rpc::ratelimit::RateConfig;
use bbc_rpc::server::{ServerConfig, router};
use bbc_types::params::ChainParams;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

// ---------------------------------------------------------------------------------------
// F2: wire-level header matrix against a real loopback listener
// ---------------------------------------------------------------------------------------

async fn listener(cfg: ServerConfig) -> SocketAddr {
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

fn peer_cfg() -> ServerConfig {
    ServerConfig {
        api: ApiConfig {
            peer_list: true,
            ..ApiConfig::default()
        },
        ..ServerConfig::default()
    }
}

/// Raw HTTP/1.1 request with `extra` header lines verbatim; returns (status line, body).
fn raw(addr: SocketAddr, extra: &str, method: &str) -> (String, String) {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[]}}"#);
    let req = format!(
        "POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\n{extra}Content-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let txt = String::from_utf8_lossy(&out).to_string();
    let status = txt.lines().next().unwrap_or("").to_string();
    let body = txt.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

fn served(body: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body.trim())
        .ok()
        .is_some_and(|v| v.get("result").is_some_and(|r| !r.is_null()))
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

/// Every case / duplicate / empty-value / odd-value variant of the three headers removes
/// loopback privileges (HeaderMap names are case-insensitive; presence is what counts).
/// Malformed variants are rejected by hyper (4xx), which is also "not served".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f2_forwarding_header_variants_are_never_local() {
    let a = listener(peer_cfg()).await;
    let (st, body) = blocking(move || raw(a, "", "admin_peers")).await;
    assert!(
        served(&body),
        "baseline: header-less loopback is local: {st} {body}"
    );
    let variants = [
        "x-forwarded-for: 198.51.100.7\r\n",
        "X-FORWARDED-FOR: 198.51.100.7\r\n",
        "X-Forwarded-For: \r\n",
        "X-Forwarded-For:\r\n",
        "X-Forwarded-For: 127.0.0.1\r\n",
        "X-Forwarded-For: a\r\nX-Forwarded-For: b\r\n",
        "x-real-ip: 127.0.0.1\r\n",
        "X-REAL-IP: \r\n",
        "Forwarded: for=\r\n",
        "FORWARDED: for=127.0.0.1\r\n",
        "forwarded: for=unknown;proto=http\r\n",
        "Forwarded: for=\"[::1]:1\"\r\n",
        "X-Forwarded-For: \x7f\r\n",
        "X-Forwarded-For : 1.2.3.4\r\n", // space before colon: hyper rejects
        "X-Forwarded-For: 1.2.3.4\r\n continued\r\n", // obs-fold: hyper rejects
    ];
    for v in variants {
        let (st, body) = blocking(move || raw(a, v, "admin_peers")).await;
        assert!(!served(&body), "{v:?} still local: {st} {body}");
        let (st2, body2) = blocking(move || raw(a, v, "bbc_getWork")).await;
        assert!(!served(&body2), "{v:?} getWork served: {st2} {body2}");
    }
}

/// Fixed (e2e-r3, E2R-c; was LOW): `Via`, `X-Forwarded-Host` / `-Proto`,
/// `CF-Connecting-IP`, `True-Client-IP`, `X-Client-IP`, `Fastly-Client-IP` and
/// `X-Original-Forwarded-For` are forwarding headers too: a proxy / tunnel / CDN that sets
/// only one of them no longer hands out loopback privileges.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_proxy_headers_are_never_local() {
    let a = listener(peer_cfg()).await;
    for v in [
        "Via: 1.1 proxy\r\n",
        "X-Forwarded-Host: node.example\r\n",
        "X-Forwarded-Proto: https\r\n",
        "CF-Connecting-IP: 198.51.100.7\r\n",
        "True-Client-IP: 198.51.100.7\r\n",
        "X-Client-IP: 198.51.100.7\r\n",
        "Fastly-Client-IP: 198.51.100.7\r\n",
        "X-Original-Forwarded-For: 198.51.100.7\r\n",
    ] {
        let (st, body) = blocking(move || raw(a, v, "admin_peers")).await;
        assert!(!served(&body), "{v:?}: still local (E2R-c): {st} {body}");
        let (st, body) = blocking(move || raw(a, v, "bbc_getWork")).await;
        assert!(!served(&body), "{v:?}: getWork served (E2R-c): {st} {body}");
    }
}

/// Fixed (e2e-r3, E2R-a; was MEDIUM): on the default listener de-privileging is keyed on
/// the *presence* of a header that the proxy adds, i.e. it fails open (still shown below,
/// which is why NODE.md requires the proxied-listener mode behind a proxy). Any proxy path that
/// delivers a request without it restores full loopback privileges: a header-less route or
/// vhost on the same proxy, a misconfigured location block, or a proxy that honours a
/// client's `Connection: <header>` hop-by-hop list *after* adding its forwarding headers
/// (the CVE-2022-31813 Apache mod_proxy <= 2.4.53 / CVE-2024-45410 Traefik < 2.11.9 /
/// 3.1.3 class). This models such a proxy (adds X-Forwarded-For, then drops the headers the
/// client listed in `Connection`) and shows the upstream request is local again. The node
/// cannot tell this request from the operator's own loopback call. Fix (fail-closed): a
/// config switch that turns loopback privileges off on the proxied listener (operator
/// uses a second loopback listener / IPC / SSH), or require a secret header that the proxy
/// must *strip*. Flip when the proxied path cannot reach local privileges.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxied_listener_is_fail_closed_even_through_a_hop_by_hop_proxy() {
    fn model_proxy(client_headers: &[(&str, &str)]) -> String {
        // 1. append the forwarding header (nginx $proxy_add_x_forwarded_for style)
        let mut h: Vec<(String, String)> = client_headers
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        h.push(("X-Forwarded-For".into(), "198.51.100.7".into()));
        // 2. (the bug) only then remove hop-by-hop headers named in `Connection`
        let hop: Vec<String> = h
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("connection"))
            .flat_map(|(_, v)| v.split(',').map(|s| s.trim().to_ascii_lowercase()))
            .collect();
        h.retain(|(k, _)| {
            !k.eq_ignore_ascii_case("connection") && !hop.contains(&k.to_ascii_lowercase())
        });
        h.iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect()
    }
    let a = listener(peer_cfg()).await;
    // honest client through the model proxy: de-privileged (the F2 fix works)
    let up = model_proxy(&[("User-Agent", "c")]);
    assert!(up.contains("X-Forwarded-For"));
    let (_, body) = blocking(move || raw(a, &up, "admin_peers")).await;
    assert!(!served(&body), "F2 works for an ordinary proxied request");
    // a client naming the forwarding header as hop-by-hop: the proxy drops it
    let up = model_proxy(&[("Connection", "close, X-Forwarded-For")]);
    assert!(!up.to_ascii_lowercase().contains("x-forwarded-for"));
    let up2 = up.clone();
    let (st, body) = blocking(move || raw(a, &up2, "admin_peers")).await;
    // Pre-beta (HoS E2R-a/E3-a residual): the honest proxied request above already carried
    // a forwarding header, which latched this listener's loopback privileges off until
    // restart, so the header-stripped request is no longer local (it was before the latch).
    assert!(
        !served(&body),
        "default listener: latched, the stripped request is not local: {st} {body}"
    );
    // Residual that remains (documented in NODE.md / DECISIONS P-2): on a *fresh* default
    // listener that has never seen a forwarding header, the first header-stripped request
    // is indistinguishable from the operator's own and is local.
    let fresh = listener(peer_cfg()).await;
    let up3 = up.clone();
    let (st, body) = blocking(move || raw(fresh, &up3, "admin_peers")).await;
    assert!(
        served(&body),
        "fresh default listener: header-less path is still local (residual): {st} {body}"
    );
    // Proxied-listener mode (`trust_loopback = false`, node `rpc_trust_loopback = false`):
    // nothing on this listener is local, header or not.
    let p = listener(ServerConfig {
        trust_loopback: false,
        ..peer_cfg()
    })
    .await;
    for (hdrs, m) in [
        (up.clone(), "admin_peers"),
        (up.clone(), "bbc_getWork"),
        (String::new(), "admin_peers"),
        (String::new(), "bbc_getWork"),
    ] {
        let (st, body) = blocking(move || raw(p, &hdrs, m)).await;
        assert!(
            !served(&body),
            "E2R-a: proxied listener served {m}: {st} {body}"
        );
    }
    let (st, body) = blocking(move || raw(p, "", "bbc_chainInfo")).await;
    assert!(served(&body), "reads still served: {st} {body}");
}

/// Fixed (e2e-r3, E2R-b; was LOW-MEDIUM): relayed requests use their own rate limiter, so
/// an exhausted proxied bucket never starves the operator's header-less loopback calls.
/// On a proxied listener (`trust_loopback = false`) the proxy-reported client address
/// (right-most `X-Forwarded-For`) keys the bucket, so two clients do not share one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxied_callers_have_their_own_rate_buckets() {
    let rate = RateConfig {
        burst: 5,
        per_sec: 1,
        ..RateConfig::default()
    };
    let a = listener(ServerConfig { rate, ..peer_cfg() }).await;
    let mut limited = 0;
    for _ in 0..12 {
        let (st, _) =
            blocking(move || raw(a, "X-Forwarded-For: 198.51.100.7\r\n", "bbc_chainInfo")).await;
        if st.contains(" 429") {
            limited += 1;
        }
    }
    assert!(limited > 0, "proxied caller is limited");
    let (st, body) = blocking(move || raw(a, "", "bbc_chainInfo")).await;
    assert!(
        !st.contains(" 429") && served(&body),
        "E2R-b: operator's local call must not share the proxied bucket: {st} {body}"
    );
    // Proxied listener: buckets per forwarded client.
    let p = listener(ServerConfig {
        rate,
        trust_loopback: false,
        ..peer_cfg()
    })
    .await;
    let mut limited = 0;
    for _ in 0..12 {
        let (st, _) = blocking(move || {
            raw(
                p,
                "X-Forwarded-For: 203.0.113.5, 198.51.100.7\r\n",
                "bbc_chainInfo",
            )
        })
        .await;
        if st.contains(" 429") {
            limited += 1;
        }
    }
    assert!(limited > 0, "client 198.51.100.7 is limited");
    let (st, body) =
        blocking(move || raw(p, "X-Forwarded-For: 198.51.100.8\r\n", "bbc_chainInfo")).await;
    assert!(
        !st.contains(" 429") && served(&body),
        "another forwarded client has its own bucket: {st} {body}"
    );
}

// ---------------------------------------------------------------------------------------
// F1 / F3: admission dry-run cost and the worst-case reorg stall
// ---------------------------------------------------------------------------------------

mod node {
    use bbc_crypto::sig::{SigScheme, contexts, signing::MlDsa65Keypair};
    use bbc_node::NodeConfig;
    use bbc_node::chain::{AdmitError, MAX_PENDING_GAS_BLOCKS};
    use bbc_node::node::Node;
    use bbc_runtime::next_env;
    use bbc_types::{Action, Address, Network, SignedTx, TxBody, Witness};
    use std::time::Instant;

    struct NUser {
        kp: MlDsa65Keypair,
        addr: Address,
    }

    fn nuser(seed: u8) -> NUser {
        let kp = MlDsa65Keypair::from_seed(&[seed; 32]);
        let addr = Address::from_public_key(SigScheme::MlDsa65, &kp.public_key());
        NUser { kp, addr }
    }

    fn cfg(seed: u8) -> NodeConfig {
        let mut c = NodeConfig {
            p2p_bind: "127.0.0.1:0".parse().unwrap(),
            rpc: false,
            node_key_seed: Some(hex::encode([seed; 32])), // public test constant
            genesis_alloc: vec![(
                nuser(1).addr.encode(Network::Regtest),
                "1000000000000000000000000".into(),
            )],
            ..NodeConfig::default()
        };
        c.limits.state_snapshot_interval = 16;
        c.limits.state_snapshots_kept = 2;
        c
    }

    fn signed(
        n: &Node,
        from: &NUser,
        nonce: u64,
        gas: u64,
        fee_mul: u128,
        action: Action,
    ) -> SignedTx {
        let (p, g) = {
            let c = n.chain.lock().unwrap();
            (c.params().clone(), c.genesis_id())
        };
        let body = TxBody {
            chain_id: p.chain_id,
            sender: from.addr,
            nonce,
            valid_until: 1_000_000,
            gas_limit: gas,
            max_fee_per_gas: (p.min_base_fee * 4 + 2_000_000_000) * fee_mul,
            max_priority_fee_per_gas: 1_000_000_000 * fee_mul,
            action,
            max_storage_deposit: 10u128.pow(22),
        };
        let sig = from
            .kp
            .sign_deterministic(body.signing_message(&g).as_bytes(), contexts::TX)
            .unwrap();
        SignedTx {
            body,
            witness: Witness {
                scheme: 1,
                public_key: (nonce == 0).then(|| from.kp.public_key()),
                signature: sig,
            },
        }
    }

    /// Worst case now (E2R-d, LOW): the cap bounds ONE admission dry run to
    /// `MAX_PENDING_GAS_BLOCKS` (2) block gas limits, but every admission re-executes the
    /// sender's whole lower pending chain, so filling the cap costs Σ_i i·g ≈ k/2 × cap of
    /// execution under the chain lock (k = number of txs, ≤ 64 per sender), and every
    /// replacement of the top tx costs a full cap again without paying anything unless
    /// mined. After a reorg the same happens once more (`back` is re-admitted tx by tx).
    /// The arithmetic re-check itself is negligible. Prints the measured numbers.
    ///
    /// Also pins finding E2R-e (LOW, pre-existing): reorged-out txs are re-admitted
    /// newest-block-first, so a sender's chain that spans several disconnected blocks
    /// loses everything above the oldest block (users / peers must rebroadcast). When
    /// that is fixed by sorting `back` by (sender, nonce), the re-admission cost becomes
    /// the measured "filling the cap" cost per sender, so give it a budget at the same
    /// time.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn f1_admission_and_reorg_worst_case_measured() {
        let a = nuser(1);
        let x = Node::new(cfg(95)).unwrap();
        let burner = wat::parse_str(
            r#"(module (memory (export "memory") 1 1) (func (export "burn") (loop $l (br $l))))"#,
        )
        .unwrap();
        let d = signed(
            &x,
            &a,
            0,
            5_000_000,
            1,
            Action::DeployContract {
                code: burner,
                init_args: vec![],
                salt: [2; 32],
            },
        );
        let (c_addr, bgl) = {
            let c = x.chain.lock().unwrap();
            let mut st = c.state().clone();
            let ts = c.tip_header().timestamp + 1;
            let env = next_env(&st, c.params(), c.genesis_id(), ts, Address([0; 32])).unwrap();
            (
                bbc_runtime::apply_tx(&mut st, &env, &d)
                    .unwrap()
                    .contract_address
                    .unwrap(),
                c.params().block_gas_limit,
            )
        };
        x.submit_tx(d, None).unwrap();
        x.mine_one(Address([3; 32])).await.unwrap();
        let cap = bgl * MAX_PENDING_GAS_BLOCKS;
        const G: u64 = 1_000_000;
        let burn = |n: u64, m: u128| {
            signed(
                &x,
                &a,
                n,
                G,
                m,
                Action::CallContract {
                    contract: c_addr,
                    value: bbc_types::Amount(0),
                    entry: b"burn".to_vec(),
                    args: vec![],
                },
            )
        };
        // single 1M-gas dry run
        let t = Instant::now();
        x.submit_tx(burn(1, 1), None).unwrap();
        let one = t.elapsed().as_secs_f64();
        let k = cap / G;
        let t = Instant::now();
        let mut worst = 0f64;
        for n in 2..=k {
            let t1 = Instant::now();
            x.submit_tx(burn(n, 1), None).unwrap();
            worst = worst.max(t1.elapsed().as_secs_f64());
        }
        let fill = t.elapsed().as_secs_f64();
        assert!(matches!(
            x.submit_tx(burn(k + 1, 1), None),
            Err(AdmitError::SenderPendingGas { .. })
        ));
        // replacement of the top tx (fee x2): one full-cap dry run each
        let t = Instant::now();
        x.submit_tx(burn(k, 2), None).unwrap();
        let rbf = t.elapsed().as_secs_f64();
        // arithmetic re-check over all senders
        let t = Instant::now();
        let all = x
            .chain
            .lock()
            .unwrap()
            .mempool
            .senders()
            .into_iter()
            .collect();
        assert_eq!(x.chain.lock().unwrap().revalidate_senders(&all), 0);
        let recheck = t.elapsed().as_secs_f64();
        let gas_rate = G as f64 / one;
        eprintln!(
            "F1 r2: 1M-gas dry run {one:.4} s (~{:.0} Mgas/s); filling the cap ({k} txs × 1M, Σ ≈ {:.0} Mgas executed) {fill:.2} s, worst single admit {worst:.3} s; top-tx replacement {rbf:.3} s; arithmetic re-check {recheck:.6} s. Per sender per full fill ≈ {:.1} s under the chain lock",
            gas_rate / 1e6,
            (k * (k + 1) / 2) as f64,
            fill
        );
        // the cap really bounds one admission to about cap gas (generous slack for CI noise)
        assert!(
            worst < (cap as f64 / gas_rate) * 3.0 + 0.5,
            "single admit above ~cap"
        );
        assert!(recheck < 0.05, "arithmetic re-check is cheap");
        // Reorg: mine the burns on X, then switch X to a heavier branch without them.
        let y = Node::new(cfg(96)).unwrap();
        while !x.chain.lock().unwrap().mempool.is_empty() {
            x.mine_one(Address([3; 32])).await.unwrap();
        }
        let xh = x.tip().0;
        for _ in 0..(xh + 2) {
            y.mine_one(Address([4; 32])).await.unwrap();
        }
        let yh = y.tip().0;
        let blocks: Vec<bbc_types::Block> = {
            let c = y.chain.lock().unwrap();
            (1..=yh)
                .map(|h| c.store().get_block(&c.active_at(h).unwrap()).unwrap())
                .collect()
        };
        let t = Instant::now();
        let mut hold = 0f64;
        for b in blocks {
            let t1 = Instant::now();
            let mut c = x.chain.lock().unwrap();
            let ts = b.header.timestamp;
            let _ = c.insert_verified(b.header.clone(), ts, &x.gate);
            let _ = c.accept_block(b);
            drop(c);
            hold = hold.max(t1.elapsed().as_secs_f64());
        }
        let reorg = t.elapsed().as_secs_f64();
        assert_eq!(x.tip().0, y.tip().0, "X reorganized onto Y");
        // E2R-d (fixed): re-admission is budgeted per chain-lock hold; the rest is drained
        // in chunks by later holds.
        let budget = bgl * bbc_node::chain::READMIT_CHUNK_BLOCKS;
        let mut holds = 0;
        while x.chain.lock().unwrap().readmit_backlog() > 0 {
            let t1 = Instant::now();
            x.chain.lock().unwrap().readmit_step(budget);
            hold = hold.max(t1.elapsed().as_secs_f64());
            holds += 1;
            assert!(holds < 10_000, "backlog drains");
        }
        let pending = x.chain.lock().unwrap().mempool.len();
        // E2R-e (fixed): oldest first, so the whole chain (deploy + burns) comes back, up
        // to the per-sender pending gas cap (the deploy's 5M gas counts against it).
        let fits = 1 + usize::try_from((cap - 5_000_000) / G).unwrap();
        assert_eq!(
            pending, fits,
            "deploy + burns re-admitted up to the gas cap"
        );
        assert!(hold < 1.0, "longest chain-lock hold {hold:.3} s");
        eprintln!(
            "F1 r3 reorg: disconnected {xh} blocks ({k} burns + deploy) in {reorg:.2} s; {holds} later chunks; longest hold {hold:.3} s; {pending} pending after"
        );
    }

    /// Worst-case reorg stall (measured): ONE disconnected block holding one sender's
    /// 64-tx chain of gas burners (64 × block_gas_limit/64, nonces contiguous above the
    /// fork). `back` is in nonce order within a block, so every tx is re-admitted and each
    /// re-admission dry-runs its whole lower chain: Σ_i i × g ≈ 32.5 × block_gas_limit of
    /// execution, all inside the one `ChainManager` call that holds the chain lock. A
    /// reorg of D such blocks (distinct senders) costs about D × this.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn f1_reorg_readmission_stall_per_block_measured() {
        let a = nuser(1);
        let x = Node::new(cfg(97)).unwrap();
        let y = Node::new(cfg(98)).unwrap();
        let burner = wat::parse_str(
            r#"(module (memory (export "memory") 1 1) (func (export "burn") (loop $l (br $l))))"#,
        )
        .unwrap();
        let d = signed(
            &x,
            &a,
            0,
            5_000_000,
            1,
            Action::DeployContract {
                code: burner,
                init_args: vec![],
                salt: [3; 32],
            },
        );
        let (c_addr, bgl) = {
            let c = x.chain.lock().unwrap();
            let mut st = c.state().clone();
            let ts = c.tip_header().timestamp + 1;
            let env = next_env(&st, c.params(), c.genesis_id(), ts, Address([0; 32])).unwrap();
            (
                bbc_runtime::apply_tx(&mut st, &env, &d)
                    .unwrap()
                    .contract_address
                    .unwrap(),
                c.params().block_gas_limit,
            )
        };
        x.submit_tx(d, None).unwrap();
        x.mine_one(Address([3; 32])).await.unwrap();
        let feed = |to: &Node, from: &Node, lo: u64, hi: u64| {
            let blocks: Vec<bbc_types::Block> = {
                let c = from.chain.lock().unwrap();
                (lo..=hi)
                    .map(|h| c.store().get_block(&c.active_at(h).unwrap()).unwrap())
                    .collect()
            };
            let t = Instant::now();
            for b in blocks {
                let mut c = to.chain.lock().unwrap();
                let ts = b.header.timestamp;
                let _ = c.insert_verified(b.header.clone(), ts, &to.gate);
                let _ = c.accept_block(b);
            }
            t.elapsed().as_secs_f64()
        };
        feed(&y, &x, 1, 1); // common prefix: genesis + deploy block
        assert_eq!(y.tip().0, 1);
        const K: u64 = 64;
        let g = bgl / K;
        for n in 1..=K {
            let t = signed(
                &x,
                &a,
                n,
                g,
                1,
                Action::CallContract {
                    contract: c_addr,
                    value: bbc_types::Amount(0),
                    entry: b"burn".to_vec(),
                    args: vec![],
                },
            );
            x.submit_tx(t, None).unwrap();
        }
        x.mine_one(Address([3; 32])).await.unwrap();
        assert_eq!(x.tip().0, 2);
        assert!(
            x.chain.lock().unwrap().mempool.is_empty(),
            "all {K} burns in block 2"
        );
        // Y: two blocks on top of block 1 (more work than X's single block 2)
        y.mine_one(Address([4; 32])).await.unwrap();
        y.mine_one(Address([4; 32])).await.unwrap();
        let dt = feed(&x, &y, 2, 3);
        assert_eq!(x.tip().0, 3, "X reorganized onto Y");
        let at_reorg = x.chain.lock().unwrap().mempool.len();
        // E2R-d (fixed): the reorg hold re-admits only about READMIT_GAS_BLOCKS block gas
        // limits of dry runs; later holds drain the rest in chunks.
        assert!(
            at_reorg < usize::try_from(K).unwrap(),
            "budgeted: {at_reorg} of {K} re-admitted in the reorg hold"
        );
        let mut worst = 0f64;
        while x.chain.lock().unwrap().readmit_backlog() > 0 {
            let t = Instant::now();
            x.chain
                .lock()
                .unwrap()
                .readmit_step(bgl * bbc_node::chain::READMIT_CHUNK_BLOCKS);
            worst = worst.max(t.elapsed().as_secs_f64());
        }
        let pending = x.chain.lock().unwrap().mempool.len();
        eprintln!(
            "F1 r3 worst reorg: 1 disconnected block ({K} × {g} gas, one sender): reorg hold {dt:.2} s re-admitted {at_reorg}; later chunks ≤ {worst:.3} s each; {pending} pending after (unbudgeted it was ≈ {:.1} block gas limits in one hold)",
            (K * (K + 1) / 2 * g) as f64 / bgl as f64
        );
        assert!(
            dt < 1.0 && worst < 1.0,
            "holds bounded: {dt:.3} / {worst:.3}"
        );
        assert_eq!(
            pending,
            usize::try_from(K).unwrap(),
            "in-block chain re-admitted"
        );
    }

    /// Fixed (e2e-r3, E2R-f; was INFO): `max_cost` counts native-module amounts (vault
    /// stake here), the signed `max_storage_deposit`, and value, so the pending-chain
    /// funding rule and the reorg re-check see what a tx can really take.
    #[test]
    fn max_cost_counts_native_amounts_and_storage_deposit() {
        use bbc_node::chain::max_cost;
        let a = nuser(1);
        let x = Node::new(cfg(99)).unwrap();
        let st = x.chain.lock().unwrap().state().clone();
        let fee_only = |t: &SignedTx| u128::from(t.body.gas_limit) * t.body.max_fee_per_gas;
        let dep = 10u128.pow(22);
        let stake: u128 = 2_000 * 10u128.pow(18);
        let native = signed(
            &x,
            &a,
            0,
            100_000,
            1,
            Action::Native {
                module: 5,
                method: 0,
                args: stake.to_le_bytes().to_vec(),
            },
        );
        assert_eq!(
            max_cost(&st, &native),
            Some(fee_only(&native) + stake + dep),
            "vault stake + deposit counted"
        );
        let deploy = signed(
            &x,
            &a,
            0,
            100_000,
            1,
            Action::DeployContract {
                code: vec![0; 8],
                init_args: vec![],
                salt: [0; 32],
            },
        );
        assert_eq!(
            max_cost(&st, &deploy),
            Some(fee_only(&deploy) + dep),
            "storage deposit counted"
        );
        let xfer = signed(
            &x,
            &a,
            0,
            100_000,
            1,
            Action::Transfer {
                to: Address([9; 32]),
                amount: bbc_types::Amount(7),
            },
        );
        assert_eq!(max_cost(&st, &xfer), Some(fee_only(&xfer) + 7 + dep));
    }
}
