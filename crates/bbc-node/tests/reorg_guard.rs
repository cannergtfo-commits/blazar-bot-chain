//! Reorg guard (node policy, DECISIONS W3-15, docs/RUNBOOK-51.md): refuse at N+1, accept
//! at N, the alert / counter / RPC / MCP event, bounded state after a refusal, the
//! IBD / min_chain_work / checkpoint exemptions, operator invalidate / reconsider and
//! their access control.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::cast_possible_truncation
)]

mod common;

use bbc_node::chain::{HeaderReject, OperatorError};
use bbc_node::node::{HeaderOutcome, Node};
use bbc_node::reorg_guard::AlertKind;
use bbc_node::{Limits, NodeConfig};
use bbc_rpc::api::{Api, ApiConfig, Caller};
use bbc_rpc::jsonrpc;
use bbc_types::Block;
use common::*;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;

const N: u64 = 5;

fn guarded(seed: u8, f: impl FnOnce(&mut NodeConfig)) -> Arc<Node> {
    let mut c = cfg(seed);
    c.limits.max_reorg_depth = N;
    // Anchor the guard (RG-1): without min_chain_work or a checkpoint it stays off.
    c.min_chain_work = Some("1".into());
    f(&mut c);
    Node::new(c).unwrap()
}

/// Offer `blocks` headers-first then bodies; returns the header outcomes.
async fn offer(n: &Node, peer: u64, blocks: &[Block]) -> Vec<HeaderOutcome> {
    let mut out = Vec::new();
    for b in blocks {
        out.push(n.process_header(peer, b.header.clone()).await);
    }
    for b in blocks {
        let _ = n.process_block(b.clone());
    }
    out
}

/// X and Y share `prefix` blocks; then X mines `x_own` alone and Y mines `y_own` alone
/// (`y_own > x_own`: Y's branch has more work). Returns (X, Y's blocks above the fork).
async fn fork(
    seed: u8,
    prefix: usize,
    x_own: usize,
    y_own: usize,
    f: impl FnOnce(&mut NodeConfig),
) -> (Arc<Node>, Arc<Node>, Vec<Block>) {
    let x = guarded(seed, f);
    mine(&x, prefix, 1).await;
    let y = node(seed.wrapping_add(1));
    feed(&y, 1, &active_blocks(&x)).await;
    mine(&x, x_own, 2).await;
    mine(&y, y_own, 3).await;
    let yb = active_blocks(&y)[prefix..].to_vec();
    (x, y, yb)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reorg_of_exactly_n_blocks_is_accepted() {
    let (x, y, yb) = fork(120, 3, N as usize, N as usize + 2, |_| {}).await;
    let outs = offer(&x, 9, &yb).await;
    assert!(
        outs.iter()
            .all(|o| matches!(o, HeaderOutcome::Added(_) | HeaderOutcome::Known)),
        "{outs:?}"
    );
    assert_eq!(
        x.tip(),
        y.tip(),
        "a reorg of exactly N = {N} blocks is adopted"
    );
    let st = x.reorg_status();
    assert!(st.enforced);
    assert_eq!(st.refused_total, 0);
    assert!(st.alerts.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reorg_of_n_plus_one_is_refused_parked_and_alerted() {
    let (x, y, yb) = fork(122, 3, N as usize + 1, N as usize + 3, |_| {}).await;
    let before = x.tip();
    let index_before = x.chain.lock().unwrap().index().len();
    let outs = offer(&x, 9, &yb).await;
    // The header that makes the branch heavier is refused (not provable: no ban).
    let refused = outs
        .iter()
        .position(|o| *o == HeaderOutcome::Rejected(HeaderReject::ReorgRefused))
        .expect("refused");
    assert!(!HeaderReject::ReorgRefused.provable());
    assert!(!HeaderReject::Parked.provable());
    // Every later header extends a parked id: refused before PoW.
    for o in &outs[refused + 1..] {
        assert_eq!(*o, HeaderOutcome::Rejected(HeaderReject::Parked));
    }
    assert_eq!(x.tip(), before, "X stays on its chain");
    assert_ne!(x.tip(), y.tip());
    // Bounded: the parked headers left the tree and no body of the branch is stored.
    {
        let c = x.chain.lock().unwrap();
        assert_eq!(c.index().len(), index_before);
        for b in &yb {
            assert!(c.index().header(&b.id()).is_none());
            assert!(!c.store().has_block(&b.id()));
        }
        assert_eq!(c.header_tip_height(), before.0);
    }
    // Alert, counter.
    let st = x.reorg_status();
    assert_eq!(st.refused_total, 1);
    assert_eq!(st.parked_branches, 1);
    let a = &st.alerts[0];
    assert_eq!(a.kind, AlertKind::DeepReorgRefused);
    assert_eq!(a.fork_height, 3);
    assert_eq!(a.depth, N + 1);
    assert_eq!(a.max_reorg_depth, N);
    assert_eq!(a.branch_root, yb[0].id());
    assert_eq!(a.active_tip, before.1);
    assert!(st.last_refused_unix.is_some());
    // Re-sending the branch costs a set lookup (refused before PoW). Headers refused as
    // `Parked` are not themselves remembered (unverified: they could fill the set), so an
    // extension past them is just an unknown parent; the peer's answer to our locator
    // starts at the fork again and is refused there.
    mine(&y, 1, 3).await;
    let ext = active_blocks(&y).last().unwrap().clone();
    assert_eq!(
        x.process_header(9, ext.header.clone()).await,
        HeaderOutcome::Rejected(HeaderReject::UnknownParent)
    );
    assert_eq!(
        x.process_header(9, yb[0].header.clone()).await,
        HeaderOutcome::Rejected(HeaderReject::Parked)
    );
    assert!(x.process_block(ext).is_err());
    assert_eq!(
        x.reorg_status().refused_total,
        1,
        "no new alert for re-sends"
    );
    // X keeps extending its own chain normally.
    mine(&x, 2, 2).await;
    assert_eq!(x.tip().0, before.0 + 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rpc_and_mcp_serve_the_alert_and_the_confirmation_count() {
    let (x, _y, yb) = fork(124, 2, N as usize + 1, N as usize + 3, |_| {}).await;
    offer(&x, 9, &yb).await;
    let api = Api::new(
        Arc::new(bbc_node::rpc::NodeBackend::new(x.clone())),
        ApiConfig::default(),
    );
    let remote = Caller::default();
    let r = rpc(&api, "bbc_getReorgAlerts", json!([]), remote);
    let res = &r["result"];
    assert_eq!(res["max_reorg_depth"], N);
    assert_eq!(res["recommended_confirmations"], N + 20);
    assert_eq!(res["enforced"], true);
    assert_eq!(res["refused_total"], 1);
    assert_eq!(res["alerts"][0]["kind"], "deep_reorg_refused");
    assert_eq!(res["alerts"][0]["depth"], N + 1);
    assert_eq!(res["alerts"][0]["branch_root"], yb[0].id().to_hex());
    let ci = rpc(&api, "bbc_chainInfo", json!([]), remote);
    let f = &ci["result"]["finality"];
    assert_eq!(f["max_reorg_depth"], N);
    assert_eq!(f["recommended_confirmations"], N + 20);
    assert!(f["recommended_confirmations"].as_u64() > f["max_reorg_depth"].as_u64());
    assert_eq!(f["reorgs_refused"], 1);
    // Loopback-only MCP mirrors it; it never offers the operator methods.
    let c = NodeConfig {
        mcp_bind: Some("127.0.0.1:0".parse().unwrap()),
        ..cfg(124)
    };
    let m = bbc_node::mcp::server(x.clone(), &c);
    let via = m
        .handle(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bbc_get_reorg_alerts","arguments":{}}}))
        .unwrap();
    assert_eq!(via["result"]["isError"], false, "{via}");
    assert_eq!(via["result"]["structuredContent"]["result"], *res);
    let list = m
        .handle(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))
        .unwrap();
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"bbc_get_reorg_alerts"), "{names:?}");
    assert!(
        names
            .iter()
            .all(|n| !n.contains("invalidate") && !n.contains("reconsider"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deep_fork_headers_beyond_the_header_bound_are_counted_before_pow() {
    let (x, _y, yb) = fork(126, 2, 9, 12, |c| c.limits.max_fork_header_depth = 8).await;
    let o = x.process_header(9, yb[0].header.clone()).await;
    assert_eq!(o, HeaderOutcome::Rejected(HeaderReject::TooDeep));
    let st = x.reorg_status();
    assert_eq!(st.deep_headers_refused, 1);
    assert_eq!(
        st.refused_total, 0,
        "unverified headers never raise the alert"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fresh_node_header_sync_is_never_limited() {
    // A fresh node (only genesis) syncs a 30-block chain with N = 2: nothing is
    // disconnected, so the guard never applies to initial sync.
    let src = node(128);
    mine(&src, 30, 1).await;
    let f = guarded(129, |c| c.limits.max_reorg_depth = 2);
    feed(&f, 1, &active_blocks(&src)).await;
    assert_eq!(f.tip(), src.tip());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guard_is_off_while_the_active_chain_is_below_min_chain_work() {
    // X sits on a low-work chain (as if fed by an attacker before honest headers
    // arrived); min_chain_work is the honest chain's work. Leaving the low-work chain
    // must not be refused however deep.
    let honest = node(131);
    mine(&honest, 3, 1).await;
    let x0 = node(130);
    feed(&x0, 1, &active_blocks(&honest)).await;
    let x = guarded(132, |_| {});
    feed(&x, 1, &active_blocks(&honest)).await;
    mine(&x, N as usize + 2, 2).await; // X: 3 + 7 (its own low-work branch)
    mine(&honest, N as usize + 6, 3).await; // honest: 3 + 11
    let w = format!("{:x}", honest.chain.lock().unwrap().best_work());
    let x = {
        // Same chain data, now with the release-pinned min_chain_work.
        let mut c = cfg(132);
        c.limits.max_reorg_depth = N;
        c.min_chain_work = Some(w);
        let n = Node::new(c).unwrap();
        feed(&n, 1, &active_blocks(&x)).await;
        n
    };
    assert!(!x.reorg_status().enforced);
    let outs = offer(&x, 9, &active_blocks(&honest)[3..]).await;
    assert!(
        outs.iter().all(|o| matches!(o, HeaderOutcome::Added(_))),
        "{outs:?}"
    );
    assert_eq!(x.tip(), honest.tip());
    assert!(
        x.reorg_status().enforced,
        "on once min_chain_work is reached"
    );
    drop(x0);
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bbc-guard-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// Runbook path for a node on the wrong side of a split: add a checkpoint on the honest
/// chain and restart; the stored wrong-side headers above it are not rebuilt and the
/// guard stays off until the checkpoint is active, so the node can switch however deep.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checkpoint_restart_moves_a_wrong_side_node_to_the_honest_chain() {
    let d = dir("ckpt");
    let (x, y, yb) = fork(134, 3, N as usize + 3, N as usize + 6, |c| {
        c.data_dir = Some(d.clone())
    })
    .await;
    offer(&x, 9, &yb).await;
    assert_eq!(x.reorg_status().refused_total, 1);
    let x_tip = x.tip();
    x.shutdown();
    drop(x);
    let ck = &yb[1]; // height 5 on the honest chain
    let x = guarded(134, |c| {
        c.data_dir = Some(d.clone());
        c.checkpoint = Some((ck.header.height, ck.id().to_hex()));
    });
    assert!(
        x.tip().0 < ck.header.height,
        "wrong side truncated below the checkpoint"
    );
    assert!(x.tip().0 < x_tip.0);
    assert!(!x.reorg_status().enforced);
    let outs = offer(&x, 9, &yb).await;
    assert!(
        outs.iter()
            .all(|o| matches!(o, HeaderOutcome::Added(_) | HeaderOutcome::Known)),
        "{outs:?}"
    );
    assert_eq!(x.tip(), y.tip());
    assert!(x.reorg_status().enforced);
    let _ = std::fs::remove_dir_all(&d);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operator_reconsider_adopts_a_parked_branch_and_invalidate_moves_back() {
    let (x, y, yb) = fork(136, 3, N as usize + 1, N as usize + 3, |_| {}).await;
    let a_tip = x.tip();
    offer(&x, 9, &yb).await;
    assert_eq!(x.tip(), a_tip, "parked");
    // Errors.
    let g = x.chain.lock().unwrap().genesis_id();
    assert_eq!(x.invalidate_block(&g), Err(OperatorError::Genesis));
    assert_eq!(
        x.invalidate_block(&bbc_types::Hash32([7; 32])),
        Err(OperatorError::NotFound)
    );
    assert_eq!(
        x.reconsider_block(&bbc_types::Hash32([7; 32])),
        Err(OperatorError::NotFound)
    );
    // Reconsider (any id of the parked branch works); headers come again from peers.
    let r = x.reconsider_block(&yb[2].id()).unwrap();
    assert_eq!(r.block, yb[0].id());
    assert_eq!(r.headers, 0, "parked bodies were never kept");
    let outs = offer(&x, 9, &yb).await;
    assert!(
        outs.iter().all(|o| matches!(o, HeaderOutcome::Added(_))),
        "{outs:?}"
    );
    assert_eq!(
        x.tip(),
        y.tip(),
        "deep switch allowed for the reconsidered branch"
    );
    // Invalidate the honest branch's root: X disconnects it and returns to its own
    // chain (still in the header tree as a side branch, fork = the parent: depth 0).
    let r = x.invalidate_block(&yb[0].id()).unwrap();
    assert_eq!(r.disconnected, yb.len() as u64);
    assert_eq!(r.connected, N + 1);
    assert_eq!(x.tip(), a_tip);
    // The invalidated branch is refused (not provable), and stays refused.
    assert_eq!(
        x.process_header(9, yb[3].header.clone()).await,
        HeaderOutcome::Rejected(HeaderReject::Parked)
    );
    assert_eq!(x.reorg_status().operator_invalidated, 1);
    // Reconsider restores it from local block files at once (PoW re-verified).
    let r = x.reconsider_block(&yb[0].id()).unwrap();
    assert_eq!(r.headers, yb.len() as u64);
    assert_eq!(x.tip(), y.tip());
    let kinds: Vec<AlertKind> = x.reorg_status().alerts.iter().map(|a| a.kind).collect();
    assert_eq!(
        kinds,
        vec![
            AlertKind::OperatorReconsider,
            AlertKind::OperatorInvalidate,
            AlertKind::OperatorReconsider,
            AlertKind::DeepReorgRefused
        ]
    );
    // Back to the normal policy once the branch is active.
    assert_eq!(x.reorg_status().operator_invalidated, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalidating_an_active_block_rewinds_and_readmits_its_txs() {
    let x = guarded(138, |_| {});
    mine(&x, 2, 1).await;
    let alice = user(1);
    let tx = transfer(&x, &alice, 0, payout(9), 5_000);
    let txid = tx.body.txid();
    x.submit_tx(tx, None).unwrap();
    mine(&x, 1, 1).await; // height 3 includes the tx
    assert!(x.chain.lock().unwrap().tx(&txid).is_some());
    let b3 = x.chain.lock().unwrap().active_at(3).unwrap();
    let r = x.invalidate_block(&b3).unwrap();
    assert_eq!((r.disconnected, r.tip_height), (1, 2));
    let c = x.chain.lock().unwrap();
    assert!(c.tx(&txid).is_none());
    assert!(
        c.mempool.len() == 1 || c.readmit_backlog() == 1,
        "tx back in the pool"
    );
}

// ---------------------------------------------------------------- access control

fn rpc(api: &Api, m: &str, params: Value, c: Caller) -> Value {
    let body = json!({"jsonrpc":"2.0","id":1,"method":m,"params":params});
    jsonrpc::handle(api, body.to_string().as_bytes(), c).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operator_methods_need_opt_in_and_a_local_caller() {
    let x = guarded(140, |_| {});
    mine(&x, 3, 1).await;
    let b3 = x.chain.lock().unwrap().active_at(3).unwrap().to_hex();
    let backend = Arc::new(bbc_node::rpc::NodeBackend::new(x.clone()));
    let off = Api::new(backend.clone(), ApiConfig::default());
    let on = Api::new(
        backend,
        ApiConfig {
            operator_methods: true,
            ..ApiConfig::default()
        },
    );
    let local = Caller {
        admin: false,
        loopback: true,
        forwarded: false,
    };
    let admin = Caller {
        admin: true,
        loopback: true,
        forwarded: false,
    };
    let remote = Caller::default();
    let forwarded = Caller {
        admin: true,
        loopback: true,
        forwarded: true,
    };
    for (api, caller) in [
        (&off, local),
        (&off, admin),
        (&on, remote),
        (&on, forwarded),
    ] {
        for m in ["admin_invalidateBlock", "admin_reconsiderBlock"] {
            let r = rpc(api, m, json!({ "id": b3 }), caller);
            assert_eq!(r["error"]["code"], -32601, "{m}: {r}");
        }
    }
    assert_eq!(x.tip().0, 3);
    let r = rpc(&on, "admin_invalidateBlock", json!({ "id": b3 }), local);
    assert_eq!(r["result"]["tip_height"], 2, "{r}");
    let r = rpc(&on, "admin_reconsiderBlock", json!([b3]), local);
    assert_eq!(r["result"]["tip_height"], 3, "{r}");
    let r = rpc(&on, "admin_reconsiderBlock", json!([b3]), local);
    assert_eq!(r["error"]["code"], -32004, "{r}");
    let g = x.chain.lock().unwrap().genesis_id().to_hex();
    let r = rpc(&on, "admin_invalidateBlock", json!([g]), local);
    assert_eq!(r["error"]["code"], -32011, "{r}");
    // Not in the public docs either.
    let llms = bbc_rpc::docs::llms_txt();
    assert!(!llms.contains("admin_invalidateBlock"));
    assert!(llms.contains("bbc_getReorgAlerts"));
}

#[test]
fn operator_methods_are_only_on_the_operator_listener() {
    let c = NodeConfig::from_toml(
        "rpc_trust_loopback = false\nrpc_operator_bind = \"127.0.0.1:18646\"\nrpc_operator_methods = true\n",
    )
    .unwrap();
    assert!(!bbc_node::rpc::server_config(&c).api.operator_methods);
    let op = bbc_node::rpc::operator_server_config(&c).unwrap();
    assert!(op.api.operator_methods && op.trust_loopback);
    // Without the opt-in the operator listener does not serve them either.
    let c2 = NodeConfig::from_toml(
        "rpc_trust_loopback = false\nrpc_operator_bind = \"127.0.0.1:18646\"\n",
    )
    .unwrap();
    assert!(
        !bbc_node::rpc::operator_server_config(&c2)
            .unwrap()
            .api
            .operator_methods
    );
    // Even a trusted default listener never gets them.
    let d = NodeConfig::default();
    assert!(!bbc_node::rpc::server_config(&d).api.operator_methods);
    let _ = Limits::default();
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn http(port: u16, body: &str, extra: &str) -> String {
    use std::io::{Read, Write};
    let req = format!(
        "POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\n{extra}Content-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    for _ in 0..50 {
        if let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", port)) {
            s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            s.write_all(req.as_bytes()).unwrap();
            let mut out = Vec::new();
            let _ = s.read_to_end(&mut out);
            return String::from_utf8_lossy(&out).to_string();
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("listener on {port} never came up");
}

/// Over real listeners: the proxied `rpc_bind` never serves the operator methods; the
/// operator listener refuses a request carrying a proxy forwarding header and serves a
/// plain local one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxied_listener_and_forwarded_requests_cannot_invalidate() {
    let x = guarded(142, |_| {});
    mine(&x, 3, 1).await;
    let b3 = x.chain.lock().unwrap().active_at(3).unwrap().to_hex();
    let (pp, op) = (free_port(), free_port());
    let c = NodeConfig::from_toml(&format!(
        "rpc_trust_loopback = false\nrpc_bind = \"127.0.0.1:{pp}\"\nrpc_operator_bind = \"127.0.0.1:{op}\"\nrpc_operator_methods = true\n"
    ))
    .unwrap();
    let b = Arc::new(bbc_node::rpc::NodeBackend::new(x.clone()));
    let (pub_sc, op_sc) = (
        bbc_node::rpc::server_config(&c),
        bbc_node::rpc::operator_server_config(&c).unwrap(),
    );
    let b2 = b.clone();
    tokio::spawn(async move { bbc_rpc::server::serve(b2, pub_sc).await });
    tokio::spawn(async move { bbc_rpc::server::serve(b, op_sc).await });
    let body =
        format!(r#"{{"jsonrpc":"2.0","id":1,"method":"admin_invalidateBlock","params":["{b3}"]}}"#);
    let (bd, bd2, bd3, bd4) = (body.clone(), body.clone(), body.clone(), body);
    let r = tokio::task::spawn_blocking(move || {
        (
            http(pp, &bd, ""),
            http(op, &bd3, ""),
            http(op, &bd2, "X-Forwarded-For: 203.0.113.9\r\n"),
            http(op, &bd4, ""),
        )
    })
    .await
    .unwrap();
    assert!(r.0.contains("-32601"), "proxied listener: {}", r.0);
    assert!(r.1.contains("\"tip_height\":2"), "operator: {}", r.1);
    assert!(
        r.2.contains("-32601"),
        "forwarded on operator listener: {}",
        r.2
    );
    // Pre-beta latch: a forwarding header proved a proxy is in front of the listener, so
    // even a plain request no longer gets loopback privileges there (until restart).
    assert!(r.3.contains("-32601"), "latched operator listener: {}", r.3);
    assert_eq!(x.tip().0, 2);
}

/// Pre-beta anchors: an honest node reports an anchor candidate (the block
/// `recommended_confirmations` deep, its id and chain work); a fresh node configured with
/// that checkpoint + min_chain_work is anchored and enforces the guard once it has synced
/// past it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anchor_candidate_pins_a_fresh_node() {
    use bbc_rpc::backend::StateBackend;
    let mut c0 = cfg(150);
    c0.limits.max_reorg_depth = N;
    let x = Node::new(c0).unwrap();
    let b = bbc_node::rpc::NodeBackend::new(x.clone());
    // Shorter than recommended_confirmations (N + 20): no candidate yet.
    mine(&x, 10, 1).await;
    assert!(b.reorg_status().unwrap().anchor.is_none());
    mine(&x, 30, 1).await;
    let st = b.reorg_status().unwrap();
    assert_eq!(st.reason, "unanchored");
    let a = st.anchor.expect("anchor candidate");
    assert_eq!(a.height, 40 - (N + 20));
    assert_eq!(
        a.id,
        x.chain
            .lock()
            .unwrap()
            .active_at(a.height)
            .unwrap()
            .to_hex()
    );
    assert_eq!(a.chain_work.len(), 64);
    // A fresh node pinned to it: anchored, guard enforced after syncing past it.
    let mut c1 = cfg(151);
    c1.limits.max_reorg_depth = N;
    c1.checkpoint = Some((a.height, a.id.clone()));
    c1.min_chain_work = Some(a.chain_work.clone());
    let y = Node::new(c1).unwrap();
    assert_ne!(y.reorg_status().reason.to_string(), "unanchored");
    feed(&y, 1, &active_blocks(&x)).await;
    assert_eq!(y.tip(), x.tip());
    assert!(y.reorg_status().enforced, "{:?}", y.reorg_status().reason);
}
