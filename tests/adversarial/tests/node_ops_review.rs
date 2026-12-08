//! Security review of wave2-node-ops @ 583fb6f (persistent snapshots + header log, RPC
//! limits, tracing logger, soak fixes). Defense-in-depth checks only.
//!
//! `finding_*` tests PASS while the documented gap exists; flip the assertion when fixed.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use axum::body::{Body, to_bytes};
use axum::extract::connect_info::MockConnectInfo;
use axum::http::Request;
use bbc_node::NodeConfig;
use bbc_node::logging::{Filter, Format, Logger};
use bbc_node::node::{HeaderOutcome, Node, unix_now};
use bbc_node::rpc::NodeBackend;
use bbc_node::snapshot::{ReceiptStatus, ReceiptSummary, TxLoc};
use bbc_node::store::{ChainStore, FileStore};
use bbc_rpc::api::ApiConfig;
use bbc_rpc::backend::StateBackend;
use bbc_rpc::mock::MockBackend;
use bbc_rpc::server::{ServerConfig, router};
use bbc_types::params::ChainParams;
use bbc_types::{Address, BlockHeader, Hash32};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const SPACING: u64 = 30;
const N: u64 = 70;

fn test_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bbc-nodeops-review-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// Test-only identity seed (a fixed public constant, never a real key).
fn test_seed(b: u8) -> String {
    hex::encode([b; 32])
}

fn conf(dir: &Path, genesis: u64, full_pow: bool) -> NodeConfig {
    let mut c = NodeConfig {
        p2p_bind: "127.0.0.1:0".parse().unwrap(),
        rpc: false,
        node_key_seed: Some(test_seed(41)),
        data_dir: Some(dir.to_path_buf()),
        genesis_timestamp: genesis,
        recovery_full_pow: full_pow,
        ..NodeConfig::default()
    };
    c.limits.state_snapshot_interval = 16;
    c.limits.state_snapshots_kept = 2;
    c
}

/// Grow the active chain to `to` on a synthetic clock (block h at genesis + 30*h).
fn grow(a: &Node, genesis: u64, to: u64) {
    let pow = a.verifier.pow().clone();
    let from = a.tip().0 + 1;
    for h in from..=to {
        let ts = genesis + SPACING * h;
        let mut c = a.chain.lock().unwrap();
        let mut b = c.template(Address([3; 32]), ts).unwrap().block;
        let (nonce, o) = bbc_pow::search(pow.as_ref(), &b.header, 0, 1 << 24)
            .unwrap()
            .unwrap();
        b.header.nonce = nonce;
        b.header.mix_hash = o.mix_hash;
        c.insert_verified(b.header.clone(), ts, &a.gate).unwrap();
        c.accept_block(b).unwrap();
    }
}

/// A sibling of the active header at `h` whose PoW is invalid (bad mix) but which passes
/// every cheap consensus check (same parent, target, base fee; timestamp + 1).
fn bad_pow_sibling(a: &Node, h: u64) -> BlockHeader {
    let c = a.chain.lock().unwrap();
    let id = c.active_at(h).unwrap();
    let mut x = c.index().header(&id).unwrap().clone();
    x.timestamp += 1;
    x.mix_hash = Hash32([0xEE; 32]);
    assert!(
        a.verifier.pow().verify(&x).is_err(),
        "sibling must fail PoW"
    );
    x
}

fn build(name: &str) -> (PathBuf, u64, Arc<Node>) {
    let dir = test_dir(name);
    let g = unix_now() - SPACING * 210;
    let a = Node::new(conf(&dir, g, false)).unwrap();
    grow(&a, g, N);
    assert_eq!(a.tip().0, N);
    let s: Vec<u64> = FileStore::open(&dir)
        .unwrap()
        .snapshots()
        .iter()
        .map(|x| x.0)
        .collect();
    assert_eq!(s, vec![64, 48]);
    (dir, g, a)
}

/// Gap (LOW, local-disk trust): the restart PoW skip is scoped by **height**
/// (`h.height <= trusted`, chain.rs:1104), not by ancestry of the verified snapshot
/// block. A header-log record for a side branch at or below the snapshot height is
/// inserted into the header tree with no PoW check at all. NODE.md's argument (b) only
/// covers the snapshot block's own `prev_id` ancestry. Above the snapshot, and with
/// `recovery_full_pow = true`, the same record is refused.
#[tokio::test]
async fn finding_recovery_pow_skip_is_height_scoped_not_ancestry_scoped() {
    let (dir, g, a) = build("skip");
    let low = bad_pow_sibling(&a, 10); // below snapshot 64
    let high = bad_pow_sibling(&a, 66); // above snapshot 64
    let (low_id, high_id) = (low.id(), high.id());
    a.shutdown();
    drop(a);
    FileStore::open(&dir)
        .unwrap()
        .append_headers(&[low, high])
        .unwrap();

    let b = Node::new(conf(&dir, g, false)).unwrap();
    {
        let rep = &b.recovery().unwrap().0;
        assert_eq!(rep.snapshot, Some(64));
        let c = b.chain.lock().unwrap();
        assert_eq!(c.tip_height(), N);
        // Was GAP: the bad-PoW side header at height 10 entered the header tree. Since
        // PB2-01 recovery ignores header-log records with no stored body within
        // max_reorg_depth of the tip, so this one never reaches the PoW skip. The
        // height-scoped skip itself is unchanged (deeper or bodied side records).
        assert!(
            !c.index().contains(&low_id),
            "bodiless side header near the tip is ignored on restart (PB2-01)"
        );
        assert!(rep.headers_ignored >= 1, "{rep:?}");
        // Above the snapshot the PoW is checked.
        assert!(!c.index().contains(&high_id));
    }
    b.shutdown();
    drop(b);

    // Control: recovery_full_pow re-verifies everything and refuses both.
    let c2 = Node::new(conf(&dir, g, true)).unwrap();
    {
        let c = c2.chain.lock().unwrap();
        assert_eq!(c.tip_height(), N);
        assert!(!c.index().contains(&low_id));
        assert!(!c.index().contains(&high_id));
    }
    c2.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Guard: a peer can never reach the skip-PoW path. After a snapshot restart, a bad-PoW
/// header at a height below the snapshot that arrives over P2P is refused as PowInvalid.
#[tokio::test]
async fn peer_headers_below_snapshot_still_pay_pow_after_restart() {
    let (dir, g, a) = build("peer");
    let forged = bad_pow_sibling(&a, 12);
    a.shutdown();
    drop(a);
    let b = Node::new(conf(&dir, g, false)).unwrap();
    assert_eq!(b.recovery().unwrap().0.snapshot, Some(64));
    let o = b.process_header(7, forged.clone()).await;
    assert!(
        matches!(o, HeaderOutcome::PowInvalid | HeaderOutcome::Rejected(_)),
        "{o:?}"
    );
    assert!(!b.chain.lock().unwrap().index().contains(&forged.id()));
    b.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Gap (LOW, local-disk trust): the snapshot tx index is integrity-hash only, and
/// `receipt()` (bbc-node rpc.rs:121-131) does not cross-check the txid against the block
/// the way `transaction()` does. A snapshot rewritten with a valid (unkeyed) trailer can
/// make the RPC serve a "success" receipt for a txid that was never included.
#[tokio::test]
async fn finding_snapshot_tx_index_receipt_not_cross_checked() {
    let (dir, g, a) = build("txidx");
    let (blk10, genesis_id, chain_id) = {
        let c = a.chain.lock().unwrap();
        (
            c.active_at(10).unwrap(),
            c.genesis_id(),
            c.params().chain_id,
        )
    };
    a.shutdown();
    drop(a);
    let st = FileStore::open(&dir).unwrap();
    let (h, id) = st.snapshots()[0];
    assert_eq!(h, 64);
    // Re-read the snapshot with the node's own reader (all checks pass)...
    let mut r = st.open_snapshot(h, &id).unwrap();
    let mut l = bbc_node::snapshot::read(&mut r, chain_id, &genesis_id, h, &id).unwrap();
    drop(r);
    // ... add one index entry for a txid that does not exist, rewrite with a fresh trailer.
    let fake = Hash32([0x77; 32]);
    l.txs.insert(
        fake,
        TxLoc {
            block: blk10,
            height: 10,
            index: 0,
            receipt: ReceiptSummary {
                status: ReceiptStatus::Success,
                gas_used: 21_000,
                base_fee: 0,
                base_fee_to_miner_pool: 0,
                base_fee_to_vault: 0,
                tip: 0,
                storage_deposit_charged: 0,
                storage_deposit_refunded: 0,
                contract_address: None,
            },
        },
    );
    let mut buf = Vec::new();
    bbc_node::snapshot::write(&mut buf, chain_id, &genesis_id, h, &id, &l.state, &l.txs).unwrap();
    std::fs::write(st.snapshot_path(h, &id), &buf).unwrap();

    let b = Node::new(conf(&dir, g, false)).unwrap();
    assert_eq!(
        b.recovery().unwrap().0.snapshot,
        Some(64),
        "tampered snapshot accepted"
    );
    let be = NodeBackend::new(b.clone());
    // transaction() cross-checks the txid against the block: NotFound.
    assert!(be.transaction(&fake).is_err());
    // GAP: receipt() serves the fabricated receipt.
    let rc = be.receipt(&fake).expect("fabricated receipt served");
    assert_eq!(rc.status, "success");
    b.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);
impl std::io::Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture(fmt: Format, f: impl FnOnce()) -> String {
    let buf = Buf::default();
    let lg = Logger::new(Filter::parse("info").unwrap(), fmt, buf.clone());
    tracing::subscriber::with_default(lg, f);
    String::from_utf8(buf.0.lock().unwrap().clone()).unwrap()
}

/// Guard: newlines / C0 / C1 controls in any string value are escaped (one event = one
/// line) in both formats.
#[test]
fn logger_never_splits_a_line_on_controls() {
    let evil = "a\nb\r\x1b[2Kc\u{85}d\u{0}e";
    for fmt in [Format::Text, Format::Json] {
        let out = capture(fmt, || {
            tracing::info!(target: "bbc_node::net", v = evil, d = ?evil, "m {}", evil);
        });
        assert_eq!(out.matches('\n').count(), 1, "{out:?}");
        assert!(!out.contains('\r') && !out.contains('\x1b') && !out.contains('\u{85}'));
    }
}

/// Fixed (node-ops-r2, N7; was INFO): `clean()` also escapes bidi controls/isolates,
/// zero-width/invisible format characters and U+2028/U+2029, in text and JSON.
#[test]
fn logger_escapes_bidi_and_unicode_line_separators() {
    let v = "x\u{202E}y\u{2028}z";
    // Text: a value without whitespace is written unquoted, so the override stays raw
    // (with whitespace it is Debug-quoted and escaped).
    let w = "x\u{202E}y";
    let text = capture(Format::Text, || tracing::info!(target: "t", w, "m"));
    assert!(
        !text.contains('\u{202E}') && text.contains("\\u{202e}"),
        "{text:?}"
    );
    let json = capture(Format::Json, || tracing::info!(target: "t", v, "m"));
    assert!(
        !json.contains('\u{202E}') && !json.contains('\u{2028}'),
        "{json:?}"
    );
}

/// Guard: `NodeConfig`'s `Debug` never shows the seed; neither does a range error.
#[test]
fn seed_redacted_in_debug_and_validation_errors() {
    let seed = test_seed(0xab);
    let c = NodeConfig::from_toml(&format!("node_key_seed = \"{seed}\"\n")).unwrap();
    let d = format!("{c:?}");
    assert!(!d.contains(&seed) && d.contains("<redacted>"));
    let e = NodeConfig::from_toml(&format!(
        "node_key_seed = \"{seed}\"\n[rpc_limits]\nburst = 0\n"
    ))
    .unwrap_err();
    assert!(!format!("{e} {e:?}").contains(&seed));
}

/// Fixed (node-ops-r2, N4; was LOW): a TOML parse error carries only line/column and
/// the parser message (no source snippet); a `node_key_seed` line is reported as
/// "value redacted", and long hex runs are redacted.
#[test]
fn toml_parse_error_redacts_the_seed_line() {
    let seed = test_seed(0xcd);
    let e =
        NodeConfig::from_toml(&format!("node_key_seed = \"{seed}\nlisten = true\n")).unwrap_err();
    let s = format!("{e}");
    assert!(
        !format!("{s} {e:?}").contains(&seed[..16]),
        "parse error echoes the seed"
    );
    assert!(s.contains("line 1"), "{s}");
}

async fn admin_peers(app: &axum::Router, xff: bool) -> serde_json::Value {
    let mut r = Request::post("/rpc")
        .header("content-type", "application/json")
        .header("host", "127.0.0.1");
    if xff {
        r = r
            .header("x-forwarded-for", "203.0.113.50")
            .header("forwarded", "for=203.0.113.50");
    }
    let req = r
        .body(Body::from(
            r#"{"jsonrpc":"2.0","id":1,"method":"admin_peers"}"#,
        ))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
    serde_json::from_slice(&body).unwrap()
}

/// Gap (LOW now, fix before public testnet): loopback privileges are keyed on the TCP
/// peer address only (server.rs:241,277,285). Headers cannot spoof it (good), but a
/// same-host reverse proxy, which server.rs:6 recommends for public nodes, turns every
/// remote client into "loopback": with `rpc_peer_list = true` remote callers get the
/// peer IP list, with writes on they get getWork/submitWork and the 1,000/s mining
/// budget, and all of them share one rate-limit key.
/// Partly fixed (e2e-r2, HoS F2 of review-5e650aa): a request carrying Forwarded /
/// X-Forwarded-For / X-Real-IP is never local, so a proxy that adds them no longer
/// leaks the privileges. A transparent proxy that adds no header still does: that case
/// stays pinned here (N3: no same-host proxy).
#[tokio::test]
async fn finding_loopback_proxy_inherits_loopback_privileges() {
    let b = Arc::new(MockBackend::new(ChainParams::regtest()).unwrap());
    let cfg = ServerConfig {
        api: ApiConfig {
            peer_list: true,
            ..ApiConfig::default()
        },
        ..ServerConfig::default()
    };
    let l: SocketAddr = "127.0.0.1:8645".parse().unwrap();
    let proxy = router(b.clone(), &cfg, l).layer(MockConnectInfo(
        "127.0.0.1:40123".parse::<SocketAddr>().unwrap(),
    ));
    let r = admin_peers(&proxy, true).await;
    assert!(
        r["result"].is_null() && r["error"].is_object(),
        "proxied request with forwarding headers must not be local: {r}"
    );
    let r = admin_peers(&proxy, false).await;
    // Pre-beta latch (HoS E2R-a/E3-a residual): the forwarding-header request above proved a
    // proxy is in front of this listener, so header-less requests on it are no longer local
    // until restart (before the latch this pinned N3 as still local).
    assert!(
        r["result"].is_null() && r["error"].is_object(),
        "latched listener: header-less request is not local: {r}"
    );
    // N3 residual: a fresh listener that has never seen a forwarding header (a transparent
    // same-host proxy that adds none) still treats header-less loopback requests as local.
    let fresh = router(b.clone(), &cfg, l).layer(MockConnectInfo(
        "127.0.0.1:40124".parse::<SocketAddr>().unwrap(),
    ));
    let r = admin_peers(&fresh, false).await;
    assert!(
        r["result"]["peers"].is_array(),
        "fresh listener: header-less same-host proxy still looks local (N3 residual): {r}"
    );
    // Guard: a genuinely remote TCP peer is refused even with spoofed headers.
    let remote = router(b, &cfg, l).layer(MockConnectInfo(
        "203.0.113.9:40000".parse::<SocketAddr>().unwrap(),
    ));
    let r = admin_peers(&remote, true).await;
    assert!(r["result"].is_null() && r["error"].is_object(), "{r}");
}

/// Fixed (node-ops-r2, N1; was MEDIUM): RateLimited is no longer scored. Requested data
/// is credited against the request ledger, an over-budget peer is throttled (reads paused)
/// and, past `OVERRUN_LIMIT`, disconnected with a cool-down but never banned. Bans stay for
/// provably invalid data. Regression: bbc-node tests/net.rs `*_with_default_limits_bans_nobody`.
#[test]
fn rate_limited_is_not_scored() {
    use bbc_p2p::policy::{BAN_THRESHOLD, Violation, penalty};
    assert_eq!(
        penalty(Violation::RateLimited),
        0,
        "RateLimited must not score"
    );
    assert!(
        penalty(Violation::InvalidPow) >= BAN_THRESHOLD,
        "invalid data still bans"
    );
    assert!(bbc_node::net::OVERRUN_LIMIT.as_secs() >= 5);
    assert!(bbc_node::net::OVERRUN_COOLDOWN.as_secs() >= 30);
}

/// Fixed (node-ops-r2, N2; was LOW-MEDIUM): recovery now also installs the older kept
/// persistent snapshots on the recovered chain (verified like the loaded one) as reorg
/// bases. Original gap: after a snapshot restart the node held only
/// one in-memory reorg base (the installed snapshot, chain.rs:1277), while a node that
/// never restarted holds a base every `snapshot_interval` back to `max_reorg_depth`. A
/// reorg whose fork point is below the installed snapshot (possible within the
/// 1,000-block cap: the default persistent interval is 500) makes `state_at`
/// (chain.rs:626) replay **from genesis** under the chain lock: O(chain) stall,
/// i.e. the L5 cost comes back on the reorg path. Older persistent snapshots on disk are
/// not used as bases. Fix: seed `self.snapshots` from every kept persistent snapshot
/// (or load one lazily in `state_at`), and keep `state_snapshots_kept *
/// state_snapshot_interval >= max_reorg_depth` (validate it).
#[tokio::test]
async fn restart_seeds_older_reorg_bases() {
    let dir = test_dir("bases");
    let g = unix_now() - SPACING * 210;
    let mut c0 = conf(&dir, g, false);
    c0.limits.snapshot_interval = 16;
    let a = Node::new(c0.clone()).unwrap();
    grow(&a, g, N);
    let before = a.chain.lock().unwrap().snapshot_count();
    assert!(before >= 4, "{before}");
    a.shutdown();
    drop(a);
    let b = Node::new(c0).unwrap();
    assert_eq!(b.recovery().unwrap().0.snapshot, Some(64));
    // Persistent snapshot 48 is on disk and is now a reorg base too.
    assert!(
        FileStore::open(&dir)
            .unwrap()
            .snapshots()
            .iter()
            .any(|x| x.0 == 48)
    );
    assert_eq!(b.recovery().unwrap().0.extra_reorg_bases, 1);
    let after = b.chain.lock().unwrap().snapshot_count();
    assert!(
        after >= 2,
        "older on-disk snapshot seeded as a reorg base: {after}"
    );
    // Default config does not tie persistent coverage to the reorg cap.
    let l = bbc_node::Limits::default();
    assert!(
        (l.state_snapshots_kept as u64) * l.state_snapshot_interval >= l.max_reorg_depth,
        "kept * interval covers the reorg cap by default"
    );
    b.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Guard (soak fix 97ac952): connect/disconnect lines are budgeted. A flood of 10,000
/// events in one instant yields `burst` lines; one second later `per_sec` more, and the
/// next allowed line reports the exact suppressed count.
#[test]
fn log_budget_bounds_a_reconnect_flood() {
    use bbc_node::logging::Budget;
    let b = Budget::new(5.0, 50.0);
    let t0 = std::time::Instant::now();
    let allowed = (0..10_000).filter(|_| b.allow_at(t0).is_some()).count();
    assert_eq!(allowed, 50);
    let t1 = t0 + std::time::Duration::from_secs(1);
    let first = b.allow_at(t1);
    assert_eq!(first, Some(10_000 - 50));
    let more = (0..1_000).filter(|_| b.allow_at(t1).is_some()).count();
    assert_eq!(more, 4);
}
