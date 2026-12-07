//! Recheck of the reorg-guard merge into main (f54912d) plus RG3-1 (e79947a).
//! Defense-in-depth only. No production-crate edits.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(root().join(rel)).unwrap()
}

/// Merge kept main's `admin_peers` loopback exemption and added the operator-methods
/// exemption, which still requires loopback and no forwarding header. A second check
/// refuses operator methods when forwarded, even for an admin token. The handler
/// re-checks `operator_methods`.
#[test]
fn merge_keeps_admin_peers_loopback_and_adds_operator_clause() {
    let api = read("crates/bbc-rpc/src/api.rs");
    assert!(
        api.contains("!(m.name == \"admin_peers\" && self.cfg.peer_list && caller.loopback)"),
        "main's admin_peers loopback clause is missing"
    );
    let op = api
        .split("!(OPERATOR_METHODS.contains(&m.name)")
        .nth(1)
        .expect("operator exemption");
    let op = &op[..op.find(')').unwrap_or(op.len()).min(400)];
    assert!(op.contains("self.cfg.operator_methods"), "{op}");
    assert!(op.contains("caller.loopback"), "{op}");
    assert!(op.contains("!caller.forwarded"), "{op}");
    assert!(
        api.contains("if OPERATOR_METHODS.contains(&m.name) && caller.forwarded"),
        "forwarded operator calls must be refused even with an admin token"
    );
    assert!(
        api.contains("Operator methods need the explicit opt-in even with an admin token"),
        "handler opt-in check missing"
    );
    // rpc_bind never enables operator methods; only the operator listener does.
    let rpc = read("crates/bbc-node/src/rpc.rs");
    let bind = rpc.split("pub fn server_config").nth(1).unwrap();
    let bind = &bind[..bind.find("pub fn operator_server_config").unwrap()];
    assert!(bind.contains("sc.api.operator_methods = false"));
    let opcfg = rpc.split("pub fn operator_server_config").nth(1).unwrap();
    assert!(opcfg.contains("sc.api.operator_methods = cfg.rpc_operator_methods"));
}

/// The wave3-r4 finding tests that were still named `finding_*` on the reorg rebase
/// are the flipped (fixed) names from main, and the file matches main.
#[test]
fn wave3_finding_tests_left_unflipped_on_the_rebase_are_flipped_after_merge() {
    let t = read("tests/adversarial/tests/wave3_r4_review.rs");
    assert!(t.contains("async fn rest_fees_with_tx_is_charged_ten("));
    assert!(t.contains("fn estimate_fee_omits_deposit_for_a_failed_dry_run("));
    assert!(!t.contains("fn finding_rest_fees_with_tx_is_still_charged_one("));
    assert!(!t.contains("fn finding_estimate_fee_reports_zero_deposit_for_a_failed_dry_run("));
    let server = read("crates/bbc-rpc/src/server.rs");
    assert!(server.contains("Review W3R5-a: charge one token on REST request-shape errors"));
    assert!(server.contains("fn rest_charge_one("));
    assert!(server.contains("loopback: self.is_local(peer, headers),"));
    assert!(server.contains("forwarded: forwarded(headers),"));
    let docs = read("crates/bbc-rpc/src/docs.rs");
    assert!(
        docs.contains("a failed run whose needed figure would be a misleading 0"),
        "W3R5-b estimateFee docs missing"
    );
}

/// W3R4-c: ATOMIC-SWAPS HT-c no longer uses a "20 blocks" confirmation floor.
/// DECISIONS still carries the pre-merge "Deferred to the reorg-guard merge" note
/// that quotes that stale line (RG4-a, INFO).
#[test]
fn atomic_swaps_ht_c_uses_recommended_confirmations() {
    let doc = read("docs/ATOMIC-SWAPS.md");
    assert!(
        !doc.contains("20 blocks in the defaults above"),
        "stale HT-c floor is back in ATOMIC-SWAPS"
    );
    assert!(doc.contains("recommended_confirmations"));
    let dec = read("docs/DECISIONS.md");
    // RG4-a: the decision note is closed now that the reorg-guard merge landed.
    assert!(
        !dec.contains("Deferred to the reorg-guard merge"),
        "stale deferred W3R4-c note is still in DECISIONS"
    );
    assert!(
        dec.contains("Done (fixed in the reorg-guard merge)"),
        "DECISIONS should mark W3R4-c done"
    );
    assert_eq!(
        dec.matches("### W3-15").count(),
        1,
        "duplicate ### W3-15 heading"
    );
}

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "bbc-rg4-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn mkfifo(p: &Path) {
    let st = Command::new("mkfifo").arg(p).status().expect("mkfifo");
    assert!(st.success(), "{st}");
}

/// Public persist API: a FIFO at the read path is refused (lstat) and a write whose
/// temp name is a FIFO does not hang. `write_atomic` unlinks a stale temp first, so
/// this checks the public write path completes; the open-flags race is covered by the
/// crate unit test `persist_open_refuses_a_fifo_swapped_in_without_hanging`.
#[cfg(unix)]
#[test]
fn persist_public_api_refuses_fifo_and_write_does_not_hang() {
    let d = tmp("fifo");
    let path = d.join("reorg-operator");
    mkfifo(&path);
    let (tx, rx) = std::sync::mpsc::channel();
    let p = path.clone();
    std::thread::spawn(move || {
        let r = bbc_node::reorg_guard::read_persist_file(&p);
        let _ = tx.send(r.map(|_| ()));
    });
    let r = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("read_persist_file blocked on a FIFO");
    assert!(r.is_err(), "FIFO must be refused");

    let tmp = path.with_extension("tmp");
    mkfifo(&tmp);
    let (tx, rx) = std::sync::mpsc::channel();
    let p = path.clone();
    std::thread::spawn(move || {
        let r = bbc_node::reorg_guard::write_atomic(&p, b"operator");
        let _ = tx.send(r);
    });
    let w = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("write_atomic blocked on a FIFO temp");
    // Stale temp is removed, then a regular temp is created. Success is expected.
    assert!(w.is_ok(), "{w:?}");
    let got = bbc_node::reorg_guard::read_persist_file(&path)
        .unwrap()
        .unwrap();
    assert_eq!(got, b"operator");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{mode:o}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// Source: Unix open uses O_NOFOLLOW|O_NONBLOCK; fstat/`is_file` is before the function
/// returns, so callers cannot read or write before the regular-file check. The write
/// open requests truncate, which POSIX applies only to regular files.
#[test]
fn open_regular_nofollow_sets_nonblock_and_checks_regular_before_return() {
    let src = read("crates/bbc-node/src/reorg_guard.rs");
    let start = src.find("fn open_regular_nofollow").unwrap();
    let body = &src[start..];
    let body = &body[..body.find("\nfn not_a_usable_persist").unwrap()];
    assert!(
        body.contains("0x0002_0000 | 0x0800"),
        "linux O_NOFOLLOW|O_NONBLOCK"
    );
    assert!(
        body.contains("0x0100 | 0x0004"),
        "bsd O_NOFOLLOW|O_NONBLOCK"
    );
    let open_at = body.find("opts.open(path)").unwrap();
    let fstat_at = body.find("f.metadata()").unwrap();
    let regular_at = body.find("meta.is_file()").unwrap();
    let ok_at = body.rfind("Ok(f)").unwrap();
    assert!(open_at < fstat_at && fstat_at < regular_at && regular_at < ok_at);
    assert!(body.contains("truncate(true)"));
    // Windows: reparse point opened and refused; no O_NONBLOCK (no FIFOs).
    assert!(
        body.contains("FILE_FLAG_OPEN_REPARSE_POINT")
            || src.contains("FILE_FLAG_OPEN_REPARSE_POINT")
    );
}
