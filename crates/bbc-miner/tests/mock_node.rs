//! End-to-end: the `bbc-miner` binary mines against the real `bbc-rpc` HTTP server (mock
//! chain backend whose `bbc_submitWork` verifies the header with `bbc-pow`), on regtest
//! (dev PoW) and on testnet ProgPoW at a low target. Every telemetry line is validated
//! against `telemetry.schema.json`, and the exit codes for the documented failure modes
//! are checked.
#![allow(
    clippy::panic,
    missing_docs,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use bbc_crypto::{Address, Network};
use bbc_types::U256;
use bbc_types::params::ChainParams;
use common::*;
use serde_json::Value;

fn events<'a>(lines: &'a [Value], kind: &str) -> Vec<&'a Value> {
    lines.iter().filter(|l| l["event"] == kind).collect()
}

fn check_schema(lines: &[Value]) {
    let s = schema();
    for l in lines {
        validate(&s, l).unwrap_or_else(|e| panic!("telemetry line fails schema: {e}\n{l}"));
    }
}

#[test]
fn regtest_mines_three_blocks_end_to_end() {
    let node = PowNode::new(ChainParams::regtest(), U256::MAX.wrapping_shr(12));
    let url = serve(node.clone(), true);
    let addr = Address([0x42; 32]).encode(Network::Regtest);
    let (code, lines, err) = run_miner(&[
        "mine",
        "--address",
        &addr,
        "--rpc",
        &url,
        "--json",
        "--max-blocks",
        "3",
        "--threads",
        "2",
        "--poll-ms",
        "200",
    ]);
    assert_eq!(code, 0, "stderr: {err}\n{lines:?}");
    check_schema(&lines);
    assert_eq!(lines[0]["event"], "start");
    assert_eq!(lines[0]["algo"], "dev-sha3");
    assert_eq!(
        events(&lines, "submit")
            .iter()
            .filter(|e| e["status"] == "accepted")
            .count(),
        3
    );
    assert_eq!(lines.last().unwrap()["event"], "stop");
    assert_eq!(lines.last().unwrap()["reason"], "max_blocks");
    let st = node.state.lock().unwrap();
    assert_eq!(st.blocks.len(), 3);
    // The node re-verified each header with bbc-pow, and they chain.
    let v = bbc_pow::verifier_for(&ChainParams::regtest()).unwrap();
    for (i, b) in st.blocks.iter().enumerate() {
        assert!(v.verify(b).is_ok());
        assert_eq!(b.height, i as u64 + 1);
        if i > 0 {
            assert_eq!(b.prev_id, st.blocks[i - 1].id());
        }
    }
}

#[test]
fn testnet_progpow_low_target_end_to_end() {
    let node = PowNode::new(ChainParams::testnet(), U256::MAX.wrapping_shr(5));
    let url = serve(node.clone(), true);
    let addr = Address([0x24; 32]).encode(Network::Testnet);
    let (code, lines, err) = run_miner(&[
        "mine",
        "--address",
        &addr,
        "--rpc",
        &url,
        "--json",
        "--max-blocks",
        "1",
    ]);
    assert_eq!(code, 0, "stderr: {err}\n{lines:?}");
    check_schema(&lines);
    assert_eq!(lines[0]["algo"], "progpow-0.9.4-bbc");
    let job = events(&lines, "job")[0];
    assert_eq!(job["epoch"], 0);
    assert_eq!(job["period"], 0);
    let st = node.state.lock().unwrap();
    assert_eq!(st.blocks.len(), 1);
    let v = bbc_pow::verifier_for(&ChainParams::testnet()).unwrap();
    assert!(
        v.verify(&st.blocks[0]).is_ok(),
        "ProgPoW header must verify"
    );
}

#[test]
fn node_with_writes_disabled_is_a_fatal_rpc_error() {
    let node = PowNode::new(ChainParams::regtest(), U256::MAX.wrapping_shr(4));
    let url = serve(node, false);
    let addr = Address([1; 32]).encode(Network::Regtest);
    let (code, lines, _) = run_miner(&[
        "mine",
        "--address",
        &addr,
        "--rpc",
        &url,
        "--json",
        "--max-blocks",
        "1",
    ]);
    assert_eq!(code, 5);
    check_schema(&lines);
    let e = events(&lines, "error");
    assert!(e.last().unwrap()["fatal"].as_bool().unwrap());
    assert_eq!(e.last().unwrap()["exit_code"], 5);
}

#[test]
fn unreachable_node_bad_address_and_public_host() {
    let addr = Address([1; 32]).encode(Network::Regtest);
    // Nothing listens on port 9 of loopback.
    let (code, lines, _) = run_miner(&[
        "mine",
        "--address",
        &addr,
        "--rpc",
        "http://127.0.0.1:9/rpc",
        "--json",
        "--max-retries",
        "1",
    ]);
    assert_eq!(code, 4);
    check_schema(&lines);
    assert_eq!(events(&lines, "error").len(), 2); // one retry notice, one fatal
    let main = Address([1; 32]).encode(Network::Mainnet);
    assert!(main.starts_with("bbc1"));
    if bbc_types::params::mainnet_launched() {
        // Launch build: a bbc1 address is accepted; with no node it is "unreachable".
        let (code, lines, _) = run_miner(&[
            "mine",
            "--address",
            &main,
            "--rpc",
            "http://127.0.0.1:9/rpc",
            "--json",
            "--max-retries",
            "0",
        ]);
        assert_eq!(code, 4, "mainnet address accepted in a launch build");
        check_schema(&lines);
    } else {
        let (code, lines, _) = run_miner(&["mine", "--address", &main, "--json"]);
        assert_eq!(code, 3, "mainnet is not launched");
        check_schema(&lines);
    }
    let (code, _, _) = run_miner(&["mine", "--address", "tbbc1qqqq", "--json"]);
    assert_eq!(code, 3);
    // Plain-HTTP getwork is loopback-only now (R-T6-M3): LAN and public hosts are refused,
    // and the old --allow-remote escape hatch is gone.
    for host in [
        "http://8.8.8.8:8645/rpc",
        "http://10.1.2.3:8645/rpc",
        "http://192.168.1.20:8645/rpc",
    ] {
        let (code, _, _) = run_miner(&["mine", "--address", &addr, "--rpc", host, "--json"]);
        assert_eq!(code, 3, "{host} must be refused");
    }
    let (code, _, _) = run_miner(&[
        "mine",
        "--address",
        &addr,
        "--rpc",
        "http://127.0.0.1:9/rpc",
        "--allow-remote",
        "--json",
    ]);
    assert_eq!(code, 3, "--allow-remote is refused with a config error");
    let (code, _, _) = run_miner(&["mine", "--json"]);
    assert_eq!(code, 2);
    let taddr = Address([1; 32]).encode(Network::Testnet);
    let (code, lines, _) = run_miner(&["mine", "--address", &taddr, "--backend", "cuda", "--json"]);
    if !cfg!(feature = "cuda") {
        assert_eq!(code, 7, "{lines:?}");
    }
}

#[test]
fn selftest_bench_and_kernel_check_emit_valid_telemetry() {
    let (code, lines, err) = run_miner(&["selftest", "--json"]);
    assert_eq!(code, 0, "{err}");
    check_schema(&lines);
    assert_eq!(lines.last().unwrap()["ok"], true);
    let (code, lines, _) = run_miner(&["bench", "--algo", "dev", "--seconds", "0.2", "--json"]);
    assert_eq!(code, 0);
    check_schema(&lines);
    assert!(lines[0]["hashrate"].as_f64().unwrap() > 0.0);
    let (code, lines, _) = run_miner(&[
        "kernel", "--check", "--height", "15000", "--cases", "2", "--json",
    ]);
    assert_eq!(code, 0);
    check_schema(&lines);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_bbc-miner"))
        .args(["kernel", "--backend", "opencl", "--height", "4"])
        .output()
        .unwrap();
    let src = String::from_utf8(out.stdout).unwrap();
    assert!(src.contains("__kernel") && src.contains("prog_seed=1 "));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_bbc-miner"))
        .args(["info", "--json"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["algo"], "progpow-0.9.4-bbc");
}

/// R-T6-M3: a node whose template pays another address is refused before any hashing.
#[test]
fn template_paying_someone_else_is_refused() {
    let node = PowNode::new(ChainParams::regtest(), U256::MAX.wrapping_shr(4));
    node.evil.lock().unwrap().thief = Some(Address([0x66; 32]));
    let url = serve(node.clone(), true);
    let addr = Address([1; 32]).encode(Network::Regtest);
    let (code, lines, _) = run_miner(&[
        "mine",
        "--address",
        &addr,
        "--rpc",
        &url,
        "--json",
        "--max-blocks",
        "1",
    ]);
    assert_eq!(code, 3, "{lines:?}");
    check_schema(&lines);
    assert!(events(&lines, "job").is_empty(), "must not start mining");
    assert_eq!(node.state.lock().unwrap().submissions, 0);
}

/// R-T6-M3: wrong `--genesis-hash` (or a node on another chain) is a config error.
#[test]
fn genesis_mismatch_is_refused() {
    let node = PowNode::new(ChainParams::regtest(), U256::MAX.wrapping_shr(4));
    let url = serve(node, true);
    let addr = Address([1; 32]).encode(Network::Regtest);
    let (code, lines, _) = run_miner(&[
        "mine",
        "--address",
        &addr,
        "--rpc",
        &url,
        "--json",
        "--max-blocks",
        "1",
        "--genesis-hash",
        &"00".repeat(32),
    ]);
    assert_eq!(code, 3, "{lines:?}");
    let good = bbc_crypto::tagged_hash(TEST_GENESIS, &[]).to_hex();
    let node = PowNode::new(ChainParams::regtest(), U256::MAX.wrapping_shr(4));
    let url = serve(node, true);
    let (code, lines, err) = run_miner(&[
        "mine",
        "--address",
        &addr,
        "--rpc",
        &url,
        "--json",
        "--max-blocks",
        "1",
        "--genesis-hash",
        &good,
    ]);
    assert_eq!(code, 0, "{err}\n{lines:?}");
}

/// R-T6-L6: a failed submit is retried and mining continues instead of exiting.
#[test]
fn failed_submits_are_retried_and_mining_continues() {
    let node = PowNode::new(ChainParams::regtest(), U256::MAX.wrapping_shr(10));
    // 4 attempts per solution: the first solution is dropped, the second gets through on
    // its 3rd attempt.
    node.evil.lock().unwrap().failing_submits = 6;
    let url = serve(node.clone(), true);
    let addr = Address([1; 32]).encode(Network::Regtest);
    let (code, lines, err) = run_miner(&[
        "mine",
        "--address",
        &addr,
        "--rpc",
        &url,
        "--json",
        "--max-blocks",
        "1",
        "--threads",
        "2",
        "--poll-ms",
        "200",
    ]);
    assert_eq!(code, 0, "{err}\n{lines:?}");
    check_schema(&lines);
    let errs = events(&lines, "error");
    assert!(errs.len() >= 6, "{errs:?}");
    assert!(errs.iter().all(|e| e["fatal"] == false));
    assert_eq!(node.state.lock().unwrap().blocks.len(), 1);
}
