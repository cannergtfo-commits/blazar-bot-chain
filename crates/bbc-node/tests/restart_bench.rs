//! Restart-time benchmark (ignored by default; run in release):
//!
//! `BBC_BENCH_BLOCKS=50000 cargo test --release -p bbc-node --test restart_bench -- --ignored --nocapture`
//!
//! Mines `BBC_BENCH_BLOCKS` (default 5,000) empty regtest blocks into a file store, then
//! restarts the node from disk three times and prints the restart times.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects,
    clippy::cast_precision_loss
)]

mod common;

use bbc_node::NodeConfig;
use bbc_node::node::{Node, unix_now};
use common::*;
use std::time::Instant;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: run explicitly in release"]
async fn restart_time_bench() {
    let n: usize = std::env::var("BBC_BENCH_BLOCKS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5_000);
    let dir = std::env::var("BBC_BENCH_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| {
            std::env::temp_dir().join(format!("bbc-restart-bench-{}-{n}", std::process::id()))
        });
    let _ = std::fs::remove_dir_all(&dir);
    // Blocks are built on a synthetic clock, one per 30 s target spacing, ending before
    // the real clock (the MTP and future-drift rules forbid mining faster than ~6 blocks
    // per wall-clock second for long).
    let spacing = 30u64;
    let genesis = unix_now() - spacing * (n as u64 + 10);
    let c = NodeConfig {
        data_dir: Some(dir.clone()),
        genesis_timestamp: genesis,
        ..cfg(90)
    };
    let t = Instant::now();
    let tip = {
        let a = Node::new(c.clone()).unwrap();
        let pow = a.verifier.pow().clone();
        for i in 1..=n as u64 {
            let ts = genesis + spacing * i;
            let mut c = a.chain.lock().unwrap();
            let mut b = c.template(payout(1), ts).unwrap().block;
            let (nonce, out) = bbc_pow::search(pow.as_ref(), &b.header, 0, 1 << 24)
                .unwrap()
                .unwrap();
            b.header.nonce = nonce;
            b.header.mix_hash = out.mix_hash;
            c.insert_verified(b.header.clone(), ts, &a.gate).unwrap();
            let act = c.accept_block(b).unwrap();
            assert_eq!(act.connected.len(), 1);
        }
        a.tip()
    };
    println!(
        "bench: mined {n} blocks in {:.1} s",
        t.elapsed().as_secs_f64()
    );
    let mut times = Vec::new();
    for _ in 0..3 {
        let t = Instant::now();
        let a = Node::new(c.clone()).unwrap();
        let el = t.elapsed();
        assert_eq!(a.tip(), tip);
        times.push(el.as_secs_f64() * 1000.0);
    }
    times.sort_by(f64::total_cmp);
    println!(
        "bench: restart at {n} blocks: median {:.0} ms (runs {:?} ms), {:.3} ms/block",
        times[1],
        times.iter().map(|t| t.round()).collect::<Vec<_>>(),
        times[1] / n as f64
    );
    let _ = std::fs::remove_dir_all(&dir);
}
