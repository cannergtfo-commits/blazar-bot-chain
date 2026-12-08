//! Pre-beta audit @ e6f8064: probe for the `bandwidth_bound_sync_is_never_throttled`
//! flake (crates/bbc-node/tests/net.rs). Same scenario (12k blocks, 10 kB/s byte budget,
//! one block in flight), but samples progress every second and records every throttle /
//! disconnect signal, so a timeout can be attributed to CPU time vs rate limiting.
//! Ignored by default (slow); run with `--ignored --nocapture`, BBC_PROBE_N to scale.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::cast_precision_loss
)]

use bbc_node::NodeConfig;
use bbc_node::net;
use bbc_node::node::{Node, unix_now};
use bbc_types::Address;
use std::time::{Duration, Instant};

const SPACING: u64 = 30;

fn base_cfg(seed: u8, genesis: u64) -> NodeConfig {
    NodeConfig {
        p2p_bind: "127.0.0.1:0".parse().unwrap(),
        rpc: false,
        node_key_seed: Some(hex::encode([seed; 32])), // public test constant
        genesis_timestamp: genesis,
        ..NodeConfig::default()
    }
}

fn grow(a: &Node, genesis: u64, to: u64) {
    let pow = a.verifier.pow().clone();
    for h in (a.tip().0 + 1)..=to {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow probe; run explicitly"]
async fn probe_bandwidth_bound_sync() {
    let n: u64 = std::env::var("BBC_PROBE_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(12_000);
    let budget: u64 = std::env::var("BBC_PROBE_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(600);
    let g = unix_now() - SPACING * (n + 50);
    let mut ca = base_cfg(91, g);
    // Serving node's per-peer message budget (default 200/s); BBC_PROBE_A_MSGS overrides
    // it to test whether the serving side's message bucket is what paces the sync.
    if let Some(m) = std::env::var("BBC_PROBE_A_MSGS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        ca.limits.peer_msgs_per_sec = m;
    }
    eprintln!("A peer_msgs_per_sec={}", ca.limits.peer_msgs_per_sec);
    let a = Node::new(ca).unwrap();
    let t_grow = Instant::now();
    grow(&a, g, n);
    eprintln!("grow {n} blocks: {:?}", t_grow.elapsed());
    let mut cb = base_cfg(92, g);
    cb.limits.peer_bytes_per_sec = 1e4;
    cb.limits.blocks_in_flight_per_peer = 1;
    let b = Node::new(cb).unwrap();
    let (a_addr, _ea) = net::start(a.clone()).unwrap();
    let (_b_addr, eb) = net::start(b.clone()).unwrap();
    assert!(net::dial(b.clone(), &eb, a_addr).await);
    let t0 = Instant::now();
    let mut last = 0u64;
    let mut min_peers = usize::MAX;
    let mut stalls = 0u32;
    while t0.elapsed() < Duration::from_secs(budget) && b.tip().0 < n {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let h = b.tip().0;
        let (p, od, bans, refused) = {
            let s = b.net.lock().unwrap();
            (
                s.peers.len(),
                s.overrun_disconnects,
                s.bans_issued,
                s.handshakes_refused,
            )
        };
        min_peers = min_peers.min(p);
        if h == last {
            stalls += 1;
        }
        let secs = t0.elapsed().as_secs();
        if secs % 10 == 0 || h == last {
            eprintln!(
                "t={secs}s tip={h} (+{}) peers={p} overrun_disconnects={od} bans={bans} refused={refused} ibd={}",
                h - last,
                b.in_ibd()
            );
        }
        last = h;
    }
    let took = t0.elapsed();
    let (a_od, a_bans, a_peers) = {
        let s = a.net.lock().unwrap();
        (s.overrun_disconnects, s.bans_issued, s.peers.len())
    };
    eprintln!("serving node A: overrun_disconnects={a_od} bans={a_bans} peers={a_peers}");
    let s = b.net.lock().unwrap();
    eprintln!(
        "RESULT synced={}/{n} took={took:?} rate={:.1} blk/s min_peers={min_peers} stall_secs={stalls} overrun_disconnects={} bans={}",
        b.tip().0,
        b.tip().0 as f64 / took.as_secs_f64(),
        s.overrun_disconnects,
        s.bans_issued
    );
    assert_eq!((s.bans_issued, s.overrun_disconnects), (0, 0), "throttled");
    assert!(min_peers >= 1, "peer dropped during sync");
    assert!(b.tip().0 >= n, "did not finish within {budget}s");
}
