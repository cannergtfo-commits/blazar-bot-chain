//! Security recheck of 82b2557 (fix/fork-rejoin), round 3. Regtest on loopback only; nothing
//! touches mainnet.
//!
//! FR3-1 (design, expected to FAIL on 82b2557): the node-wide cap of 10 evictions per 60 s is
//! spent by anyone who completes the handshake, including an attacker evicting its own earlier
//! connections. Once spent, an honest newcomer from a fresh address and node id cannot evict
//! for the rest of the window, and the attacker needs only 10 handshakes per window.
//!
//! FR3-2 (expected to FAIL on 82b2557): while slots are free and fewer than 33 handshakes are
//! pending, no Retry is sent, and each unvalidated Initial takes a pending slot of its (possibly
//! spoofed) source IP. Eight Initials claiming a victim's IP fill that IP's per-IP cap
//! (`max_pending_handshakes_per_ip` = 8) for HANDSHAKE_TIMEOUT, and the real owner of the IP is
//! refused. The spoofing is emulated with a UDP relay that sends from the victim's address and
//! never reads the replies.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use bbc_node::NodeConfig;
use bbc_node::net;
use bbc_node::node::Node;
use bbc_p2p::transport::{SERVER_NAME, endpoint};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn cfg(seed: u8, bind: &str) -> NodeConfig {
    NodeConfig {
        p2p_bind: bind.parse().unwrap(),
        rpc: false,
        default_seeds: false,
        node_key_seed: Some(hex::encode([seed; 32])), // public test constant
        ..NodeConfig::default()
    }
}

async fn wait_for(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let end = tokio::time::Instant::now() + Duration::from_secs(secs);
    while tokio::time::Instant::now() < end {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

fn peers(n: &Node) -> usize {
    n.net.lock().unwrap().peers.len()
}

fn has_peer(b: &Node, id: &bbc_p2p::handshake::NodeId) -> bool {
    b.net
        .lock()
        .unwrap()
        .peers
        .values()
        .any(|p| p.node_id == *id)
}

/// B (3 inbound slots) holds P0 (protected, oldest) and two honest peers. An attacker with
/// ten loopback addresses and ten fresh node ids connects once each (every connection evicts
/// the previous one, so the attacker burns the budget on its own peers). An honest newcomer
/// then tries from yet another address with yet another id and is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fr3_1_attacker_spends_the_eviction_budget_and_an_honest_newcomer_cannot_evict() {
    let mut cb = cfg(0xC0, "127.0.0.1:0");
    cb.limits.max_inbound = 3;
    let b = Node::new(cb).unwrap();
    let (b_addr, _eb) = net::start(b.clone()).unwrap();
    let mut keep = Vec::new();
    for (seed, bind) in [
        (0xC1u8, "127.0.0.4:0"),
        (0xC2, "127.0.0.3:0"),
        (0xC3, "127.0.0.2:0"),
    ] {
        let mut c = cfg(seed, bind);
        c.seeds = vec![b_addr];
        let n = Node::new(c).unwrap();
        keep.push((n.clone(), net::start(n).unwrap()));
        let bb = b.clone();
        let want = keep.len();
        wait_for("honest peer connected", 20, || peers(&bb) == want).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let start = Instant::now();
    // Ten attacker nodes in ONE network group (127.0/16, like the honest peers above). With
    // the per-group share only the first MAX_EVICTIONS_PER_GROUP can evict; the rest are
    // refused (close code 5), so do not wait for them to be admitted.
    for i in 1..=10u8 {
        let x = Node::new(cfg(0xD0 + i, &format!("127.0.1.{i}:0"))).unwrap();
        let (_xa, ex) = net::start(x.clone()).unwrap();
        let _ = net::dial(x.clone(), &ex, b_addr).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        keep.push((x, (_xa, ex)));
    }
    let (ev, left, atk_group_ev) = {
        let n = b.net.lock().unwrap();
        let now = Instant::now();
        (
            n.evictions,
            n.eviction_budget_left(now),
            n.group_evictions(&"127.0.1.1".parse().unwrap(), now),
        )
    };
    eprintln!(
        "FR3-1: {ev} evictions in {:?}; budget left: {left}",
        start.elapsed()
    );

    // Only the attacker group's evictions count against its per-group share.
    assert!(
        atk_group_ev <= bbc_node::net::MAX_EVICTIONS_PER_GROUP as usize,
        "the attacker group caused {atk_group_ev} evictions in one window ({ev} in total)"
    );
    // The honest newcomer is in another network group (127.9/16): an attacker that owns
    // one group cannot starve it.
    let mut ch = cfg(0xF0, "127.9.1.1:0");
    ch.seeds = vec![b_addr];
    let h = Node::new(ch).unwrap();
    let _eh = net::start(h.clone()).unwrap();
    let h_id = h.identity.id();
    let mut joined = false;
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < end && start.elapsed() < Duration::from_secs(50) {
        if has_peer(&b, &h_id) {
            joined = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    eprintln!(
        "FR3-1: honest newcomer joined={joined} after {:?}",
        start.elapsed()
    );
    assert!(
        joined,
        "FR3-1: {ev} evictions (attacker evicting its own connections) used the node-wide budget; an honest newcomer from a fresh IP and id could not evict (budget left: {left})"
    );
}

/// B has free slots. A relay sends eight QUIC Initials (eight connections) from 127.0.0.9 and
/// ignores everything B answers, as eight spoofed Initials would. The real node on 127.0.0.9
/// is then refused; a node on 127.0.0.10 is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fr3_2_spoofed_initials_exhaust_a_victim_ips_pending_slots() {
    let b = Node::new(cfg(0xE0, "127.0.0.1:0")).unwrap();
    let (b_addr, _eb) = net::start(b.clone()).unwrap();

    let relay_in = tokio::net::UdpSocket::bind("127.0.0.200:0").await.unwrap();
    let relay_addr = relay_in.local_addr().unwrap();
    let relay_out = tokio::net::UdpSocket::bind("127.0.0.9:0").await.unwrap(); // the "victim" IP
    relay_out.connect(b_addr).await.unwrap();
    let relay_out = Arc::new(relay_out);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, _)) = relay_in.recv_from(&mut buf).await {
            let _ = relay_out.send(&buf[..n]).await;
        }
    });
    let cl = endpoint("127.0.0.201:0".parse().unwrap(), Duration::from_secs(30)).unwrap();
    for _ in 0..8 {
        let c = cl.connect(relay_addr, SERVER_NAME).unwrap();
        tokio::spawn(async move {
            let _ = c.await;
        });
    }
    tokio::time::sleep(Duration::from_millis(700)).await;
    let (pending, victim_slots) = {
        let n = b.net.lock().unwrap();
        (
            n.pending_total,
            n.pending_inbound
                .get(&"127.0.0.9".parse().unwrap())
                .copied()
                .unwrap_or(0),
        )
    };
    eprintln!("FR3-2: pending_total={pending}, pending slots held by 127.0.0.9: {victim_slots}");

    let honest = |seed: u8, bind: &str| {
        let n = Node::new(cfg(seed, bind)).unwrap();
        let (_a, ep) = net::start(n.clone()).unwrap();
        (n, ep)
    };
    let (other, other_ep) = honest(0xE2, "127.0.0.10:0");
    assert!(
        net::dial(other.clone(), &other_ep, b_addr).await,
        "control node joins"
    );
    let (victim, victim_ep) = honest(0xE1, "127.0.0.9:0");
    let ok = net::dial(victim.clone(), &victim_ep, b_addr).await;
    eprintln!("FR3-2: real node on the victim IP connected={ok}");
    assert!(
        ok,
        "FR3-2: {victim_slots} unvalidated Initials claiming 127.0.0.9 filled its per-IP pending cap; the real node there was refused"
    );
}
