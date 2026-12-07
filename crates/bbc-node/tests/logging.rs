//! Structured logs end to end: one process-wide JSON logger captures what a running node
//! reports (snapshot save / load, peers, handshake failures, bans with reasons, reorgs
//! with depth, mempool evictions), and the node key seed never appears.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

mod common;

use bbc_crypto::sig::contexts;
use bbc_node::logging::{Filter, Format, Logger};
use bbc_node::node::Node;
use bbc_node::{NodeConfig, net};
use bbc_p2p::codec::Message;
use bbc_p2p::handshake::{NodeIdentity, Role};
use bbc_p2p::transport::{SERVER_NAME, endpoint, handshake};
use bbc_types::{Action, Amount, Hash32, Network, SignedTx, TxBody, Witness};
use common::*;
use serde_json::Value;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Buf {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
    fn events(&self) -> Vec<Value> {
        self.text()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
            .collect()
    }
    fn find(&self, msg: &str) -> Vec<Value> {
        self.events()
            .into_iter()
            .filter(|e| e["msg"] == msg)
            .collect()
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

fn tx_with_fee(n: &Node, from: &User, nonce: u64, prio: u128) -> SignedTx {
    let (p, g) = {
        let c = n.chain.lock().unwrap();
        (c.params().clone(), c.genesis_id())
    };
    let body = TxBody {
        chain_id: p.chain_id,
        sender: from.addr,
        nonce,
        valid_until: 1_000_000,
        gas_limit: 1_000_000,
        max_fee_per_gas: p.min_base_fee * 4 + prio,
        max_priority_fee_per_gas: prio,
        action: Action::Transfer {
            to: payout(9),
            amount: Amount(1),
        },
        max_storage_deposit: 0,
    };
    let sig = from
        .kp
        .sign_deterministic(body.signing_message(&g).as_bytes(), contexts::TX)
        .unwrap();
    SignedTx {
        body,
        witness: Witness {
            scheme: 1,
            public_key: Some(from.kp.public_key()),
            signature: sig,
        },
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_events_are_logged_without_secrets() {
    let buf = Buf::default();
    tracing::subscriber::set_global_default(Logger::new(
        Filter::parse("debug").unwrap(),
        Format::Json,
        buf.clone(),
    ))
    .unwrap();
    let seed_hex = hex::encode([0x5Au8; 32]);
    let dir = std::env::temp_dir().join(format!("bbc-logging-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut ca = NodeConfig {
        data_dir: Some(dir.clone()),
        node_key_seed: Some(seed_hex.clone()),
        ..cfg(70)
    };
    ca.limits.state_snapshot_interval = 16;

    // Snapshot saved, then loaded at restart.
    {
        let a = Node::new(ca.clone()).unwrap();
        mine(&a, 17, 1).await;
    }
    let saved = buf.find("state snapshot saved");
    assert_eq!(saved.len(), 1, "{}", buf.text());
    assert_eq!(saved[0]["height"], 16);
    assert_eq!(saved[0]["target"], "bbc_node::snapshot");
    let a = Node::new(ca.clone()).unwrap();
    let loaded = buf.find("state snapshot loaded");
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0]["snapshot_height"], 16);
    assert_eq!(loaded[0]["tail_replayed"], 1);
    assert_eq!(loaded[0]["height"], 17);
    let (a_addr, a_ep) = net::start(a.clone()).unwrap();

    // Peer connect + reorg with depth: B has a heavier chain (20 blocks) from genesis.
    let b = node(71);
    mine(&b, 20, 2).await;
    let (_b_addr, b_ep) = net::start(b.clone()).unwrap();
    assert!(net::dial(b.clone(), &b_ep, a_addr).await);
    let (x, y) = (a.clone(), b.clone());
    wait_for("reorg", 30, || x.tip() == y.tip()).await;
    let connected = buf.find("peer connected");
    assert!(connected.len() >= 2, "{connected:?}");
    assert!(
        connected.iter().any(|e| e["dir"] == "in") && connected.iter().any(|e| e["dir"] == "out")
    );
    let reorg = buf.find("chain reorganized");
    assert_eq!(reorg.len(), 1, "{reorg:?}");
    assert_eq!(reorg[0]["depth"], 17);
    assert_eq!(reorg[0]["fork_height"], 0);
    // Switched as soon as the downloaded part of the branch carried more work.
    assert!(reorg[0]["new_height"].as_u64().unwrap() > 17);
    assert_eq!(reorg[0]["old_height"], 17);

    // Ban with its reason: a peer sends a header with bad PoW.
    let (_, t) = a.work(payout(1)).unwrap();
    let mut bad = t.block.header.clone();
    solve(&a, &mut bad);
    bad.mix_hash = Hash32([0xEE; 32]);
    let attacker = NodeIdentity::from_seed(&[0x78; 32]);
    let mut hello = a.hello();
    hello.nonce ^= 0xFFFF;
    hello.best_height = 0;
    let ep = endpoint("127.0.0.1:0".parse().unwrap(), Duration::from_secs(10)).unwrap();
    let conn = ep.connect(a_addr, SERVER_NAME).unwrap().await.unwrap();
    let mut est = handshake(
        &conn,
        Role::Dialer,
        &attacker,
        &hello,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    wait_for("attacker admitted", 10, || peers(&x) == 2).await;
    assert!(est.send.send(&Message::Headers(vec![bad])).await);
    wait_for("ban", 10, || x.net.lock().unwrap().bans_issued == 1).await;
    let ban = buf.find("peer banned");
    assert_eq!(ban.len(), 1);
    assert_eq!(ban[0]["level"], "WARN");
    assert_eq!(ban[0]["reason"], "InvalidPow");
    assert_eq!(ban[0]["by"], "node_id");
    wait_for("disconnect logged", 10, || {
        buf.find("peer disconnected")
            .iter()
            .any(|e| e["reason"] == "banned")
    })
    .await;

    // Handshake failure with the reason (different genesis).
    let other = Node::new(NodeConfig {
        genesis_timestamp: 1_767_225_601,
        ..cfg(72)
    })
    .unwrap();
    let (_, o_ep) = net::start(other.clone()).unwrap();
    let _ = net::dial(other.clone(), &o_ep, a_addr).await;
    wait_for("handshake failure logged", 15, || {
        buf.find("handshake failed")
            .iter()
            .any(|e| e["error"] == "genesis mismatch")
    })
    .await;

    // Mempool eviction (a one-slot pool on a separate node).
    let mut cm = cfg(73);
    cm.limits.mempool_txs = 1;
    cm.genesis_alloc.push((
        user(2).addr.encode(Network::Regtest),
        "1000000000000000000000".into(),
    ));
    let m = Node::new(cm).unwrap();
    m.submit_tx(tx_with_fee(&m, &user(1), 0, 1_000_000_000), None)
        .unwrap();
    m.submit_tx(tx_with_fee(&m, &user(2), 0, 50_000_000_000), None)
        .unwrap();
    let ev = buf.find("mempool full: evicted lower-fee transactions");
    assert_eq!(ev.len(), 1, "{}", buf.text());
    assert_eq!(ev[0]["evicted"], 1);

    // Shutdown: disconnects are logged with the reason.
    b.shutdown();
    wait_for("shutdown disconnect", 10, || {
        buf.find("peer disconnected")
            .iter()
            .any(|e| e["reason"] == "shutdown")
    })
    .await;

    // Every line is valid JSON with the fixed keys, and no secret ever appears.
    let all = buf.events();
    assert!(all.iter().all(|e| e["ts"].is_string()
        && e["level"].is_string()
        && e["target"].is_string()
        && e["msg"].is_string()));
    let text = buf.text();
    assert!(!text.contains(&seed_hex));
    assert!(!text.contains(&hex::encode([0x78u8; 32])));
    assert!(!text.to_lowercase().contains("node_key_seed"));
    drop((a_ep, b_ep, o_ep, ep));
    let _ = std::fs::remove_dir_all(&dir);
}
