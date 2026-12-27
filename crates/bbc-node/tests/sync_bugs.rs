//! Regression tests for IBD presync stalls and late tx replies.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

mod common;

use bbc_node::node::{Node, unix_now};
use bbc_node::{NodeConfig, net};
use bbc_p2p::codec::{InvKind, MAX_HEADERS_PER_MSG, Message};
use bbc_p2p::handshake::{NodeIdentity, Role};
use bbc_p2p::transport::{SERVER_NAME, endpoint, handshake};
use bbc_types::{BlockHeader, Hash32};
use common::*;
use std::sync::Arc;
use std::time::Duration;

fn work_hex(n: &Node) -> String {
    let w = n.chain.lock().unwrap().best_work();
    format!("{w:x}")
}

fn ibd_cfg(seed: u8, min_work_hex: String, checkpoint: Option<(u64, String)>) -> NodeConfig {
    let mut c = cfg(seed);
    c.min_chain_work = Some(min_work_hex);
    c.checkpoint = checkpoint;
    c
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

fn peer_score(n: &Node) -> u32 {
    n.net
        .lock()
        .unwrap()
        .peers
        .values()
        .map(|p| p.score)
        .max()
        .unwrap_or(0)
}

fn headers_of(n: &Node) -> Vec<BlockHeader> {
    active_blocks(n).into_iter().map(|b| b.header).collect()
}

/// Fast long chain: genesis far enough in the past that 1-second timestamps stay behind
/// the clock (same trick as `bandwidth_bound_sync_is_never_throttled`).
fn long_chain(seed: u8, n: u64) -> Arc<Node> {
    const SPACING: u64 = 30;
    let g = unix_now() - SPACING * (n + 50);
    let mut c = cfg(seed);
    c.genesis_timestamp = g;
    let a = Node::new(c).unwrap();
    let pow = a.verifier.pow().clone();
    for h in 1..=n {
        let ts = g + SPACING * h;
        let mut chain = a.chain.lock().unwrap();
        let mut b = chain.template(payout(3), ts).unwrap().block;
        let (nonce, o) = bbc_pow::search(pow.as_ref(), &b.header, 0, 1 << 24)
            .unwrap()
            .unwrap();
        b.header.nonce = nonce;
        b.header.mix_hash = o.mix_hash;
        chain
            .insert_verified(b.header.clone(), ts, &a.gate)
            .unwrap();
        chain.accept_block(b).unwrap();
    }
    a
}

struct Raw {
    est: bbc_p2p::transport::Established,
    _ep: quinn::Endpoint,
    _conn: quinn::Connection,
}

async fn raw_dial(target: &Node, addr: std::net::SocketAddr, seed: u8) -> Raw {
    let id = NodeIdentity::from_seed(&[seed; 32]);
    let mut hello = target.hello();
    hello.nonce ^= 0xA5A5;
    hello.best_height = 0;
    let ep = endpoint("127.0.0.1:0".parse().unwrap(), Duration::from_secs(10)).unwrap();
    let conn = ep.connect(addr, SERVER_NAME).unwrap().await.unwrap();
    let est = handshake(&conn, Role::Dialer, &id, &hello, Duration::from_secs(10))
        .await
        .unwrap();
    Raw {
        est,
        _ep: ep,
        _conn: conn,
    }
}

async fn recv_timeout(raw: &mut Raw, ms: u64) -> Option<Message> {
    tokio::time::timeout(Duration::from_millis(ms), raw.est.recv.recv())
        .await
        .ok()
        .and_then(|r| r.ok())
}

async fn wait_getheaders(raw: &mut Raw) -> bool {
    for _ in 0..40 {
        if let Some(Message::GetHeaders { .. }) = recv_timeout(raw, 250).await {
            return true;
        }
    }
    false
}

async fn serve_blocks(raw: &mut Raw, honest: &Node, ids: Vec<Hash32>) {
    for id in ids {
        let block = honest.chain.lock().unwrap().store().get_block(&id);
        if let Some(b) = block {
            let _ = raw.est.send.send(&Message::Block(Box::new(b))).await;
        }
    }
}

/// Tip announcements (`Headers([tip])`) and duplicate `Headers` replies must not abort
/// IBD presync. A live seed mines while a fresh node is still below `min_chain_work`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ibd_presync_survives_tip_announcement_and_duplicate_headers() {
    let honest = node(80);
    mine(&honest, 30, 1).await;
    let hs = headers_of(&honest);
    let tip = hs.last().unwrap().clone();
    let ckpt = honest.chain.lock().unwrap().active_at(10).unwrap();
    let victim = Node::new(ibd_cfg(81, work_hex(&honest), Some((10, ckpt.to_hex())))).unwrap();
    assert!(victim.in_ibd());
    let (addr, _ep) = net::start(victim.clone()).unwrap();
    let mut raw = raw_dial(&victim, addr, 0x81).await;
    let v = victim.clone();
    wait_for("raw peer admitted", 10, || peers(&v) == 1).await;
    assert!(
        wait_getheaders(&mut raw).await,
        "IBD node asked for headers"
    );

    // Live-seed behaviour: a new tip is announced while presync has stored nothing.
    assert!(
        raw.est
            .send
            .send(&Message::Headers(vec![tip.clone()]))
            .await
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !victim.presync_skipped(&NodeIdentity::from_seed(&[0x81; 32]).id()),
        "tip announcement during presync skipped the peer"
    );
    assert_eq!(peers(&victim), 1, "tip announcement dropped the sync peer");

    // First real reply, then an honest duplicate of the same batch (re-ask / retry).
    assert!(raw.est.send.send(&Message::Headers(hs.clone())).await);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(raw.est.send.send(&Message::Headers(hs.clone())).await);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while tokio::time::Instant::now() < deadline && victim.tip().0 < 30 {
        match recv_timeout(&mut raw, 200).await {
            Some(Message::GetHeaders { locator, max }) => {
                let max = usize::try_from(max).unwrap_or(MAX_HEADERS_PER_MSG);
                let start = locator
                    .iter()
                    .find_map(|id| {
                        hs.iter()
                            .position(|h| h.id() == *id)
                            .map(|i| i + 1)
                            .or_else(|| {
                                (honest.chain.lock().unwrap().genesis_id() == *id).then_some(0)
                            })
                    })
                    .unwrap_or(0);
                let batch: Vec<_> = hs.iter().skip(start).take(max).cloned().collect();
                let _ = raw.est.send.send(&Message::Headers(batch)).await;
            }
            Some(Message::GetBlocks(ids)) => serve_blocks(&mut raw, &honest, ids).await,
            Some(_) | None => {}
        }
        if victim.presync_skipped(&NodeIdentity::from_seed(&[0x81; 32]).id()) {
            panic!("presync skipped the peer after tip announcement / duplicate headers");
        }
    }
    assert_eq!(victim.tip().0, 30, "IBD did not finish");
    assert!(!victim.in_ibd());
    assert_eq!(victim.net.lock().unwrap().bans_issued, 0);
}

/// During IBD nothing is stored, so every `Inv(Block)` looks unknown. That must not
/// emit a second `GetHeaders` while a request is already outstanding: the duplicate
/// reply is what currently resets presync.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ibd_inv_does_not_duplicate_getheaders() {
    let honest = node(82);
    mine(&honest, 8, 1).await;
    let victim = Node::new(ibd_cfg(83, work_hex(&honest), None)).unwrap();
    let (addr, _ep) = net::start(victim.clone()).unwrap();
    let mut raw = raw_dial(&victim, addr, 0x83).await;
    let v = victim.clone();
    wait_for("raw peer admitted", 10, || peers(&v) == 1).await;
    assert!(wait_getheaders(&mut raw).await, "first GetHeaders");

    let inv = Message::Inv {
        kind: InvKind::Block,
        ids: vec![Hash32([0x11; 32])],
    };
    assert!(raw.est.send.send(&inv).await);

    let mut extra = 0usize;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(800);
    while tokio::time::Instant::now() < deadline {
        if let Some(Message::GetHeaders { .. }) = recv_timeout(&mut raw, 100).await {
            extra += 1;
        }
    }
    assert_eq!(
        extra, 0,
        "Inv(Block) during IBD produced {extra} extra GetHeaders while one was outstanding"
    );
}

/// A full first batch keeps the node in presync; a duplicate of that batch must not
/// skip the peer (PRESYNC_SKIP) or wipe progress.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_headers_during_presync_do_not_skip_peer() {
    let n = (MAX_HEADERS_PER_MSG + 20) as u64;
    let honest = long_chain(84, n);
    let hs = headers_of(&honest);
    assert!(hs.len() > MAX_HEADERS_PER_MSG);
    let first: Vec<BlockHeader> = hs[..MAX_HEADERS_PER_MSG].to_vec();
    let rest: Vec<BlockHeader> = hs[MAX_HEADERS_PER_MSG..].to_vec();

    let mut vc = cfg(85);
    vc.genesis_timestamp = {
        let c = honest.chain.lock().unwrap();
        c.index().header(&c.genesis_id()).unwrap().timestamp
    };
    vc.min_chain_work = Some(work_hex(&honest));
    let victim = Node::new(vc).unwrap();
    let (addr, _ep) = net::start(victim.clone()).unwrap();
    let mut raw = raw_dial(&victim, addr, 0x85).await;
    let v = victim.clone();
    wait_for("raw peer admitted", 10, || peers(&v) == 1).await;

    assert!(
        wait_getheaders(&mut raw).await,
        "IBD node asked for headers"
    );
    // Full first batch keeps the node in presync; then an honest duplicate of it.
    assert!(raw.est.send.send(&Message::Headers(first.clone())).await);
    assert!(raw.est.send.send(&Message::Headers(first)).await);

    let skip_id = NodeIdentity::from_seed(&[0x85; 32]).id();
    let hold = tokio::time::Instant::now() + Duration::from_secs(8);
    while tokio::time::Instant::now() < hold {
        match recv_timeout(&mut raw, 200).await {
            Some(Message::GetHeaders { .. }) => {
                let _ = raw.est.send.send(&Message::Headers(rest.clone())).await;
            }
            Some(Message::GetBlocks(ids)) => serve_blocks(&mut raw, &honest, ids).await,
            Some(_) | None => {}
        }
        assert!(
            !victim.presync_skipped(&skip_id),
            "duplicate Headers during presync skipped the peer (PRESYNC_SKIP)"
        );
        assert_eq!(peers(&victim), 1, "duplicate Headers dropped the sync peer");
    }
    // Keep serving until the executed tip catches up (bodies follow headers).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    while tokio::time::Instant::now() < deadline && victim.tip().0 < hs.len() as u64 {
        match recv_timeout(&mut raw, 200).await {
            Some(Message::GetHeaders { locator, max }) => {
                let max = usize::try_from(max).unwrap_or(MAX_HEADERS_PER_MSG);
                let genesis = honest.chain.lock().unwrap().genesis_id();
                let start = locator
                    .iter()
                    .find_map(|id| {
                        if *id == genesis {
                            Some(0)
                        } else {
                            hs.iter().position(|h| h.id() == *id).map(|i| i + 1)
                        }
                    })
                    .unwrap_or(0);
                let batch: Vec<_> = hs.iter().skip(start).take(max).cloned().collect();
                let _ = raw.est.send.send(&Message::Headers(batch)).await;
            }
            Some(Message::GetBlocks(ids)) => serve_blocks(&mut raw, &honest, ids).await,
            Some(_) | None => {}
        }
        assert!(
            !victim.presync_skipped(&skip_id),
            "duplicate Headers during presync skipped the peer (PRESYNC_SKIP)"
        );
    }
    assert_eq!(victim.tip().0, hs.len() as u64, "IBD did not finish");
    assert_eq!(victim.net.lock().unwrap().bans_issued, 0);
}

/// Two real nodes: the honest peer keeps mining (tip announcements) while a fresh
/// `min_chain_work` + checkpoint node is still in IBD.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ibd_syncs_while_honest_peer_keeps_mining() {
    let honest = node(87);
    mine(&honest, 20, 1).await;
    let ckpt = honest.chain.lock().unwrap().active_at(5).unwrap();
    let min = work_hex(&honest);
    let mut c = ibd_cfg(88, min, Some((5, ckpt.to_hex())));
    c.limits.max_reorg_depth = 1_000;
    let victim = Node::new(c).unwrap();
    let (h_addr, _he) = net::start(honest.clone()).unwrap();
    let (_v_addr, ve) = net::start(victim.clone()).unwrap();
    assert!(net::dial(victim.clone(), &ve, h_addr).await);
    let v = victim.clone();
    wait_for("peered", 10, || peers(&v) == 1).await;

    // Keep extending the honest chain while the victim presyncs.
    for _ in 0..8 {
        mine(&honest, 1, 1).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            !victim.presync_skipped(&honest.identity.id()),
            "live tip announcements skipped the sync peer"
        );
    }
    let hn = honest.clone();
    wait_for("caught the honest tip", 40, || v.tip() == hn.tip()).await;
    assert!(!victim.in_ibd());
    assert_eq!(victim.net.lock().unwrap().bans_issued, 0);
}

/// A tx reply that arrives after `tx_request_secs` is still a response to our request
/// and must not be scored `Unrequested`. Unsolicited txs stay scored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_requested_tx_reply_is_not_unrequested() {
    let mut c = cfg(86);
    c.limits.tx_request_secs = 1;
    let victim = Node::new(c).unwrap();
    mine(&victim, 2, 1).await;
    let alice = user(1);
    let tx = transfer(&victim, &alice, 0, payout(9), 1_000);
    let w = tx.wtxid();

    let (addr, _ep) = net::start(victim.clone()).unwrap();
    let mut raw = raw_dial(&victim, addr, 0x86).await;
    let v = victim.clone();
    wait_for("raw peer admitted", 10, || peers(&v) == 1).await;

    // Drain the initial header ask so it is not confused with GetTxs.
    for _ in 0..10 {
        let _ = recv_timeout(&mut raw, 100).await;
    }

    assert!(
        raw.est
            .send
            .send(&Message::Inv {
                kind: InvKind::Tx,
                ids: vec![w],
            })
            .await
    );

    let mut asked = false;
    for _ in 0..30 {
        match recv_timeout(&mut raw, 200).await {
            Some(Message::GetTxs(ids)) if ids.contains(&w) => {
                asked = true;
                break;
            }
            Some(_) | None => {}
        }
    }
    assert!(asked, "victim requested the announced tx");

    // Let the in-flight entry expire, then deliver the honest late reply.
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert!(
        victim.net.lock().unwrap().txs_in_flight.is_empty(),
        "request should have expired"
    );
    assert!(raw.est.send.send(&Message::Tx(Box::new(tx.clone()))).await);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        peer_score(&victim),
        0,
        "late reply to our own GetTxs was scored"
    );
    assert_eq!(victim.net.lock().unwrap().bans_issued, 0);
    assert!(
        victim.chain.lock().unwrap().mempool.contains_wtxid(&w),
        "late requested tx was not admitted"
    );

    // Truly unsolicited spam is still a violation.
    let bob_tx = transfer(&victim, &alice, 1, payout(8), 500);
    assert!(raw.est.send.send(&Message::Tx(Box::new(bob_tx))).await);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        peer_score(&victim) >= 10,
        "unsolicited tx was not scored, score={}",
        peer_score(&victim)
    );
}
