//! Review of reorg-guard (GB-19, DECISIONS W3-15, findings RG-1..RG-3 at adba329)
//! and the 1d49bfd recheck (RG-1..RG-3 fixes, parked_until memo).
//! Defense-in-depth only: honest regtest mining, no exploit payloads. Flipped after
//! the fixes on this branch: the previous `finding_*` names are kept so the review
//! can re-run the same cases.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use bbc_node::NodeConfig;
use bbc_node::chain::HeaderReject;
use bbc_node::net;
use bbc_node::node::{HeaderOutcome, Node};
use bbc_p2p::codec::{InvKind, Message};
use bbc_p2p::handshake::{NodeIdentity, Role};
use bbc_p2p::transport::{Established, SERVER_NAME, endpoint, handshake};
use bbc_types::{Address, Block, Hash32};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const N: u64 = 5;

fn cfg(seed: u8, f: impl FnOnce(&mut NodeConfig)) -> NodeConfig {
    let mut c = NodeConfig {
        p2p_bind: "127.0.0.1:0".parse().unwrap(),
        rpc: false,
        node_key_seed: Some(hex::encode([seed; 32])), // public test constant
        ..NodeConfig::default()
    };
    c.limits.max_reorg_depth = N;
    f(&mut c);
    c
}

fn node(seed: u8, f: impl FnOnce(&mut NodeConfig)) -> Arc<Node> {
    Node::new(cfg(seed, f)).unwrap()
}

async fn mine(n: &Node, count: usize, pay: u8) {
    for _ in 0..count {
        n.mine_one(Address([pay; 32])).await.expect("mined");
    }
}

fn active_blocks(n: &Node) -> Vec<Block> {
    let c = n.chain.lock().unwrap();
    (1..=c.tip_height())
        .map(|h| c.store().get_block(&c.active_at(h).unwrap()).unwrap())
        .collect()
}

/// Headers first, then bodies; returns the header outcomes.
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

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "bbc-rg-review-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// FINDING RG-1 (MEDIUM): with `min_chain_work` unset (the default; testnet ships
/// neither `min_chain_work` nor a release checkpoint) the guard is enforced from the
/// first block: `in_ibd()` is `best_work < 0`, never true. A fresh node that first
/// activates a low-work chain longer than N (first/only peer, or an eclipse) then
/// refuses the heavier honest chain forked below it, permanently, until an operator
/// acts. Control: the same data with `min_chain_work` = the honest work adopts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_fresh_node_without_min_chain_work_locks_onto_a_low_work_chain() {
    let low = node(150, |_| {});
    mine(&low, N as usize + 2, 2).await; // 7 blocks, low work
    let honest = node(151, |_| {});
    mine(&honest, N as usize + 7, 3).await; // 12 blocks from the same genesis
    let x = node(152, |_| {});
    let o = offer(&x, 1, &active_blocks(&low)).await;
    assert!(
        o.iter().all(|o| matches!(o, HeaderOutcome::Added(_))),
        "{o:?}"
    );
    assert_eq!(x.tip(), low.tip());
    assert!(
        !x.reorg_status().enforced,
        "unanchored (no min_chain_work, no checkpoint): guard stays off"
    );
    assert_eq!(x.reorg_status().reason, "unanchored");
    let outs = offer(&x, 2, &active_blocks(&honest)).await;
    assert!(
        outs.iter().all(|o| matches!(o, HeaderOutcome::Added(_))),
        "{outs:?}"
    );
    assert_eq!(
        x.tip(),
        honest.tip(),
        "fresh unanchored node still switches to the heavier chain"
    );
    assert_eq!(x.reorg_status().refused_total, 0);

    // Control: min_chain_work pinned to the honest chain's work (guard off only until
    // that work is reached, then on).
    let w = format!("{:x}", honest.chain.lock().unwrap().best_work());
    let y = node(153, |c| c.min_chain_work = Some(w));
    let _ = offer(&y, 1, &active_blocks(&low)).await;
    assert!(!y.reorg_status().enforced);
    let _ = offer(&y, 2, &active_blocks(&honest)).await;
    assert_eq!(y.tip(), honest.tip(), "with min_chain_work the node leaves");
    assert!(y.reorg_status().enforced);

    // Once either anchor is set, the guard is on: a cheap >N chain is kept.
    let z = node(158, |c| c.min_chain_work = Some("1".into()));
    let _ = offer(&z, 1, &active_blocks(&low)).await;
    assert!(z.reorg_status().enforced, "anchored by min_chain_work");
    let outs = offer(&z, 2, &active_blocks(&honest)).await;
    assert!(
        outs.contains(&HeaderOutcome::Rejected(HeaderReject::ReorgRefused)),
        "{outs:?}"
    );
    assert_eq!(z.tip(), low.tip());
}

/// FINDING RG-2 (LOW): an operator invalidation is in memory only. On restart, start-up
/// `activate()` re-adopts the invalidated branch if it still has more work and its
/// switch depth is within N (its bodies were kept on disk for a reconsider). The
/// runbook says invalidations are lost on restart; it does not say the node silently
/// moves back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_restart_reverts_an_operator_invalidation_within_n() {
    let d = dir("inv");
    let x = node(154, |c| c.data_dir = Some(d.clone()));
    mine(&x, 3, 1).await;
    let y = node(155, |_| {});
    let _ = offer(&y, 1, &active_blocks(&x)).await;
    mine(&x, 2, 2).await;
    mine(&y, 4, 3).await;
    let yb = active_blocks(&y)[3..].to_vec();
    let _ = offer(&x, 9, &yb).await;
    assert_eq!(x.tip(), y.tip(), "shallow heavier branch adopted (depth 2)");
    let out = x.invalidate_block(&yb[0].id()).expect("invalidate");
    assert!(out.disconnected >= 4);
    assert_ne!(x.tip(), y.tip());
    assert_eq!(x.reorg_status().operator_invalidated, 1);
    let left = x.tip();
    x.shutdown();
    drop(x);

    let x = node(154, |c| c.data_dir = Some(d.clone()));
    assert_eq!(x.reorg_status().operator_invalidated, 1);
    assert_eq!(x.tip(), left, "operator invalidation survived the restart");
    assert_ne!(x.tip(), y.tip());
    x.shutdown();
    drop(x);
    let _ = std::fs::remove_dir_all(&d);
}

/// FINDING RG-3 (LOW): reconsidering a *parked* branch relies on peers re-sending its
/// headers, but those go through the pre-PoW header-depth bound (`header_depth()` =
/// max(max_fork_header_depth, max_reorg_depth)), which ignores the operator override.
/// Once the active chain has grown so the fork is more than `header_depth` below the
/// header tip, the re-sent headers are refused as TooDeep and the reconsider cannot
/// take effect (checkpoint + restart is the remaining path). Defaults: 1,000 vs 100,
/// so the window is ~900 blocks (~7.5 h at 30 s).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_reconsider_of_a_parked_branch_fails_past_the_header_bound() {
    let x = node(156, |c| {
        c.limits.max_fork_header_depth = 7;
        c.min_chain_work = Some("1".into()); // anchor the guard (RG-1)
    });
    mine(&x, 3, 1).await;
    let y = node(157, |_| {});
    let _ = offer(&y, 1, &active_blocks(&x)).await;
    mine(&x, N as usize + 1, 2).await; // 6 above the fork
    mine(&y, N as usize + 3, 3).await; // 8 above the fork: heavier
    let yb = active_blocks(&y)[3..].to_vec();
    let _ = offer(&x, 9, &yb).await;
    assert_eq!(x.reorg_status().refused_total, 1, "parked");
    mine(&x, 3, 2).await; // fork now 9 below the active tip (> header_depth 7)
    mine(&y, 6, 3).await; // y stays heavier (14 vs 9 above the fork)
    let yb = active_blocks(&y)[3..].to_vec();
    let r = x
        .reconsider_block(&yb[0].id())
        .expect("reconsider accepted");
    assert_eq!(
        r.headers, 0,
        "parked bodies were deleted; nothing restored locally"
    );
    let first = x.process_header(9, yb[0].header.clone()).await;
    assert!(matches!(first, HeaderOutcome::Added(_)), "{first:?}");
    let _ = offer(&x, 9, &yb).await;
    assert_eq!(
        x.tip(),
        y.tip(),
        "reconsider adopted the parked branch past the header bound"
    );
}

fn peers(n: &Node) -> usize {
    n.net.lock().unwrap().peers.len()
}

async fn wait_for(secs: u64, mut f: impl FnMut() -> bool) -> bool {
    let end = tokio::time::Instant::now() + Duration::from_secs(secs);
    while tokio::time::Instant::now() < end {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// A raw protocol peer connected to `n`, announcing `n`'s own chain.
async fn raw_peer(n: &Arc<Node>, addr: SocketAddr, seed: u8) -> (Established, impl Sized) {
    let me = NodeIdentity::from_seed(&[seed; 32]);
    let mut hello = n.hello();
    hello.nonce ^= 0x5A5A + u64::from(seed);
    let ep = endpoint("127.0.0.1:0".parse().unwrap(), Duration::from_secs(30)).unwrap();
    let conn = ep.connect(addr, SERVER_NAME).unwrap().await.unwrap();
    let est = handshake(&conn, Role::Dialer, &me, &hello, Duration::from_secs(10))
        .await
        .unwrap();
    let x = n.clone();
    let before = peers(&x);
    assert!(
        wait_for(10, || peers(&x) > before).await,
        "raw peer admitted"
    );
    (est, (ep, conn))
}

async fn recv(est: &mut Established, ms: u64) -> Option<Message> {
    tokio::time::timeout(Duration::from_millis(ms), est.recv.recv())
        .await
        .ok()
        .and_then(Result::ok)
}

async fn drain_getheaders(est: &mut Established, ms: u64) -> usize {
    let mut n = 0usize;
    let end = tokio::time::Instant::now() + Duration::from_millis(ms);
    while tokio::time::Instant::now() < end {
        let left = end.saturating_duration_since(tokio::time::Instant::now());
        let ms = left.as_millis().min(200) as u64;
        if ms == 0 {
            break;
        }
        match recv(est, ms).await {
            Some(Message::GetHeaders { .. }) => n += 1,
            Some(_) => {}
            None => {}
        }
    }
    n
}

/// RG-5 / 1d49bfd: a peer that serves a parked branch is memo'd (`PARKED_MEMO` = 10 min)
/// and is not asked for further `GetHeaders`. The memo is per-peer (a second peer is
/// still asked), lives only on that connection (dropped with the peer), and is cleared
/// when the same peer later sends a useful (`Added`) header. An attacker therefore
/// cannot mute an honest peer. We probe a multi-second window (>> `GETHEADERS_MIN`)
/// rather than the full 10 minutes so the suite stays short.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parked_peer_is_memoised_for_getheaders_but_a_second_peer_is_not() {
    let x = node(160, |c| c.min_chain_work = Some("1".into()));
    mine(&x, 3, 1).await;
    let y = node(161, |_| {});
    let _ = offer(&y, 1, &active_blocks(&x)).await;
    mine(&x, N as usize + 1, 2).await; // 6 above the fork
    mine(&y, N as usize + 3, 3).await; // heavier, depth 8 > N
    let parked = active_blocks(&y)[3..].to_vec();
    let _ = offer(&x, 8, &parked).await;
    assert_eq!(x.reorg_status().refused_total, 1, "branch parked");
    assert!(x.reorg_status().enforced);

    let (addr, _ep) = net::start(x.clone()).unwrap();
    let (mut p1, _k1) = raw_peer(&x, addr, 0xA1).await;
    let (mut p2, _k2) = raw_peer(&x, addr, 0xA2).await;
    let _ = count_getheaders_pair(&mut p1, &mut p2, 1500).await;

    let headers: Vec<_> = parked.iter().map(|b| b.header.clone()).collect();
    est_send(&mut p1, &Message::Headers(headers)).await;
    // Let the Parked outcome set the memo, and drop any in-flight asks.
    let _ = count_getheaders_pair(&mut p1, &mut p2, 400).await;

    let unknown1 = Hash32([0x11; 32]);
    let unknown2 = Hash32([0x22; 32]);
    let mut p1_asks = 0usize;
    let mut p2_asks = 0usize;
    for _ in 0..4 {
        est_send(
            &mut p1,
            &Message::Inv {
                kind: InvKind::Block,
                ids: vec![unknown1],
            },
        )
        .await;
        est_send(
            &mut p2,
            &Message::Inv {
                kind: InvKind::Block,
                ids: vec![unknown2],
            },
        )
        .await;
        // GETHEADERS_MIN is 1 s outside IBD; wait a little more than that.
        // Count both peers in the same window so P2's reply is not missed.
        let (a, b) = count_getheaders_pair(&mut p1, &mut p2, 1200).await;
        p1_asks += a;
        p2_asks += b;
    }
    assert_eq!(
        p1_asks, 0,
        "parked peer must not be asked for headers during the memo"
    );
    assert!(
        p2_asks >= 1,
        "a second peer must still be asked (memo is per-peer), got {p2_asks}"
    );

    // A useful header from P1 clears the memo.
    let z = node(162, |_| {});
    let _ = offer(&z, 1, &active_blocks(&x)).await;
    mine(&z, 1, 4).await;
    let nxt = active_blocks(&z).pop().unwrap();
    est_send(&mut p1, &Message::Headers(vec![nxt.header])).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = drain_getheaders(&mut p1, 200).await;
    est_send(
        &mut p1,
        &Message::Inv {
            kind: InvKind::Block,
            ids: vec![Hash32([0x33; 32])],
        },
    )
    .await;
    let after = count_getheaders(&mut p1, 1500).await;
    assert!(
        after >= 1,
        "Added header must clear the memo so GetHeaders resume, got {after}"
    );
    x.shutdown();
}

async fn est_send(est: &mut Established, m: &Message) {
    let ok = tokio::time::timeout(Duration::from_secs(2), est.send.send(m))
        .await
        .expect("send timed out");
    assert!(ok, "send failed");
}

async fn count_getheaders(est: &mut Established, ms: u64) -> usize {
    let mut n = 0usize;
    let end = tokio::time::Instant::now() + Duration::from_millis(ms);
    while tokio::time::Instant::now() < end {
        let left = end.saturating_duration_since(tokio::time::Instant::now());
        let slice = left.as_millis().min(250) as u64;
        if slice == 0 {
            break;
        }
        match recv(est, slice).await {
            Some(Message::GetHeaders { .. }) => n += 1,
            Some(_) => {}
            None => {}
        }
    }
    n
}

async fn count_getheaders_pair(
    a: &mut Established,
    b: &mut Established,
    ms: u64,
) -> (usize, usize) {
    let mut na = 0usize;
    let mut nb = 0usize;
    let end = tokio::time::Instant::now() + Duration::from_millis(ms);
    while tokio::time::Instant::now() < end {
        let left = end.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            break;
        }
        tokio::select! {
            m = a.recv.recv() => {
                if matches!(m, Ok(Message::GetHeaders { .. })) {
                    na += 1;
                }
            }
            m = b.recv.recv() => {
                if matches!(m, Ok(Message::GetHeaders { .. })) {
                    nb += 1;
                }
            }
            _ = tokio::time::sleep(left) => break,
        }
    }
    (na, nb)
}
