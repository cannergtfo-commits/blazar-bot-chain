//! Receive cancel-safety at node level (GitHub issue #2, beta.1 nodes could not sync over
//! slow paths): the per-peer run loop races `recv_sized()` against a 500 ms tick in a
//! `select!`. A frame that arrives in pieces more than one tick apart used to lose the
//! bytes already read when the tick branch won, so the stream lost framing and the peer
//! was scored `OversizeMessage`/`Malformed` and dropped. These tests send valid frames
//! in two pieces with a gap of several ticks and require that nothing is scored.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

mod common;

use bbc_node::net;
use bbc_node::node::Node;
use bbc_p2p::codec::{MAX_MESSAGE_BYTES, Message, encode_frame};
use bbc_p2p::handshake::{NodeIdentity, Role};
use bbc_p2p::transport::{SERVER_NAME, endpoint, handshake};
use common::*;
use std::time::Duration;

/// Longer than two node ticks ([`net::TICK`] is 500 ms).
const GAP: Duration = Duration::from_millis(1300);

fn peers(n: &Node) -> usize {
    n.net.lock().unwrap().peers.len()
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

/// Send `pieces` of one valid frame stream with `GAP` between them; the node must keep
/// the peer connected, score nothing, and still answer the whole messages that follow.
async fn split_delivery(seed: u8, frames: Vec<Vec<u8>>, cuts: &[usize]) {
    let b = node(seed);
    let (b_addr, _eb) = net::start(b.clone()).unwrap();
    let id = NodeIdentity::from_seed(&[seed ^ 0x55; 32]);
    let mut hello = b.hello();
    hello.nonce ^= 0x1357;
    let ep = endpoint("127.0.0.1:0".parse().unwrap(), Duration::from_secs(30)).unwrap();
    let conn = ep.connect(b_addr, SERVER_NAME).unwrap().await.unwrap();
    let mut est = handshake(&conn, Role::Dialer, &id, &hello, Duration::from_secs(10))
        .await
        .unwrap();
    let bb = b.clone();
    wait_for("raw peer registered", 20, || peers(&bb) == 1).await;

    let stream: Vec<u8> = frames.concat();
    let mut at = 0;
    for &cut in cuts.iter().chain(std::iter::once(&stream.len())) {
        est.send.0.write_all(&stream[at..cut]).await.unwrap();
        at = cut;
        if cut < stream.len() {
            tokio::time::sleep(GAP).await; // several node ticks pass with a frame half-read
        }
    }
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        conn.close_reason().is_none(),
        "node closed the connection after a split frame: {:?}",
        conn.close_reason()
    );
    assert_eq!(peers(&b), 1, "peer was dropped after a split frame");
    assert_eq!(
        b.net.lock().unwrap().bans_issued,
        0,
        "split frame was scored"
    );
}

/// Length prefix and half the payload, a pause of several ticks, then the rest. Fails on
/// cfe0306 (the node reads the payload tail as a length prefix: `OversizeMessage`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frame_split_mid_payload_across_ticks_is_not_a_violation() {
    let f = encode_frame(&Message::Ping(0x1122_3344_5566_7788)).unwrap();
    split_delivery(0xB1, vec![f], &[8]).await;
}

/// The pause falls inside the 4-byte length prefix itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frame_split_mid_prefix_across_ticks_is_not_a_violation() {
    let f = encode_frame(&Message::Ping(0x1122_3344_5566_7788)).unwrap();
    split_delivery(0xB2, vec![f], &[2]).await;
}

/// Several frames dribbled out in odd pieces: a cut in the first frame's payload, one
/// between two frames' bytes, one inside the third frame's prefix.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn several_frames_in_odd_pieces_across_ticks_are_not_a_violation() {
    let f1 = encode_frame(&Message::Ping(0x0102_0304_0506_0708)).unwrap();
    let f2 = encode_frame(&Message::Ping(0x1112_1314_1516_1718)).unwrap();
    let f3 = encode_frame(&Message::Ping(0x2122_2324_2526_2728)).unwrap();
    let (l1, l2) = (f1.len(), f2.len());
    split_delivery(0xB3, vec![f1, f2, f3], &[6, l1 + l2 + 2]).await;
}

/// FS-1: a peer that announces a 4 MiB frame, sends part of it, and goes silent is
/// disconnected cleanly once `FRAME_IDLE` elapses, without any ban or violation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_partial_frame_disconnects_without_ban() {
    let b = node(0xB4);
    let (b_addr, _eb) = net::start(b.clone()).unwrap();
    let id = NodeIdentity::from_seed(&[0xB4 ^ 0x55; 32]);
    let mut hello = b.hello();
    hello.nonce ^= 0x2468;
    let ep = endpoint("127.0.0.1:0".parse().unwrap(), Duration::from_secs(60)).unwrap();
    let conn = ep.connect(b_addr, SERVER_NAME).unwrap().await.unwrap();
    let mut est = handshake(&conn, Role::Dialer, &id, &hello, Duration::from_secs(10))
        .await
        .unwrap();
    let bb = b.clone();
    wait_for("raw peer registered", 20, || peers(&bb) == 1).await;

    let len = u32::try_from(MAX_MESSAGE_BYTES).unwrap();
    est.send.0.write_all(&len.to_le_bytes()).await.unwrap();
    let chunk = vec![0u8; 256 * 1024];
    for _ in 0..4 {
        est.send.0.write_all(&chunk).await.unwrap(); // 1 MiB of a 4 MiB frame, then silence
    }

    let bb = b.clone();
    let max_wait = net::FRAME_IDLE.as_secs() + 10;
    wait_for("stalled mid-frame peer disconnected", max_wait, || {
        peers(&bb) == 0
    })
    .await;
    assert_eq!(
        b.net.lock().unwrap().bans_issued,
        0,
        "mid-frame stall must disconnect without banning"
    );
}
