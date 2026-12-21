//! Real QUIC sessions on loopback: PQ-only TLS, identity proofs, MITM relay, mismatches.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use bbc_p2p::codec::{Hello, MAX_MESSAGE_BYTES, Message, PROTOCOL_VERSION, encode_frame};
use bbc_p2p::handshake::{HandshakeError, NodeIdentity, Role, check_hello, verify_proof};
use bbc_p2p::transport::{
    FrameLimits, FramedRecv, FramedSend, RecvError, SERVER_NAME, client_config_with, endpoint,
    exporter, handshake, pq_provider, server_config_with,
};
use bbc_types::Hash32;
use std::net::SocketAddr;
use std::time::Duration;

const IDLE: Duration = Duration::from_secs(10);
const T: Duration = Duration::from_secs(10);

fn hello(nonce: u64, genesis: u8) -> Hello {
    Hello {
        version: PROTOCOL_VERSION,
        network: 3,
        chain_id: 0xBBC0_0003,
        genesis_hash: Hash32([genesis; 32]),
        best_height: 0,
        listen_port: 0,
        nonce,
    }
}

fn lo() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

async fn pair(
    a_hello: Hello,
    b_hello: Hello,
) -> (
    Result<bbc_p2p::transport::Established, HandshakeError>,
    Result<bbc_p2p::transport::Established, HandshakeError>,
) {
    let a = endpoint(lo(), IDLE).unwrap();
    let b = endpoint(lo(), IDLE).unwrap();
    let b_addr = b.local_addr().unwrap();
    let ida = NodeIdentity::from_seed(&[1; 32]);
    let idb = NodeIdentity::from_seed(&[2; 32]);
    let server = tokio::spawn(async move {
        let inc = b.accept().await.unwrap();
        let conn = inc.await.unwrap();
        let r = handshake(&conn, Role::Listener, &idb, &b_hello, T).await;
        (r, conn, b)
    });
    let conn = a.connect(b_addr, SERVER_NAME).unwrap().await.unwrap();
    let ra = handshake(&conn, Role::Dialer, &ida, &a_hello, T).await;
    let (rb, _c, _b) = server.await.unwrap();
    (ra, rb)
}

#[tokio::test]
async fn pq_handshake_establishes_identities_and_messages_flow() {
    let (ra, rb) = pair(hello(1, 7), hello(2, 7)).await;
    let mut a = ra.unwrap();
    let mut b = rb.unwrap();
    assert_eq!(a.node_id, NodeIdentity::from_seed(&[2; 32]).id());
    assert_eq!(b.node_id, NodeIdentity::from_seed(&[1; 32]).id());
    assert!(a.send.send(&Message::Ping(42)).await);
    assert_eq!(b.recv.recv().await.unwrap(), Message::Ping(42));
}

#[tokio::test]
async fn handshake_mismatch_rejected() {
    let (ra, rb) = pair(hello(1, 7), hello(2, 8)).await;
    // The listener checks the dialer's hello first and refuses the other genesis.
    assert_eq!(rb.err(), Some(HandshakeError::Genesis));
    assert!(ra.is_err());
    let mut other_chain = hello(2, 7);
    other_chain.chain_id = 0xBBC0_0002;
    let (_ra, rb) = pair(hello(1, 7), other_chain).await;
    assert_eq!(rb.err(), Some(HandshakeError::ChainId));
}

/// TRACKS T3 acceptance: the exporter signature of a different session is rejected.
/// Dialer D talks to relay M (session 1); M opens session 2 to listener L and forwards
/// D's hello and D's identity proof. L must refuse it.
#[tokio::test]
async fn mitm_relay_of_identity_proof_is_rejected() {
    let d_ep = endpoint(lo(), IDLE).unwrap();
    let m_ep = endpoint(lo(), IDLE).unwrap();
    let l_ep = endpoint(lo(), IDLE).unwrap();
    let m_addr = m_ep.local_addr().unwrap();
    let l_addr = l_ep.local_addr().unwrap();
    let d_id = NodeIdentity::from_seed(&[1; 32]);
    let l_id = NodeIdentity::from_seed(&[3; 32]);
    let (dh, mh, lh) = (hello(1, 7), hello(9, 7), hello(3, 7));

    // Honest listener L.
    let lh2 = lh.clone();
    let listener = tokio::spawn(async move {
        let conn = l_ep.accept().await.unwrap().await.unwrap();
        let r = handshake(&conn, Role::Listener, &l_id, &lh2, T).await;
        (r.err(), conn, l_ep)
    });
    // Relay M: accepts D (session 1), dials L (session 2), forwards D's messages.
    let relay = tokio::spawn(async move {
        let c1 = m_ep.accept().await.unwrap().await.unwrap();
        let (s1, r1) = c1.accept_bi().await.unwrap();
        let (mut s1, mut r1) = (FramedSend(s1), FramedRecv::new(r1));
        let d_hello = r1.recv().await.unwrap();
        let c2 = m_ep.connect(l_addr, SERVER_NAME).unwrap().await.unwrap();
        assert_ne!(exporter(&c1).unwrap(), exporter(&c2).unwrap());
        let (s2, r2) = c2.open_bi().await.unwrap();
        let (mut s2, mut r2) = (FramedSend(s2), FramedRecv::new(r2));
        assert!(s2.send(&d_hello).await);
        let l_hello = r2.recv().await.unwrap();
        let l_proof = r2.recv().await.unwrap();
        // Forward L's hello and proof to D, D's proof to L.
        assert!(s1.send(&l_hello).await);
        assert!(s1.send(&l_proof).await);
        if let Ok(d_proof) = r1.recv().await {
            let _ = s2.send(&d_proof).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let _ = mh;
        (c1, c2, m_ep)
    });
    let conn = d_ep.connect(m_addr, SERVER_NAME).unwrap().await.unwrap();
    let d_result = handshake(&conn, Role::Dialer, &d_id, &dh, T).await;
    // D also refuses: L's proof was made for session 2, not session 1.
    assert_eq!(d_result.err(), Some(HandshakeError::BadProof));
    let (l_err, _c, _e) = listener.await.unwrap();
    // L never sees a valid proof for its session (D refused, or the relayed one fails).
    assert!(matches!(
        l_err,
        Some(HandshakeError::BadProof) | Some(HandshakeError::Transport(_))
    ));
    let _ = relay.await;

    // Direct check of the same property with a forwarded proof: verifying a proof under
    // another session's exporter fails.
    let id = NodeIdentity::from_seed(&[1; 32]);
    let p = id.proof(&[1u8; 32], Role::Dialer, &dh, &lh).unwrap();
    assert!(check_hello(&lh, &dh).is_ok());
    assert_eq!(
        verify_proof(&[2u8; 32], Role::Dialer, &dh, &lh, &p),
        Err(HandshakeError::BadProof)
    );
}

/// TRACKS T3 acceptance: non-hybrid TLS groups are rejected, in both directions.
#[tokio::test]
async fn non_hybrid_groups_rejected() {
    let classical = || {
        let mut p = rustls::crypto::aws_lc_rs::default_provider();
        p.kx_groups = vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519,
            rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
        ];
        p
    };
    // Classical-only client -> PQ-only server.
    let server = endpoint(lo(), IDLE).unwrap();
    let saddr = server.local_addr().unwrap();
    let acc = tokio::spawn(async move {
        if let Some(inc) = server.accept().await {
            let _ = inc.await;
        }
        server
    });
    let mut client = quinn::Endpoint::client(lo()).unwrap();
    client.set_default_client_config(client_config_with(classical(), IDLE).unwrap());
    let r = tokio::time::timeout(T, client.connect(saddr, SERVER_NAME).unwrap()).await;
    assert!(matches!(r, Ok(Err(_))), "classical client must fail");
    acc.abort();

    // PQ-only client -> classical-only server.
    let cserver =
        quinn::Endpoint::server(server_config_with(classical(), IDLE).unwrap(), lo()).unwrap();
    let caddr = cserver.local_addr().unwrap();
    let acc = tokio::spawn(async move {
        if let Some(inc) = cserver.accept().await {
            let _ = inc.await;
        }
        cserver
    });
    let pq = endpoint(lo(), IDLE).unwrap();
    let r = tokio::time::timeout(T, pq.connect(caddr, SERVER_NAME).unwrap()).await;
    assert!(
        matches!(r, Ok(Err(_))),
        "PQ client must refuse a classical server"
    );
    acc.abort();

    // And the PQ provider offers exactly one group: the hybrid.
    let p = pq_provider();
    assert_eq!(p.kx_groups.len(), 1);
    assert_eq!(p.kx_groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
}

// ---- cancel-safe receive (GitHub issue #2) -------------------------------------------

/// Everything that must outlive a raw one-stream session.
struct Raw {
    _a: quinn::Endpoint,
    _b: quinn::Endpoint,
    _ca: quinn::Connection,
    _cb: quinn::Connection,
}

/// A raw QUIC stream pair on loopback, without the BBC handshake: the first bytes of
/// `first` are written before the listener accepts the stream (a QUIC stream is only
/// visible to the peer once data is sent).
async fn raw_stream(first: &[u8]) -> (quinn::SendStream, FramedRecv, Raw) {
    let a = endpoint(lo(), IDLE).unwrap();
    let b = endpoint(lo(), IDLE).unwrap();
    let b_addr = b.local_addr().unwrap();
    let acc = tokio::spawn(async move {
        let conn = b.accept().await.unwrap().await.unwrap();
        (b, conn)
    });
    let ca = a.connect(b_addr, SERVER_NAME).unwrap().await.unwrap();
    let (mut s, _r) = ca.open_bi().await.unwrap();
    s.write_all(first).await.unwrap();
    let (b, cb) = acc.await.unwrap();
    let (_sb, rb) = cb.accept_bi().await.unwrap();
    (
        s,
        FramedRecv::new(rb),
        Raw {
            _a: a,
            _b: b,
            _ca: ca,
            _cb: cb,
        },
    )
}

/// The node's receive pattern: `recv_sized()` raced against a 500 ms (`TICK`) timer in a
/// `select!`. Returns the messages and how many ticks fired while waiting.
async fn recv_with_ticks(r: &mut FramedRecv, want: usize) -> (Vec<(Message, usize)>, u32) {
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    let mut out = Vec::new();
    let mut ticks = 0;
    while out.len() < want {
        tokio::select! {
            m = r.recv_sized() => out.push(m.unwrap()),
            _ = tick.tick() => ticks += 1,
        }
    }
    (out, ticks)
}

fn big_inv() -> Message {
    Message::Inv {
        kind: bbc_p2p::codec::InvKind::Block,
        ids: (0..3000u32)
            .map(|i| {
                let mut h = [0u8; 32];
                h[..4].copy_from_slice(&i.to_le_bytes());
                Hash32(h)
            })
            .collect(),
    }
}

/// Length prefix and half the payload, then several ticks of silence, then the rest: the
/// message arrives whole and the ticks did not cost any bytes. Failed before the fix
/// (the frame lost its tail bytes and the next read saw garbage).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recv_is_cancel_safe_when_ticks_fire_mid_payload() {
    let m = big_inv();
    let f = encode_frame(&m).unwrap();
    let half = 4 + (f.len() - 4) / 2;
    let (mut s, mut r, _keep) = raw_stream(&f[..half]).await;
    let rest = f[half..].to_vec();
    let w = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1300)).await;
        s.write_all(&rest).await.unwrap();
        s
    });
    let (got, ticks) = recv_with_ticks(&mut r, 1).await;
    assert!(ticks >= 2, "only {ticks} ticks while the frame was split");
    assert_eq!(got[0].0, m);
    assert_eq!(got[0].1, f.len() - 4);
    let _ = w.await.unwrap();
}

/// The pause falls inside the 4-byte length prefix.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recv_is_cancel_safe_when_ticks_fire_mid_prefix() {
    let f = encode_frame(&Message::Ping(0x0A0B_0C0D_0E0F_1011)).unwrap();
    let (mut s, mut r, _keep) = raw_stream(&f[..2]).await;
    let rest = f[2..].to_vec();
    let w = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1300)).await;
        s.write_all(&rest).await.unwrap();
        s
    });
    let (got, ticks) = recv_with_ticks(&mut r, 1).await;
    assert!(ticks >= 2);
    assert_eq!(got[0].0, Message::Ping(0x0A0B_0C0D_0E0F_1011));
    let _ = w.await.unwrap();
}

/// A frame dribbled out a few bytes at a time with ticks in between, then a second frame
/// sent in the same write as the tail of the first: both arrive, in order, and the
/// reader never consumes bytes of the next frame early.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recv_handles_dribbled_and_back_to_back_frames() {
    let m1 = Message::Ping(1);
    let m2 = big_inv();
    let f1 = encode_frame(&m1).unwrap();
    let f2 = encode_frame(&m2).unwrap();
    let (mut s, mut r, _keep) = raw_stream(&f1[..1]).await;
    let (f1c, f2c) = (f1.clone(), f2.clone());
    let w = tokio::spawn(async move {
        for piece in f1c[1..].chunks(3) {
            tokio::time::sleep(Duration::from_millis(250)).await;
            s.write_all(piece).await.unwrap();
        }
        s.write_all(&f2c).await.unwrap();
        s
    });
    let (got, ticks) = recv_with_ticks(&mut r, 2).await;
    assert!(ticks >= 1);
    assert_eq!(got[0].0, m1);
    assert_eq!(got[1].0, m2);
    let _ = w.await.unwrap();
}

/// The cap is still enforced from the length prefix alone (no payload is ever sent, so
/// nothing could have been allocated and read), including a prefix split in two, and the
/// error is sticky.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recv_rejects_oversize_length_before_any_payload() {
    let big = (u32::try_from(MAX_MESSAGE_BYTES).unwrap() + 1).to_le_bytes();
    let (mut s, mut r, _keep) = raw_stream(&big[..2]).await;
    let tail = big[2..].to_vec();
    let w = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(700)).await;
        s.write_all(&tail).await.unwrap();
        s
    });
    assert_eq!(r.recv_sized().await.unwrap_err(), RecvError::Oversize);
    assert_eq!(r.recv().await.unwrap_err(), RecvError::Oversize);
    let _ = w.await.unwrap();

    let (_s, mut r2, _keep2) = raw_stream(&u32::MAX.to_le_bytes()).await;
    assert_eq!(r2.recv().await.unwrap_err(), RecvError::Oversize);
}

/// A stream that ends in the middle of a frame is `Closed`; garbage payloads are `Decode`
/// and the reader stays framed for the next message.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recv_reports_closed_mid_frame_and_decode_errors() {
    let good = encode_frame(&Message::Ping(7)).unwrap();
    let mut junk = 4u32.to_le_bytes().to_vec();
    junk.extend_from_slice(&[0xFF; 4]);
    let mut first = junk.clone();
    first.extend_from_slice(&good);
    let (mut s, mut r, _keep) = raw_stream(&first).await;
    assert_eq!(r.recv().await.unwrap_err(), RecvError::Decode);
    assert_eq!(r.recv().await.unwrap(), Message::Ping(7));
    // Half a frame, then the sender finishes the stream.
    s.write_all(&good[..6]).await.unwrap();
    s.finish().unwrap();
    assert_eq!(r.recv().await.unwrap_err(), RecvError::Closed);
}

/// FS-1: a peer that pauses mid-frame past `FrameLimits::idle` returns `RecvError::Stalled`,
/// even when `recv_sized` is repeatedly cancelled by a shorter tick timer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recv_stalls_on_mid_frame_idle_across_ticks() {
    let f = encode_frame(&big_inv()).unwrap();
    let (_s, mut r, _keep) = raw_stream(&f[..64]).await;
    r.set_limits(FrameLimits {
        idle: Duration::from_millis(250),
        base: Duration::from_secs(5),
        min_rate: 1_600_000,
    });
    let mut tick = tokio::time::interval(Duration::from_millis(40));
    let mut ticks = 0u32;
    let err = loop {
        tokio::select! {
            res = r.recv_sized() => break res.unwrap_err(),
            _ = tick.tick() => ticks += 1,
        }
    };
    assert_eq!(err, RecvError::Stalled);
    assert!(
        ticks >= 3,
        "expected ticks while waiting for idle stall, got {ticks}"
    );
}

/// FS-1: a peer that keeps dripping bytes slowly enough to avoid the idle timer is still cut
/// off at the overall per-frame deadline (`base + n / min_rate`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recv_stalls_on_slow_drip_past_frame_deadline() {
    let f = encode_frame(&big_inv()).unwrap();
    let (mut s, mut r, _keep) = raw_stream(&f[..16]).await;
    r.set_limits(FrameLimits {
        idle: Duration::from_secs(5),
        base: Duration::from_millis(200),
        min_rate: 1_600_000,
    });
    let rest = f[16..].to_vec();
    let w = tokio::spawn(async move {
        for chunk in rest.chunks(8) {
            tokio::time::sleep(Duration::from_millis(25)).await;
            if s.write_all(chunk).await.is_err() {
                break;
            }
        }
    });
    let start = tokio::time::Instant::now();
    let err = r.recv_sized().await.unwrap_err();
    assert_eq!(err, RecvError::Stalled);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "slow-drip frame was not cut off near its deadline ({:?})",
        start.elapsed()
    );
    w.abort();
}

/// FS-1: `FrameLimits` never time out an idle connection between frames, and a normal split
/// frame that finishes within the limits still succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recv_limits_allow_idle_between_frames_and_normal_split() {
    let m1 = Message::Ping(1);
    let m2 = Message::Ping(0xCAFE_BABE_1234_5678);
    let f1 = encode_frame(&m1).unwrap();
    let f2 = encode_frame(&m2).unwrap();
    let (mut s, mut r, _keep) = raw_stream(&f1).await;
    r.set_limits(FrameLimits {
        idle: Duration::from_millis(300),
        base: Duration::from_secs(1),
        min_rate: 1_600_000,
    });
    assert_eq!(r.recv().await.unwrap(), m1);
    let f2_send = f2.clone();
    let w = tokio::spawn(async move {
        // Stay completely idle between frames longer than `idle`.
        tokio::time::sleep(Duration::from_millis(500)).await;
        s.write_all(&f2_send[..6]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        s.write_all(&f2_send[6..]).await.unwrap();
        s
    });
    let (got, n) = r.recv_sized().await.unwrap();
    assert_eq!(got, m2);
    assert_eq!(n, f2.len() - 4);
    let _ = w.await.unwrap();
}
