//! Real QUIC sessions on loopback: PQ-only TLS, identity proofs, MITM relay, mismatches.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use bbc_p2p::codec::{Hello, Message, PROTOCOL_VERSION};
use bbc_p2p::handshake::{HandshakeError, NodeIdentity, Role, check_hello, verify_proof};
use bbc_p2p::transport::{
    FramedRecv, FramedSend, SERVER_NAME, client_config_with, endpoint, exporter, handshake,
    pq_provider, server_config_with,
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
        let (mut s1, mut r1) = (FramedSend(s1), FramedRecv(r1));
        let d_hello = r1.recv().await.unwrap();
        let c2 = m_ep.connect(l_addr, SERVER_NAME).unwrap().await.unwrap();
        assert_ne!(exporter(&c1).unwrap(), exporter(&c2).unwrap());
        let (s2, r2) = c2.open_bi().await.unwrap();
        let (mut s2, mut r2) = (FramedSend(s2), FramedRecv(r2));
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
