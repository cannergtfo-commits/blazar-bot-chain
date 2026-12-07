//! QUIC transport: quinn + rustls (aws-lc-rs) with **X25519MLKEM768 only** (SPEC §3.4,
//! THREAT-MODEL P2P-1).
//!
//! * TLS 1.3 only; the only key-exchange group offered or accepted is the hybrid
//!   X25519MLKEM768, so a peer that cannot do ML-KEM fails the handshake (no classical
//!   downgrade, test `non_hybrid_groups_rejected`).
//! * Certificates are ephemeral and self-signed; the TLS layer only checks that the peer
//!   holds the certificate key (TLS 1.3 `CertificateVerify`). Real identity is the ML-DSA
//!   node key proven over the TLS exporter ([`crate::handshake`]).
//! * One bidirectional stream per connection carries length-prefixed frames, each at most
//!   [`MAX_MESSAGE_BYTES`]; flow-control windows, stream counts and idle timeouts are
//!   bounded so one peer cannot pin unbounded memory.

use crate::codec::{Hello, MAX_MESSAGE_BYTES, Message, decode_message, encode_frame, frame_len};
use crate::handshake::{
    EXPORTER_LABEL, EXPORTER_LEN, HandshakeError, NodeId, NodeIdentity, Role, check_hello,
    verify_proof,
};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// ALPN protocol id.
pub const ALPN: &[u8] = b"bbc/1";
/// SNI name used by dialers (identity is not taken from it).
pub const SERVER_NAME: &str = "bbc-node";

/// Transport setup errors.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// TLS configuration failed.
    #[error("tls config: {0}")]
    Tls(String),
    /// Socket / endpoint failure.
    #[error("io: {0}")]
    Io(String),
}

/// The only crypto provider BBC uses: aws-lc-rs restricted to the hybrid group.
pub fn pq_provider() -> CryptoProvider {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    p
}

/// Accepts any ephemeral certificate but still verifies the TLS 1.3 handshake signature
/// with it (so the peer holds the certificate key); identity is the ML-DSA proof.
#[derive(Debug)]
struct EphemeralCert(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for EphemeralCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

/// Bounded QUIC transport parameters (per connection).
pub fn transport_params(idle: Duration) -> quinn::TransportConfig {
    let mut t = quinn::TransportConfig::default();
    t.max_concurrent_bidi_streams(1u32.into());
    t.max_concurrent_uni_streams(0u32.into());
    let window = u32::try_from(MAX_MESSAGE_BYTES.saturating_mul(2)).unwrap_or(u32::MAX);
    t.stream_receive_window(window.into());
    t.receive_window(window.into());
    t.send_window(u64::from(window));
    t.datagram_receive_buffer_size(None);
    if let Ok(i) = quinn::IdleTimeout::try_from(idle) {
        t.max_idle_timeout(Some(i));
    }
    t.keep_alive_interval(Some(idle.checked_div(4).unwrap_or(idle)));
    t
}

fn tls_err(e: impl std::fmt::Display) -> TransportError {
    TransportError::Tls(e.to_string())
}

/// Listener config with a fresh ephemeral certificate, using `provider`.
pub fn server_config_with(
    provider: CryptoProvider,
    idle: Duration,
) -> Result<quinn::ServerConfig, TransportError> {
    let ck = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_string()]).map_err(tls_err)?;
    let cert = ck.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_err)?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(tls_err)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.max_early_data_size = 0;
    let q = QuicServerConfig::try_from(tls).map_err(tls_err)?;
    let mut sc = quinn::ServerConfig::with_crypto(Arc::new(q));
    sc.transport_config(Arc::new(transport_params(idle)));
    sc.migration(false);
    Ok(sc)
}

/// Dialer config using `provider`.
pub fn client_config_with(
    provider: CryptoProvider,
    idle: Duration,
) -> Result<quinn::ClientConfig, TransportError> {
    let algs = provider.signature_verification_algorithms;
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_err)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(EphemeralCert(algs)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.enable_early_data = false;
    let q = QuicClientConfig::try_from(tls).map_err(tls_err)?;
    let mut cc = quinn::ClientConfig::new(Arc::new(q));
    cc.transport_config(Arc::new(transport_params(idle)));
    Ok(cc)
}

/// A dual-role (listen + dial) endpoint with the PQ-only provider. Must be called inside
/// a tokio runtime.
pub fn endpoint(bind: SocketAddr, idle: Duration) -> Result<quinn::Endpoint, TransportError> {
    let mut ep = quinn::Endpoint::server(server_config_with(pq_provider(), idle)?, bind)
        .map_err(|e| TransportError::Io(e.to_string()))?;
    ep.set_default_client_config(client_config_with(pq_provider(), idle)?);
    Ok(ep)
}

/// The 32-byte TLS exporter of this connection.
pub fn exporter(conn: &quinn::Connection) -> Result<[u8; EXPORTER_LEN], HandshakeError> {
    let mut out = [0u8; EXPORTER_LEN];
    conn.export_keying_material(&mut out, EXPORTER_LABEL, b"")
        .map_err(|_| HandshakeError::Exporter)?;
    Ok(out)
}

/// Receive errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecvError {
    /// Stream finished or connection closed.
    #[error("closed")]
    Closed,
    /// Frame above the cap (protocol violation).
    #[error("oversize frame")]
    Oversize,
    /// Payload failed canonical decoding (protocol violation).
    #[error("undecodable message")]
    Decode,
}

/// Sending half of the framed message stream.
pub struct FramedSend(pub quinn::SendStream);
/// Receiving half of the framed message stream.
pub struct FramedRecv(pub quinn::RecvStream);

impl FramedSend {
    /// Send one message. `false` if it was too large or the stream failed.
    pub async fn send(&mut self, m: &Message) -> bool {
        match encode_frame(m) {
            Some(f) => self.0.write_all(&f).await.is_ok(),
            None => false,
        }
    }
}

impl FramedRecv {
    /// Receive one message; the length is checked before the payload buffer exists.
    pub async fn recv(&mut self) -> Result<Message, RecvError> {
        self.recv_sized().await.map(|(m, _)| m)
    }

    /// Like [`Self::recv`], also returning the payload size (for byte-rate limits).
    pub async fn recv_sized(&mut self) -> Result<(Message, usize), RecvError> {
        let mut prefix = [0u8; 4];
        self.0
            .read_exact(&mut prefix)
            .await
            .map_err(|_| RecvError::Closed)?;
        let n = frame_len(prefix).map_err(|_| RecvError::Oversize)?;
        let mut buf = vec![0u8; n];
        self.0
            .read_exact(&mut buf)
            .await
            .map_err(|_| RecvError::Closed)?;
        decode_message(&buf)
            .map(|m| (m, n))
            .map_err(|_| RecvError::Decode)
    }
}

/// A peer that completed the handshake.
pub struct Established {
    /// Peer node id (hash of its ML-DSA key).
    pub node_id: NodeId,
    /// Peer hello.
    pub hello: Hello,
    /// Message stream.
    pub send: FramedSend,
    /// Message stream.
    pub recv: FramedRecv,
}

async fn with_timeout<T>(
    t: Duration,
    f: impl std::future::Future<Output = Result<T, HandshakeError>>,
) -> Result<T, HandshakeError> {
    tokio::time::timeout(t, f)
        .await
        .map_err(|_| HandshakeError::Transport("handshake timeout"))?
}

async fn recv_hello(r: &mut FramedRecv) -> Result<Hello, HandshakeError> {
    match r.recv().await {
        Ok(Message::Hello(h)) => Ok(h),
        Ok(_) => Err(HandshakeError::Unexpected),
        Err(_) => Err(HandshakeError::Transport("closed during handshake")),
    }
}

async fn recv_msg(r: &mut FramedRecv) -> Result<Message, HandshakeError> {
    r.recv()
        .await
        .map_err(|_| HandshakeError::Transport("closed during handshake"))
}

/// Run the BBC handshake on an established QUIC connection (both roles):
/// hello exchange and checks (network, chain id, genesis) first, then ML-DSA identity
/// proofs over this session's exporter. Never trusts anything before both checks pass.
pub async fn handshake(
    conn: &quinn::Connection,
    role: Role,
    identity: &NodeIdentity,
    local: &Hello,
    timeout: Duration,
) -> Result<Established, HandshakeError> {
    with_timeout(timeout, async {
        let ex = exporter(conn)?;
        let (mut send, mut recv) = match role {
            Role::Dialer => {
                let (s, r) = conn
                    .open_bi()
                    .await
                    .map_err(|_| HandshakeError::Transport("open stream"))?;
                (FramedSend(s), FramedRecv(r))
            }
            Role::Listener => {
                let (s, r) = conn
                    .accept_bi()
                    .await
                    .map_err(|_| HandshakeError::Transport("accept stream"))?;
                (FramedSend(s), FramedRecv(r))
            }
        };
        let remote = match role {
            Role::Dialer => {
                if !send.send(&Message::Hello(local.clone())).await {
                    return Err(HandshakeError::Transport("send hello"));
                }
                let remote = recv_hello(&mut recv).await?;
                check_hello(local, &remote)?;
                let proof = recv_msg(&mut recv).await?;
                let id = verify_proof(&ex, role.peer(), &remote, local, &proof)?;
                let mine = identity
                    .proof(&ex, role, local, &remote)
                    .map_err(|_| HandshakeError::Transport("sign"))?;
                if !send.send(&mine).await {
                    return Err(HandshakeError::Transport("send proof"));
                }
                (id, remote)
            }
            Role::Listener => {
                let remote = recv_hello(&mut recv).await?;
                check_hello(local, &remote)?;
                if !send.send(&Message::Hello(local.clone())).await {
                    return Err(HandshakeError::Transport("send hello"));
                }
                let mine = identity
                    .proof(&ex, role, local, &remote)
                    .map_err(|_| HandshakeError::Transport("sign"))?;
                if !send.send(&mine).await {
                    return Err(HandshakeError::Transport("send proof"));
                }
                let proof = recv_msg(&mut recv).await?;
                let id = verify_proof(&ex, role.peer(), &remote, local, &proof)?;
                (id, remote)
            }
        };
        if remote.0 == identity.id() {
            return Err(HandshakeError::SelfConnection);
        }
        Ok(Established {
            node_id: remote.0,
            hello: remote.1,
            send,
            recv,
        })
    })
    .await
}
