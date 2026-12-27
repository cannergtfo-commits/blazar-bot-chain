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
    let socket = std::net::UdpSocket::bind(bind).map_err(|e| TransportError::Io(e.to_string()))?;
    socket
        .set_nonblocking(true)
        .map_err(|e| TransportError::Io(e.to_string()))?;
    // Busy seeds saw kernel UDP receive-buffer drops at the default size (2026-12-27).
    let sock = socket2::SockRef::from(&socket);
    let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(4 * 1024 * 1024);
    let runtime = quinn::default_runtime().ok_or(TransportError::Io("no async runtime".into()))?;
    let mut ep = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config_with(pq_provider(), idle)?),
        socket,
        runtime,
    )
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
    /// Peer stalled mid-frame (no bytes for the idle limit, or past the per-frame
    /// deadline). Not a protocol violation: disconnect cleanly without a ban.
    #[error("stalled mid-frame")]
    Stalled,
}

/// Deadlines on a frame that has been partly received (FS-1).
///
/// An idle peer between frames is never timed out by these limits; they apply only while
/// at least one byte of an incomplete frame is buffered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameLimits {
    /// Maximum silence between bytes once a frame has started.
    pub idle: Duration,
    /// Base allowance for a frame before adding `payload_len / min_rate`.
    pub base: Duration,
    /// Slowest acceptable frame transfer rate, in bytes/s (0 disables the rate add-on).
    pub min_rate: u64,
}

/// Sending half of the framed message stream.
///
/// [`FramedSend::send`] is **not** cancel-safe (a dropped `write_all` may have written
/// half a frame). The node never races it in a `select!`: each peer has one writer task
/// that awaits it to completion, and the handshake runs under a timeout that tears the
/// whole connection down on expiry.
pub struct FramedSend(pub quinn::SendStream);

/// Receiving half of the framed message stream.
///
/// [`FramedRecv::recv_sized`] is **cancel-safe**: the bytes of a frame that has been
/// partly received live in this struct, not in the future, so dropping the future (for
/// example when a `tokio::select!` timer branch wins while a large frame is still in
/// flight) loses nothing and the next call carries on with the same frame. Before this was
/// fixed, a 500 ms node tick that fired mid-frame discarded the bytes already read, the
/// stream lost framing, and the peer was scored `OversizeMessage` or `Malformed` and
/// dropped (GitHub issue #2). The wire format is unchanged.
pub struct FramedRecv {
    stream: quinn::RecvStream,
    /// The frame being read: the 4-byte length prefix, then the payload.
    buf: Vec<u8>,
    /// Payload length, once the prefix has been parsed (and checked against the cap).
    want: Option<usize>,
    /// Optional deadlines on an incomplete frame (FS-1).
    limits: Option<FrameLimits>,
    /// When the first byte of the current incomplete frame arrived.
    started_at: Option<tokio::time::Instant>,
    /// When the most recent byte(s) of the current incomplete frame arrived.
    last_byte_at: Option<tokio::time::Instant>,
    /// Payload cap for the next frame (pre-auth uses [`crate::codec::MAX_PREAUTH_BYTES`]).
    max_frame: usize,
}

/// A frame buffer larger than this is released after the frame is decoded, so an idle
/// peer does not keep a multi-MiB buffer.
const KEEP_BUF_BYTES: usize = 64 * 1024;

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
    /// Wrap the receiving half of a stream.
    pub fn new(stream: quinn::RecvStream) -> Self {
        Self {
            stream,
            buf: Vec::with_capacity(4),
            want: None,
            limits: None,
            started_at: None,
            last_byte_at: None,
            max_frame: MAX_MESSAGE_BYTES,
        }
    }

    /// Cap the next frames (handshake uses a small pre-auth cap).
    pub fn set_max_frame(&mut self, max_frame: usize) {
        self.max_frame = max_frame.max(1);
    }

    /// Enforce per-frame stall deadlines (FS-1).
    pub fn set_limits(&mut self, limits: FrameLimits) {
        self.limits = Some(limits);
    }

    /// Builder form of [`Self::set_limits`].
    pub fn with_limits(mut self, limits: FrameLimits) -> Self {
        self.limits = Some(limits);
        self
    }

    fn reset_frame(&mut self) {
        self.buf.clear();
        if self.buf.capacity() > KEEP_BUF_BYTES {
            self.buf = Vec::new();
        }
        self.want = None;
        self.started_at = None;
        self.last_byte_at = None;
    }

    /// Deadline for the current incomplete frame, or `None` when idle between frames or
    /// when no limits are configured.
    fn frame_deadline(&self) -> Option<tokio::time::Instant> {
        let limits = self.limits?;
        let started = self.started_at?;
        let last = self.last_byte_at?;
        let idle_dl = last.checked_add(limits.idle);
        let extra_ms = match (self.want, limits.min_rate) {
            (Some(n), rate) if rate > 0 => u64::try_from(n)
                .unwrap_or(u64::MAX)
                .saturating_mul(1_000)
                .checked_div(rate)
                .unwrap_or(0),
            _ => 0,
        };
        let overall_dl =
            started.checked_add(limits.base.saturating_add(Duration::from_millis(extra_ms)));
        match (idle_dl, overall_dl) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Receive one message (cancel-safe, see the type docs).
    pub async fn recv(&mut self) -> Result<Message, RecvError> {
        self.recv_sized().await.map(|(m, _)| m)
    }

    /// Like [`Self::recv`], also returning the payload size (for byte-rate limits).
    ///
    /// The length is checked against [`MAX_MESSAGE_BYTES`] before any payload buffer is
    /// reserved. At most the bytes of the current frame are read from the stream, so a
    /// following frame is never consumed early. An oversize prefix is sticky: every later
    /// call reports `Oversize` again. When [`FrameLimits`] are set, a peer that pauses
    /// mid-frame past `idle` or fails to finish within `base + n / min_rate` returns
    /// [`RecvError::Stalled`] and releases the partial buffer.
    pub async fn recv_sized(&mut self) -> Result<(Message, usize), RecvError> {
        loop {
            if self.want.is_none() && self.buf.len() >= 4 {
                let prefix: [u8; 4] = self
                    .buf
                    .get(..4)
                    .and_then(|p| p.try_into().ok())
                    .ok_or(RecvError::Decode)?;
                let n = frame_len(prefix).map_err(|_| RecvError::Oversize)?;
                if n > self.max_frame {
                    return Err(RecvError::Oversize);
                }
                self.buf.reserve_exact(n);
                self.want = Some(n);
            }
            let total = match self.want {
                Some(n) => n.saturating_add(4),
                None => 4,
            };
            if let Some(n) = self.want
                && self.buf.len() >= total
            {
                let decoded = self.buf.get(4..total).map(decode_message);
                self.reset_frame();
                return match decoded {
                    Some(Ok(m)) => Ok((m, n)),
                    _ => Err(RecvError::Decode),
                };
            }
            let need = total.saturating_sub(self.buf.len());
            // `read_chunk` copies nothing out of the stream until it returns a chunk, so
            // dropping this await between chunks loses no bytes (even under `timeout_at`).
            let read = match self.frame_deadline() {
                Some(deadline) => {
                    if tokio::time::Instant::now() >= deadline {
                        self.reset_frame();
                        return Err(RecvError::Stalled);
                    }
                    let Ok(res) =
                        tokio::time::timeout_at(deadline, self.stream.read_chunk(need, true)).await
                    else {
                        self.reset_frame();
                        return Err(RecvError::Stalled);
                    };
                    res
                }
                None => self.stream.read_chunk(need, true).await,
            };
            match read {
                Ok(Some(chunk)) => {
                    if !chunk.bytes.is_empty() {
                        let now = tokio::time::Instant::now();
                        self.started_at.get_or_insert(now);
                        self.last_byte_at = Some(now);
                        self.buf.extend_from_slice(&chunk.bytes);
                    }
                }
                _ => return Err(RecvError::Closed),
            }
        }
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
                (FramedSend(s), FramedRecv::new(r))
            }
            Role::Listener => {
                let (s, r) = conn
                    .accept_bi()
                    .await
                    .map_err(|_| HandshakeError::Transport("accept stream"))?;
                (FramedSend(s), FramedRecv::new(r))
            }
        };
        recv.set_max_frame(crate::codec::MAX_PREAUTH_BYTES);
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
        recv.set_max_frame(MAX_MESSAGE_BYTES);
        Ok(Established {
            node_id: remote.0,
            hello: remote.1,
            send,
            recv,
        })
    })
    .await
}
