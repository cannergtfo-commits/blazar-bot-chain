//! Peer identity and the handshake check (SPEC §3.4, THREAT-MODEL P2P-1).
//!
//! After TLS 1.3 (X25519MLKEM768 only) is up, both sides send [`Hello`] and then an
//! identity proof: an ML-DSA-65 signature, context `BBC/v1/p2p-handshake`, over
//!
//! ```text
//! T = H("BBC/v1/p2p-identity", exporter || role || H(signer_hello) || H(verifier_hello))
//! ```
//!
//! where `exporter` is the 32-byte TLS exporter (RFC 8446 §7.5, label
//! [`EXPORTER_LABEL`]) of **this** TLS session and `role` is 0 for the dialer, 1 for the
//! listener. The exporter differs per session, so a relay that sits between two honest
//! nodes (two TLS sessions) cannot forward a proof from one session into the other (MITM
//! test). The role byte stops a peer from reflecting our own proof back to us, and both
//! hellos are bound so neither side can be talked into a different network after the fact.
//!
//! Node id = `H("BBC/v1/node-id", scheme || public key)`.

use crate::codec::{Hello, Message, PROTOCOL_VERSION};
use bbc_crypto::hash::{tagged_hash, tags};
use bbc_crypto::sig::signing::MlDsa65Keypair;
use bbc_crypto::sig::{SigScheme, contexts, verify_signature};
use bbc_crypto::{CryptoError, Hash32};

/// TLS exporter label for the identity transcript.
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-BBC/v1/p2p-handshake";
/// Exporter output length.
pub const EXPORTER_LEN: usize = 32;

/// Node identity (hash of the node public key).
pub type NodeId = Hash32;

/// Which side of the connection signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Opened the connection.
    Dialer,
    /// Accepted the connection.
    Listener,
}

impl Role {
    fn byte(self) -> u8 {
        match self {
            Role::Dialer => 0,
            Role::Listener => 1,
        }
    }

    /// The other side.
    pub fn peer(self) -> Role {
        match self {
            Role::Dialer => Role::Listener,
            Role::Listener => Role::Dialer,
        }
    }
}

/// Why a handshake failed. Every variant ends the connection.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HandshakeError {
    /// Different protocol version.
    #[error("protocol version mismatch")]
    Version,
    /// Different network.
    #[error("network mismatch")]
    Network,
    /// Different chain id.
    #[error("chain id mismatch")]
    ChainId,
    /// Different genesis.
    #[error("genesis mismatch")]
    Genesis,
    /// The identity proof did not verify for this session.
    #[error("bad identity proof")]
    BadProof,
    /// Connected to ourselves.
    #[error("self connection")]
    SelfConnection,
    /// Peer sent something other than the expected handshake message.
    #[error("unexpected message during handshake")]
    Unexpected,
    /// The TLS exporter was unavailable.
    #[error("tls exporter unavailable")]
    Exporter,
    /// Transport failure or timeout.
    #[error("transport: {0}")]
    Transport(&'static str),
    /// Peer is banned or over a connection limit.
    #[error("refused by policy")]
    Refused,
}

/// Node id of a public key.
pub fn node_id(scheme: SigScheme, pk: &[u8]) -> NodeId {
    tagged_hash(tags::NODE_ID, &[&[scheme.id()], pk])
}

/// Check the peer's hello against ours (cheap; before any signature work).
pub fn check_hello(local: &Hello, remote: &Hello) -> Result<(), HandshakeError> {
    // Both sides (symmetric: found by the p2p_handshake fuzz target; `local` is always
    // our own hello in the node, so this was a spec gap, not a reachable bug).
    if remote.version != PROTOCOL_VERSION || local.version != PROTOCOL_VERSION {
        return Err(HandshakeError::Version);
    }
    if remote.network != local.network {
        return Err(HandshakeError::Network);
    }
    if remote.chain_id != local.chain_id {
        return Err(HandshakeError::ChainId);
    }
    if remote.genesis_hash != local.genesis_hash {
        return Err(HandshakeError::Genesis);
    }
    if remote.nonce == local.nonce {
        return Err(HandshakeError::SelfConnection);
    }
    Ok(())
}

/// The transcript the signer signs.
pub fn transcript(
    exporter: &[u8; EXPORTER_LEN],
    signer: Role,
    signer_hello: &Hello,
    verifier_hello: &Hello,
) -> Hash32 {
    let hs = tagged_hash(tags::P2P_IDENTITY, &[&signer_hello.to_bytes()]);
    let hv = tagged_hash(tags::P2P_IDENTITY, &[&verifier_hello.to_bytes()]);
    tagged_hash(
        tags::P2P_IDENTITY,
        &[exporter, &[signer.byte()], hs.as_bytes(), hv.as_bytes()],
    )
}

/// This node's long-lived identity key. Debug output never shows secret material.
pub struct NodeIdentity {
    kp: MlDsa65Keypair,
    pk: Vec<u8>,
    id: NodeId,
}

impl core::fmt::Debug for NodeIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "NodeIdentity({})", self.id.to_hex())
    }
}

impl NodeIdentity {
    /// Identity from a 32-byte seed (the node takes it from config `node_key_seed`).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self::from_keypair(MlDsa65Keypair::from_seed(seed))
    }

    /// Fresh random identity.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self::from_keypair(MlDsa65Keypair::generate()?))
    }

    fn from_keypair(kp: MlDsa65Keypair) -> Self {
        let pk = kp.public_key();
        let id = node_id(SigScheme::MlDsa65, &pk);
        NodeIdentity { kp, pk, id }
    }

    /// Node id.
    pub fn id(&self) -> NodeId {
        self.id
    }

    /// Public key.
    pub fn public_key(&self) -> &[u8] {
        &self.pk
    }

    /// Identity proof for this session (hedged ML-DSA signature).
    pub fn proof(
        &self,
        exporter: &[u8; EXPORTER_LEN],
        role: Role,
        own_hello: &Hello,
        peer_hello: &Hello,
    ) -> Result<Message, CryptoError> {
        let t = transcript(exporter, role, own_hello, peer_hello);
        let signature = self.kp.sign(t.as_bytes(), contexts::P2P_HANDSHAKE)?;
        Ok(Message::IdentityProof {
            scheme: SigScheme::MlDsa65.id(),
            node_pk: self.pk.clone(),
            signature,
        })
    }
}

/// Verify the peer's identity proof for this session; returns the peer's node id.
pub fn verify_proof(
    exporter: &[u8; EXPORTER_LEN],
    peer_role: Role,
    peer_hello: &Hello,
    own_hello: &Hello,
    proof: &Message,
) -> Result<NodeId, HandshakeError> {
    let Message::IdentityProof {
        scheme,
        node_pk,
        signature,
    } = proof
    else {
        return Err(HandshakeError::Unexpected);
    };
    let scheme = SigScheme::from_id(*scheme).map_err(|_| HandshakeError::BadProof)?;
    let t = transcript(exporter, peer_role, peer_hello, own_hello);
    verify_signature(
        scheme,
        node_pk,
        t.as_bytes(),
        contexts::P2P_HANDSHAKE,
        signature,
    )
    .map_err(|_| HandshakeError::BadProof)?;
    Ok(node_id(scheme, node_pk))
}

#[cfg(test)]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::doc_lazy_continuation
)]
mod tests {
    use super::*;

    fn hello(nonce: u64) -> Hello {
        Hello {
            version: PROTOCOL_VERSION,
            network: 3,
            chain_id: 7,
            genesis_hash: Hash32([1; 32]),
            best_height: 0,
            listen_port: 1,
            nonce,
        }
    }

    #[test]
    fn proof_binds_session_role_and_hellos() {
        let a = NodeIdentity::from_seed(&[1; 32]);
        let (ha, hb) = (hello(1), hello(2));
        let ex = [7u8; 32];
        let p = a.proof(&ex, Role::Dialer, &ha, &hb).unwrap();
        assert_eq!(verify_proof(&ex, Role::Dialer, &ha, &hb, &p), Ok(a.id()));
        // Other session (exporter), reflected role, or swapped hellos all fail.
        assert_eq!(
            verify_proof(&[8u8; 32], Role::Dialer, &ha, &hb, &p),
            Err(HandshakeError::BadProof)
        );
        assert_eq!(
            verify_proof(&ex, Role::Listener, &ha, &hb, &p),
            Err(HandshakeError::BadProof)
        );
        assert_eq!(
            verify_proof(&ex, Role::Dialer, &hb, &ha, &p),
            Err(HandshakeError::BadProof)
        );
        assert_eq!(
            verify_proof(&ex, Role::Dialer, &ha, &hb, &Message::Ping(1)),
            Err(HandshakeError::Unexpected)
        );
    }

    #[test]
    fn hello_mismatches() {
        let l = hello(1);
        let mut r = hello(2);
        assert_eq!(check_hello(&l, &r), Ok(()));
        r.genesis_hash = Hash32([9; 32]);
        assert_eq!(check_hello(&l, &r), Err(HandshakeError::Genesis));
        let mut r = hello(2);
        r.chain_id = 8;
        assert_eq!(check_hello(&l, &r), Err(HandshakeError::ChainId));
        let mut r = hello(2);
        r.network = 2;
        assert_eq!(check_hello(&l, &r), Err(HandshakeError::Network));
        let mut r = hello(2);
        r.version = 2;
        assert_eq!(check_hello(&l, &r), Err(HandshakeError::Version));
        // Symmetric (fuzz regression p2p_handshake crash-bcdeee15): a local hello with a
        // foreign version is refused too, whichever side is "local".
        let mut odd = hello(2);
        odd.version = 2;
        assert_eq!(check_hello(&odd, &l), Err(HandshakeError::Version));
        assert_eq!(
            check_hello(&l, &hello(1)),
            Err(HandshakeError::SelfConnection)
        );
    }
}
