//! # bbc-p2p
//!
//! Peer-to-peer layer (track T3). Design (SPEC.md §3.4, THREAT-MODEL §4.6):
//! * [`transport`]: QUIC (quinn) with TLS 1.3 via rustls + aws-lc-rs, key exchange
//!   **X25519MLKEM768 only** (hybrid: secure if either X25519 or ML-KEM-768 holds), so
//!   recorded traffic cannot be decrypted later by a quantum computer.
//! * [`handshake`]: each node has an ML-DSA-65 node key. After TLS both sides exchange
//!   `Hello` (network, chain id, genesis hash) and sign this session's TLS exporter
//!   (RFC 8446 §7.5) with context `BBC/v1/p2p-handshake`, binding identity to the channel
//!   (no MITM relay).
//! * [`codec`]: canonical, capped message codec (4 MiB frames, 2,000 headers, 5,000 inv).
//! * [`addrman`]: network-group diversity, per-source gossip budgets, anchors, feelers.
//! * [`policy`]: misbehaviour scores, bans, token buckets, inbound eviction.
//!
//! The protocol state machine (sync, relay, limits wiring) lives in `bbc-node`.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod addrman;
pub mod codec;
pub mod handshake;
pub mod policy;
pub mod transport;

pub use codec::{
    Hello, InvKind, MAX_HEADERS_PER_MSG, MAX_INV_PER_MSG, MAX_MESSAGE_BYTES, Message,
    PROTOCOL_VERSION, PeerAddr,
};
pub use handshake::{HandshakeError, NodeId, NodeIdentity, Role};
pub use policy::{BAN_THRESHOLD, Violation, penalty};

/// Default outbound connections.
pub const OUTBOUND_PEERS: usize = 10;
/// Default inbound connection cap.
pub const MAX_INBOUND_PEERS: usize = 115;
