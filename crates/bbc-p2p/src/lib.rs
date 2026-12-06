//! # bbc-p2p
//!
//! Peer-to-peer layer (track T3). Design (SPEC.md section 3.4):
//! * Transport: QUIC (quinn) with TLS 1.3 via rustls + aws-lc-rs, key exchange
//!   **X25519MLKEM768** (hybrid: secure if either X25519 or ML-KEM-768 holds), so recorded
//!   traffic cannot be decrypted later by a quantum computer.
//! * Peer identity: each node has an ML-DSA-65 node key. After the TLS handshake both
//!   sides sign the TLS exporter value (RFC 8446 section 7.5) with context
//!   `BBC/v1/p2p-handshake`, binding identity to the channel (no MITM relay).
//! * Eclipse resistance: Bitcoin-style address buckets keyed by /16 (IPv4) and /32
//!   (IPv6), outbound diversity, anchor peers persisted across restarts, feeler connections.
//! * DoS: per-peer byte/message budgets, misbehavior scores, header-first sync with PoW
//!   checked before any body is requested.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

use bbc_types::{BlockHeader, Hash32, SignedTx};

/// Wire protocol version.
pub const PROTOCOL_VERSION: u32 = 1;
/// Hard cap for any single message (a full block plus framing).
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
/// Max headers per `Headers` message.
pub const MAX_HEADERS_PER_MSG: usize = 2_000;
/// Max inventory items per announcement.
pub const MAX_INV_PER_MSG: usize = 5_000;
/// Default outbound connections.
pub const OUTBOUND_PEERS: usize = 10;
/// Default inbound connection cap.
pub const MAX_INBOUND_PEERS: usize = 115;

/// Messages exchanged between peers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// First message after the encrypted channel is up.
    Hello {
        /// Protocol version.
        version: u32,
        /// Chain id.
        chain_id: u32,
        /// Genesis id (peers on another genesis are dropped).
        genesis_id: Hash32,
        /// Best height (informational, unverified).
        best_height: u64,
    },
    /// Identity proof: ML-DSA-65 signature over the TLS exporter.
    IdentityProof {
        /// Node public key.
        node_pk: Vec<u8>,
        /// Signature.
        signature: Vec<u8>,
    },
    /// Request headers after a locator.
    GetHeaders {
        /// Block locator (exponentially spaced ids).
        locator: Vec<Hash32>,
        /// Max to return.
        max: u32,
    },
    /// Header batch.
    Headers(Vec<BlockHeader>),
    /// Announce block/tx ids.
    Inv(Vec<Hash32>),
    /// Request a block body.
    GetBlock(Hash32),
    /// Relay a transaction.
    Tx(Box<SignedTx>),
    /// Keepalive.
    Ping(u64),
    /// Keepalive reply.
    Pong(u64),
}

/// Misbehavior scoring: a peer reaching [`BAN_THRESHOLD`] is disconnected and banned.
pub const BAN_THRESHOLD: u32 = 100;

/// Penalty for a protocol violation.
pub fn penalty(violation: Violation) -> u32 {
    match violation {
        Violation::InvalidPow | Violation::InvalidBlock | Violation::WrongGenesis => BAN_THRESHOLD,
        Violation::OversizeMessage => 50,
        Violation::Unrequested => 10,
        Violation::InvalidTx => 5,
    }
}

/// Classes of peer misbehavior.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
    /// Header with bad PoW.
    InvalidPow,
    /// Block failed validation.
    InvalidBlock,
    /// Different genesis.
    WrongGenesis,
    /// Message over size cap.
    OversizeMessage,
    /// Sent data we did not ask for.
    Unrequested,
    /// Invalid transaction (could be honest race, so low score).
    InvalidTx,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_pow_bans_immediately() {
        assert!(penalty(Violation::InvalidPow) >= BAN_THRESHOLD);
        assert!(penalty(Violation::InvalidTx) < BAN_THRESHOLD);
    }
}
