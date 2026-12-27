//! Canonical wire codec for p2p messages (THREAT-MODEL P2P-3).
//!
//! * Frame: `u32 LE length || payload`, length ≤ [`MAX_MESSAGE_BYTES`]; the length is
//!   checked **before** any buffer is allocated.
//! * Payload: one `u8` message tag, then the message body in the same canonical rules as
//!   consensus data (fixed-width LE integers, capped length prefixes, unknown tags
//!   rejected, no trailing bytes). Every list has an explicit count cap checked before
//!   allocation, so a hostile peer can never make a decoder allocate more than the frame.
//! * Headers, blocks and txs inside messages reuse the consensus decoders.

use bbc_types::encode::{Canonical, DecodeError, Reader, put};
use bbc_types::tx::{MAX_PK_BYTES, MAX_SIG_BYTES, MAX_TX_BYTES};
use bbc_types::{Block, BlockHeader, Hash32, SignedTx};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Wire protocol version.
pub const PROTOCOL_VERSION: u32 = 1;
/// Hard cap for any single message (a full block plus framing).
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
/// Cap before the ML-DSA identity proof (Hello / IdentityProof are well under this).
pub const MAX_PREAUTH_BYTES: usize = 64 * 1024;
/// Max headers per `Headers` message.
pub const MAX_HEADERS_PER_MSG: usize = 2_000;
/// Max inventory items per announcement or request.
pub const MAX_INV_PER_MSG: usize = 5_000;
/// Max block locator entries.
pub const MAX_LOCATOR: usize = 64;
/// Max blocks requested in one `GetBlocks`.
pub const MAX_BLOCKS_PER_REQUEST: usize = 16;
/// Max addresses per `Addr` message.
pub const MAX_ADDRS_PER_MSG: usize = 1_000;

/// Network byte in `Hello`.
pub fn network_byte(n: bbc_types::Network) -> u8 {
    match n {
        bbc_types::Network::Mainnet => 1,
        bbc_types::Network::Testnet => 2,
        bbc_types::Network::Regtest => 3,
    }
}

/// First message on a connection, sent by both sides before identity proofs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    /// Protocol version.
    pub version: u32,
    /// Network byte ([`network_byte`]).
    pub network: u8,
    /// Chain id.
    pub chain_id: u32,
    /// Genesis block id (peers on another genesis are dropped).
    pub genesis_hash: Hash32,
    /// Best validated height (informational, unverified).
    pub best_height: u64,
    /// Port this node accepts connections on (0 = not listening).
    pub listen_port: u16,
    /// Random per-process nonce (self-connection detection).
    pub nonce: u64,
}

/// Inventory kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvKind {
    /// Block ids.
    Block,
    /// Transaction **wtxids** (never txids; review R27-M2).
    Tx,
}

/// A peer address gossiped in `Addr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PeerAddr(pub SocketAddr);

/// Messages exchanged between peers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// Handshake step 1 (both sides).
    Hello(Hello),
    /// Handshake step 2: ML-DSA signature over the TLS-exporter transcript.
    IdentityProof {
        /// Signature scheme id.
        scheme: u8,
        /// Node public key.
        node_pk: Vec<u8>,
        /// Signature.
        signature: Vec<u8>,
    },
    /// Request best-chain headers after a locator.
    GetHeaders {
        /// Block locator (exponentially spaced ids, newest first).
        locator: Vec<Hash32>,
        /// Max to return (clamped to [`MAX_HEADERS_PER_MSG`]).
        max: u32,
    },
    /// Header batch (consecutive, oldest first), or a single new-tip announcement.
    Headers(Vec<BlockHeader>),
    /// Announce ids.
    Inv {
        /// Kind of the ids.
        kind: InvKind,
        /// Block ids or wtxids.
        ids: Vec<Hash32>,
    },
    /// Request block bodies by id.
    GetBlocks(Vec<Hash32>),
    /// A full block.
    Block(Box<Block>),
    /// Request transactions by **wtxid**.
    GetTxs(Vec<Hash32>),
    /// A transaction.
    Tx(Box<SignedTx>),
    /// Requested items we do not have.
    NotFound {
        /// Kind of the ids.
        kind: InvKind,
        /// Ids.
        ids: Vec<Hash32>,
    },
    /// Keepalive.
    Ping(u64),
    /// Keepalive reply.
    Pong(u64),
    /// Ask for peer addresses.
    GetAddr,
    /// Peer addresses.
    Addr(Vec<PeerAddr>),
}

impl Message {
    /// Short name for logs and metrics (never includes peer-supplied content).
    pub fn name(&self) -> &'static str {
        match self {
            Message::Hello(_) => "hello",
            Message::IdentityProof { .. } => "identity",
            Message::GetHeaders { .. } => "getheaders",
            Message::Headers(_) => "headers",
            Message::Inv { .. } => "inv",
            Message::GetBlocks(_) => "getblocks",
            Message::Block(_) => "block",
            Message::GetTxs(_) => "gettxs",
            Message::Tx(_) => "tx",
            Message::NotFound { .. } => "notfound",
            Message::Ping(_) => "ping",
            Message::Pong(_) => "pong",
            Message::GetAddr => "getaddr",
            Message::Addr(_) => "addr",
        }
    }
}

fn put_len(out: &mut Vec<u8>, n: usize) {
    put::u32(out, u32::try_from(n).unwrap_or(u32::MAX));
}

fn put_ids(out: &mut Vec<u8>, ids: &[Hash32]) {
    put_len(out, ids.len());
    for id in ids {
        put::b32(out, id.as_bytes());
    }
}

fn count(r: &mut Reader<'_>, max: usize) -> Result<usize, DecodeError> {
    let n = usize::try_from(r.u32()?).map_err(|_| DecodeError::TooLong)?;
    if n > max {
        return Err(DecodeError::TooLong);
    }
    Ok(n)
}

fn get_ids(r: &mut Reader<'_>, max: usize) -> Result<Vec<Hash32>, DecodeError> {
    let n = count(r, max)?;
    let mut v = Vec::with_capacity(n.min(256));
    for _ in 0..n {
        v.push(Hash32(r.b32()?));
    }
    Ok(v)
}

fn put_kind(out: &mut Vec<u8>, k: InvKind) {
    put::u8(
        out,
        match k {
            InvKind::Block => 0,
            InvKind::Tx => 1,
        },
    );
}

fn get_kind(r: &mut Reader<'_>) -> Result<InvKind, DecodeError> {
    match r.u8()? {
        0 => Ok(InvKind::Block),
        1 => Ok(InvKind::Tx),
        t => Err(DecodeError::BadTag(t)),
    }
}

fn put_port(out: &mut Vec<u8>, port: u16) {
    // Ports travel as a u32 whose value must fit a u16 (canonical: one encoding).
    put::u32(out, u32::from(port));
}

fn get_port(r: &mut Reader<'_>) -> Result<u16, DecodeError> {
    u16::try_from(r.u32()?).map_err(|_| DecodeError::Invalid("port above 65535"))
}

fn put_addr(out: &mut Vec<u8>, a: &PeerAddr) {
    match a.0.ip() {
        IpAddr::V4(v4) => {
            put::u8(out, 4);
            put::u32(out, u32::from_be_bytes(v4.octets()));
        }
        IpAddr::V6(v6) => {
            put::u8(out, 6);
            put::u128(out, u128::from_be_bytes(v6.octets()));
        }
    }
    put_port(out, a.0.port());
}

fn get_addr(r: &mut Reader<'_>) -> Result<PeerAddr, DecodeError> {
    let ip = match r.u8()? {
        4 => IpAddr::V4(Ipv4Addr::from(r.u32()?.to_be_bytes())),
        6 => IpAddr::V6(Ipv6Addr::from(r.u128()?.to_be_bytes())),
        t => return Err(DecodeError::BadTag(t)),
    };
    Ok(PeerAddr(SocketAddr::new(ip, get_port(r)?)))
}

fn encode_hello(out: &mut Vec<u8>, h: &Hello) {
    put::u32(out, h.version);
    put::u8(out, h.network);
    put::u32(out, h.chain_id);
    put::b32(out, h.genesis_hash.as_bytes());
    put::u64(out, h.best_height);
    put_port(out, h.listen_port);
    put::u64(out, h.nonce);
}

fn decode_hello(r: &mut Reader<'_>) -> Result<Hello, DecodeError> {
    Ok(Hello {
        version: r.u32()?,
        network: r.u8()?,
        chain_id: r.u32()?,
        genesis_hash: Hash32(r.b32()?),
        best_height: r.u64()?,
        listen_port: get_port(r)?,
        nonce: r.u64()?,
    })
}

impl Hello {
    /// Canonical bytes (hashed into the identity transcript).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(64);
        encode_hello(&mut v, self);
        v
    }
}

impl Canonical for Message {
    fn encode_to(&self, out: &mut Vec<u8>) {
        match self {
            Message::Hello(h) => {
                put::u8(out, 0);
                encode_hello(out, h);
            }
            Message::IdentityProof {
                scheme,
                node_pk,
                signature,
            } => {
                put::u8(out, 1);
                put::u8(out, *scheme);
                put::bytes(out, node_pk);
                put::bytes(out, signature);
            }
            Message::GetHeaders { locator, max } => {
                put::u8(out, 2);
                put_ids(out, locator);
                put::u32(out, *max);
            }
            Message::Headers(hs) => {
                put::u8(out, 3);
                put_len(out, hs.len());
                for h in hs {
                    h.encode_to(out);
                }
            }
            Message::Inv { kind, ids } => {
                put::u8(out, 4);
                put_kind(out, *kind);
                put_ids(out, ids);
            }
            Message::GetBlocks(ids) => {
                put::u8(out, 5);
                put_ids(out, ids);
            }
            Message::Block(b) => {
                put::u8(out, 6);
                b.encode_to(out);
            }
            Message::GetTxs(ids) => {
                put::u8(out, 7);
                put_ids(out, ids);
            }
            Message::Tx(t) => {
                put::u8(out, 8);
                put::bytes(out, &t.to_canonical_bytes());
            }
            Message::NotFound { kind, ids } => {
                put::u8(out, 9);
                put_kind(out, *kind);
                put_ids(out, ids);
            }
            Message::Ping(n) => {
                put::u8(out, 10);
                put::u64(out, *n);
            }
            Message::Pong(n) => {
                put::u8(out, 11);
                put::u64(out, *n);
            }
            Message::GetAddr => put::u8(out, 12),
            Message::Addr(a) => {
                put::u8(out, 13);
                put_len(out, a.len());
                for x in a {
                    put_addr(out, x);
                }
            }
        }
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(match r.u8()? {
            0 => Message::Hello(decode_hello(r)?),
            1 => Message::IdentityProof {
                scheme: r.u8()?,
                node_pk: r.bytes(MAX_PK_BYTES)?,
                signature: r.bytes(MAX_SIG_BYTES)?,
            },
            2 => Message::GetHeaders {
                locator: get_ids(r, MAX_LOCATOR)?,
                max: r.u32()?,
            },
            3 => {
                let n = count(r, MAX_HEADERS_PER_MSG)?;
                let mut v = Vec::with_capacity(n.min(256));
                for _ in 0..n {
                    v.push(BlockHeader::decode_from(r)?);
                }
                Message::Headers(v)
            }
            4 => Message::Inv {
                kind: get_kind(r)?,
                ids: get_ids(r, MAX_INV_PER_MSG)?,
            },
            5 => Message::GetBlocks(get_ids(r, MAX_BLOCKS_PER_REQUEST)?),
            6 => Message::Block(Box::new(Block::decode_from(r)?)),
            7 => Message::GetTxs(get_ids(r, MAX_INV_PER_MSG)?),
            8 => {
                let b = r.bytes(MAX_TX_BYTES)?;
                Message::Tx(Box::new(SignedTx::from_canonical_bytes(&b)?))
            }
            9 => Message::NotFound {
                kind: get_kind(r)?,
                ids: get_ids(r, MAX_INV_PER_MSG)?,
            },
            10 => Message::Ping(r.u64()?),
            11 => Message::Pong(r.u64()?),
            12 => Message::GetAddr,
            13 => {
                let n = count(r, MAX_ADDRS_PER_MSG)?;
                let mut v = Vec::with_capacity(n.min(256));
                for _ in 0..n {
                    v.push(get_addr(r)?);
                }
                Message::Addr(v)
            }
            t => return Err(DecodeError::BadTag(t)),
        })
    }
}

/// Decode one message payload (the bytes after the frame length) from an untrusted peer.
pub fn decode_message(payload: &[u8]) -> Result<Message, DecodeError> {
    if payload.len() > MAX_MESSAGE_BYTES {
        return Err(DecodeError::TooLong);
    }
    Message::from_canonical_bytes(payload)
}

/// Encode a message as a frame (`u32 LE length || payload`). `None` if the payload would
/// exceed [`MAX_MESSAGE_BYTES`] (the caller must not send it).
pub fn encode_frame(m: &Message) -> Option<Vec<u8>> {
    let payload = m.to_canonical_bytes();
    if payload.len() > MAX_MESSAGE_BYTES {
        return None;
    }
    let mut out = Vec::with_capacity(payload.len().saturating_add(4));
    put::u32(&mut out, u32::try_from(payload.len()).ok()?);
    out.extend_from_slice(&payload);
    Some(out)
}

/// Parse a frame length prefix, refusing anything above the cap (before allocating).
pub fn frame_len(prefix: [u8; 4]) -> Result<usize, DecodeError> {
    let n = usize::try_from(u32::from_le_bytes(prefix)).map_err(|_| DecodeError::TooLong)?;
    if n > MAX_MESSAGE_BYTES {
        return Err(DecodeError::TooLong);
    }
    Ok(n)
}

/// Split a byte buffer holding whole frames into messages (fuzzing and tests).
pub fn decode_frames(mut buf: &[u8]) -> Result<Vec<Message>, DecodeError> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let prefix: [u8; 4] = buf
            .get(..4)
            .and_then(|p| p.try_into().ok())
            .ok_or(DecodeError::Eof)?;
        let n = frame_len(prefix)?;
        let end = n.checked_add(4).ok_or(DecodeError::TooLong)?;
        let payload = buf.get(4..end).ok_or(DecodeError::Eof)?;
        out.push(decode_message(payload)?);
        buf = buf.get(end..).unwrap_or(&[]);
    }
    Ok(out)
}

#[cfg(test)]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::doc_lazy_continuation
)]
mod tests {
    use super::*;
    use bbc_types::header::HEADER_VERSION;
    use bbc_types::{Action, Address, Amount, CoinbaseOutput, TxBody, U256, Witness};

    fn header(h: u64) -> BlockHeader {
        BlockHeader {
            version: HEADER_VERSION,
            chain_id: 3,
            height: h,
            prev_id: Hash32([1; 32]),
            timestamp: 9,
            tx_root: Hash32::ZERO,
            state_root: Hash32::ZERO,
            receipts_root: Hash32::ZERO,
            target: U256::from(7u64),
            base_fee: 1,
            gas_used: 0,
            gas_limit: 30_000_000,
            nonce: 0,
            mix_hash: Hash32::ZERO,
        }
    }

    fn tx() -> SignedTx {
        SignedTx {
            body: TxBody {
                chain_id: 3,
                sender: Address([2; 32]),
                nonce: 0,
                valid_until: 10,
                gas_limit: 1,
                max_fee_per_gas: 1,
                max_priority_fee_per_gas: 1,
                action: Action::Transfer {
                    to: Address([3; 32]),
                    amount: Amount(1),
                },
                max_storage_deposit: 0,
            },
            witness: Witness {
                scheme: 1,
                public_key: None,
                signature: vec![1; 8],
            },
        }
    }

    pub(crate) fn samples() -> Vec<Message> {
        vec![
            Message::Hello(Hello {
                version: 1,
                network: 3,
                chain_id: 7,
                genesis_hash: Hash32([4; 32]),
                best_height: 9,
                listen_port: 8646,
                nonce: 5,
            }),
            Message::IdentityProof {
                scheme: 1,
                node_pk: vec![1, 2],
                signature: vec![3],
            },
            Message::GetHeaders {
                locator: vec![Hash32([1; 32]), Hash32([2; 32])],
                max: 2000,
            },
            Message::Headers(vec![header(1), header(2)]),
            Message::Inv {
                kind: InvKind::Tx,
                ids: vec![Hash32([9; 32])],
            },
            Message::GetBlocks(vec![Hash32([8; 32])]),
            Message::Block(Box::new(Block {
                header: header(3),
                coinbase: vec![CoinbaseOutput {
                    address: Address([5; 32]),
                    amount: 1,
                }],
                txs: vec![tx()],
            })),
            Message::GetTxs(vec![Hash32([7; 32])]),
            Message::Tx(Box::new(tx())),
            Message::NotFound {
                kind: InvKind::Block,
                ids: vec![],
            },
            Message::Ping(1),
            Message::Pong(2),
            Message::GetAddr,
            Message::Addr(vec![
                PeerAddr("1.2.3.4:5".parse().unwrap()),
                PeerAddr("[2001:db8::1]:65535".parse().unwrap()),
            ]),
        ]
    }

    #[test]
    fn every_message_roundtrips_through_frames() {
        let mut stream = Vec::new();
        for m in samples() {
            let f = encode_frame(&m).unwrap();
            assert_eq!(decode_frames(&f).unwrap(), vec![m.clone()]);
            stream.extend(f);
        }
        assert_eq!(decode_frames(&stream).unwrap(), samples());
    }

    #[test]
    fn caps_are_enforced_before_allocation() {
        assert_eq!(frame_len(u32::MAX.to_le_bytes()), Err(DecodeError::TooLong));
        assert!(frame_len((MAX_MESSAGE_BYTES as u32).to_le_bytes()).is_ok());
        // Headers count above the cap.
        let mut p = vec![3u8];
        put::u32(&mut p, (MAX_HEADERS_PER_MSG + 1) as u32);
        assert_eq!(decode_message(&p), Err(DecodeError::TooLong));
        // Inv count above the cap.
        let mut p = vec![4u8, 1];
        put::u32(&mut p, (MAX_INV_PER_MSG + 1) as u32);
        assert_eq!(decode_message(&p), Err(DecodeError::TooLong));
        // GetBlocks above its cap.
        let mut p = vec![5u8];
        put::u32(&mut p, (MAX_BLOCKS_PER_REQUEST + 1) as u32);
        assert_eq!(decode_message(&p), Err(DecodeError::TooLong));
        // Locator above its cap.
        let mut p = vec![2u8];
        put::u32(&mut p, (MAX_LOCATOR + 1) as u32);
        assert_eq!(decode_message(&p), Err(DecodeError::TooLong));
        assert_eq!(
            decode_message(&vec![0; MAX_MESSAGE_BYTES + 1]),
            Err(DecodeError::TooLong)
        );
    }

    #[test]
    fn non_canonical_rejected() {
        assert_eq!(decode_message(&[200]), Err(DecodeError::BadTag(200)));
        let mut p = Message::Ping(1).to_canonical_bytes();
        p.push(0);
        assert_eq!(decode_message(&p), Err(DecodeError::TrailingBytes));
        // Port above u16.
        let mut p = vec![13u8];
        put::u32(&mut p, 1);
        put::u8(&mut p, 4);
        put::u32(&mut p, 1);
        put::u32(&mut p, 70_000);
        assert!(decode_message(&p).is_err());
        // Unknown inv kind.
        assert_eq!(
            decode_message(&[4, 9, 0, 0, 0, 0]),
            Err(DecodeError::BadTag(9))
        );
    }

    proptest::proptest! {
        #[test]
        fn decode_never_panics(bytes in proptest::collection::vec(0u8.., 0..4096)) {
            let _ = decode_message(&bytes);
            let _ = decode_frames(&bytes);
        }
    }
}
