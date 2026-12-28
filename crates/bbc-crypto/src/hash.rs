//! Hashing. Consensus uses SHA3-256 only.
//!
//! 256-bit output gives ~128-bit preimage security against Grover and >=128-bit
//! practical collision security. Every hash carries a domain tag so a value hashed for
//! one purpose (e.g. a transaction) can never be confused with another (e.g. a header).

use sha3::{Digest, Sha3_256};

/// A 32-byte hash value.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Hash32(pub [u8; 32]);

impl Hash32 {
    /// The all-zero hash (used for "no parent" at genesis).
    pub const ZERO: Hash32 = Hash32([0u8; 32]);

    /// Borrow the raw bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Lowercase hex encoding.
    pub fn to_hex(&self) -> String {
        use core::fmt::Write;
        let mut s = String::with_capacity(64);
        for b in self.0 {
            let _ = write!(s, "{b:02x}");
        }
        s
    }
}

impl core::fmt::Debug for Hash32 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Hash32({})", self.to_hex())
    }
}

/// Well-known domain tags. Add new tags here, never reuse one for a new purpose.
pub mod tags {
    /// Block header id.
    pub const HEADER: &str = "BBC/v1/header";
    /// Header pre-image fed to the PoW function (excludes nonce and mix).
    pub const POW_HEADER: &str = "BBC/v1/pow-header";
    /// Transaction id (unsigned body only, so signatures cannot change it).
    pub const TX_ID: &str = "BBC/v1/txid";
    /// Transaction witness commitment (body + signatures).
    pub const TX_WITNESS: &str = "BBC/v1/wtxid";
    /// Signing message for a transaction. `v2` since the body gained the signed
    /// `max_storage_deposit` field (T4 review M-1): no v1 signature verifies under it.
    pub const TX_SIGN: &str = "BBC/v2/tx-sign";
    /// Account address derivation.
    pub const ADDRESS: &str = "BBC/v1/address";
    /// Merkle tree leaf.
    pub const MERKLE_LEAF: &str = "BBC/v1/merkle-leaf";
    /// Merkle tree inner node.
    pub const MERKLE_NODE: &str = "BBC/v1/merkle-node";
    /// Contract address derivation.
    pub const CONTRACT_ADDRESS: &str = "BBC/v1/contract-address";
    /// Storage-deposit ledger namespace of a contract (T4 review M-2).
    pub const DEPOSIT_LEDGER: &str = "BBC/v1/deposit-ledger";
    /// Key-rotation proof-of-possession message (signed by the NEW key).
    pub const KEY_ROTATION: &str = "BBC/v1/key-rotation";
    /// Keyless protocol miner pool account (R-FE-M2): `H(MINER_POOL)` with no parts. No
    /// public key hashes to it (different tag from [`ADDRESS`]), and the runtime refuses it
    /// as a sender or recipient, so only the consensus release moves its funds.
    pub const MINER_POOL: &str = "BBC/v1/miner-pool";
    /// Keyless holder-staking vault account (T4-3): `H(VAULT)` with no parts. Its own tag,
    /// distinct from [`MINER_POOL`] and [`ADDRESS`], so no public key hashes to it and it
    /// never equals the pool. Only the vault native module moves its funds.
    pub const VAULT: &str = "BBC/v1/vault";
    /// State-root leaf for an account record (T4 placeholder commitment).
    pub const STATE_ACCOUNT: &str = "BBC/v1/state-account";
    /// State-root leaf for a contract storage slot.
    pub const STATE_STORAGE: &str = "BBC/v1/state-storage";
    /// State-root leaf for a stored contract code blob (keyed by code hash).
    pub const STATE_CODE: &str = "BBC/v1/state-code";
    /// Receipt leaf for the block receipts root.
    pub const RECEIPT: &str = "BBC/v1/receipt";
    /// One contract event (log) inside a receipt: `H(EVENT, contract ‖ topic ‖ len u32 LE
    /// ‖ data)`; a receipt commits the Merkle root of its event leaves (wave 3).
    pub const EVENT: &str = "BBC/v1/event";
    /// Keyless account of native module `m` (1 tokens, 2 NFTs/items, 3 channels,
    /// 4 agents, 6 auth/session keys): `H(NATIVE_MODULE, m u32 LE)`. Holds the module's
    /// records (and the channels' BBC escrow); reserved, so no tx or contract moves its
    /// funds (wave 3).
    pub const NATIVE_MODULE: &str = "BBC/v1/native-module";
    /// Native token id: `H(TOKEN_ID, creator ‖ salt)`.
    pub const TOKEN_ID: &str = "BBC/v1/token-id";
    /// Native NFT/item collection id: `H(COLLECTION_ID, creator ‖ salt)`.
    pub const COLLECTION_ID: &str = "BBC/v1/collection-id";
    /// Native atomic-swap offer id: `H(SWAP_OFFER_ID, maker ‖ salt)`.
    pub const SWAP_OFFER_ID: &str = "BBC/v1/swap-offer-id";
    /// Native channel id: `H(CHANNEL_ID, opener ‖ salt)`.
    pub const CHANNEL_ID: &str = "BBC/v1/channel-id";
    /// Message digest of a channel state: `H(CHANNEL_STATE_MSG, chain_id ‖ genesis ‖ id ‖
    /// seq ‖ rules ‖ final ‖ balances)`; signed under the FIPS 204 context `sig::contexts::CHANNEL_STATE`.
    pub const CHANNEL_STATE_MSG: &str = "BBC/v1/channel-state-msg";
    /// Participant key commitment in a channel: `H(CHANNEL_KEY, scheme ‖ public key)`.
    pub const CHANNEL_KEY: &str = "BBC/v1/channel-key";
    /// Session key id: `H(SESSION_ID, account ‖ salt)` (native auth module 6).
    pub const SESSION_ID: &str = "BBC/v1/session-id";
    /// Sponsor co-signature message (agent fork): binds the sponsored tx fields
    /// without the sponsor signature itself.
    pub const SPONSOR_SIGN: &str = "BBC/v1/sponsor-sign";
    /// Coinbase commitment `coinbase_id` (chain id, height, payout outputs): leaf 0 of
    /// the block `tx_root` (getwork v2 / R-T6-M3, adopted by T3; see `bbc_types::coinbase`).
    pub const COINBASE: &str = "BBC/v1/coinbase";
    /// P2P identity transcript signed by the ML-DSA node key over the TLS exporter
    /// (SPEC §3.4, track T3).
    pub const P2P_IDENTITY: &str = "BBC/v1/p2p-identity";
    /// P2P node id: `H(NODE_ID, scheme_id || public key)`.
    pub const NODE_ID: &str = "BBC/v1/node-id";
    /// Mining template id served by `bbc_getWork` (node-local, not consensus).
    pub const WORK_TEMPLATE: &str = "BBC/v1/work-template";
    /// Mainnet genesis headline: `mix_hash` of the mainnet genesis header is
    /// `H(GENESIS_MESSAGE, message bytes)` (`bbc_types::params::MAINNET_GENESIS_MESSAGE`).
    pub const GENESIS_MESSAGE: &str = "BBC/v1/genesis-message";
}

/// `SHA3-256(len(tag) || tag || part_0 || part_1 || ...)`.
///
/// The tag is length-prefixed (one byte), so tags can never collide with data.
/// Callers must make the concatenation of `parts` unambiguous themselves
/// (fixed-width fields or length prefixes); [`bbc-types`] canonical encoding does this.
pub fn tagged_hash(tag: &str, parts: &[&[u8]]) -> Hash32 {
    let tag_bytes = tag.as_bytes();
    // Tags are compile-time constants well under 255 bytes; clamp defensively anyway.
    let tag_len = u8::try_from(tag_bytes.len()).unwrap_or(u8::MAX);
    let tag_used = tag_bytes.get(..usize::from(tag_len)).unwrap_or(tag_bytes);
    let mut h = Sha3_256::new();
    h.update([tag_len]);
    h.update(tag_used);
    for p in parts {
        h.update(p);
    }
    let out = h.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(out.as_slice());
    Hash32(bytes)
}

/// Binary Merkle root over already-hashed leaves.
///
/// Leaves and inner nodes use different domain tags. An odd node at the end of a level is
/// promoted unchanged rather than paired with itself, which avoids Bitcoin's
/// CVE-2012-2459 duplicate-leaf ambiguity. The leaf count is committed into the root, so
/// trees of different sizes never share a root.
pub fn merkle_root(leaves: &[Hash32]) -> Hash32 {
    let count = u64::try_from(leaves.len())
        .unwrap_or(u64::MAX)
        .to_le_bytes();
    if leaves.is_empty() {
        return tagged_hash(tags::MERKLE_NODE, &[&count]);
    }
    let mut level: Vec<Hash32> = leaves
        .iter()
        .map(|l| tagged_hash(tags::MERKLE_LEAF, &[l.as_bytes()]))
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            match pair {
                [a, b] => next.push(tagged_hash(
                    tags::MERKLE_NODE,
                    &[a.as_bytes(), b.as_bytes()],
                )),
                [a] => next.push(*a),
                _ => {}
            }
        }
        level = next;
    }
    let top = level.first().copied().unwrap_or(Hash32::ZERO);
    tagged_hash(tags::MERKLE_NODE, &[&count, top.as_bytes()])
}

/// Merkle branch proving leaf 0 of [`merkle_root`]`(leaves)`: the sibling at every level
/// that has more than one node (index 0 is always the left node of the first pair).
/// Empty for 0 or 1 leaves.
pub fn merkle_branch_first(leaves: &[Hash32]) -> Vec<Hash32> {
    let mut level: Vec<Hash32> = leaves
        .iter()
        .map(|l| tagged_hash(tags::MERKLE_LEAF, &[l.as_bytes()]))
        .collect();
    let mut branch = Vec::new();
    while level.len() > 1 {
        if let Some(s) = level.get(1) {
            branch.push(*s);
        }
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            match pair {
                [a, b] => next.push(tagged_hash(
                    tags::MERKLE_NODE,
                    &[a.as_bytes(), b.as_bytes()],
                )),
                [a] => next.push(*a),
                _ => {}
            }
        }
        level = next;
    }
    branch
}

/// Root of a `count`-leaf tree whose leaf 0 is `first`, from its [`merkle_branch_first`]
/// branch. `None` if `count` is 0 or the branch length does not match `count` (exactly
/// `ceil(log2(count))` siblings).
pub fn merkle_root_from_first(first: &Hash32, branch: &[Hash32], count: u64) -> Option<Hash32> {
    if count == 0 {
        return None;
    }
    let (mut n, mut depth) = (count, 0usize);
    while n > 1 {
        n = n.div_ceil(2);
        depth = depth.checked_add(1)?;
    }
    if branch.len() != depth {
        return None;
    }
    let mut node = tagged_hash(tags::MERKLE_LEAF, &[first.as_bytes()]);
    for s in branch {
        node = tagged_hash(tags::MERKLE_NODE, &[node.as_bytes(), s.as_bytes()]);
    }
    Some(tagged_hash(
        tags::MERKLE_NODE,
        &[&count.to_le_bytes(), node.as_bytes()],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_first_leaf_branch_matches_root() {
        for n in 1u8..=40 {
            let leaves: Vec<Hash32> = (0..n).map(|i| Hash32([i.wrapping_add(7); 32])).collect();
            let b = merkle_branch_first(&leaves);
            let count = u64::from(n);
            assert_eq!(
                merkle_root_from_first(&leaves[0], &b, count),
                Some(merkle_root(&leaves)),
                "{n}"
            );
            // Wrong count, short/long branch, wrong first leaf: all rejected or different.
            assert_ne!(
                merkle_root_from_first(&Hash32([0xee; 32]), &b, count),
                Some(merkle_root(&leaves))
            );
            if !b.is_empty() {
                assert_eq!(merkle_root_from_first(&leaves[0], &b[1..], count), None);
            }
            let mut long = b.clone();
            long.push(Hash32::ZERO);
            assert_eq!(merkle_root_from_first(&leaves[0], &long, count), None);
        }
        assert_eq!(merkle_root_from_first(&Hash32::ZERO, &[], 0), None);
        assert!(merkle_branch_first(&[]).is_empty());
    }

    #[test]
    fn sha3_256_known_answer() {
        // NIST FIPS 202 SHA3-256("abc"), checked through the raw primitive.
        let out = Sha3_256::digest(b"abc");
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
    }

    #[test]
    fn tags_separate_domains() {
        let a = tagged_hash(tags::TX_ID, &[b"x"]);
        let b = tagged_hash(tags::HEADER, &[b"x"]);
        assert_ne!(a, b);
    }

    #[test]
    fn merkle_no_duplicate_leaf_ambiguity() {
        let l: Vec<Hash32> = (0u8..3).map(|i| Hash32([i; 32])).collect();
        let mut dup = l.clone();
        dup.push(l[2]);
        assert_ne!(merkle_root(&l), merkle_root(&dup));
        assert_ne!(merkle_root(&[]), merkle_root(&[Hash32::ZERO]));
    }

    proptest::proptest! {
        #[test]
        fn merkle_order_sensitive(a in proptest::array::uniform32(0u8..), b in proptest::array::uniform32(0u8..)) {
            proptest::prop_assume!(a != b);
            let x = merkle_root(&[Hash32(a), Hash32(b)]);
            let y = merkle_root(&[Hash32(b), Hash32(a)]);
            proptest::prop_assert_ne!(x, y);
        }
    }
}
