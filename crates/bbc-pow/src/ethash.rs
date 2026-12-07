//! Ethash-style light cache and on-demand DAG items, as used by ProgPoW.
//!
//! This is the Ethash DAG construction (light cache via Sergio Demian Lerner's
//! RandMemoHash, dataset items via FNV-mixing `parents` cache entries), with the two
//! knobs ProgPoW 0.9.4 and BBC change:
//!
//! * `ETHASH_DATASET_PARENTS`: 256 in Ethash/ProgPoW <= 0.9.3, **512** in ProgPoW 0.9.4.
//! * the epoch seed: Ethash iterates Keccak-256 `epoch` times from 32 zero bytes; BBC uses
//!   `tagged_hash("BBC/v1/progpow-epoch-seed", epoch_le)` so BBC has its own DAG schedule.
//!
//! Sizes follow the Ethash formulas (cache 16 MiB + 128 KiB/epoch, dataset 1 GiB +
//! 8 MiB/epoch, both rounded down to a prime number of items).
//!
//! Only light evaluation is implemented: a verifier never builds the 1 GiB+ dataset, it
//! computes the few items a hash touches from the light cache.

use bbc_crypto::hash::tagged_hash;
use sha3::{Digest, Keccak256, Keccak512};

/// Bytes in one Ethash hash-512 item.
pub const HASH_BYTES: u64 = 64;
/// Bytes in one Ethash "mix" (two items).
pub const MIX_BYTES: u64 = 128;
/// Initial light-cache size.
pub const CACHE_BYTES_INIT: u64 = 1 << 24;
/// Light-cache growth per epoch.
pub const CACHE_BYTES_GROWTH: u64 = 1 << 17;
/// Initial dataset size.
pub const DATASET_BYTES_INIT: u64 = 1 << 30;
/// Dataset growth per epoch.
pub const DATASET_BYTES_GROWTH: u64 = 1 << 23;
/// RandMemoHash rounds for the light cache.
pub const CACHE_ROUNDS: u32 = 3;
/// Ethash FNV prime.
const FNV_PRIME: u32 = 0x0100_0193;
/// Domain tag for the BBC epoch seed (makes BBC's DAG distinct from other ProgPoW chains).
pub const EPOCH_SEED_TAG: &str = "BBC/v1/progpow-epoch-seed";

/// One 512-bit item as 16 little-endian words.
pub type Item = [u32; 16];

/// How the per-epoch seed is derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SeedKind {
    /// Ethash: Keccak-256 iterated `epoch` times over 32 zero bytes. Used only to check
    /// published ProgPoW test vectors.
    Ethash,
    /// BBC: `tagged_hash(EPOCH_SEED_TAG, epoch as u64 LE)`. O(1) and distinct from every
    /// Ethash/ProgPoW/KawPow chain.
    Bbc,
}

/// Seed for `epoch`.
pub fn epoch_seed(kind: SeedKind, epoch: u32) -> [u8; 32] {
    match kind {
        SeedKind::Ethash => {
            let mut s = [0u8; 32];
            for _ in 0..epoch {
                let d = Keccak256::digest(s);
                s.copy_from_slice(d.as_slice());
            }
            s
        }
        SeedKind::Bbc => tagged_hash(EPOCH_SEED_TAG, &[&u64::from(epoch).to_le_bytes()]).0,
    }
}

fn is_prime(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    if n.is_multiple_of(2) {
        return n == 2;
    }
    let mut d: u64 = 3;
    while let Some(sq) = d.checked_mul(d) {
        if sq > n {
            break;
        }
        if n.is_multiple_of(d) {
            return false;
        }
        d = d.saturating_add(2);
    }
    true
}

/// Light-cache size in bytes for `epoch` (Ethash formula). `None` on overflow.
pub fn cache_size(epoch: u32) -> Option<u64> {
    cache_size_with(CACHE_BYTES_INIT, CACHE_BYTES_GROWTH, epoch)
}

/// Full dataset (DAG) size in bytes for `epoch` (Ethash formula). `None` on overflow.
pub fn dataset_size(epoch: u32) -> Option<u64> {
    dataset_size_with(DATASET_BYTES_INIT, DATASET_BYTES_GROWTH, epoch)
}

/// Ethash cache-size formula with custom init/growth (largest prime item count below).
pub fn cache_size_with(init: u64, growth: u64, epoch: u32) -> Option<u64> {
    let mut sz = growth
        .checked_mul(u64::from(epoch))?
        .checked_add(init)?
        .checked_sub(HASH_BYTES)?;
    while !is_prime(sz.checked_div(HASH_BYTES)?) {
        sz = sz.checked_sub(HASH_BYTES.checked_mul(2)?)?;
    }
    Some(sz)
}

/// Ethash dataset-size formula with custom init/growth.
pub fn dataset_size_with(init: u64, growth: u64, epoch: u32) -> Option<u64> {
    let mut sz = growth
        .checked_mul(u64::from(epoch))?
        .checked_add(init)?
        .checked_sub(MIX_BYTES)?;
    while !is_prime(sz.checked_div(MIX_BYTES)?) {
        sz = sz.checked_sub(MIX_BYTES.checked_mul(2)?)?;
    }
    Some(sz)
}

fn item_to_bytes(item: &Item) -> [u8; 64] {
    let mut out = [0u8; 64];
    for (chunk, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(item.iter()) {
        *chunk = w.to_le_bytes();
    }
    out
}

fn bytes_to_item(bytes: &[u8]) -> Item {
    let mut item = [0u32; 16];
    for (w, chunk) in item.iter_mut().zip(bytes.as_chunks::<4>().0.iter()) {
        *w = u32::from_le_bytes(*chunk);
    }
    item
}

fn keccak512_item(item: &Item) -> Item {
    bytes_to_item(Keccak512::digest(item_to_bytes(item)).as_slice())
}

#[inline]
fn fnv(a: u32, b: u32) -> u32 {
    a.wrapping_mul(FNV_PRIME) ^ b
}

/// Ethash light cache for one epoch.
pub struct LightCache {
    items: Vec<Item>,
}

impl core::fmt::Debug for LightCache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "LightCache({} items)", self.items.len())
    }
}

impl LightCache {
    /// The cache items (16 little-endian words each), as uploaded to a GPU for DAG
    /// generation (track T6). Read-only.
    pub fn items(&self) -> &[Item] {
        &self.items
    }

    /// Build the light cache of `size_bytes` from `seed` (Ethash `mkcache`).
    /// `None` if the size is not a positive multiple of 64 bytes.
    pub fn build(seed: &[u8; 32], size_bytes: u64) -> Option<LightCache> {
        if size_bytes == 0 || !size_bytes.is_multiple_of(HASH_BYTES) {
            return None;
        }
        let n = usize::try_from(size_bytes.checked_div(HASH_BYTES)?).ok()?;
        let mut items: Vec<Item> = Vec::with_capacity(n);
        let mut cur = bytes_to_item(Keccak512::digest(seed).as_slice());
        items.push(cur);
        for _ in 1..n {
            cur = keccak512_item(&cur);
            items.push(cur);
        }
        let n32 = u32::try_from(n).ok()?;
        for _ in 0..CACHE_ROUNDS {
            for i in 0..n {
                let prev_idx = if i == 0 {
                    n.checked_sub(1)?
                } else {
                    i.checked_sub(1)?
                };
                let v = usize::try_from(items.get(i)?.first()?.checked_rem(n32)?).ok()?;
                let a = *items.get(prev_idx)?;
                let b = *items.get(v)?;
                let mut x = [0u32; 16];
                for ((o, p), q) in x.iter_mut().zip(a.iter()).zip(b.iter()) {
                    *o = p ^ q;
                }
                *items.get_mut(i)? = keccak512_item(&x);
            }
        }
        Some(LightCache { items })
    }

    /// Number of 64-byte items.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether the cache is empty (never true for a built cache).
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Raw item access (tests).
    pub fn item(&self, i: usize) -> Option<&Item> {
        self.items.get(i)
    }

    /// Ethash `calc_dataset_item` for item `index` with `parents` parents.
    pub fn dataset_item(&self, index: u32, parents: u32) -> Item {
        let n = self.items.len();
        let n32 = u32::try_from(n).unwrap_or(u32::MAX);
        if n32 == 0 {
            return [0; 16];
        }
        let start = usize::try_from(index.checked_rem(n32).unwrap_or(0)).unwrap_or(0);
        let mut mix = self.items.get(start).copied().unwrap_or([0; 16]);
        mix[0] ^= index;
        mix = keccak512_item(&mix);
        for j in 0..parents {
            let w = mix
                .get(usize::try_from(j % 16).unwrap_or(0))
                .copied()
                .unwrap_or(0);
            let parent =
                usize::try_from(fnv(index ^ j, w).checked_rem(n32).unwrap_or(0)).unwrap_or(0);
            if let Some(p) = self.items.get(parent) {
                for (m, c) in mix.iter_mut().zip(p.iter()) {
                    *m = fnv(*m, *c);
                }
            }
        }
        keccak512_item(&mix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ethash_sizes_match_published_table() {
        // From the Ethash spec size tables (epochs 0, 1 and 2).
        assert_eq!(cache_size(0), Some(16_776_896));
        assert_eq!(cache_size(1), Some(16_907_456));
        assert_eq!(cache_size(2), Some(17_039_296));
        assert_eq!(dataset_size(0), Some(1_073_739_904));
        assert_eq!(dataset_size(1), Some(1_082_130_304));
        assert_eq!(dataset_size(2), Some(1_090_514_816));
    }

    #[test]
    fn ethash_seeds() {
        assert_eq!(epoch_seed(SeedKind::Ethash, 0), [0u8; 32]);
        // Keccak-256 of 32 zero bytes.
        let s1 = epoch_seed(SeedKind::Ethash, 1);
        assert_eq!(
            hex(&s1),
            "290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563"
        );
        // BBC seeds differ from Ethash and between epochs.
        assert_ne!(
            epoch_seed(SeedKind::Bbc, 0),
            epoch_seed(SeedKind::Ethash, 0)
        );
        assert_ne!(epoch_seed(SeedKind::Bbc, 0), epoch_seed(SeedKind::Bbc, 1));
    }

    #[test]
    fn primality() {
        assert!(is_prime(2) && is_prime(3) && is_prime(262_139));
        assert!(!is_prime(1) && !is_prime(9) && !is_prime(262_143));
    }

    pub(crate) fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
