//! Shared test data: the pinned BBC ProgPoW vectors (copied from
//! `crates/bbc-pow/tests/progpow_vectors.rs`; `pinned_vectors_match_bbc_pow` re-checks the
//! copy against the verifier) and a small deterministic RNG.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

pub const HEADER: &str = "ffeeddccbbaa9988776655443322110000112233445566778899aabbccddeeff";

pub struct V {
    pub block: u64,
    pub nonce: u64,
    pub mix: &'static str,
    pub fin: &'static str,
}

pub const BBC_VECTORS: [V; 5] = [
    V {
        block: 0,
        nonce: 0,
        mix: "ddaa3c193a4f81da09aa623873d0ba429d974c89c0f6134aad15092e5209581c",
        fin: "83f711585fd3c53f4e49acc06fc8a68806ce4ca687da6be5a4b941be8948cd6d",
    },
    V {
        block: 3,
        nonce: 1,
        mix: "4b6bfe4fbc71de49f30889b7567f327fbf5f8d7b47b8666fe73f3afc1b50c943",
        fin: "4743aa79ba509af174ee586080a7500004eb533585dd77ecebd6e79dda71a600",
    },
    V {
        block: 4,
        nonce: 1,
        mix: "fb215e5b34b711befa97a64ebdc388a5240002bc5a79587e339dbe6b3d8216df",
        fin: "a1b40b65ec2fd39e873290733a41638518b309272c205bd73e12d2ea1de08480",
    },
    V {
        block: 14999,
        nonce: 0x1234_5678_9abc_def0,
        mix: "464d9ddc68356f0f2952fd1704b7ce8d47cccbeb178d84320edbe16f9e0f3466",
        fin: "5840243e22ca710153022088d81631fe0378ba1c6087a313add6323c8cda7801",
    },
    V {
        block: 15000,
        nonce: 0x1234_5678_9abc_def0,
        mix: "92b4c8eba75dca759636b553d51e8e9fa19fac6c19367482b1c2b27df12fe3b7",
        fin: "2c9f68cf57b9a3fbda4d5d02b52a8d8db081c8181aaa98750450bf8660cd9835",
    },
];

pub fn h32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// SplitMix64.
pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn bytes32(&mut self) -> [u8; 32] {
        let mut o = [0u8; 32];
        for c in o.chunks_mut(8) {
            c.copy_from_slice(&self.next().to_le_bytes());
        }
        o
    }
}

/// Heights straddling a period boundary (3 -> 4) and the first epoch boundary
/// (14999 -> 15000) at the BBC parameters.
pub const BOUNDARY_HEIGHTS: [u64; 8] = [2, 3, 4, 5, 14_998, 14_999, 15_000, 15_001];
