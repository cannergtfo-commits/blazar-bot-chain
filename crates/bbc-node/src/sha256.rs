//! SHA-256 (FIPS 180-4) for snapshot-bundle checksums. Consensus hashing stays SHA3-256;
//! this is only the operator-facing digest named by `--snapshot-sha256`.

/// SHA-256 digest length.
pub const DIGEST_LEN: usize = 32;

const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Incremental SHA-256.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    bits: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Empty hasher.
    pub fn new() -> Self {
        Sha256 {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            bits: 0,
        }
    }

    /// Absorb `data`.
    pub fn update(&mut self, mut data: &[u8]) {
        self.bits = self.bits.wrapping_add(
            u64::try_from(data.len())
                .unwrap_or(u64::MAX)
                .wrapping_mul(8),
        );
        if self.buf_len > 0 {
            let need = 64usize.saturating_sub(self.buf_len);
            let take = need.min(data.len());
            if let (Some(dst), Some(src)) = (
                self.buf
                    .get_mut(self.buf_len..self.buf_len.saturating_add(take)),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
            }
            self.buf_len = self.buf_len.saturating_add(take);
            data = data.get(take..).unwrap_or(&[]);
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            if let Some(src) = data.get(..64) {
                block.copy_from_slice(src);
            }
            self.compress(&block);
            data = data.get(64..).unwrap_or(&[]);
        }
        if !data.is_empty()
            && let Some(dst) = self.buf.get_mut(..data.len())
        {
            dst.copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// Finish and return the digest.
    pub fn finalize(mut self) -> [u8; DIGEST_LEN] {
        let bit_len = self.bits;
        self.update_pad(0x80);
        while self.buf_len != 56 {
            self.update_pad(0);
        }
        let len_bytes = bit_len.to_be_bytes();
        if let Some(dst) = self.buf.get_mut(56..64) {
            dst.copy_from_slice(&len_bytes);
        }
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; DIGEST_LEN];
        for (i, w) in self.state.iter().enumerate() {
            let b = w.to_be_bytes();
            let start = i.saturating_mul(4);
            if let Some(dst) = out.get_mut(start..start.saturating_add(4)) {
                dst.copy_from_slice(&b);
            }
        }
        out
    }

    fn update_pad(&mut self, b: u8) {
        if let Some(slot) = self.buf.get_mut(self.buf_len) {
            *slot = b;
        }
        self.buf_len = self.buf_len.saturating_add(1);
        if self.buf_len == 64 {
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0usize..16 {
            let o = i.saturating_mul(4);
            let bytes = [
                *block.get(o).unwrap_or(&0),
                *block.get(o.saturating_add(1)).unwrap_or(&0),
                *block.get(o.saturating_add(2)).unwrap_or(&0),
                *block.get(o.saturating_add(3)).unwrap_or(&0),
            ];
            if let Some(slot) = w.get_mut(i) {
                *slot = u32::from_be_bytes(bytes);
            }
        }
        for i in 16usize..64 {
            let w15 = *w.get(i.saturating_sub(15)).unwrap_or(&0);
            let w2 = *w.get(i.saturating_sub(2)).unwrap_or(&0);
            let w16 = *w.get(i.saturating_sub(16)).unwrap_or(&0);
            let w7 = *w.get(i.saturating_sub(7)).unwrap_or(&0);
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            if let Some(slot) = w.get_mut(i) {
                *slot = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            }
        }
        let mut a = self.state;
        for i in 0usize..64 {
            let a0 = *a.first().unwrap_or(&0);
            let a1 = *a.get(1).unwrap_or(&0);
            let a2 = *a.get(2).unwrap_or(&0);
            let a3 = *a.get(3).unwrap_or(&0);
            let a4 = *a.get(4).unwrap_or(&0);
            let a5 = *a.get(5).unwrap_or(&0);
            let a6 = *a.get(6).unwrap_or(&0);
            let a7 = *a.get(7).unwrap_or(&0);
            let s1 = a4.rotate_right(6) ^ a4.rotate_right(11) ^ a4.rotate_right(25);
            let ch = (a4 & a5) ^ ((!a4) & a6);
            let t1 = a7
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(*K.get(i).unwrap_or(&0))
                .wrapping_add(*w.get(i).unwrap_or(&0));
            let s0 = a0.rotate_right(2) ^ a0.rotate_right(13) ^ a0.rotate_right(22);
            let maj = (a0 & a1) ^ (a0 & a2) ^ (a1 & a2);
            let t2 = s0.wrapping_add(maj);
            a = [
                t1.wrapping_add(t2),
                a0,
                a1,
                a2,
                a3.wrapping_add(t1),
                a4,
                a5,
                a6,
            ];
        }
        for i in 0usize..8 {
            if let (Some(s), Some(v)) = (self.state.get_mut(i), a.get(i)) {
                *s = s.wrapping_add(*v);
            }
        }
    }
}

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Lowercase hex of a digest.
pub fn hex_digest(d: &[u8; DIGEST_LEN]) -> String {
    hex::encode(d)
}

/// Parse a 64-char hex SHA-256.
pub fn parse_hex(s: &str) -> Option<[u8; DIGEST_LEN]> {
    let b = hex::decode(s.trim()).ok()?;
    <[u8; DIGEST_LEN]>::try_from(b.as_slice()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_vectors() {
        assert_eq!(
            hex_digest(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_digest(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_digest(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }
}
