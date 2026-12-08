//! Encrypted seed keystore (feature `keystore`): Argon2id + XChaCha20-Poly1305.
//!
//! File layout (all integers little-endian), 105 bytes total:
//!
//! | off | len | field |
//! |---|---|---|
//! | 0 | 8 | magic `BBCKEYS1` |
//! | 8 | 4 | Argon2id memory cost (KiB) |
//! | 12 | 4 | Argon2id iterations |
//! | 16 | 1 | Argon2id parallelism |
//! | 17 | 16 | salt (random) |
//! | 33 | 24 | XChaCha20 nonce (random) |
//! | 57 | 48 | ciphertext (32-byte seed) + Poly1305 tag |
//!
//! The 57-byte header is the AEAD associated data, so any change to the parameters, salt
//! or nonce fails authentication. A wrong password and a corrupted file return the same
//! [`CryptoError::KeystoreDecrypt`]. Timing: every open runs the full Argon2id derivation
//! before the (constant-time) tag check, so the wrong-password path is not measurably
//! faster than the right one. Decoded parameters are bounded ([`MAX_M_COST_KIB`] etc.) so a
//! hostile file cannot make the wallet allocate unbounded memory.
//! Derived keys and plaintext buffers are zeroized.

use crate::CryptoError;
use crate::secret::{SEED_LEN, SecretSeed};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"BBCKEYS1";
const HEADER_LEN: usize = 57;
/// Total encoded length.
pub const KEYSTORE_LEN: usize = HEADER_LEN + SEED_LEN + 16;
/// Upper bound on the memory cost accepted when opening a file (1 GiB).
pub const MAX_M_COST_KIB: u32 = 1 << 20;
/// Upper bound on iterations accepted when opening a file.
pub const MAX_T_COST: u32 = 64;
/// Lower bounds below which a file is refused (too weak to be a real wallet).
pub const MIN_M_COST_KIB: u32 = 8 * 1024;

/// Argon2id cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_cost_kib: u32,
    /// Iterations.
    pub t_cost: u32,
    /// Lanes.
    pub p_cost: u8,
}

impl KdfParams {
    /// Default for new wallets: 256 MiB, 3 passes, 1 lane (above OWASP's Argon2id
    /// minimums; about 0.5-1 s on a desktop).
    pub const DEFAULT: KdfParams = KdfParams {
        m_cost_kib: 256 * 1024,
        t_cost: 3,
        p_cost: 1,
    };

    /// Whether these parameters are cheaper than [`Self::DEFAULT`] in memory or passes
    /// (docs/ML-DSA-PREMAINNET.md B: wallets warn when loading such a file). Lanes do not
    /// count: more lanes do not make a guess more expensive for an attacker.
    pub fn below_default(self) -> bool {
        self.m_cost_kib < Self::DEFAULT.m_cost_kib || self.t_cost < Self::DEFAULT.t_cost
    }

    fn check(self) -> Result<(), CryptoError> {
        if self.m_cost_kib < MIN_M_COST_KIB
            || self.m_cost_kib > MAX_M_COST_KIB
            || self.t_cost == 0
            || self.t_cost > MAX_T_COST
            || self.p_cost == 0
            || self.p_cost > 16
        {
            return Err(CryptoError::KeystoreFormat("kdf parameters out of range"));
        }
        Ok(())
    }
}

fn derive_key(
    password: &[u8],
    salt: &[u8; 16],
    p: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let params = Params::new(p.m_cost_kib, p.t_cost, u32::from(p.p_cost), Some(32))
        .map_err(|_| CryptoError::KeystoreFormat("kdf parameters rejected"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, key.as_mut())
        .map_err(|_| CryptoError::KeystoreFormat("kdf failed"))?;
    Ok(key)
}

fn header(p: KdfParams, salt: &[u8; 16], nonce: &[u8; 24]) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    let mut w = 0usize;
    for part in [
        MAGIC.as_slice(),
        &p.m_cost_kib.to_le_bytes(),
        &p.t_cost.to_le_bytes(),
        &[p.p_cost],
        salt,
        nonce,
    ] {
        for (d, s) in h.iter_mut().skip(w).zip(part) {
            *d = *s;
        }
        w = w.saturating_add(part.len());
    }
    h
}

/// Encrypt `seed` under `password` with fresh random salt and nonce.
pub fn encrypt_seed(
    seed: &SecretSeed,
    password: &[u8],
    params: KdfParams,
) -> Result<Vec<u8>, CryptoError> {
    params.check()?;
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut salt).map_err(|_| CryptoError::Rng)?;
    getrandom::fill(&mut nonce).map_err(|_| CryptoError::Rng)?;
    let key = derive_key(password, &salt, params)?;
    let h = header(params, &salt, &nonce);
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: seed.expose(),
                aad: &h,
            },
        )
        .map_err(|_| CryptoError::KeystoreFormat("encryption failed"))?;
    let mut out = Vec::with_capacity(KEYSTORE_LEN);
    out.extend_from_slice(&h);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// The KDF parameters a keystore was written with (header only, no password, nothing
/// decrypted). Lets a wallet warn about a file below [`KdfParams::DEFAULT`] before
/// asking for its password. The header is authenticated only on decrypt, so treat the
/// answer as advisory.
pub fn kdf_params(blob: &[u8]) -> Result<KdfParams, CryptoError> {
    if blob.len() != KEYSTORE_LEN {
        return Err(CryptoError::KeystoreFormat("wrong length"));
    }
    let (magic, rest) = blob
        .split_first_chunk::<8>()
        .ok_or(CryptoError::KeystoreFormat("too short"))?;
    if magic != MAGIC {
        return Err(CryptoError::KeystoreFormat("bad magic"));
    }
    let (m, rest) = rest
        .split_first_chunk::<4>()
        .ok_or(CryptoError::KeystoreFormat("too short"))?;
    let (t, rest) = rest
        .split_first_chunk::<4>()
        .ok_or(CryptoError::KeystoreFormat("too short"))?;
    let pc = rest
        .first_chunk::<1>()
        .ok_or(CryptoError::KeystoreFormat("too short"))?;
    let p = KdfParams {
        m_cost_kib: u32::from_le_bytes(*m),
        t_cost: u32::from_le_bytes(*t),
        p_cost: pc[0],
    };
    p.check()?;
    Ok(p)
}

/// Decrypt a keystore. Wrong password and tampering both give `KeystoreDecrypt`.
pub fn decrypt_seed(blob: &[u8], password: &[u8]) -> Result<SecretSeed, CryptoError> {
    let (h, ct) = blob
        .split_first_chunk::<HEADER_LEN>()
        .ok_or(CryptoError::KeystoreFormat("too short"))?;
    if blob.len() != KEYSTORE_LEN {
        return Err(CryptoError::KeystoreFormat("wrong length"));
    }
    let (magic, rest) = h
        .split_first_chunk::<8>()
        .ok_or(CryptoError::KeystoreFormat("too short"))?;
    if magic != MAGIC {
        return Err(CryptoError::KeystoreFormat("bad magic"));
    }
    let (m, rest) = rest
        .split_first_chunk::<4>()
        .ok_or(CryptoError::KeystoreFormat("too short"))?;
    let (t, rest) = rest
        .split_first_chunk::<4>()
        .ok_or(CryptoError::KeystoreFormat("too short"))?;
    let (pc, rest) = rest
        .split_first_chunk::<1>()
        .ok_or(CryptoError::KeystoreFormat("too short"))?;
    let (salt, rest) = rest
        .split_first_chunk::<16>()
        .ok_or(CryptoError::KeystoreFormat("too short"))?;
    let nonce = rest
        .first_chunk::<24>()
        .ok_or(CryptoError::KeystoreFormat("too short"))?;
    let params = KdfParams {
        m_cost_kib: u32::from_le_bytes(*m),
        t_cost: u32::from_le_bytes(*t),
        p_cost: pc[0],
    };
    params.check()?;
    let key = derive_key(password, salt, params)?;
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let pt = Zeroizing::new(
        cipher
            .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: h })
            .map_err(|_| CryptoError::KeystoreDecrypt)?,
    );
    let arr: [u8; SEED_LEN] = pt
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::KeystoreDecrypt)?;
    Ok(SecretSeed::from_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimum accepted cost, so tests stay fast. Never use for real wallets.
    const FAST: KdfParams = KdfParams {
        m_cost_kib: MIN_M_COST_KIB,
        t_cost: 1,
        p_cost: 1,
    };

    #[test]
    fn kdf_params_reads_the_header_and_flags_weak_files() {
        let seed = SecretSeed::from_bytes([7; 32]);
        let weak = encrypt_seed(&seed, b"correct horse", FAST).unwrap();
        assert_eq!(kdf_params(&weak).unwrap(), FAST);
        assert!(FAST.below_default());
        assert!(!KdfParams::DEFAULT.below_default());
        assert!(
            KdfParams {
                t_cost: 2,
                ..KdfParams::DEFAULT
            }
            .below_default()
        );
        assert!(
            !KdfParams {
                m_cost_kib: 512 * 1024,
                ..KdfParams::DEFAULT
            }
            .below_default()
        );
        assert!(kdf_params(&weak[..10]).is_err());
        let mut bad = weak.clone();
        bad[0] ^= 1;
        assert!(kdf_params(&bad).is_err());
    }

    #[test]
    fn roundtrip_and_fresh_randomness() {
        let seed = SecretSeed::from_bytes([42; 32]);
        let a = encrypt_seed(&seed, b"correct horse", FAST).unwrap();
        let b = encrypt_seed(&seed, b"correct horse", FAST).unwrap();
        assert_eq!(a.len(), KEYSTORE_LEN);
        assert_ne!(a, b, "salt and nonce must be fresh");
        assert!(decrypt_seed(&a, b"correct horse").unwrap().ct_eq(&seed));
    }

    #[test]
    fn wrong_password_and_tamper_fail_identically() {
        let seed = SecretSeed::from_bytes([42; 32]);
        let blob = encrypt_seed(&seed, b"pw", FAST).unwrap();
        assert_eq!(
            decrypt_seed(&blob, b"pW").unwrap_err(),
            CryptoError::KeystoreDecrypt
        );
        // Flip one bit anywhere in salt/nonce/ciphertext: same error.
        for i in [17usize, 40, 60, KEYSTORE_LEN - 1] {
            let mut t = blob.clone();
            t[i] ^= 1;
            assert_eq!(
                decrypt_seed(&t, b"pw").unwrap_err(),
                CryptoError::KeystoreDecrypt,
                "byte {i}"
            );
        }
    }

    #[test]
    fn wrong_password_takes_full_kdf_time() {
        // "Constant-ish": the wrong-password path must run the whole Argon2id, so it
        // cannot be much faster than the right-password path.
        use std::time::Instant;
        let seed = SecretSeed::from_bytes([1; 32]);
        let blob = encrypt_seed(&seed, b"pw", FAST).unwrap();
        let mut good = u128::MAX;
        let mut bad = u128::MAX;
        for _ in 0..3 {
            let t = Instant::now();
            let _ = decrypt_seed(&blob, b"pw");
            good = good.min(t.elapsed().as_micros());
            let t = Instant::now();
            let _ = decrypt_seed(&blob, b"wrong");
            bad = bad.min(t.elapsed().as_micros());
        }
        assert!(bad * 2 >= good, "wrong password {bad}us vs right {good}us");
    }

    #[test]
    fn hostile_parameters_and_format_rejected() {
        let seed = SecretSeed::from_bytes([1; 32]);
        let blob = encrypt_seed(&seed, b"pw", FAST).unwrap();
        let mut huge = blob.clone();
        huge[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            decrypt_seed(&huge, b"pw"),
            Err(CryptoError::KeystoreFormat(_))
        ));
        let mut magic = blob.clone();
        magic[0] = b'X';
        assert!(matches!(
            decrypt_seed(&magic, b"pw"),
            Err(CryptoError::KeystoreFormat(_))
        ));
        assert!(decrypt_seed(&blob[..50], b"pw").is_err());
        let mut long = blob.clone();
        long.push(0);
        assert!(decrypt_seed(&long, b"pw").is_err());
        assert!(
            encrypt_seed(
                &seed,
                b"pw",
                KdfParams {
                    m_cost_kib: 1,
                    ..FAST
                }
            )
            .is_err()
        );
    }
}
