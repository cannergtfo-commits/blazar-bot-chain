//! # bbc-crypto
//!
//! Cryptographic primitives for Blazar Bot Chain. Everything consensus-critical goes
//! through this crate so it can be reviewed, fuzzed and swapped in one place.
//!
//! * [`hash`]: SHA3-256 (FIPS 202) with mandatory domain separation tags.
//! * [`sig`]: post-quantum signatures. ML-DSA-65 (FIPS 204) is the only scheme enabled
//!   at launch; SLH-DSA (FIPS 205) has a reserved scheme id for conservative accounts.
//! * [`address`]: 32-byte addresses, bech32m encoded (`bbc1...`).
//! * [`keys`]: typed public keys and the key-rotation rules (address stays, key changes).
//! * [`secret`]: zeroizing secret seed with constant-time comparison.
//! * `keystore` (feature `keystore`): Argon2id + XChaCha20-Poly1305 encrypted seed file.
//!
//! No `unsafe` code. No custom cryptography: we only compose standardized primitives.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod address;
pub mod hash;
pub mod keys;
#[cfg(any(feature = "keystore", test))]
pub mod keystore;
pub mod secret;
pub mod sig;

pub use address::{Address, Network};
pub use hash::{Hash32, tagged_hash};
pub use keys::{AccountKey, KeyRotation, PublicKey};
pub use secret::SecretSeed;
pub use sig::{SigScheme, verify_signature};

/// Errors from this crate. Messages never include key or signature bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// Unknown or not-yet-activated signature scheme id.
    #[error("unsupported signature scheme {0}")]
    UnsupportedScheme(u8),
    /// Public key has the wrong length for its scheme.
    #[error("bad public key length")]
    BadPublicKeyLength,
    /// Signature has the wrong length for its scheme.
    #[error("bad signature length")]
    BadSignatureLength,
    /// Signature is malformed or does not verify.
    #[error("invalid signature")]
    InvalidSignature,
    /// Context string longer than 255 bytes (FIPS 204 limit).
    #[error("context too long")]
    ContextTooLong,
    /// Address string failed to parse.
    #[error("invalid address: {0}")]
    BadAddress(&'static str),
    /// The operating-system random number generator failed.
    #[error("random number generator failure")]
    Rng,
    /// Key rotation rejected (reason is static text, never key bytes).
    #[error("key rotation rejected: {0}")]
    Rotation(&'static str),
    /// Keystore could not be opened: wrong password or corrupted file (deliberately one
    /// error for both, so the failure mode leaks nothing).
    #[error("keystore decryption failed")]
    KeystoreDecrypt,
    /// Keystore file is malformed or uses unsupported/unsafe parameters.
    #[error("keystore format error: {0}")]
    KeystoreFormat(&'static str),
}
