//! Secret key material.
//!
//! [`SecretSeed`] is the 32-byte FIPS 204 key-generation seed `xi`, which fully determines
//! an ML-DSA key pair. It is:
//! * zeroized when dropped ([`zeroize::ZeroizeOnDrop`]),
//! * never printed (`Debug` is redacted; there is no `Display`, `Serialize` or `Clone`),
//! * compared in constant time ([`subtle::ConstantTimeEq`]); there is no `PartialEq`, so a
//!   variable-time `==` cannot be written by accident.

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Length of an ML-DSA key-generation seed.
pub const SEED_LEN: usize = 32;

/// A 32-byte secret seed. See the module docs for the guarantees.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretSeed([u8; SEED_LEN]);

impl SecretSeed {
    /// Wrap raw bytes. The caller should zeroize its own copy.
    pub fn from_bytes(bytes: [u8; SEED_LEN]) -> Self {
        Self(bytes)
    }

    /// Fresh seed from the operating-system CSPRNG.
    #[cfg(any(feature = "signing", test))]
    pub fn random() -> Result<Self, crate::CryptoError> {
        let mut s = Self([0u8; SEED_LEN]);
        getrandom::fill(&mut s.0).map_err(|_| crate::CryptoError::Rng)?;
        Ok(s)
    }

    /// Borrow the secret bytes. Keep the borrow short and never log it.
    pub fn expose(&self) -> &[u8; SEED_LEN] {
        &self.0
    }

    /// Constant-time equality.
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl core::fmt::Debug for SecretSeed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretSeed(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacted_and_ct_eq() {
        let a = SecretSeed::from_bytes([9; 32]);
        let b = SecretSeed::from_bytes([9; 32]);
        let mut c_bytes = [9; 32];
        c_bytes[31] = 8;
        let c = SecretSeed::from_bytes(c_bytes);
        assert_eq!(format!("{a:?}"), "SecretSeed(<redacted>)");
        assert!(a.ct_eq(&b));
        assert!(!a.ct_eq(&c));
    }

    #[test]
    fn zeroize_clears() {
        let mut a = SecretSeed::from_bytes([0xAB; 32]);
        a.zeroize();
        assert_eq!(a.expose(), &[0u8; 32]);
    }

    #[test]
    fn random_seeds_differ() {
        let a = SecretSeed::random().unwrap();
        let b = SecretSeed::random().unwrap();
        assert!(!a.ct_eq(&b));
    }
}
