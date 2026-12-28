//! Post-quantum signatures.
//!
//! Launch scheme: **ML-DSA-65** (FIPS 204, NIST security category 3), via the pure-Rust
//! RustCrypto `ml-dsa` crate. Signatures always use a FIPS 204 context string for domain
//! separation, so a signature made for one purpose cannot be replayed for another.
//!
//! Sizes (bytes): ML-DSA-65 public key 1952, signature 3309.
//!
//! Scheme ids are part of every address and witness ("crypto agility"): a new scheme can be
//! activated by a hard fork without changing the account model, and accounts can rotate
//! keys (see SPEC.md section 3).

use crate::CryptoError;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};

/// ML-DSA-65 public key length (FIPS 204 table 2).
pub const ML_DSA_65_PK_LEN: usize = 1952;
/// ML-DSA-65 signature length (FIPS 204 table 2).
pub const ML_DSA_65_SIG_LEN: usize = 3309;

/// Signature scheme identifier. The numeric value is consensus-critical.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum SigScheme {
    /// ML-DSA-65 (FIPS 204). Enabled at genesis.
    MlDsa65 = 1,
    /// SLH-DSA-SHA2-128s (FIPS 205). Reserved; not active until the crypto track ships
    /// and reviews it. Hash-based, so it rests only on hash-function security.
    SlhDsaSha2_128s = 2,
}

impl SigScheme {
    /// Parse a scheme id. Unknown ids are rejected.
    pub fn from_id(id: u8) -> Result<Self, CryptoError> {
        match id {
            1 => Ok(Self::MlDsa65),
            2 => Ok(Self::SlhDsaSha2_128s),
            other => Err(CryptoError::UnsupportedScheme(other)),
        }
    }

    /// Numeric id.
    pub fn id(self) -> u8 {
        self as u8
    }

    /// Whether this scheme is active for consensus verification.
    pub fn is_active(self) -> bool {
        matches!(self, Self::MlDsa65)
    }

    /// Expected public-key length.
    pub fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa65 => ML_DSA_65_PK_LEN,
            Self::SlhDsaSha2_128s => 32,
        }
    }

    /// Expected signature length.
    pub fn signature_len(self) -> usize {
        match self {
            Self::MlDsa65 => ML_DSA_65_SIG_LEN,
            Self::SlhDsaSha2_128s => 7856,
        }
    }
}

/// FIPS 204 context strings used by the protocol.
pub mod contexts {
    /// Transactions.
    pub const TX: &[u8] = b"BBC/v1/tx";
    /// P2P handshake identity proof (bound to the TLS exporter).
    pub const P2P_HANDSHAKE: &[u8] = b"BBC/v1/p2p-handshake";
    /// Off-chain game/session channel state updates.
    pub const CHANNEL_STATE: &[u8] = b"BBC/v1/channel-state";
    /// Key-rotation proof of possession (signature by the new key).
    pub const KEY_ROTATION: &[u8] = b"BBC/v1/key-rotation";
    /// Transactions signed by a delegated **session key** (native auth module 6, wave 3).
    /// Distinct from [`TX`], so a session signature can never authorize as the account
    /// key and vice versa.
    pub const SESSION_TX: &[u8] = b"BBC/v1/session-tx";
    /// Fee-payer co-signature on a sponsored transaction (agent fork). Distinct from
    /// [`TX`] so a sponsor signature cannot authorize as the sender.
    pub const SPONSOR_TX: &[u8] = b"BBC/v1/sponsor-tx";
}

/// Verify `sig` over `msg` with public key `pk` under `scheme` and FIPS 204 context `ctx`.
///
/// Strict: lengths must match exactly, inactive schemes are rejected, and nothing is
/// "best effort". Constant inputs give constant results (deterministic).
///
/// ML-DSA-65 is **dual-verified**: RustCrypto `ml-dsa` and `libcrux-ml-dsa` must both
/// accept (consensus rule; docs/ML-DSA-PREMAINNET.md section A).
pub fn verify_signature(
    scheme: SigScheme,
    pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> Result<(), CryptoError> {
    if ctx.len() > 255 {
        return Err(CryptoError::ContextTooLong);
    }
    if !scheme.is_active() {
        return Err(CryptoError::UnsupportedScheme(scheme.id()));
    }
    if pk.len() != scheme.public_key_len() {
        return Err(CryptoError::BadPublicKeyLength);
    }
    if sig.len() != scheme.signature_len() {
        return Err(CryptoError::BadSignatureLength);
    }
    match scheme {
        SigScheme::MlDsa65 => {
            let enc = EncodedVerifyingKey::<MlDsa65>::try_from(pk)
                .map_err(|_| CryptoError::BadPublicKeyLength)?;
            let vk = VerifyingKey::<MlDsa65>::decode(&enc);
            let sig_bytes = sig;
            let sig = Signature::<MlDsa65>::try_from(sig_bytes)
                .map_err(|_| CryptoError::InvalidSignature)?;
            if !vk.verify_with_context(msg, ctx, &sig) {
                return Err(CryptoError::InvalidSignature);
            }
            // Dual-verify (docs/ML-DSA-PREMAINNET.md A): until the verifier is audited, a
            // signature is valid only if the independent libcrux implementation accepts
            // it too. A bug that makes one implementation accept a forgery is then not
            // enough; it must be present in both. Lengths were checked above.
            let lpk: [u8; ML_DSA_65_PK_LEN] =
                pk.try_into().map_err(|_| CryptoError::BadPublicKeyLength)?;
            let lsig: [u8; ML_DSA_65_SIG_LEN] = sig_bytes
                .try_into()
                .map_err(|_| CryptoError::InvalidSignature)?;
            libcrux_ml_dsa::ml_dsa_65::verify(
                &libcrux_ml_dsa::ml_dsa_65::MLDSA65VerificationKey::new(lpk),
                msg,
                ctx,
                &libcrux_ml_dsa::ml_dsa_65::MLDSA65Signature::new(lsig),
            )
            .map_err(|_| CryptoError::InvalidSignature)
        }
        SigScheme::SlhDsaSha2_128s => Err(CryptoError::UnsupportedScheme(scheme.id())),
    }
}

/// Key generation and signing (feature `signing`). Not used by consensus code.
#[cfg(any(feature = "signing", test))]
pub mod signing {
    use super::*;
    use crate::secret::SecretSeed;
    use ml_dsa::{B32, SigningKey};

    /// An ML-DSA-65 key pair. Debug output never shows secret material, and the secret key
    /// (seed and expanded form) is zeroized on drop (`ml-dsa` `zeroize` feature).
    pub struct MlDsa65Keypair {
        sk: SigningKey<MlDsa65>,
    }

    impl core::fmt::Debug for MlDsa65Keypair {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("MlDsa65Keypair(<secret>)")
        }
    }

    impl MlDsa65Keypair {
        /// Derive a key pair from a 32-byte seed (FIPS 204 KeyGen_internal).
        /// The seed IS the secret key: store it encrypted, never log it. Prefer
        /// [`MlDsa65Keypair::from_secret_seed`] so the caller's copy is zeroized too.
        pub fn from_seed(seed: &[u8; 32]) -> Self {
            let s = B32::from(*seed);
            Self {
                sk: SigningKey::<MlDsa65>::from_seed(&s),
            }
        }

        /// Derive a key pair from a zeroizing [`SecretSeed`].
        pub fn from_secret_seed(seed: &SecretSeed) -> Self {
            Self::from_seed(seed.expose())
        }

        /// Generate a fresh key pair from the operating-system CSPRNG.
        pub fn generate() -> Result<Self, CryptoError> {
            let seed = SecretSeed::random()?;
            Ok(Self::from_secret_seed(&seed))
        }

        /// The 32-byte seed, for encrypted backup (see `keystore`). Zeroized on drop.
        pub fn secret_seed(&self) -> SecretSeed {
            let mut b = [0u8; 32];
            b.copy_from_slice(self.sk.as_seed().as_slice());
            SecretSeed::from_bytes(b)
        }

        /// Encoded public key (1952 bytes).
        pub fn public_key(&self) -> Vec<u8> {
            use ml_dsa::Keypair;
            self.sk.verifying_key().encode().as_slice().to_vec()
        }

        /// Typed public key (scheme + bytes), for addresses and key rotation.
        pub fn typed_public_key(&self) -> crate::keys::PublicKey {
            crate::keys::PublicKey::from_trusted(SigScheme::MlDsa65, self.public_key())
        }

        /// **Hedged** (randomized) FIPS 204 signature with context: `rnd` comes from the OS
        /// CSPRNG. This is the default signing mode for wallets and nodes; FIPS 204 recommends
        /// it because it resists fault and side-channel attacks that target the deterministic
        /// variant. Verification is identical for both modes.
        pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
            if ctx.len() > 255 {
                return Err(CryptoError::ContextTooLong);
            }
            let mut rng = getrandom::SysRng;
            let sig = self
                .sk
                .expanded_key()
                .sign_randomized(msg, ctx, &mut rng)
                .map_err(|_| CryptoError::Rng)?;
            Ok(sig.encode().as_slice().to_vec())
        }

        /// Deterministic signature with context (`rnd` = 0). Reproducible, so used for
        /// tests and known-answer vectors only: compiled in only for this crate's tests
        /// and with the `deterministic-signing` feature (dev-dependencies, fuzzing, test
        /// harnesses). Production code calls the hedged [`Self::sign`].
        #[cfg(any(test, feature = "deterministic-signing"))]
        pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
            let sig = self
                .sk
                .expanded_key()
                .sign_deterministic(msg, ctx)
                .map_err(|_| CryptoError::ContextTooLong)?;
            Ok(sig.encode().as_slice().to_vec())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::signing::MlDsa65Keypair;
    use super::*;

    fn kp() -> MlDsa65Keypair {
        MlDsa65Keypair::from_seed(&[7u8; 32])
    }

    #[test]
    fn sizes_match_fips204() {
        let k = kp();
        assert_eq!(k.public_key().len(), ML_DSA_65_PK_LEN);
        let s = k.sign_deterministic(b"m", contexts::TX).unwrap();
        assert_eq!(s.len(), ML_DSA_65_SIG_LEN);
    }

    #[test]
    fn sign_verify_roundtrip() {
        let k = kp();
        let s = k.sign_deterministic(b"hello", contexts::TX).unwrap();
        verify_signature(
            SigScheme::MlDsa65,
            &k.public_key(),
            b"hello",
            contexts::TX,
            &s,
        )
        .unwrap();
    }

    #[test]
    fn wrong_context_rejected() {
        let k = kp();
        let s = k.sign_deterministic(b"hello", contexts::TX).unwrap();
        let r = verify_signature(
            SigScheme::MlDsa65,
            &k.public_key(),
            b"hello",
            contexts::CHANNEL_STATE,
            &s,
        );
        assert_eq!(r, Err(CryptoError::InvalidSignature));
    }

    #[test]
    fn tampered_message_and_sig_rejected() {
        let k = kp();
        let mut s = k.sign_deterministic(b"hello", contexts::TX).unwrap();
        let pk = k.public_key();
        assert!(verify_signature(SigScheme::MlDsa65, &pk, b"hellp", contexts::TX, &s).is_err());
        s[100] ^= 1;
        assert!(verify_signature(SigScheme::MlDsa65, &pk, b"hello", contexts::TX, &s).is_err());
    }

    #[test]
    fn bad_lengths_and_inactive_schemes_rejected() {
        let k = kp();
        let s = k.sign_deterministic(b"m", contexts::TX).unwrap();
        let pk = k.public_key();
        assert_eq!(
            verify_signature(SigScheme::MlDsa65, &pk[1..], b"m", contexts::TX, &s),
            Err(CryptoError::BadPublicKeyLength)
        );
        assert_eq!(
            verify_signature(SigScheme::MlDsa65, &pk, b"m", contexts::TX, &s[1..]),
            Err(CryptoError::BadSignatureLength)
        );
        assert!(matches!(
            verify_signature(
                SigScheme::SlhDsaSha2_128s,
                &[0; 32],
                b"m",
                contexts::TX,
                &[0; 7856]
            ),
            Err(CryptoError::UnsupportedScheme(2))
        ));
        assert!(SigScheme::from_id(0).is_err());
        assert!(SigScheme::from_id(3).is_err());
    }

    #[test]
    fn hedged_signatures_differ_and_verify() {
        let k = kp();
        let pk = k.public_key();
        let a = k.sign(b"hello", contexts::TX).unwrap();
        let b = k.sign(b"hello", contexts::TX).unwrap();
        assert_ne!(a, b, "hedged signing must use fresh randomness");
        for s in [&a, &b] {
            verify_signature(SigScheme::MlDsa65, &pk, b"hello", contexts::TX, s).unwrap();
        }
        assert_eq!(k.sign(b"m", &[0u8; 256]), Err(CryptoError::ContextTooLong));
    }

    #[test]
    fn seed_roundtrip_and_generate() {
        let k = kp();
        let again = MlDsa65Keypair::from_secret_seed(&k.secret_seed());
        assert_eq!(k.public_key(), again.public_key());
        let g1 = MlDsa65Keypair::generate().unwrap();
        let g2 = MlDsa65Keypair::generate().unwrap();
        assert_ne!(g1.public_key(), g2.public_key());
    }

    #[test]
    fn debug_hides_secret() {
        assert_eq!(format!("{:?}", kp()), "MlDsa65Keypair(<secret>)");
    }
}
