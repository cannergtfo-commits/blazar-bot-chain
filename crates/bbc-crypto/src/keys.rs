//! Typed public keys and key rotation.
//!
//! An account's **address never changes**; it is fixed by the account's first key
//! (`address = H("BBC/v1/address", scheme_id ‖ pk)`). Its *authorization* key can be
//! rotated (compromise recovery, or migration to a new scheme by fork). Rules enforced
//! here, for the runtime (`Action::RotateKey`) to call:
//!
//! 1. The new key's scheme must be active and its length exact ([`PublicKey::new`]).
//! 2. Rotating to the identical (scheme, key) is rejected as a no-op.
//! 3. The rotation must be signed by the **current** key (that is the transaction
//!    signature, checked by the runtime) **and** carry a proof of possession by the
//!    **new** key over [`rotation_pop_message`] with context `BBC/v1/key-rotation`
//!    ([`KeyRotation::verify_pop`]). The PoP stops a typo or a key the owner cannot sign
//!    with from bricking the account (security review I-4). Wiring the PoP field into the
//!    transaction format is T4's job; the message and check are fixed here.
//! 4. `key_epoch` increments by exactly one on every rotation and is bound into the PoP,
//!    so an old PoP cannot be replayed to roll an account back to a previous key.

use crate::CryptoError;
use crate::address::Address;
use crate::hash::{Hash32, tagged_hash, tags};
use crate::sig::{SigScheme, contexts, verify_signature};

/// A public key tagged with its scheme. Construction validates scheme and length.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey {
    scheme: SigScheme,
    bytes: Vec<u8>,
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Public, but 1952 bytes of hex helps nobody; show the key id.
        write!(
            f,
            "PublicKey({:?}, id={})",
            self.scheme,
            self.key_id().to_hex()
        )
    }
}

impl PublicKey {
    /// Validate and wrap: scheme must be active and the length exact.
    pub fn new(scheme: SigScheme, bytes: Vec<u8>) -> Result<Self, CryptoError> {
        if !scheme.is_active() {
            return Err(CryptoError::UnsupportedScheme(scheme.id()));
        }
        if bytes.len() != scheme.public_key_len() {
            return Err(CryptoError::BadPublicKeyLength);
        }
        Ok(Self { scheme, bytes })
    }

    /// Parse from a wire scheme id + bytes.
    pub fn from_wire(scheme_id: u8, bytes: Vec<u8>) -> Result<Self, CryptoError> {
        Self::new(SigScheme::from_id(scheme_id)?, bytes)
    }

    /// For keys this crate just produced (always valid).
    #[cfg(any(feature = "signing", test))]
    pub(crate) fn from_trusted(scheme: SigScheme, bytes: Vec<u8>) -> Self {
        Self { scheme, bytes }
    }

    /// Scheme.
    pub fn scheme(&self) -> SigScheme {
        self.scheme
    }

    /// Encoded key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Key id: the address this key would have as an account's first key. Used to name
    /// keys in rotation records without carrying 1952 bytes around.
    pub fn key_id(&self) -> Hash32 {
        Hash32(Address::from_public_key(self.scheme, &self.bytes).0)
    }

    /// Verify a signature by this key.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        verify_signature(self.scheme, &self.bytes, msg, ctx, sig)
    }
}

/// An account's authorization state: stable address, current key, rotation counter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountKey {
    address: Address,
    current: PublicKey,
    key_epoch: u32,
}

/// The message a new key signs to prove possession during rotation.
pub fn rotation_pop_message(
    chain_id: u32,
    genesis_id: &Hash32,
    address: &Address,
    new_key_epoch: u32,
    new_key: &PublicKey,
) -> Hash32 {
    tagged_hash(
        tags::KEY_ROTATION,
        &[
            &chain_id.to_le_bytes(),
            genesis_id.as_bytes(),
            &address.0,
            &new_key_epoch.to_le_bytes(),
            &[new_key.scheme().id()],
            new_key.as_bytes(),
        ],
    )
}

/// A validated, not yet applied rotation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRotation {
    /// Account being rotated.
    pub address: Address,
    /// Key id being replaced.
    pub old_key_id: Hash32,
    /// The new key.
    pub new_key: PublicKey,
    /// Epoch the account will have after the rotation.
    pub new_key_epoch: u32,
}

impl KeyRotation {
    /// Check the new key's proof of possession (rule 3).
    pub fn verify_pop(
        &self,
        chain_id: u32,
        genesis_id: &Hash32,
        pop_sig: &[u8],
    ) -> Result<(), CryptoError> {
        let m = rotation_pop_message(
            chain_id,
            genesis_id,
            &self.address,
            self.new_key_epoch,
            &self.new_key,
        );
        self.new_key
            .verify(m.as_bytes(), contexts::KEY_ROTATION, pop_sig)
            .map_err(|_| CryptoError::Rotation("bad proof of possession"))
    }
}

impl AccountKey {
    /// A new account: the address is derived from its first key.
    pub fn genesis(first: PublicKey) -> Self {
        Self {
            address: Address::from_public_key(first.scheme(), first.as_bytes()),
            current: first,
            key_epoch: 0,
        }
    }

    /// Restore from stored state.
    pub fn from_parts(address: Address, current: PublicKey, key_epoch: u32) -> Self {
        Self {
            address,
            current,
            key_epoch,
        }
    }

    /// Stable address.
    pub fn address(&self) -> Address {
        self.address
    }

    /// Current authorization key.
    pub fn current(&self) -> &PublicKey {
        &self.current
    }

    /// Number of rotations so far.
    pub fn key_epoch(&self) -> u32 {
        self.key_epoch
    }

    /// Validate a proposed rotation (rules 1, 2, 4) without changing anything.
    pub fn propose_rotation(&self, new_key: PublicKey) -> Result<KeyRotation, CryptoError> {
        if new_key == self.current {
            return Err(CryptoError::Rotation("new key equals current key"));
        }
        let new_key_epoch = self
            .key_epoch
            .checked_add(1)
            .ok_or(CryptoError::Rotation("key epoch exhausted"))?;
        Ok(KeyRotation {
            address: self.address,
            old_key_id: self.current.key_id(),
            new_key,
            new_key_epoch,
        })
    }

    /// Apply a rotation that was proposed against this exact state and whose PoP verified.
    pub fn apply(&mut self, r: KeyRotation) -> Result<(), CryptoError> {
        if r.address != self.address
            || r.old_key_id != self.current.key_id()
            || Some(r.new_key_epoch) != self.key_epoch.checked_add(1)
        {
            return Err(CryptoError::Rotation("stale rotation"));
        }
        self.current = r.new_key;
        self.key_epoch = r.new_key_epoch;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sig::signing::MlDsa65Keypair;

    const G: Hash32 = Hash32([5; 32]);

    #[test]
    fn public_key_validation() {
        assert_eq!(
            PublicKey::new(SigScheme::MlDsa65, vec![0; 10]),
            Err(CryptoError::BadPublicKeyLength)
        );
        assert_eq!(
            PublicKey::new(SigScheme::SlhDsaSha2_128s, vec![0; 32]),
            Err(CryptoError::UnsupportedScheme(2))
        );
        assert!(PublicKey::from_wire(9, vec![]).is_err());
        let k = MlDsa65Keypair::from_seed(&[1; 32]).typed_public_key();
        assert_eq!(PublicKey::from_wire(1, k.as_bytes().to_vec()).unwrap(), k);
    }

    #[test]
    fn rotation_keeps_address_and_requires_pop() {
        let k1 = MlDsa65Keypair::from_seed(&[1; 32]);
        let k2 = MlDsa65Keypair::from_seed(&[2; 32]);
        let mut acct = AccountKey::genesis(k1.typed_public_key());
        let addr = acct.address();

        assert!(acct.propose_rotation(k1.typed_public_key()).is_err());
        let r = acct.propose_rotation(k2.typed_public_key()).unwrap();
        let m = rotation_pop_message(7, &G, &addr, 1, &k2.typed_public_key());

        // PoP by the old key, wrong chain, or wrong epoch all fail.
        let by_old = k1.sign(m.as_bytes(), contexts::KEY_ROTATION).unwrap();
        assert!(r.verify_pop(7, &G, &by_old).is_err());
        let good = k2.sign(m.as_bytes(), contexts::KEY_ROTATION).unwrap();
        assert!(r.verify_pop(8, &G, &good).is_err());
        let wrong_ctx = k2.sign(m.as_bytes(), contexts::TX).unwrap();
        assert!(r.verify_pop(7, &G, &wrong_ctx).is_err());
        r.verify_pop(7, &G, &good).unwrap();

        acct.apply(r.clone()).unwrap();
        assert_eq!(acct.address(), addr);
        assert_eq!(acct.key_epoch(), 1);
        assert_eq!(acct.current(), &k2.typed_public_key());
        // Replaying the same rotation is stale.
        assert!(acct.apply(r).is_err());

        // Rotating back to k1 is allowed but needs a fresh PoP at epoch 2; the epoch-1 PoP
        // for k1 (if one existed) would not verify.
        let back = acct.propose_rotation(k1.typed_public_key()).unwrap();
        assert_eq!(back.new_key_epoch, 2);
        let stale = k1
            .sign(
                rotation_pop_message(7, &G, &addr, 1, &k1.typed_public_key()).as_bytes(),
                contexts::KEY_ROTATION,
            )
            .unwrap();
        assert!(back.verify_pop(7, &G, &stale).is_err());
    }

    #[test]
    fn epoch_exhaustion() {
        let k1 = MlDsa65Keypair::from_seed(&[1; 32]).typed_public_key();
        let k2 = MlDsa65Keypair::from_seed(&[2; 32]).typed_public_key();
        let acct = AccountKey::from_parts(Address([0; 32]), k1, u32::MAX);
        assert_eq!(
            acct.propose_rotation(k2),
            Err(CryptoError::Rotation("key epoch exhausted"))
        );
    }
}
