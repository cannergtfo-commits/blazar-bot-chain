//! Transactions.
//!
//! * `txid = H("BBC/v1/txid", body)`: the signature is NOT part of the id, so third-party
//!   or signer-side signature malleability cannot change a transaction id (ML-DSA signing
//!   is randomized, so one body has many valid signatures; this is expected).
//! * The signed message binds `chain_id`, the genesis block id and the txid, so a
//!   transaction cannot be replayed on another network or a fork with a different genesis.
//! * Per-account sequential `nonce` stops replay within a chain; `valid_until` lets bots
//!   bound how long a transaction can sit in mempools.

use crate::encode::{Canonical, DecodeError, Reader, put};
use crate::{Address, Amount, Hash32, Height};
use bbc_crypto::hash::{tagged_hash, tags};
use bbc_crypto::sig::{SigScheme, contexts, verify_signature};

/// Max encoded transaction size (bytes). Keeps PQ-signature bloat bounded.
pub const MAX_TX_BYTES: usize = 256 * 1024;
/// Max contract code size (bytes).
pub const MAX_CODE_BYTES: usize = 192 * 1024;
/// Max call/argument payload (bytes).
pub const MAX_ARGS_BYTES: usize = 64 * 1024;
/// Max entry-point name length.
pub const MAX_ENTRY_BYTES: usize = 64;
/// Max inner actions in one [`Action::Batch`] (agent fork).
pub const MAX_BATCH_ACTIONS: usize = 8;
/// Max public key bytes in a witness (covers all reserved schemes).
pub const MAX_PK_BYTES: usize = 4096;
/// Max signature bytes in a witness (covers all reserved schemes).
pub const MAX_SIG_BYTES: usize = 16 * 1024;

/// What a transaction does. Tags are consensus-critical; unknown tags are rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Send native BBC.
    Transfer {
        /// Recipient.
        to: Address,
        /// Amount in base units.
        amount: Amount,
    },
    /// Replace the account's authorization key (address stays the same). Authorized by
    /// the **current** key (the tx signature) and by a proof of possession from the
    /// **new** key (`pop`), so a typo or an unusable key cannot brick the account
    /// (security review I-4).
    RotateKey {
        /// New scheme id.
        scheme: u8,
        /// New public key.
        public_key: Vec<u8>,
        /// Signature by the new key over
        /// `bbc_crypto::keys::rotation_pop_message(chain_id, genesis_id, address,
        /// key_epoch + 1, new_key)` with context `BBC/v1/key-rotation`.
        pop: Vec<u8>,
    },
    /// Deploy a WASM contract.
    DeployContract {
        /// WASM bytecode (validated + instrumented at deploy).
        code: Vec<u8>,
        /// Constructor arguments.
        init_args: Vec<u8>,
        /// Salt for deterministic contract address.
        salt: [u8; 32],
    },
    /// Call a contract.
    CallContract {
        /// Target contract.
        contract: Address,
        /// BBC sent with the call.
        value: Amount,
        /// Exported entry point.
        entry: Vec<u8>,
        /// Arguments.
        args: Vec<u8>,
    },
    /// Call a native module (assets, NFTs, channels, ...). See SPEC.md section 5.
    Native {
        /// Module id.
        module: u32,
        /// Method id.
        method: u32,
        /// Canonically encoded arguments.
        args: Vec<u8>,
    },
    /// Atomic batch of leaf actions (agent fork, tag 5). One signature, one nonce.
    /// Any inner failure rolls the whole batch back.
    Batch {
        /// Inner actions (1..=[`MAX_BATCH_ACTIONS`]; each must be a leaf).
        actions: Vec<Action>,
    },
    /// A fee payer co-signs and pays gas (agent fork, tag 6). Value and storage
    /// deposits stay on the sender.
    Sponsored {
        /// Account that pays fees.
        fee_payer: Address,
        /// Worst-case fee the sponsor agrees to (`gas_limit × max_fee_per_gas`).
        max_sponsor_fee: u128,
        /// Sponsor signature scheme.
        sponsor_scheme: u8,
        /// Sponsor public key on first use; omitted once the chain stores it.
        sponsor_public_key: Option<Vec<u8>>,
        /// Sponsor signature over [`TxBody::sponsor_signing_message`].
        sponsor_signature: Vec<u8>,
        /// The action the sender authorizes.
        inner: Box<Action>,
    },
    /// Invalid while `height < valid_after` (agent fork, tag 7). Keepers resubmit.
    DelayUntil {
        /// First height at which the tx may be included.
        valid_after: u64,
        /// The delayed action.
        inner: Box<Action>,
    },
}

impl Action {
    /// Leaf actions that existed before the agent fork (tags 0-4).
    pub fn is_leaf(&self) -> bool {
        matches!(
            self,
            Action::Transfer { .. }
                | Action::RotateKey { .. }
                | Action::DeployContract { .. }
                | Action::CallContract { .. }
                | Action::Native { .. }
        )
    }

    /// Whether this action (or a nested inner) needs the agent fork.
    pub fn requires_agent_fork(&self) -> bool {
        matches!(
            self,
            Action::Batch { .. } | Action::Sponsored { .. } | Action::DelayUntil { .. }
        )
    }

    /// The action that actually executes after unwrapping `Sponsored` / `DelayUntil`.
    /// `Batch` is returned as-is.
    pub fn executed(&self) -> &Action {
        match self {
            Action::Sponsored { inner, .. } | Action::DelayUntil { inner, .. } => inner.executed(),
            other => other,
        }
    }
}

impl Canonical for Action {
    fn encode_to(&self, out: &mut Vec<u8>) {
        match self {
            Action::Transfer { to, amount } => {
                put::u8(out, 0);
                put::b32(out, &to.0);
                put::u128(out, amount.0);
            }
            Action::RotateKey {
                scheme,
                public_key,
                pop,
            } => {
                put::u8(out, 1);
                put::u8(out, *scheme);
                put::bytes(out, public_key);
                put::bytes(out, pop);
            }
            Action::DeployContract {
                code,
                init_args,
                salt,
            } => {
                put::u8(out, 2);
                put::bytes(out, code);
                put::bytes(out, init_args);
                put::b32(out, salt);
            }
            Action::CallContract {
                contract,
                value,
                entry,
                args,
            } => {
                put::u8(out, 3);
                put::b32(out, &contract.0);
                put::u128(out, value.0);
                put::bytes(out, entry);
                put::bytes(out, args);
            }
            Action::Native {
                module,
                method,
                args,
            } => {
                put::u8(out, 4);
                put::u32(out, *module);
                put::u32(out, *method);
                put::bytes(out, args);
            }
            Action::Batch { actions } => {
                put::u8(out, 5);
                put::u8(out, u8::try_from(actions.len()).unwrap_or(u8::MAX));
                for a in actions {
                    a.encode_to(out);
                }
            }
            Action::Sponsored {
                fee_payer,
                max_sponsor_fee,
                sponsor_scheme,
                sponsor_public_key,
                sponsor_signature,
                inner,
            } => {
                put::u8(out, 6);
                put::b32(out, &fee_payer.0);
                put::u128(out, *max_sponsor_fee);
                put::u8(out, *sponsor_scheme);
                match sponsor_public_key {
                    None => put::u8(out, 0),
                    Some(pk) => {
                        put::u8(out, 1);
                        put::bytes(out, pk);
                    }
                }
                put::bytes(out, sponsor_signature);
                inner.encode_to(out);
            }
            Action::DelayUntil { valid_after, inner } => {
                put::u8(out, 7);
                put::u64(out, *valid_after);
                inner.encode_to(out);
            }
        }
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match r.u8()? {
            0 => Ok(Action::Transfer {
                to: Address(r.b32()?),
                amount: Amount(r.u128()?),
            }),
            1 => Ok(Action::RotateKey {
                scheme: r.u8()?,
                public_key: r.bytes(MAX_PK_BYTES)?,
                pop: r.bytes(MAX_SIG_BYTES)?,
            }),
            2 => Ok(Action::DeployContract {
                code: r.bytes(MAX_CODE_BYTES)?,
                init_args: r.bytes(MAX_ARGS_BYTES)?,
                salt: r.b32()?,
            }),
            3 => Ok(Action::CallContract {
                contract: Address(r.b32()?),
                value: Amount(r.u128()?),
                entry: r.bytes(MAX_ENTRY_BYTES)?,
                args: r.bytes(MAX_ARGS_BYTES)?,
            }),
            4 => Ok(Action::Native {
                module: r.u32()?,
                method: r.u32()?,
                args: r.bytes(MAX_ARGS_BYTES)?,
            }),
            5 => {
                let n = usize::from(r.u8()?);
                if n == 0 || n > MAX_BATCH_ACTIONS {
                    return Err(DecodeError::Invalid("batch length"));
                }
                let mut actions = Vec::with_capacity(n);
                for _ in 0..n {
                    let a = Action::decode_from(r)?;
                    if !a.is_leaf() {
                        return Err(DecodeError::Invalid("batch inner must be a leaf"));
                    }
                    actions.push(a);
                }
                Ok(Action::Batch { actions })
            }
            6 => {
                let fee_payer = Address(r.b32()?);
                let max_sponsor_fee = r.u128()?;
                let sponsor_scheme = r.u8()?;
                let sponsor_public_key = match r.u8()? {
                    0 => None,
                    1 => Some(r.bytes(MAX_PK_BYTES)?),
                    t => return Err(DecodeError::BadTag(t)),
                };
                let sponsor_signature = r.bytes(MAX_SIG_BYTES)?;
                let inner = Action::decode_from(r)?;
                if matches!(inner, Action::Sponsored { .. }) {
                    return Err(DecodeError::Invalid("nested sponsor"));
                }
                Ok(Action::Sponsored {
                    fee_payer,
                    max_sponsor_fee,
                    sponsor_scheme,
                    sponsor_public_key,
                    sponsor_signature,
                    inner: Box::new(inner),
                })
            }
            7 => {
                let valid_after = r.u64()?;
                let inner = Action::decode_from(r)?;
                if matches!(inner, Action::DelayUntil { .. }) {
                    return Err(DecodeError::Invalid("nested delay"));
                }
                Ok(Action::DelayUntil {
                    valid_after,
                    inner: Box::new(inner),
                })
            }
            t => Err(DecodeError::BadTag(t)),
        }
    }
}

/// The signed part of a transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxBody {
    /// Must equal the chain's id.
    pub chain_id: u32,
    /// Paying / authorizing account.
    pub sender: Address,
    /// Must equal the account's next nonce.
    pub nonce: u64,
    /// Last height at which this tx may be included.
    pub valid_until: Height,
    /// Max gas this tx may consume.
    pub gas_limit: u64,
    /// Max total fee per gas (base fee + tip).
    pub max_fee_per_gas: u128,
    /// Max tip per gas paid to the miner.
    pub max_priority_fee_per_gas: u128,
    /// The action.
    pub action: Action,
    /// Most BBC (base units) this tx may lock as storage deposits (SPEC §7.1, review M-1),
    /// summed over every deposit it is charged (contract code and storage growth). Signed,
    /// so a contract can never lock more of the sender's balance than the sender agreed
    /// to; exceeding it fails the tx (fee still paid, effects rolled back). Encoded after
    /// the action.
    pub max_storage_deposit: u128,
}

impl Canonical for TxBody {
    fn encode_to(&self, out: &mut Vec<u8>) {
        put::u32(out, self.chain_id);
        put::b32(out, &self.sender.0);
        put::u64(out, self.nonce);
        put::u64(out, self.valid_until);
        put::u64(out, self.gas_limit);
        put::u128(out, self.max_fee_per_gas);
        put::u128(out, self.max_priority_fee_per_gas);
        self.action.encode_to(out);
        put::u128(out, self.max_storage_deposit);
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let body = TxBody {
            chain_id: r.u32()?,
            sender: Address(r.b32()?),
            nonce: r.u64()?,
            valid_until: r.u64()?,
            gas_limit: r.u64()?,
            max_fee_per_gas: r.u128()?,
            max_priority_fee_per_gas: r.u128()?,
            action: Action::decode_from(r)?,
            max_storage_deposit: r.u128()?,
        };
        if body.max_priority_fee_per_gas > body.max_fee_per_gas {
            return Err(DecodeError::Invalid("tip above max fee"));
        }
        Ok(body)
    }
}

impl TxBody {
    /// Transaction id (independent of the signature).
    pub fn txid(&self) -> Hash32 {
        tagged_hash(tags::TX_ID, &[&self.to_canonical_bytes()])
    }

    /// The 32-byte message signed by a witness of scheme `scheme_id` (FIPS 204 context
    /// `BBC/v1/tx`): `H("BBC/v2/tx-sign", chain_id ‖ genesis_id ‖ scheme_id ‖ txid)`.
    /// Binding the scheme id (security review R27-L5) means a signature can never be
    /// re-interpreted under another scheme once a second scheme or session keys exist.
    pub fn signing_message_for(&self, genesis_id: &Hash32, scheme_id: u8) -> Hash32 {
        tagged_hash(
            tags::TX_SIGN,
            &[
                &self.chain_id.to_le_bytes(),
                genesis_id.as_bytes(),
                &[scheme_id],
                self.txid().as_bytes(),
            ],
        )
    }

    /// [`Self::signing_message_for`] with ML-DSA-65 (the only active scheme).
    pub fn signing_message(&self, genesis_id: &Hash32) -> Hash32 {
        self.signing_message_for(genesis_id, SigScheme::MlDsa65.id())
    }

    /// Message the fee payer signs for a [`Action::Sponsored`] body. Excludes the
    /// sponsor signature (and optional sponsor key) so the signature is not circular.
    /// `None` if this body is not sponsored.
    pub fn sponsor_signing_message(&self, genesis_id: &Hash32, scheme_id: u8) -> Option<Hash32> {
        let Action::Sponsored {
            fee_payer,
            max_sponsor_fee,
            inner,
            ..
        } = &self.action
        else {
            return None;
        };
        let mut payload = Vec::new();
        put::u32(&mut payload, self.chain_id);
        put::b32(&mut payload, &self.sender.0);
        put::u64(&mut payload, self.nonce);
        put::u64(&mut payload, self.valid_until);
        put::u64(&mut payload, self.gas_limit);
        put::u128(&mut payload, self.max_fee_per_gas);
        put::u128(&mut payload, self.max_priority_fee_per_gas);
        put::u128(&mut payload, self.max_storage_deposit);
        put::b32(&mut payload, &fee_payer.0);
        put::u128(&mut payload, *max_sponsor_fee);
        inner.encode_to(&mut payload);
        Some(tagged_hash(
            tags::SPONSOR_SIGN,
            &[genesis_id.as_bytes(), &[scheme_id], &payload],
        ))
    }
}

/// Authorization data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Witness {
    /// Signature scheme id.
    pub scheme: u8,
    /// Public key: required on an account's first transaction, then omitted (the chain
    /// stores it), which saves ~1.9 KB per ML-DSA-65 transaction.
    pub public_key: Option<Vec<u8>>,
    /// Signature bytes.
    pub signature: Vec<u8>,
}

impl Canonical for Witness {
    fn encode_to(&self, out: &mut Vec<u8>) {
        put::u8(out, self.scheme);
        match &self.public_key {
            None => put::u8(out, 0),
            Some(pk) => {
                put::u8(out, 1);
                put::bytes(out, pk);
            }
        }
        put::bytes(out, &self.signature);
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let scheme = r.u8()?;
        let public_key = match r.u8()? {
            0 => None,
            1 => Some(r.bytes(MAX_PK_BYTES)?),
            t => return Err(DecodeError::BadTag(t)),
        };
        Ok(Witness {
            scheme,
            public_key,
            signature: r.bytes(MAX_SIG_BYTES)?,
        })
    }
}

/// A transaction with its witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTx {
    /// Signed body.
    pub body: TxBody,
    /// Authorization.
    pub witness: Witness,
}

impl Canonical for SignedTx {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.body.encode_to(out);
        self.witness.encode_to(out);
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(SignedTx {
            body: TxBody::decode_from(r)?,
            witness: Witness::decode_from(r)?,
        })
    }
}

/// Why a transaction's authorization failed (stateless part).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// Encoded size above [`MAX_TX_BYTES`].
    #[error("transaction too large")]
    TooLarge,
    /// Wrong chain id.
    #[error("wrong chain id")]
    WrongChain,
    /// Witness scheme differs from the account's registered scheme.
    #[error("scheme mismatch")]
    SchemeMismatch,
    /// Signature check failed.
    #[error("bad signature: {0}")]
    Crypto(#[from] bbc_crypto::CryptoError),
}

impl SignedTx {
    /// Witness-inclusive id: hash over body **and** witness (scheme, optional public key,
    /// signature). Used in the block tx Merkle root, and the key T3/T7 must use for
    /// relay announcements, getdata and reject caches (security review R27-M2), since
    /// many byte strings with different witnesses share one [`TxBody::txid`].
    pub fn wtxid(&self) -> Hash32 {
        tagged_hash(tags::TX_WITNESS, &[&self.to_canonical_bytes()])
    }

    /// Decode from untrusted bytes with the size cap applied first.
    pub fn decode_untrusted(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() > MAX_TX_BYTES {
            return Err(DecodeError::TooLong);
        }
        Self::from_canonical_bytes(bytes)
    }

    /// Verify the signature against an account key the caller resolved from state
    /// (`scheme`, `pk`). The runtime decides which key is authoritative (witness key on
    /// first use, after checking it hashes to `sender`; stored key afterwards).
    pub fn verify_with_key(
        &self,
        chain_id: u32,
        genesis_id: &Hash32,
        scheme: SigScheme,
        pk: &[u8],
    ) -> Result<(), AuthError> {
        if self.body.chain_id != chain_id {
            return Err(AuthError::WrongChain);
        }
        if self.witness.scheme != scheme.id() {
            return Err(AuthError::SchemeMismatch);
        }
        let msg = self.body.signing_message_for(genesis_id, scheme.id());
        verify_signature(
            scheme,
            pk,
            msg.as_bytes(),
            contexts::TX,
            &self.witness.signature,
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bbc_crypto::sig::signing::MlDsa65Keypair;

    fn body(sender: Address) -> TxBody {
        TxBody {
            chain_id: 0xBBC0_0003,
            sender,
            nonce: 0,
            valid_until: 1000,
            gas_limit: 50_000,
            max_fee_per_gas: 10,
            max_priority_fee_per_gas: 1,
            action: Action::Transfer {
                to: Address([9; 32]),
                amount: Amount(5),
            },
            max_storage_deposit: 0,
        }
    }

    fn signed(kp: &MlDsa65Keypair, genesis: &Hash32) -> SignedTx {
        let pk = kp.public_key();
        let sender = Address::from_public_key(SigScheme::MlDsa65, &pk);
        let b = body(sender);
        let sig = kp
            .sign_deterministic(b.signing_message(genesis).as_bytes(), contexts::TX)
            .unwrap();
        SignedTx {
            body: b,
            witness: Witness {
                scheme: 1,
                public_key: Some(pk),
                signature: sig,
            },
        }
    }

    #[test]
    fn sign_verify_and_replay_protection() {
        let kp = MlDsa65Keypair::from_seed(&[3; 32]);
        let g = Hash32([0xee; 32]);
        let tx = signed(&kp, &g);
        let pk = kp.public_key();
        tx.verify_with_key(0xBBC0_0003, &g, SigScheme::MlDsa65, &pk)
            .unwrap();
        // other chain id
        assert_eq!(
            tx.verify_with_key(0xBBC0_0001, &g, SigScheme::MlDsa65, &pk),
            Err(AuthError::WrongChain)
        );
        // same chain id, different genesis (fork) -> signature fails
        assert!(
            tx.verify_with_key(0xBBC0_0003, &Hash32([1; 32]), SigScheme::MlDsa65, &pk)
                .is_err()
        );
    }

    #[test]
    fn signing_message_binds_scheme_id() {
        let kp = MlDsa65Keypair::from_seed(&[3; 32]);
        let g = Hash32([1; 32]);
        let tx = signed(&kp, &g);
        assert_ne!(
            tx.body.signing_message_for(&g, 1),
            tx.body.signing_message_for(&g, 2)
        );
        // A signature over the scheme-2 message does not verify as a scheme-1 witness.
        let mut bad = tx.clone();
        bad.witness.signature = kp
            .sign_deterministic(tx.body.signing_message_for(&g, 2).as_bytes(), contexts::TX)
            .unwrap();
        let pk = kp.public_key();
        assert!(
            bad.verify_with_key(tx.body.chain_id, &g, SigScheme::MlDsa65, &pk)
                .is_err()
        );
        assert!(
            tx.verify_with_key(tx.body.chain_id, &g, SigScheme::MlDsa65, &pk)
                .is_ok()
        );
    }

    #[test]
    fn txid_ignores_signature_but_wtxid_does_not() {
        let kp = MlDsa65Keypair::from_seed(&[3; 32]);
        let g = Hash32([0xee; 32]);
        let a = signed(&kp, &g);
        let mut b = a.clone();
        b.witness.signature[0] ^= 1;
        assert_eq!(a.body.txid(), b.body.txid());
        assert_ne!(a.wtxid(), b.wtxid());
    }

    #[test]
    fn encoding_roundtrip_all_actions() {
        let actions = vec![
            Action::Transfer {
                to: Address([1; 32]),
                amount: Amount(2),
            },
            Action::RotateKey {
                scheme: 1,
                public_key: vec![1, 2, 3],
                pop: vec![4, 5],
            },
            Action::DeployContract {
                code: vec![0, 97, 115, 109],
                init_args: vec![],
                salt: [4; 32],
            },
            Action::CallContract {
                contract: Address([5; 32]),
                value: Amount(0),
                entry: b"play".to_vec(),
                args: vec![1],
            },
            Action::Native {
                module: 1,
                method: 2,
                args: vec![3],
            },
        ];
        for a in actions {
            let mut b = body(Address([0; 32]));
            b.action = a;
            let tx = SignedTx {
                body: b,
                witness: Witness {
                    scheme: 1,
                    public_key: None,
                    signature: vec![0; 10],
                },
            };
            let bytes = tx.to_canonical_bytes();
            assert_eq!(SignedTx::decode_untrusted(&bytes).unwrap(), tx);
        }
    }

    #[test]
    fn rejects_bad_tags_and_oversize() {
        let mut bytes = SignedTx {
            body: body(Address([0; 32])),
            witness: Witness {
                scheme: 1,
                public_key: None,
                signature: vec![],
            },
        }
        .to_canonical_bytes();
        // action tag position: 4 + 32 + 8 + 8 + 8 + 16 + 16 = 92
        bytes[92] = 9;
        assert_eq!(
            SignedTx::decode_untrusted(&bytes),
            Err(DecodeError::BadTag(9))
        );
        assert_eq!(
            SignedTx::decode_untrusted(&vec![0u8; MAX_TX_BYTES + 1]),
            Err(DecodeError::TooLong)
        );
    }

    proptest::proptest! {
        #[test]
        fn decode_never_panics(bytes in proptest::collection::vec(0u8.., 0..600)) {
            let _ = SignedTx::decode_untrusted(&bytes);
        }
    }
}
