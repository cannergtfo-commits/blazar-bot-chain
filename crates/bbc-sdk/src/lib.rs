//! # bbc-sdk
//!
//! Rust SDK (track T9): transaction builders, signing, and a transport-agnostic client
//! trait. The TypeScript and Python SDKs are generated around this crate compiled to
//! WASM, so every language shares one canonical encoder and one ML-DSA implementation.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

use bbc_types::{Action, Address, Amount, TxBody};

/// Fee parameters for a new transaction.
#[derive(Clone, Copy, Debug)]
pub struct FeeParams {
    /// Max total fee per gas.
    pub max_fee_per_gas: u128,
    /// Max tip per gas.
    pub max_priority_fee_per_gas: u128,
    /// Gas limit.
    pub gas_limit: u64,
}

/// Build an unsigned transfer.
pub fn transfer(
    chain_id: u32,
    sender: Address,
    nonce: u64,
    valid_until: u64,
    to: Address,
    amount: Amount,
    fees: FeeParams,
) -> TxBody {
    TxBody {
        chain_id,
        sender,
        nonce,
        valid_until,
        gas_limit: fees.gas_limit,
        max_fee_per_gas: fees.max_fee_per_gas,
        max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
        action: Action::Transfer { to, amount },
        // A plain transfer never locks storage deposits.
        max_storage_deposit: 0,
    }
}

/// Signing helpers (feature `signing`, on by default).
#[cfg(feature = "signing")]
pub mod sign {
    use bbc_crypto::sig::{SigScheme, contexts, signing::MlDsa65Keypair};
    use bbc_crypto::{CryptoError, Hash32};
    use bbc_types::{Address, SignedTx, TxBody, Witness};

    /// Address of a key pair.
    pub fn address(kp: &MlDsa65Keypair) -> Address {
        Address::from_public_key(SigScheme::MlDsa65, &kp.public_key())
    }

    /// Sign `body`. Set `include_pk` on the account's first transaction only.
    pub fn sign(
        kp: &MlDsa65Keypair,
        body: TxBody,
        genesis_id: &Hash32,
        include_pk: bool,
    ) -> Result<SignedTx, CryptoError> {
        // Hedged (randomized) signing, scheme id bound into the message (R27-L5).
        let msg = body.signing_message_for(genesis_id, SigScheme::MlDsa65.id());
        let signature = kp.sign(msg.as_bytes(), contexts::TX)?;
        Ok(SignedTx {
            body,
            witness: Witness {
                scheme: SigScheme::MlDsa65.id(),
                public_key: include_pk.then(|| kp.public_key()),
                signature,
            },
        })
    }
}

/// Transport-agnostic client (JSON-RPC, REST, or in-process).
pub trait Client {
    /// Error type.
    type Error;
    /// Next nonce for an address.
    fn next_nonce(&self, addr: &Address) -> Result<u64, Self::Error>;
    /// Exact next-block base fee.
    fn base_fee(&self) -> Result<u128, Self::Error>;
    /// Submit canonical tx bytes, returns txid hex.
    fn send_raw(&self, bytes: &[u8]) -> Result<String, Self::Error>;
}

#[cfg(all(test, feature = "signing"))]
mod tests {
    use super::*;
    use bbc_crypto::Hash32;
    use bbc_crypto::sig::{SigScheme, signing::MlDsa65Keypair};

    #[test]
    fn build_and_sign_verifies() {
        let kp = MlDsa65Keypair::from_seed(&[11; 32]);
        let me = sign::address(&kp);
        let body = transfer(
            3,
            me,
            0,
            99,
            Address([1; 32]),
            Amount(5),
            FeeParams {
                max_fee_per_gas: 10,
                max_priority_fee_per_gas: 1,
                gas_limit: 100_000,
            },
        );
        let g = Hash32([2; 32]);
        let tx = sign::sign(&kp, body, &g, true).unwrap();
        tx.verify_with_key(3, &g, SigScheme::MlDsa65, &kp.public_key())
            .unwrap();
    }
}
