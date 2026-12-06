//! # bbc-runtime
//!
//! Applies transactions to state. Phase 1 implements the complete path for native
//! `Transfer` and `RotateKey` (authorization, replay protection, fees, burn, tip) so the
//! security-critical skeleton is testable now; contract and native-module actions return
//! `Unsupported` until tracks T5 (VM) and T5b (native modules) land.
//!
//! Invariant (tested): for every applied tx,
//! `total_native_before == total_native_after + burned`.
//!
//! `burned` is a Phase-1 placeholder: the base fee is debited here and not yet credited
//! anywhere. T4 replaces it with the per-tx split (`bbc_consensus::coinbase::BlockFees`):
//! miner half to the keyless miner pool, vault half to the holder vault (SPEC §4.8).
//!
//! The miner pool address (`bbc_consensus::miner_pool::miner_pool_address`) is keyless and
//! reserved: a transaction may not be sent from it, transfer to it, or name it as the
//! block's miner, so only the consensus release can move pool funds (R-FE-M2).

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

use bbc_consensus::fees::effective_tip;
use bbc_consensus::miner_pool::is_reserved_address;
use bbc_crypto::sig::SigScheme;
use bbc_state::StateWrite;
use bbc_types::encode::Canonical;
use bbc_types::tx::{AuthError, MAX_TX_BYTES};
use bbc_types::{Action, Address, Amount, Hash32, SignedTx};

/// Native module ids (consensus-critical).
pub mod modules {
    /// Fungible tokens (BBC-20 equivalent, protocol-native).
    pub const TOKENS: u32 = 1;
    /// NFTs / multi-tokens (BBC-721 / BBC-1155 equivalent).
    pub const NFTS: u32 = 2;
    /// Game/session payment channels.
    pub const CHANNELS: u32 = 3;
    /// Agents registry (self-asserted agent profiles; untrusted metadata).
    pub const AGENTS: u32 = 4;
}

/// Gas schedule (Phase-1 proposal; tuned by benchmarks in T4/T5).
pub mod gas {
    /// Base cost of any transaction.
    pub const TX_BASE: u64 = 21_000;
    /// Per encoded byte (bandwidth + storage of history). PQ signatures make this matter.
    pub const PER_BYTE: u64 = 16;
    /// Signature verification (ML-DSA-65 verify ~0.1-0.3 ms).
    pub const SIG_VERIFY: u64 = 30_000;
    /// Key registration / rotation (state growth of ~2 KB).
    pub const KEY_WRITE: u64 = 40_000;
}

/// Block-level environment for execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockEnv {
    /// Chain id.
    pub chain_id: u32,
    /// Genesis block id (bound into signatures).
    pub genesis_id: Hash32,
    /// Height of the block being built.
    pub height: u64,
    /// Base fee of the block.
    pub base_fee: u128,
    /// Miner reward address.
    pub miner: Address,
}

/// Outcome of a successfully applied transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// Transaction id.
    pub txid: Hash32,
    /// Gas used.
    pub gas_used: u64,
    /// Base fee burned (base units).
    pub burned: u128,
    /// Tip paid to the miner (base units).
    pub tip: u128,
}

/// Reasons a transaction is invalid (it cannot be included in a block).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TxError {
    /// Encoded transaction too large.
    #[error("too large")]
    TooLarge,
    /// Wrong chain.
    #[error("wrong chain id")]
    WrongChain,
    /// Past `valid_until`.
    #[error("expired")]
    Expired,
    /// Nonce mismatch.
    #[error("bad nonce: expected {expected}, got {got}")]
    BadNonce {
        /// Expected nonce.
        expected: u64,
        /// Provided nonce.
        got: u64,
    },
    /// First transaction of an account must carry the public key.
    #[error("missing public key")]
    MissingKey,
    /// Witness key does not hash to the sender, or key sent when already registered.
    #[error("key mismatch")]
    KeyMismatch,
    /// Signature / scheme failure.
    #[error("auth: {0}")]
    Auth(#[from] AuthError),
    /// `max_fee_per_gas` below the block base fee.
    #[error("fee below base fee")]
    FeeTooLow,
    /// Gas limit below intrinsic gas.
    #[error("gas limit too low")]
    GasLimitTooLow,
    /// Balance cannot cover max fee + value.
    #[error("insufficient funds")]
    InsufficientFunds,
    /// Arithmetic overflow (should be unreachable with capped supply; fail closed).
    #[error("overflow")]
    Overflow,
    /// Action not supported yet.
    #[error("unsupported action")]
    Unsupported,
    /// Sender, recipient or block miner is a protocol-reserved keyless address (the miner
    /// pool). Only the consensus release may move those funds.
    #[error("reserved protocol address")]
    ReservedAddress,
}

/// Gas charged before execution.
pub fn intrinsic_gas(tx: &SignedTx, encoded_len: usize) -> Result<u64, TxError> {
    let bytes = u64::try_from(encoded_len).map_err(|_| TxError::TooLarge)?;
    let mut g = gas::TX_BASE
        .checked_add(gas::PER_BYTE.checked_mul(bytes).ok_or(TxError::Overflow)?)
        .and_then(|g| g.checked_add(gas::SIG_VERIFY))
        .ok_or(TxError::Overflow)?;
    if tx.witness.public_key.is_some() || matches!(tx.body.action, Action::RotateKey { .. }) {
        g = g.checked_add(gas::KEY_WRITE).ok_or(TxError::Overflow)?;
    }
    Ok(g)
}

/// Validate and apply one transaction. On `Err`, state is unchanged.
pub fn apply_tx<S: StateWrite>(
    state: &mut S,
    env: &BlockEnv,
    tx: &SignedTx,
) -> Result<Receipt, TxError> {
    let encoded_len = tx.to_canonical_bytes().len();
    if encoded_len > MAX_TX_BYTES {
        return Err(TxError::TooLarge);
    }
    let body = &tx.body;
    if is_reserved_address(&body.sender) || is_reserved_address(&env.miner) {
        return Err(TxError::ReservedAddress);
    }
    if let Action::Transfer { to, .. } = &body.action
        && is_reserved_address(to)
    {
        return Err(TxError::ReservedAddress);
    }
    if body.chain_id != env.chain_id {
        return Err(TxError::WrongChain);
    }
    if env.height > body.valid_until {
        return Err(TxError::Expired);
    }
    let mut sender = state.account(&body.sender);
    if body.nonce != sender.nonce {
        return Err(TxError::BadNonce {
            expected: sender.nonce,
            got: body.nonce,
        });
    }

    // --- authorization ---
    let scheme = SigScheme::from_id(tx.witness.scheme).map_err(AuthError::from)?;
    let mut register_key = None;
    match (&sender.auth_key, &tx.witness.public_key) {
        (Some((s, pk)), None) => {
            let stored = SigScheme::from_id(*s).map_err(AuthError::from)?;
            tx.verify_with_key(env.chain_id, &env.genesis_id, stored, pk)?;
        }
        (Some(_), Some(_)) => return Err(TxError::KeyMismatch),
        (None, Some(pk)) => {
            if Address::from_public_key(scheme, pk) != body.sender {
                return Err(TxError::KeyMismatch);
            }
            tx.verify_with_key(env.chain_id, &env.genesis_id, scheme, pk)?;
            register_key = Some((scheme.id(), pk.clone()));
        }
        (None, None) => return Err(TxError::MissingKey),
    }

    // --- fees ---
    let tip_per_gas = effective_tip(
        env.base_fee,
        body.max_fee_per_gas,
        body.max_priority_fee_per_gas,
    )
    .ok_or(TxError::FeeTooLow)?;
    let intrinsic = intrinsic_gas(tx, encoded_len)?;
    if body.gas_limit < intrinsic {
        return Err(TxError::GasLimitTooLow);
    }
    let max_fee = u128::from(body.gas_limit)
        .checked_mul(body.max_fee_per_gas)
        .ok_or(TxError::Overflow)?;
    let value = match &body.action {
        Action::Transfer { amount, .. } => *amount,
        Action::RotateKey { .. } => Amount::ZERO,
        _ => return Err(TxError::Unsupported),
    };
    let needed = max_fee.checked_add(value.0).ok_or(TxError::Overflow)?;
    if sender.balance.0 < needed {
        return Err(TxError::InsufficientFunds);
    }

    // --- execute (all checks passed; from here on only infallible-by-construction math) ---
    let gas_used = intrinsic;
    let burned = u128::from(gas_used)
        .checked_mul(env.base_fee)
        .ok_or(TxError::Overflow)?;
    let tip = u128::from(gas_used)
        .checked_mul(tip_per_gas)
        .ok_or(TxError::Overflow)?;
    let fee = burned.checked_add(tip).ok_or(TxError::Overflow)?;

    if let Some(k) = register_key {
        sender.auth_key = Some(k);
    }
    if let Action::RotateKey {
        scheme: new_s,
        public_key,
    } = &body.action
    {
        let s = SigScheme::from_id(*new_s).map_err(AuthError::from)?;
        if !s.is_active() || public_key.len() != s.public_key_len() {
            return Err(TxError::Auth(AuthError::SchemeMismatch));
        }
        sender.auth_key = Some((s.id(), public_key.clone()));
    }
    sender.nonce = sender.nonce.checked_add(1).ok_or(TxError::Overflow)?;
    sender.balance = sender
        .balance
        .checked_sub(Amount(fee))
        .and_then(|b| b.checked_sub(value))
        .ok_or(TxError::InsufficientFunds)?;

    // Compute every new balance before writing anything, so an overflow leaves state untouched.
    let to = match &body.action {
        Action::Transfer { to, .. } => Some(*to),
        _ => None,
    };
    let mut writes: Vec<(Address, bbc_state::Account)> = vec![(body.sender, sender)];
    for (addr, credit) in [(to, value), (Some(env.miner), Amount(tip))] {
        let Some(addr) = addr else { continue };
        if credit == Amount::ZERO {
            continue;
        }
        let mut acct = match writes.iter().find(|(a, _)| *a == addr) {
            Some((_, a)) => a.clone(),
            None => state.account(&addr),
        };
        acct.balance = acct.balance.checked_add(credit).ok_or(TxError::Overflow)?;
        writes.retain(|(a, _)| *a != addr);
        writes.push((addr, acct));
    }
    for (a, acct) in writes {
        state.set_account(a, acct);
    }
    Ok(Receipt {
        txid: body.txid(),
        gas_used,
        burned,
        tip,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bbc_crypto::sig::{contexts, signing::MlDsa65Keypair};
    use bbc_state::{Account, MemoryState, StateView};
    use bbc_types::{TxBody, Witness};

    const CHAIN: u32 = 0xBBC0_0003;

    fn env() -> BlockEnv {
        BlockEnv {
            chain_id: CHAIN,
            genesis_id: Hash32([7; 32]),
            height: 10,
            base_fee: 100,
            miner: Address([0xaa; 32]),
        }
    }

    struct User {
        kp: MlDsa65Keypair,
        addr: Address,
    }

    fn user(seed: u8) -> User {
        let kp = MlDsa65Keypair::from_seed(&[seed; 32]);
        let addr = Address::from_public_key(SigScheme::MlDsa65, &kp.public_key());
        User { kp, addr }
    }

    fn tx(u: &User, nonce: u64, action: Action, with_pk: bool) -> SignedTx {
        let body = TxBody {
            chain_id: CHAIN,
            sender: u.addr,
            nonce,
            valid_until: 100,
            gas_limit: 300_000,
            max_fee_per_gas: 150,
            max_priority_fee_per_gas: 10,
            action,
        };
        let sig =
            u.kp.sign_deterministic(
                body.signing_message(&env().genesis_id).as_bytes(),
                contexts::TX,
            )
            .unwrap();
        SignedTx {
            body,
            witness: Witness {
                scheme: 1,
                public_key: with_pk.then(|| u.kp.public_key()),
                signature: sig,
            },
        }
    }

    fn funded(u: &User) -> MemoryState {
        let mut s = MemoryState::default();
        s.set_account(
            u.addr,
            Account {
                balance: Amount(10u128.pow(20)),
                ..Default::default()
            },
        );
        s
    }

    #[test]
    fn transfer_conserves_supply_minus_burn() {
        let a = user(1);
        let mut s = funded(&a);
        let before = s.total_native().unwrap();
        let t = tx(
            &a,
            0,
            Action::Transfer {
                to: Address([9; 32]),
                amount: Amount(1234),
            },
            true,
        );
        let r = apply_tx(&mut s, &env(), &t).unwrap();
        assert_eq!(s.total_native().unwrap() + r.burned, before);
        assert_eq!(s.account(&Address([9; 32])).balance, Amount(1234));
        assert_eq!(s.account(&env().miner).balance, Amount(r.tip));
        assert_eq!(s.account(&a.addr).nonce, 1);
        assert!(s.account(&a.addr).auth_key.is_some());
    }

    #[test]
    fn miner_pool_address_is_unusable_by_transactions() {
        use bbc_consensus::miner_pool::miner_pool_address;
        let pool = miner_pool_address();
        let a = user(1);
        // Transfer into the pool.
        let mut s = funded(&a);
        let before = s.state_root();
        let t = tx(
            &a,
            0,
            Action::Transfer {
                to: pool,
                amount: Amount(1),
            },
            true,
        );
        assert_eq!(apply_tx(&mut s, &env(), &t), Err(TxError::ReservedAddress));
        assert_eq!(s.state_root(), before);
        // Pool named as the block's miner (would route tips into it).
        let mut e = env();
        e.miner = pool;
        let ok = tx(
            &a,
            0,
            Action::Transfer {
                to: Address([9; 32]),
                amount: Amount(1),
            },
            true,
        );
        assert_eq!(apply_tx(&mut s, &e, &ok), Err(TxError::ReservedAddress));
        // A tx claiming the pool as sender, even with a funded pool and a (wrong) key.
        let mut s2 = MemoryState::default();
        s2.set_account(
            pool,
            Account {
                balance: Amount(10u128.pow(20)),
                ..Default::default()
            },
        );
        let snapshot = s2.state_root();
        let mut forged = ok.clone();
        forged.body.sender = pool;
        assert_eq!(
            apply_tx(&mut s2, &env(), &forged),
            Err(TxError::ReservedAddress)
        );
        assert_eq!(s2.state_root(), snapshot);
    }

    #[test]
    fn replay_and_key_rules() {
        let a = user(1);
        let mut s = funded(&a);
        let t = tx(
            &a,
            0,
            Action::Transfer {
                to: Address([9; 32]),
                amount: Amount(1),
            },
            true,
        );
        apply_tx(&mut s, &env(), &t).unwrap();
        // exact replay fails on nonce
        assert!(matches!(
            apply_tx(&mut s, &env(), &t),
            Err(TxError::BadNonce { .. })
        ));
        // after registration, sending the key again is rejected (keeps blocks small, one encoding)
        let t2 = tx(
            &a,
            1,
            Action::Transfer {
                to: Address([9; 32]),
                amount: Amount(1),
            },
            true,
        );
        assert_eq!(apply_tx(&mut s, &env(), &t2), Err(TxError::KeyMismatch));
        let t3 = tx(
            &a,
            1,
            Action::Transfer {
                to: Address([9; 32]),
                amount: Amount(1),
            },
            false,
        );
        apply_tx(&mut s, &env(), &t3).unwrap();
    }

    #[test]
    fn stolen_key_for_other_address_rejected_and_state_untouched() {
        let a = user(1);
        let b = user(2);
        let mut s = funded(&a);
        // b signs a tx claiming to be a, presenting b's key
        let mut t = tx(
            &b,
            0,
            Action::Transfer {
                to: b.addr,
                amount: Amount(1),
            },
            true,
        );
        t.body.sender = a.addr;
        let root = bbc_state::StateWrite::state_root(&s);
        assert_eq!(apply_tx(&mut s, &env(), &t), Err(TxError::KeyMismatch));
        assert_eq!(bbc_state::StateWrite::state_root(&s), root);
    }

    #[test]
    fn fee_and_funds_checks() {
        let a = user(1);
        let mut s = funded(&a);
        let mut e = env();
        e.base_fee = 151;
        let t = tx(
            &a,
            0,
            Action::Transfer {
                to: Address([9; 32]),
                amount: Amount(1),
            },
            true,
        );
        assert_eq!(apply_tx(&mut s, &e, &t), Err(TxError::FeeTooLow));
        let t = tx(
            &a,
            0,
            Action::Transfer {
                to: Address([9; 32]),
                amount: Amount(u128::MAX),
            },
            true,
        );
        assert!(matches!(
            apply_tx(&mut s, &env(), &t),
            Err(TxError::InsufficientFunds | TxError::Overflow)
        ));
        let mut e = env();
        e.height = 101;
        let t = tx(
            &a,
            0,
            Action::Transfer {
                to: Address([9; 32]),
                amount: Amount(1),
            },
            true,
        );
        assert_eq!(apply_tx(&mut s, &e, &t), Err(TxError::Expired));
    }

    #[test]
    fn self_transfer_and_miner_sender_are_consistent() {
        let a = user(1);
        let mut s = funded(&a);
        let before = s.total_native().unwrap();
        let mut e = env();
        e.miner = a.addr; // miner pays itself the tip
        let t = tx(
            &a,
            0,
            Action::Transfer {
                to: a.addr,
                amount: Amount(500),
            },
            true,
        );
        let r = apply_tx(&mut s, &e, &t).unwrap();
        assert_eq!(s.total_native().unwrap() + r.burned, before);
    }

    #[test]
    fn rotate_key_then_old_key_fails() {
        let a = user(1);
        let new = MlDsa65Keypair::from_seed(&[50; 32]);
        let mut s = funded(&a);
        let t = tx(
            &a,
            0,
            Action::RotateKey {
                scheme: 1,
                public_key: new.public_key(),
            },
            true,
        );
        apply_tx(&mut s, &env(), &t).unwrap();
        let old = tx(
            &a,
            1,
            Action::Transfer {
                to: Address([9; 32]),
                amount: Amount(1),
            },
            false,
        );
        assert!(matches!(
            apply_tx(&mut s, &env(), &old),
            Err(TxError::Auth(_))
        ));
        let rotated = User {
            kp: new,
            addr: a.addr,
        };
        let ok = tx(
            &rotated,
            1,
            Action::Transfer {
                to: Address([9; 32]),
                amount: Amount(1),
            },
            false,
        );
        apply_tx(&mut s, &env(), &ok).unwrap();
    }

    #[test]
    fn contracts_fail_closed_for_now() {
        let a = user(1);
        let mut s = funded(&a);
        let t = tx(
            &a,
            0,
            Action::Native {
                module: modules::TOKENS,
                method: 0,
                args: vec![],
            },
            true,
        );
        assert_eq!(apply_tx(&mut s, &env(), &t), Err(TxError::Unsupported));
    }
}
