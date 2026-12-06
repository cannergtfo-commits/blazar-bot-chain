//! Shared fixtures for the adversarial suites. Test-only keys from public seeds.

use bbc_crypto::keys::rotation_pop_message;
use bbc_crypto::sig::signing::MlDsa65Keypair;
use bbc_crypto::sig::{SigScheme, contexts};
use bbc_runtime::BlockEnv;
use bbc_state::{Account, MemoryState, StateWrite};
use bbc_types::{Action, Address, Amount, Hash32, SignedTx, TxBody, Witness};

/// Regtest chain id used by fixtures.
pub const CHAIN: u32 = 0xBBC0_0003;
/// Fixture genesis id.
pub const GENESIS: Hash32 = Hash32([7; 32]);
/// Fixture miner.
pub const MINER: Address = Address([0xaa; 32]);

/// A test user (public test seed; never a real key).
pub struct User {
    /// Key pair.
    pub kp: MlDsa65Keypair,
    /// Encoded public key.
    pub pk: Vec<u8>,
    /// Address.
    pub addr: Address,
}

/// Deterministic test user.
pub fn user(seed: u8) -> User {
    let kp = MlDsa65Keypair::from_seed(&[seed; 32]);
    let pk = kp.public_key();
    let addr = Address::from_public_key(SigScheme::MlDsa65, &pk);
    User { kp, pk, addr }
}

/// Block environment at `height`.
pub fn env(height: u64) -> BlockEnv {
    BlockEnv {
        chain_id: CHAIN,
        genesis_id: GENESIS,
        height,
        timestamp: height.saturating_mul(30),
        base_fee: 100,
        miner: MINER,
        vault_warmup_blocks: bbc_types::params::VAULT_WARMUP_BLOCKS,
        vault_unbonding_blocks: bbc_types::params::VAULT_UNBONDING_BLOCKS,
    }
}

/// Regtest parameters with a 100-unit base-fee floor, so `apply_block` (which derives the
/// base fee from the parent, review M-3) accepts the fixture base fee of [`env`] while
/// blocks stay below the gas target.
pub fn params() -> bbc_types::ChainParams {
    let mut p = bbc_types::ChainParams::regtest();
    p.min_base_fee = 100;
    p
}

/// Unsigned body with sane defaults.
pub fn body(sender: Address, nonce: u64, action: Action) -> TxBody {
    TxBody {
        chain_id: CHAIN,
        sender,
        nonce,
        valid_until: 1_000,
        gas_limit: 300_000,
        max_fee_per_gas: 150,
        max_priority_fee_per_gas: 10,
        action,
        // Generous default cap (1,000 BBC) so fixtures exercise deposits; tests of the
        // cap itself (review M-1) set it explicitly.
        max_storage_deposit: 10u128.pow(21),
    }
}

/// Sign `body` as `u` with explicit genesis and context.
pub fn sign_with(u: &User, body: &TxBody, genesis: &Hash32, ctx: &[u8], with_pk: bool) -> SignedTx {
    let sig =
        u.kp.sign_deterministic(body.signing_message(genesis).as_bytes(), ctx)
            .unwrap_or_default();
    SignedTx {
        body: body.clone(),
        witness: Witness {
            scheme: 1,
            public_key: with_pk.then(|| u.pk.clone()),
            signature: sig,
        },
    }
}

/// Correctly signed tx.
pub fn sign(u: &User, body: &TxBody, with_pk: bool) -> SignedTx {
    sign_with(u, body, &GENESIS, contexts::TX, with_pk)
}

/// Transfer helper.
pub fn transfer(to: Address, amount: u128) -> Action {
    Action::Transfer {
        to,
        amount: Amount(amount),
    }
}

/// State with the given users funded (1e20 base units each), keys unregistered.
pub fn funded(users: &[&User]) -> MemoryState {
    let mut s = MemoryState::default();
    for u in users {
        s.set_account(
            u.addr,
            Account {
                balance: Amount(10u128.pow(20)),
                ..Default::default()
            },
        );
    }
    s
}

/// Proof of possession for rotating `addr` to `new`'s key at `new_key_epoch`
/// (`current key_epoch + 1`).
pub fn rotation_pop(new: &User, addr: &Address, new_key_epoch: u32) -> Vec<u8> {
    let m = rotation_pop_message(
        CHAIN,
        &GENESIS,
        addr,
        new_key_epoch,
        &new.kp.typed_public_key(),
    );
    new.kp
        .sign_deterministic(m.as_bytes(), contexts::KEY_ROTATION)
        .unwrap_or_default()
}

/// `RotateKey` to `new`'s key with a valid PoP for `addr` at `new_key_epoch`.
pub fn rotate_to(new: &User, addr: &Address, new_key_epoch: u32) -> Action {
    Action::RotateKey {
        scheme: 1,
        public_key: new.pk.clone(),
        pop: rotation_pop(new, addr, new_key_epoch),
    }
}
