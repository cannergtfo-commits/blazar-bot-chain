#![no_main]
//! Runtime `apply_tx` state-transition invariants under structured hostile input.
//!
//! Properties:
//! * on `Err`, state (root and total supply) is unchanged;
//! * on `Ok` (T4, nothing burned): supply_before == supply_after + tip (the tip is paid
//!   once, by the block's coinbase); base_fee == gas_used * base_fee_per_gas, split
//!   floor-half to the miner-pool account and the rest to the vault, exactly as the
//!   receipt says; the miner's balance is untouched; sender nonce advanced by exactly 1;
//!   gas_used <= gas_limit;
//! * reserved pool / vault addresses can never receive a transfer or be called;
//! * a key rotation is accepted only with a valid proof of possession by the new key;
//! * storage deposits (review M-1): a receipt never charges more than the signed
//!   `max_storage_deposit`; a deploy above its cap fails without creating the contract;
//! * vault ops (L-1): a stateless malformed op is never accepted; a failed vault receipt
//!   is only ever for a state-dependent error, and still pays its fee;
//! * authorization: a transaction is only ever accepted when it carries a correct
//!   signature by the sender's authoritative key (witness key on first use that hashes to
//!   the sender, stored key afterwards) over the right chain id, genesis id and context.
use arbitrary::Arbitrary;
use bbc_consensus::{miner_pool_address, vault_address};
use bbc_crypto::keys::rotation_pop_message;
use bbc_crypto::sig::signing::MlDsa65Keypair;
use bbc_crypto::sig::{SigScheme, contexts};
use bbc_runtime::{BlockEnv, apply_tx};
use bbc_state::{Account, MemoryState, StateView, StateWrite};
use bbc_types::{Action, Address, Amount, Hash32, SignedTx, TxBody, Witness};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const CHAIN: u32 = 0xBBC0_0003;
const GENESIS: Hash32 = Hash32([7; 32]);

struct User {
    kp: MlDsa65Keypair,
    pk: Vec<u8>,
    addr: Address,
}

fn users() -> &'static [User; 3] {
    static U: OnceLock<[User; 3]> = OnceLock::new();
    U.get_or_init(|| {
        [1u8, 2, 3].map(|s| {
            // Public test-only seeds.
            let kp = MlDsa65Keypair::from_seed(&[s; 32]);
            let pk = kp.public_key();
            let addr = Address::from_public_key(SigScheme::MlDsa65, &pk);
            User { kp, pk, addr }
        })
    })
}

#[derive(Arbitrary, Debug, Clone, Copy, PartialEq)]
enum SignMode {
    Correct,
    WrongContext,
    WrongGenesis,
    WrongChainInMsg,
    OtherUsersKey,
    Garbage,
}

#[derive(Arbitrary, Debug, Clone, Copy, PartialEq)]
enum PopMode {
    Correct,
    WrongEpoch,
    OldKey,
    Empty,
}

#[derive(Arbitrary, Debug)]
enum Act {
    TransferTo {
        idx: u8,
        amount: u128,
    },
    TransferArb {
        to: [u8; 32],
        amount: u128,
    },
    RotateToUser {
        idx: u8,
        scheme: u8,
        pop: PopMode,
    },
    RotateArb {
        scheme: u8,
        pk: Vec<u8>,
        pop: Vec<u8>,
    },
    TransferReserved {
        vault: bool,
        amount: u128,
    },
    CallReserved {
        vault: bool,
    },
    Call,
    Native {
        module: u32,
        method: u32,
        args: Vec<u8>,
    },
    Vault {
        method: u8,
        amount: u128,
    },
    /// Deploy a fixed valid module padded with a `pad`-byte custom section.
    Deploy {
        pad: u16,
        salt: u8,
    },
}

/// Smallest valid module (exports memory) plus a custom section of `pad` bytes.
fn module(pad: u16) -> Vec<u8> {
    let mut m = wat::parse_str(r#"(module (memory (export "memory") 1 1))"#).expect("wat");
    let pad = usize::from(pad % 2_000);
    let mut sec = vec![1u8, b'x'];
    sec.resize(pad + 2, 0);
    m.push(0);
    let mut len = sec.len();
    loop {
        let b = (len & 0x7f) as u8;
        len >>= 7;
        if len == 0 {
            m.push(b);
            break;
        }
        m.push(b | 0x80);
    }
    m.extend_from_slice(&sec);
    m
}

#[derive(Arbitrary, Debug)]
struct Input {
    balances: [u64; 4],
    registered: [bool; 3],
    nonces: [u8; 3],
    sender: u8,
    nonce: u8,
    valid_until: u64,
    height: u64,
    gas_limit: u32,
    max_fee: u64,
    max_tip: u64,
    base_fee: u32,
    max_storage_deposit: u64,
    warmup: u8,
    unbonding: u8,
    chain_id_ok: bool,
    with_pk: bool,
    witness_pk_other: bool,
    witness_scheme: u8,
    sign: SignMode,
    act: Act,
}

fuzz_target!(|i: Input| {
    let us = users();
    let miner = Address([0xaa; 32]);
    let mut state = MemoryState::default();
    for (k, u) in us.iter().enumerate() {
        state.set_account(
            u.addr,
            Account {
                nonce: u64::from(i.nonces[k] % 4),
                balance: Amount(u128::from(i.balances[k]) << 40),
                auth_key: i.registered[k].then(|| (1, u.pk.clone())),
                key_epoch: u32::from(i.nonces[k] % 3),
                ..Default::default()
            },
        );
    }
    state.set_account(
        miner,
        Account {
            balance: Amount(u128::from(i.balances[3])),
            ..Default::default()
        },
    );

    let s = usize::from(i.sender % 3);
    let u = &us[s];
    let reserved_act = matches!(
        i.act,
        Act::TransferReserved { .. } | Act::CallReserved { .. }
    );
    let rotate_pop = match i.act {
        Act::RotateToUser { pop, .. } => Some(pop),
        _ => None,
    };
    let rotate_arb = matches!(i.act, Act::RotateArb { .. });
    let is_deploy = matches!(i.act, Act::Deploy { .. });
    let action = match i.act {
        Act::TransferTo { idx, amount } => Action::Transfer {
            to: if idx == 3 {
                miner
            } else {
                us[usize::from(idx % 3)].addr
            },
            amount: Amount(amount),
        },
        Act::TransferArb { to, amount } => Action::Transfer {
            to: Address(to),
            amount: Amount(amount),
        },
        Act::RotateToUser { idx, scheme, pop } => {
            let new = &us[usize::from(idx % 3)];
            let epoch = state.account(&u.addr).key_epoch;
            let (signer, e) = match pop {
                PopMode::Correct | PopMode::Empty => (new, epoch.wrapping_add(1)),
                PopMode::WrongEpoch => (new, epoch.wrapping_add(2)),
                PopMode::OldKey => (u, epoch.wrapping_add(1)),
            };
            let m = rotation_pop_message(CHAIN, &GENESIS, &u.addr, e, &new.kp.typed_public_key());
            let sig = if pop == PopMode::Empty {
                Vec::new()
            } else {
                signer
                    .kp
                    .sign_deterministic(m.as_bytes(), contexts::KEY_ROTATION)
                    .unwrap_or_default()
            };
            Action::RotateKey {
                scheme,
                public_key: new.pk.clone(),
                pop: sig,
            }
        }
        Act::RotateArb { scheme, pk, pop } => Action::RotateKey {
            scheme,
            public_key: pk,
            pop,
        },
        Act::TransferReserved { vault, amount } => Action::Transfer {
            to: if vault {
                vault_address()
            } else {
                miner_pool_address()
            },
            amount: Amount(amount),
        },
        Act::CallReserved { vault } => Action::CallContract {
            contract: if vault {
                vault_address()
            } else {
                miner_pool_address()
            },
            value: Amount(0),
            entry: b"f".to_vec(),
            args: vec![],
        },
        Act::Call => Action::CallContract {
            contract: Address([5; 32]),
            value: Amount(1),
            entry: b"f".to_vec(),
            args: vec![],
        },
        Act::Native {
            module,
            method,
            args,
        } => Action::Native {
            module,
            method,
            args,
        },
        Act::Deploy { pad, salt } => Action::DeployContract {
            code: module(pad),
            init_args: vec![],
            salt: [salt; 32],
        },
        Act::Vault { method, amount } => Action::Native {
            module: bbc_runtime::modules::VAULT,
            method: u32::from(method % 5),
            args: if method % 5 < 2 {
                amount
                    .checked_rem(u128::from(i.balances[s % 3]) << 41)
                    .unwrap_or(amount)
                    .to_le_bytes()
                    .to_vec()
            } else {
                vec![]
            },
        },
    };
    let body = TxBody {
        chain_id: if i.chain_id_ok { CHAIN } else { CHAIN ^ 1 },
        sender: u.addr,
        nonce: u64::from(i.nonce % 4),
        valid_until: i.valid_until % 64,
        gas_limit: u64::from(i.gas_limit),
        max_fee_per_gas: u128::from(i.max_fee % 1_000),
        max_priority_fee_per_gas: u128::from(i.max_tip % 1_000).min(u128::from(i.max_fee % 1_000)),
        action,
        max_storage_deposit: u128::from(i.max_storage_deposit) << 20,
    };
    let other = &us[(s + 1) % 3];
    let msg = body.signing_message(&GENESIS);
    let sig = match i.sign {
        SignMode::Correct => u.kp.sign_deterministic(msg.as_bytes(), contexts::TX),
        SignMode::WrongContext => {
            u.kp.sign_deterministic(msg.as_bytes(), contexts::CHANNEL_STATE)
        }
        SignMode::WrongGenesis => u.kp.sign_deterministic(
            body.signing_message(&Hash32([8; 32])).as_bytes(),
            contexts::TX,
        ),
        SignMode::WrongChainInMsg => {
            let mut b2 = body.clone();
            b2.chain_id ^= 2;
            u.kp.sign_deterministic(b2.signing_message(&GENESIS).as_bytes(), contexts::TX)
        }
        SignMode::OtherUsersKey => other.kp.sign_deterministic(msg.as_bytes(), contexts::TX),
        SignMode::Garbage => Ok(vec![0x5a; 3309]),
    }
    .unwrap_or_default();
    let witness_pk = if i.witness_pk_other {
        other.pk.clone()
    } else {
        u.pk.clone()
    };
    let tx = SignedTx {
        body: body.clone(),
        witness: Witness {
            scheme: i.witness_scheme % 3,
            public_key: i.with_pk.then_some(witness_pk),
            signature: sig,
        },
    };
    let env = BlockEnv {
        chain_id: CHAIN,
        genesis_id: GENESIS,
        height: i.height % 64,
        timestamp: 0,
        base_fee: u128::from(i.base_fee % 500),
        miner,
        vault_warmup_blocks: u64::from(i.warmup),
        vault_unbonding_blocks: u64::from(i.unbonding),
    };
    let vault_static = match &body.action {
        Action::Native {
            module,
            method,
            args,
        } if *module == bbc_runtime::modules::VAULT => {
            Some(bbc_runtime::vault::check_static(*method, args).is_ok())
        }
        _ => None,
    };

    let root_before = state.state_root();
    let supply_before = state.total_native().unwrap_or(0);
    let sender_before = state.account(&u.addr);
    let pool_before = state.account(&miner_pool_address()).balance.0;
    let miner_before = state.account(&miner).balance.0;
    match apply_tx(&mut state, &env, &tx) {
        Err(_) => {
            assert_eq!(state.state_root(), root_before, "state changed on error");
        }
        Ok(r) => {
            // Authorization invariant.
            assert_eq!(
                i.sign,
                SignMode::Correct,
                "accepted a tx without a correct signature"
            );
            assert!(i.chain_id_ok, "accepted wrong chain id");
            assert_eq!(tx.witness.scheme, 1);
            match &sender_before.auth_key {
                Some(_) => assert!(!i.with_pk, "accepted witness key on registered account"),
                None => assert!(
                    i.with_pk && !i.witness_pk_other,
                    "accepted first spend without the sender's own key"
                ),
            }
            assert!(env.height <= body.valid_until, "accepted expired tx");
            let supply_after = state.total_native().unwrap_or(0);
            assert_eq!(supply_before, supply_after + r.tip, "supply not conserved");
            assert_eq!(r.base_fee, u128::from(r.gas_used) * env.base_fee);
            assert_eq!(r.base_fee_to_miner_pool, r.base_fee / 2);
            assert_eq!(r.base_fee_to_miner_pool + r.base_fee_to_vault, r.base_fee);
            assert_eq!(
                state.account(&miner_pool_address()).balance.0,
                pool_before + r.base_fee_to_miner_pool,
                "pool credit != receipt"
            );
            if !matches!(tx.body.action, Action::Transfer { to, .. } if to == miner) {
                assert_eq!(
                    state.account(&miner).balance.0,
                    miner_before,
                    "tip credited by apply_tx"
                );
            }
            assert!(!reserved_act, "reserved address reached");
            if let Some(pop) = rotate_pop {
                assert_eq!(pop, PopMode::Correct, "rotation without a valid PoP");
            }
            if rotate_arb {
                panic!("rotation to an arbitrary key without its secret accepted");
            }
            assert!(r.gas_used <= body.gas_limit);
            assert_ne!(vault_static, Some(false), "malformed vault op accepted");
            assert!(
                r.storage_deposit_charged <= body.max_storage_deposit,
                "deposit above the signed cap"
            );
            match &r.status {
                bbc_runtime::TxStatus::Failed(bbc_runtime::ExecFailure::Vault(e)) => {
                    assert!(e.is_state_dependent(), "stateless vault error included");
                    assert_eq!(vault_static, Some(true));
                }
                bbc_runtime::TxStatus::Failed(bbc_runtime::ExecFailure::StorageDepositLimit) => {
                    assert!(r.contract_address.is_none());
                }
                _ => {}
            }
            if is_deploy && r.status == bbc_runtime::TxStatus::Success {
                let a = r.contract_address.expect("deployed address");
                assert_eq!(
                    state.account(&a).storage_deposit.0,
                    r.storage_deposit_charged,
                    "code deposit != receipt"
                );
            }
            assert_eq!(state.account(&u.addr).nonce, sender_before.nonce + 1);
        }
    }
});
