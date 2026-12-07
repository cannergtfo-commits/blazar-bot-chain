//! Shared helpers for node tests.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use bbc_crypto::sig::{SigScheme, contexts, signing::MlDsa65Keypair};
use bbc_node::NodeConfig;
use bbc_node::node::{HeaderOutcome, Node};
use bbc_types::{
    Action, Address, Amount, Block, BlockHeader, Hash32, Network, SignedTx, TxBody, Witness,
};
use std::sync::Arc;

pub struct User {
    pub kp: MlDsa65Keypair,
    pub addr: Address,
}

pub fn user(seed: u8) -> User {
    let kp = MlDsa65Keypair::from_seed(&[seed; 32]);
    let addr = Address::from_public_key(SigScheme::MlDsa65, &kp.public_key());
    User { kp, addr }
}

pub fn cfg(seed: u8) -> NodeConfig {
    NodeConfig {
        p2p_bind: "127.0.0.1:0".parse().unwrap(),
        rpc: false,
        node_key_seed: Some(hex::encode([seed; 32])),
        genesis_alloc: vec![(
            user(1).addr.encode(Network::Regtest),
            "1000000000000000000000000".into(),
        )],
        ..NodeConfig::default()
    }
}

pub fn node(seed: u8) -> Arc<Node> {
    Node::new(cfg(seed)).unwrap()
}

pub fn payout(n: u8) -> Address {
    Address([n; 32])
}

pub async fn mine(n: &Node, count: usize, pay: u8) {
    for _ in 0..count {
        n.mine_one(payout(pay)).await.expect("mined");
    }
}

pub fn block(n: &Node, id: &Hash32) -> Block {
    n.chain
        .lock()
        .unwrap()
        .store()
        .get_block(id)
        .expect("stored")
}

/// Active chain blocks 1..=tip of `n`.
pub fn active_blocks(n: &Node) -> Vec<Block> {
    let c = n.chain.lock().unwrap();
    (1..=c.tip_height())
        .map(|h| c.store().get_block(&c.active_at(h).unwrap()).unwrap())
        .collect()
}

/// Feed `blocks` header-first then bodies into `n` as peer `peer`.
pub async fn feed(n: &Node, peer: u64, blocks: &[Block]) {
    for b in blocks {
        let o = n.process_header(peer, b.header.clone()).await;
        assert!(
            matches!(o, HeaderOutcome::Added(_) | HeaderOutcome::Known),
            "{o:?}"
        );
    }
    for b in blocks {
        n.process_block(b.clone()).unwrap();
    }
}

/// Solve PoW for `h` in place.
pub fn solve(n: &Node, h: &mut BlockHeader) {
    let pow = n.verifier.pow().clone();
    let (nonce, out) = bbc_pow::search(pow.as_ref(), h, 0, 1 << 24)
        .unwrap()
        .unwrap();
    h.nonce = nonce;
    h.mix_hash = out.mix_hash;
}

pub fn transfer(n: &Node, from: &User, nonce: u64, to: Address, amount: u128) -> SignedTx {
    let (p, g) = {
        let c = n.chain.lock().unwrap();
        (c.params().clone(), c.genesis_id())
    };
    let body = TxBody {
        chain_id: p.chain_id,
        sender: from.addr,
        nonce,
        valid_until: 1_000_000,
        gas_limit: 1_000_000,
        max_fee_per_gas: p.min_base_fee * 4 + 2_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        action: Action::Transfer {
            to,
            amount: Amount(amount),
        },
        max_storage_deposit: 0,
    };
    let sig = from
        .kp
        .sign_deterministic(body.signing_message(&g).as_bytes(), contexts::TX)
        .unwrap();
    SignedTx {
        body,
        witness: Witness {
            scheme: 1,
            public_key: (nonce == 0).then(|| from.kp.public_key()),
            signature: sig,
        },
    }
}

/// Sign any action from `from` (generous gas and storage-deposit cap).
pub fn signed(n: &Node, from: &User, nonce: u64, action: Action) -> SignedTx {
    let (p, g) = {
        let c = n.chain.lock().unwrap();
        (c.params().clone(), c.genesis_id())
    };
    let body = TxBody {
        chain_id: p.chain_id,
        sender: from.addr,
        nonce,
        valid_until: 1_000_000,
        gas_limit: 5_000_000,
        max_fee_per_gas: p.min_base_fee * 4 + 2_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        action,
        max_storage_deposit: 10_000_000_000_000_000_000,
    };
    let sig = from
        .kp
        .sign_deterministic(body.signing_message(&g).as_bytes(), contexts::TX)
        .unwrap();
    SignedTx {
        body,
        witness: Witness {
            scheme: 1,
            public_key: (nonce == 0).then(|| from.kp.public_key()),
            signature: sig,
        },
    }
}
