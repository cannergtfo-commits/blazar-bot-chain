//! Security review of wave2-t3-node @ 5c6527c (T3/T8 node). Defense-in-depth regression
//! and invariant tests; no attack payloads. Tests named `finding_*` pin the CURRENT
//! behaviour behind a review finding so they flip (fail) when it is fixed; update them then.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bbc_crypto::hash::merkle_root;
use bbc_mempool::{Mempool, PoolError, PoolLimits};
use bbc_p2p::addrman::{AddrMan, AddrManLimits};
use bbc_p2p::codec::{Hello, MAX_MESSAGE_BYTES, PROTOCOL_VERSION, PeerAddr, frame_len};
use bbc_p2p::handshake::{HandshakeError, NodeIdentity, Role, verify_proof};
use bbc_p2p::policy::{InboundCandidate, netgroup, select_inbound_eviction};
use bbc_types::block::{CoinbaseOutput, tx_root};
use bbc_types::{Action, Address, Amount, Hash32, SignedTx, TxBody, Witness};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

fn tx(sender: u8, nonce: u64, tip: u128) -> SignedTx {
    SignedTx {
        body: TxBody {
            chain_id: 1,
            sender: Address([sender; 32]),
            nonce,
            valid_until: 100,
            gas_limit: 100_000,
            max_fee_per_gas: tip + 1,
            max_priority_fee_per_gas: tip,
            action: Action::Transfer {
                to: Address([9; 32]),
                amount: Amount(1),
            },
            max_storage_deposit: 0,
        },
        witness: Witness {
            scheme: 1,
            public_key: None,
            signature: vec![0; 64],
        },
    }
}

fn v4(a: u8, b: u8, c: u8, d: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), 18_645)
}

// ---------------------------------------------------------------- consensus: tx_root

#[test]
fn tx_root_leaf0_binds_coinbase_height_and_chain() {
    let cb = vec![CoinbaseOutput {
        address: Address([1; 32]),
        amount: 50,
    }];
    let txs = vec![tx(2, 0, 10)];
    let r = tx_root(7, 10, &cb, &txs);
    let mut cb2 = cb.clone();
    cb2[0].amount = 51;
    assert_ne!(tx_root(7, 10, &cb2, &txs), r, "amount");
    cb2[0] = CoinbaseOutput {
        address: Address([3; 32]),
        amount: 50,
    };
    assert_ne!(tx_root(7, 10, &cb2, &txs), r, "address");
    assert_ne!(tx_root(7, 11, &cb, &txs), r, "height");
    assert_ne!(tx_root(8, 10, &cb, &txs), r, "chain id");
    assert_ne!(tx_root(7, 10, &[], &txs), r, "empty coinbase");
    // A tx cannot stand in for the coinbase leaf: moving it changes the root.
    assert_ne!(tx_root(7, 10, &cb, &[]), r);
}

#[test]
fn merkle_duplicate_last_leaf_is_not_ambiguous() {
    // CVE-2012-2459 shape: [a,b,c] vs [a,b,c,c] (and odd/even variants up to 9 leaves).
    for n in 1..=9u8 {
        let leaves: Vec<Hash32> = (0..n).map(|i| Hash32([i; 32])).collect();
        let mut dup = leaves.clone();
        dup.push(*leaves.last().unwrap());
        assert_ne!(merkle_root(&leaves), merkle_root(&dup), "n={n}");
    }
}

// ---------------------------------------------------------------- p2p handshake

fn hello(nonce: u64) -> Hello {
    Hello {
        version: PROTOCOL_VERSION,
        network: 3,
        chain_id: 7,
        genesis_hash: Hash32([1; 32]),
        best_height: 0,
        listen_port: 1,
        nonce,
    }
}

#[test]
fn handshake_proof_not_replayable_across_sessions_or_reflectable() {
    let a = NodeIdentity::from_seed(&[1; 32]);
    let (ha, hb) = (hello(1), hello(2));
    let ex1 = [7u8; 32];
    let p = a.proof(&ex1, Role::Dialer, &ha, &hb).unwrap();
    assert_eq!(verify_proof(&ex1, Role::Dialer, &ha, &hb, &p), Ok(a.id()));
    // Another QUIC session (different exporter): rejected.
    assert_eq!(
        verify_proof(&[8u8; 32], Role::Dialer, &ha, &hb, &p),
        Err(HandshakeError::BadProof)
    );
    // Reflection: the dialer's proof replayed as the listener's in the same session.
    assert_eq!(
        verify_proof(&ex1, Role::Listener, &ha, &hb, &p),
        Err(HandshakeError::BadProof)
    );
    // A changed hello (e.g. a downgraded version or other network) breaks the proof.
    let mut hx = ha.clone();
    hx.best_height = 99;
    assert_eq!(
        verify_proof(&ex1, Role::Dialer, &hx, &hb, &p),
        Err(HandshakeError::BadProof)
    );
}

#[test]
fn finding_handshake_frames_use_post_auth_cap() {
    // FINDING T3R-M1: before the identity proof is verified the stream accepts the same
    // 4 MiB frame cap as post-handshake traffic (Hello/IdentityProof are < 8 KiB).
    // Flip when a small pre-auth cap is introduced.
    assert!(frame_len(u32::try_from(MAX_MESSAGE_BYTES).unwrap().to_le_bytes()).is_ok());
    assert_eq!(MAX_MESSAGE_BYTES, 4 * 1024 * 1024);
}

// ---------------------------------------------------------------- netgroups / eviction

#[test]
fn netgroup_v4_mapped_v6_and_v6_prefix() {
    let m = IpAddr::V6(Ipv4Addr::new(10, 1, 2, 3).to_ipv6_mapped());
    assert_eq!(
        netgroup(&m),
        netgroup(&IpAddr::V4(Ipv4Addr::new(10, 1, 9, 9)))
    );
    let a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 3, 4, 5, 6));
    let b = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1));
    let c = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb9, 1, 2, 3, 4, 5, 6));
    assert_eq!(netgroup(&a), netgroup(&b), "same /32");
    assert_ne!(netgroup(&a), netgroup(&c));
}

#[test]
fn inbound_eviction_protects_oldest_per_group_and_useful() {
    let now = Instant::now() + Duration::from_secs(10_000);
    let mut peers = Vec::new();
    // 10 attacker peers in one /16, connected recently; 3 honest long-lived peers.
    for i in 0..10u8 {
        peers.push(InboundCandidate {
            key: u64::from(i),
            ip: IpAddr::V4(Ipv4Addr::new(66, 66, 0, i)),
            connected: now - Duration::from_secs(10 + u64::from(i)),
            last_useful: None,
        });
    }
    for i in 0..3u8 {
        peers.push(InboundCandidate {
            key: 100 + u64::from(i),
            ip: IpAddr::V4(Ipv4Addr::new(20 + i, 1, 0, 1)),
            connected: now - Duration::from_secs(5_000),
            last_useful: Some(now - Duration::from_secs(1)),
        });
    }
    let k = select_inbound_eviction(&peers, 4).unwrap();
    assert!(
        k < 10,
        "evicts from the crowded attacker group, not an honest peer"
    );
}

// ---------------------------------------------------------------- addrman

#[test]
fn addrman_caps_hold_under_flood() {
    let lim = AddrManLimits {
        per_group: 4,
        per_source: 16,
        max_new: 64,
        max_tried: 8,
    };
    let mut am = AddrMan::new(lim, 1);
    for s in 0..50u8 {
        let list: Vec<PeerAddr> = (0..200u16)
            .map(|i| PeerAddr(v4(s, (i % 251) as u8, (i / 251) as u8, 1)))
            .collect();
        am.add(&list, &v4(100, s, 0, 1));
    }
    assert!(am.new_len() <= 64);
    let none = BTreeSet::new();
    for _ in 0..100 {
        let a = am.select(&none).unwrap();
        am.mark_good(&a);
    }
    assert!(am.tried_len() <= 8);
}

#[test]
fn finding_addrman_new_table_first_come_no_eviction() {
    // FINDING T3R-M3: once `new` is full nothing is ever admitted again (no bucket eviction,
    // no secret-keyed bucketing, per-source quotas never decay). Flip when fixed.
    let lim = AddrManLimits {
        per_group: 32,
        per_source: 256,
        max_new: 64,
        max_tried: 16,
    };
    let mut am = AddrMan::new(lim, 1);
    let flood: Vec<PeerAddr> = (0..64u8).map(|i| PeerAddr(v4(i, 0, 0, 1))).collect();
    assert_eq!(am.add(&flood, &v4(200, 0, 0, 1)), 64);
    let honest = [PeerAddr(v4(150, 1, 1, 1))];
    assert_eq!(
        am.add(&honest, &v4(201, 0, 0, 1)),
        0,
        "honest addr locked out"
    );
    // Per-source quota is spent forever even after its addresses are dropped.
    let lim = AddrManLimits {
        per_group: 32,
        per_source: 2,
        max_new: 64,
        max_tried: 16,
    };
    let mut am = AddrMan::new(lim, 1);
    let src = v4(9, 9, 9, 9);
    assert_eq!(
        am.add(&[PeerAddr(v4(1, 0, 0, 1)), PeerAddr(v4(2, 0, 0, 1))], &src),
        2
    );
    am.mark_bad(&v4(1, 0, 0, 1));
    am.mark_bad(&v4(2, 0, 0, 1));
    assert_eq!(am.add(&[PeerAddr(v4(3, 0, 0, 1))], &src), 0);
}

// ---------------------------------------------------------------- mempool

#[test]
fn mempool_rejected_insert_changes_nothing_and_caps_hold() {
    let lim = PoolLimits {
        max_txs: 4,
        max_bytes: usize::MAX,
        max_per_sender: 2,
    };
    let mut p = Mempool::new(lim);
    for s in 0..4u8 {
        p.insert(tx(s, 0, 100)).unwrap();
    }
    let before = (p.len(), p.total_bytes());
    assert_eq!(
        p.insert(tx(9, 0, 105)),
        Err(PoolError::PoolFull),
        "below the 10% bump"
    );
    assert_eq!((p.len(), p.total_bytes()), before);
    assert!(p.check_invariants());
    let _ = p.insert(tx(0, 1, 100));
    assert!(p.len() <= 4 && p.check_invariants());
}

#[test]
fn finding_mempool_eviction_leaves_nonce_gaps() {
    // FINDING T3R-M2: eviction is by single-tx fee rate and ignores nonce dependencies, so
    // evicting a sender's lowest nonce leaves its higher-rate descendants stranded
    // (unminable, still occupying space until expiry). Flip when eviction is
    // descendant-aware (evict highest nonce first / package rate).
    let lim = PoolLimits {
        max_txs: 3,
        max_bytes: usize::MAX,
        max_per_sender: 8,
    };
    let mut p = Mempool::new(lim);
    p.insert(tx(1, 0, 10)).unwrap(); // low-rate parent
    p.insert(tx(1, 1, 1_000)).unwrap(); // high-rate child
    p.insert(tx(2, 0, 500)).unwrap();
    p.insert(tx(3, 0, 100)).unwrap(); // evicts sender 1 nonce 0
    assert!(p.at_nonce(&Address([1; 32]), 0).is_none());
    assert!(
        p.at_nonce(&Address([1; 32]), 1).is_some(),
        "stranded nonce-1 child remains"
    );
}
