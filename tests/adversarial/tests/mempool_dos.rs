//! Mempool flooding.

use bbc_mempool::{Mempool, PoolError, PoolLimits};
use bbc_types::{Action, Address, Amount, SignedTx, TxBody, Witness};

fn tx(sender: u8, nonce: u64, tip: u128, sig_len: usize) -> SignedTx {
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
            signature: vec![0; sig_len],
        },
    }
}

#[test]
fn per_sender_cap_holds() {
    let mut p = Mempool::new(PoolLimits {
        max_txs: 1_000,
        max_bytes: 1 << 30,
        max_per_sender: 4,
    });
    for n in 0..4 {
        p.insert(tx(1, n, 10, 3309)).expect("under cap");
    }
    assert_eq!(
        p.insert(tx(1, 99, 1_000_000, 3309)),
        Err(PoolError::SenderLimit)
    );
}

#[test]
fn flood_cannot_exceed_count_cap_and_low_fee_flood_cannot_evict() {
    let mut p = Mempool::new(PoolLimits {
        max_txs: 64,
        max_bytes: 1 << 30,
        max_per_sender: 64,
    });
    for n in 0..64 {
        p.insert(tx(1, n, 100, 3309)).expect("fill");
    }
    for s in 2..200u8 {
        assert_eq!(
            p.insert(tx(s, 0, 100, 3309)),
            Err(PoolError::PoolFull),
            "equal fee must not evict"
        );
        assert_eq!(p.insert(tx(s, 0, 1, 3309)), Err(PoolError::PoolFull));
    }
    assert_eq!(p.len(), 64);
}

#[test]
fn duplicate_by_txid_even_with_different_witness() {
    let mut p = Mempool::new(PoolLimits::default());
    let a = tx(1, 0, 10, 3309);
    let mut b = a.clone();
    b.witness.signature[0] = 1;
    p.insert(a).expect("first");
    // Same body, different witness => same txid => duplicate. Safe only because insert
    // requires pre-verified txs; relay/reject caches must key on wtxid (review R27-M2).
    assert_eq!(p.insert(b), Err(PoolError::Duplicate));
}

/// GAP R27-L3: eviction compares the raw tip-per-gas cap and ignores size, so one large
/// tx paying a slightly higher tip can evict many small honest txs. Desired: evict by
/// effective fee per byte/weight, require a minimum bump.
#[test]
#[ignore = "GAP R27-L3: eviction ignores size and min bump"]
fn one_big_tx_cannot_evict_many_small_ones_for_a_one_unit_bump() {
    let mut p = Mempool::new(PoolLimits {
        max_txs: 10_000,
        max_bytes: 100 * 3_500,
        max_per_sender: 1,
    });
    let mut n = 0u8;
    while p.insert(tx(n, 0, 100, 3309)).is_ok() {
        n = n.wrapping_add(1);
        if n == 0 {
            break;
        }
    }
    let before = p.len();
    let _ = p.insert(tx(250, 0, 101, 200_000));
    assert!(
        before - p.len() <= 1,
        "evicted {} txs for a 1-unit tip bump",
        before - p.len()
    );
}

/// GAP R27-M3: when a new tx needs more room than evicting cheaper txs can free, `insert`
/// returns `PoolFull` but the evictions it already made stand, so a tx that is never
/// admitted (and never pays) can still clear honest txs from the pool. Desired: compute
/// the eviction set first and only evict if the new tx is actually admitted.
#[test]
#[ignore = "GAP R27-M3: rejected insert still evicts"]
fn rejected_insert_does_not_evict() {
    // Byte cap fits three ~3.4 KB txs. Pool: tips 10, 10, 1000.
    let mut p = Mempool::new(PoolLimits {
        max_txs: 100,
        max_bytes: 3 * 3_500,
        max_per_sender: 4,
    });
    p.insert(tx(1, 0, 10, 3309)).expect("a");
    p.insert(tx(2, 0, 10, 3309)).expect("b");
    p.insert(tx(3, 0, 1_000, 3309)).expect("c");
    // Needs ~3 slots of room; can only evict the two tip-10 txs, then hits tip 1000.
    let r = p.insert(tx(4, 0, 500, 3 * 3_300));
    assert_eq!(r, Err(PoolError::PoolFull));
    assert_eq!(p.len(), 3, "rejected tx evicted {} honest txs", 3 - p.len());
}
