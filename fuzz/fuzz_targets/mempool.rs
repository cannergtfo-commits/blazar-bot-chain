#![no_main]
//! Mempool under adversarial insert/remove sequences with small caps.
//!
//! Properties: never panics; `len() <= max_txs` after every operation; re-inserting a
//! present tx is `Duplicate`; removing every id we were handed leaves the pool empty.
use arbitrary::Arbitrary;
use bbc_mempool::{Mempool, PoolError, PoolLimits};
use bbc_types::{Action, Address, Amount, SignedTx, TxBody, Witness};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
enum Op {
    Insert {
        sender: u8,
        nonce: u8,
        tip: u16,
        pad: u16,
    },
    Reinsert(u8),
    Remove(u8),
}

#[derive(Arbitrary, Debug)]
struct Input {
    max_txs: u8,
    max_bytes: u16,
    max_per_sender: u8,
    ops: Vec<Op>,
}

fn tx(sender: u8, nonce: u8, tip: u16, pad: u16) -> SignedTx {
    SignedTx {
        body: TxBody {
            chain_id: 1,
            sender: Address([sender % 8; 32]),
            nonce: u64::from(nonce),
            valid_until: 100,
            gas_limit: 100_000,
            max_fee_per_gas: u128::from(tip) + 1,
            max_priority_fee_per_gas: u128::from(tip),
            action: Action::Transfer {
                to: Address([9; 32]),
                amount: Amount(1),
            },
            max_storage_deposit: 0,
        },
        witness: Witness {
            scheme: 1,
            public_key: None,
            signature: vec![0; usize::from(pad % 4096)],
        },
    }
}

fuzz_target!(|i: Input| {
    let limits = PoolLimits {
        max_txs: 1 + usize::from(i.max_txs % 32),
        max_bytes: 256 + usize::from(i.max_bytes) * 4,
        max_per_sender: 1 + usize::from(i.max_per_sender % 8),
    };
    let mut pool = Mempool::new(limits);
    let mut seen: Vec<(bbc_types::Hash32, SignedTx)> = Vec::new();
    for op in i.ops.into_iter().take(256) {
        match op {
            Op::Insert {
                sender,
                nonce,
                tip,
                pad,
            } => {
                let t = tx(sender, nonce, tip, pad);
                if let Ok(id) = pool.insert(t.clone()) {
                    assert_eq!(id, t.body.txid());
                    // Same body with a different witness has the same txid (by design);
                    // keep only the variant that is actually in the pool.
                    seen.retain(|(x, _)| *x != id);
                    seen.push((id, t));
                }
            }
            Op::Reinsert(k) => {
                if let Some((id, t)) = seen.get(usize::from(k) % seen.len().max(1)).cloned() {
                    if pool.remove(&id).is_some() {
                        assert_eq!(pool.insert(t.clone()).ok(), Some(id));
                        assert_eq!(pool.insert(t), Err(PoolError::Duplicate));
                    }
                }
            }
            Op::Remove(k) => {
                if let Some((id, _)) = seen.get(usize::from(k) % seen.len().max(1)) {
                    let _ = pool.remove(id);
                }
            }
        }
        assert!(pool.len() <= limits.max_txs, "pool exceeded max_txs");
        // T3: every index agrees, byte cap holds (atomic eviction, R27-M3).
        assert!(pool.check_invariants(), "mempool index invariant broken");
    }
    for (id, _) in &seen {
        let _ = pool.remove(id);
    }
    assert!(
        pool.is_empty(),
        "pool not empty after removing every admitted id"
    );
});
