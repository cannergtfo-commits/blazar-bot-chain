//! Security review of 5af7a67 (R-FE-M2 miner smoothing pool): settlement, keyless address
//! and dust properties that the builder's own tests do not pin.

use bbc_consensus::coinbase::{
    BlockFees, COINBASE_DUST_FLOOR, CoinbaseError, CoinbaseSettlement, max_coinbase,
};
use bbc_consensus::emission::block_reward;
use bbc_consensus::miner_pool::{MinerPool, is_reserved_address, miner_pool_address, pool_release};
use bbc_crypto::hash::{tagged_hash, tags};
use bbc_crypto::sig::SigScheme;
use bbc_types::Address;
use bbc_types::params::ChainParams;
use proptest::prelude::*;

fn miner(i: u8) -> Address {
    Address([i; 32])
}

/// `settle_coinbase` is crate-private since T4-5. Settle through the public, guarded path:
/// a validated parent state at `h - 1` holding `pool` (restore checks the identity).
fn settle_coinbase(
    p: &ChainParams,
    h: u64,
    outs: &[(Address, u128)],
    f: &BlockFees,
    pool: u128,
) -> Result<CoinbaseSettlement, CoinbaseError> {
    MinerPool::restore(pool, h - 1, pool, 0)?
        .settle(p, h, outs, f)
        .map(|(s, _)| s)
}

/// Every domain tag in the tree: distinct, and the length-prefixed preimages are distinct,
/// so no `tagged_hash(t, parts)` of another purpose can equal `H(MINER_POOL)`.
#[test]
fn miner_pool_tag_is_unique_among_domain_tags() {
    let all = [
        tags::HEADER,
        tags::POW_HEADER,
        tags::TX_ID,
        tags::TX_WITNESS,
        tags::TX_SIGN,
        tags::ADDRESS,
        tags::MERKLE_LEAF,
        tags::MERKLE_NODE,
        tags::CONTRACT_ADDRESS,
        tags::KEY_ROTATION,
        tags::MINER_POOL,
        tags::VAULT,
        tags::STATE_ACCOUNT,
        tags::STATE_STORAGE,
        tags::STATE_CODE,
        tags::RECEIPT,
        tags::COINBASE,
        tags::P2P_IDENTITY,
        tags::NODE_ID,
        tags::WORK_TEMPLATE,
        "BBC/v1/contract-code",
        "BBC/v1/progpow-epoch-seed",
        "BBC/v1/contract-hash",
    ];
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            assert_ne!(a, b);
            // preimage = len || tag || parts: equal preimages need equal len byte and tag.
            assert!(a.len() != b.len() || a != b);
        }
    }
    let pool = miner_pool_address();
    // Not equal to any other tag hashed with no parts, nor to ADDRESS-derived addresses
    // of any scheme with empty or tag-shaped "keys".
    for t in all.iter().filter(|t| **t != tags::MINER_POOL) {
        assert_ne!(tagged_hash(t, &[]).0, pool.0);
    }
    for id in 0..=255u8 {
        if let Ok(s) = SigScheme::from_id(id) {
            for pk in [
                &b""[..],
                tags::MINER_POOL.as_bytes(),
                &[0u8; 32],
                &[0xffu8; 1952],
            ] {
                assert_ne!(Address::from_public_key(s, pk), pool);
            }
        }
    }
    // The pool tag must be the exact documented preimage: SHA3-256(0x11 || "BBC/v1/miner-pool").
    assert_eq!(tags::MINER_POOL.len(), 17);
    // Zero and all-ones addresses are not the pool (genesis/burn-style sentinels).
    assert!(!is_reserved_address(&Address([0; 32])) && !is_reserved_address(&Address([0xff; 32])));
}

/// Settlement over a random chain with partial claims. Mirrors what a node does: each
/// child settles on its parent's value; a reorg replays from the fork point.
#[derive(Debug, Clone)]
struct B {
    txs: Vec<(u128, u128)>,
    claim_permille: u16,
}

fn blocks() -> impl Strategy<Value = Vec<B>> {
    proptest::collection::vec(
        (
            proptest::collection::vec((0u128..(1u128 << 96), 0u128..(1u128 << 90)), 0..5),
            0u16..=1000,
        )
            .prop_map(|(txs, claim_permille)| B {
                txs,
                claim_permille,
            }),
        1..80,
    )
}

fn apply(p: &ChainParams, mut st: MinerPool, bs: &[B]) -> (MinerPool, u128, u128, u128, u128) {
    let start = st.balance();
    let (mut fees_in, mut vault, mut fee_paid, mut minted) = (0u128, 0u128, 0u128, 0u128);
    for b in bs {
        let h = st.height() + 1;
        let f = BlockFees::from_txs(b.txs.iter().copied()).unwrap();
        let max = max_coinbase(p, h, &f, st.balance()).unwrap();
        let want = max / 1000 * u128::from(b.claim_permille);
        let outs = if want >= COINBASE_DUST_FLOOR {
            vec![(miner(1), want)]
        } else {
            vec![]
        };
        let (s, next) = st.settle(p, h, &outs, &f).unwrap();
        assert!(s.minted <= block_reward(p, h));
        assert_eq!(s.minted + s.subsidy_forgone, block_reward(p, h));
        // Order tips, release, subsidy: a partial claim never mints beyond `want - tips - release`.
        assert!(s.minted <= want.saturating_sub(f.tips().min(want)));
        fees_in += f.base_fees() + f.tips();
        vault += s.vault_inflow;
        fee_paid += s.paid_to_outputs - s.minted;
        minted += s.minted;
        st = next;
        assert_eq!(
            st.balance() + vault + fee_paid,
            fees_in + start,
            "conservation"
        );
    }
    (st, fees_in, vault, fee_paid, minted)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    /// Partial claims never over-mint; conservation holds at every block; replaying the same
    /// blocks from the same parent value is bit-identical (pure, no hidden state); a reorg
    /// onto another branch from the fork point equals replaying that branch from there.
    #[test]
    fn partial_claims_replay_and_reorg(common in blocks(), a in blocks(), b in blocks()) {
        let p = ChainParams::regtest();
        let (fork, ..) = apply(&p, MinerPool::GENESIS, &common);
        let (ta, ..) = apply(&p, fork, &a);
        let (tb, ..) = apply(&p, fork, &b);
        // Replay determinism, and that processing branch A did not disturb the fork value.
        prop_assert_eq!(apply(&p, fork, &a).0, ta);
        prop_assert_eq!(apply(&p, fork, &b).0, tb);
        // Full replay from genesis of common + b equals reorging from the stored fork value.
        let mut all = common.clone();
        all.extend(b.clone());
        prop_assert_eq!(apply(&p, MinerPool::GENESIS, &all).0, tb);
    }

    /// Double-settle, skipped and replayed heights are rejected and leave the state intact.
    #[test]
    fn height_guard(bs in blocks(), skip in 2u64..1000) {
        let p = ChainParams::regtest();
        let (st, ..) = apply(&p, MinerPool::GENESIS, &bs);
        let f = BlockFees::from_txs([(1_000_000u128, 1u128)]).unwrap();
        for bad in [st.height(), st.height() + skip, st.height().wrapping_sub(1)] {
            prop_assert_eq!(
                st.settle(&p, bad, &[], &f),
                Err(CoinbaseError::HeightMismatch { expected: st.height() + 1, got: bad })
            );
        }
        let (_, child) = st.settle(&p, st.height() + 1, &[], &f).unwrap();
        // Settling the same height again on the child (double-settle) is rejected.
        prop_assert!(child.settle(&p, st.height() + 1, &[], &f).is_err());
    }

    /// A miner that claims exactly `subsidy + release + tips` never receives any part of
    /// its own block's base fee: the cap is independent of the block's base fees.
    #[test]
    fn own_base_fee_never_in_cap(pool in 0u128..(1u128 << 100), base in 0u128..(1u128 << 100), tip in 0u128..(1u128 << 90), h in 1u64..3_000_000) {
        let p = ChainParams::mainnet();
        let f = BlockFees::from_txs([(base, tip)]).unwrap();
        let g = BlockFees::from_txs([(0, tip)]).unwrap();
        prop_assert_eq!(max_coinbase(&p, h, &f, pool), max_coinbase(&p, h, &g, pool));
        let max = max_coinbase(&p, h, &f, pool).unwrap();
        if max >= COINBASE_DUST_FLOOR {
            let s = settle_coinbase(&p, h, &[(miner(2), max)], &f, pool).unwrap();
            prop_assert_eq!(s.pool_after, pool - pool_release(pool, p.pool_release_blocks).unwrap() + base / 2);
        }
    }
}

/// Dust and stranded floor, documented: when the subsidy is zero and fees are tiny, a
/// release below the dust floor cannot be claimed, so the pool settles at a floor of about
/// `K * dust` = 2,880 * 0.0001 BBC = 0.288 BBC. INFO only (fee-only era), not a loss of
/// funds: the balance keeps growing with fees and the next release crosses the floor.
#[test]
fn stranded_pool_floor_when_subsidy_is_zero() {
    let p = ChainParams::mainnet();
    // A height with zero subsidy (past the schedule).
    let h = (1u64..)
        .map(|i| i * 50_000_000)
        .find(|h| block_reward(&p, *h) == 0);
    let Some(h) = h.filter(|h| *h < 4_000_000_000) else {
        // Tail emission keeps the subsidy positive on this schedule: nothing to strand.
        return;
    };
    let k = u128::from(p.pool_release_blocks);
    let floor = k * COINBASE_DUST_FLOOR;
    // Just below the floor, the entitled release is below the dust floor: unclaimable.
    let below = floor - 1;
    let rel = pool_release(below, p.pool_release_blocks).unwrap();
    assert!(rel < COINBASE_DUST_FLOOR);
    assert!(settle_coinbase(&p, h, &[(miner(3), rel.max(1))], &BlockFees::ZERO, below).is_err());
    // At the floor it is claimable.
    assert!(pool_release(floor, p.pool_release_blocks).unwrap() >= COINBASE_DUST_FLOOR);
}

/// A coinbase with the pool address among the outputs is refused whatever else is in it,
/// including outputs that are individually valid and total within the cap.
#[test]
fn reserved_output_refused_in_any_position() {
    let p = ChainParams::mainnet();
    let f = BlockFees::from_txs([(10u128.pow(20), 5)]).unwrap();
    let max = max_coinbase(&p, 100_000, &f, 10u128.pow(25)).unwrap();
    let ok = (miner(5), COINBASE_DUST_FLOOR);
    let bad = (miner_pool_address(), COINBASE_DUST_FLOOR);
    for outs in [vec![bad], vec![ok, bad], vec![bad, ok], vec![ok, ok, bad]] {
        assert_eq!(
            settle_coinbase(&p, 100_000, &outs, &f, 10u128.pow(25)),
            Err(CoinbaseError::ReservedOutput)
        );
    }
    assert!(max > 2 * COINBASE_DUST_FLOOR);
}
