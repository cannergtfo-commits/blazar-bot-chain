#![no_main]
//! Coinbase + miner-pool settlement (R-FE-M2, security review of 5af7a67).
//!
//! Drives `MinerPool::settle` over a random chain of blocks (random per-tx fees and tips,
//! random claims including over-claims, dust, the reserved pool address, and wrong
//! heights). Properties:
//! * conservation: `pool + vault + paid_from_fees == fees_in` (cumulative, exact);
//! * per block `paid + vault + pool_after == minted + base + tips + pool_before`;
//! * `minted <= subsidy`, `minted + forgone == subsidy`, never mints from fees;
//! * `released <= entitled release <= pool_before`; the block's own miner half is never
//!   part of its own release; failures leave the parent state untouched;
//! * a claim above `subsidy + release + tips` is rejected, at or below it is accepted;
//! * the pool address is rejected as an output; wrong heights are rejected.
use bbc_consensus::coinbase::{BlockFees, CoinbaseError, COINBASE_DUST_FLOOR, max_coinbase};
use bbc_consensus::emission::block_reward;
use bbc_consensus::miner_pool::{MinerPool, miner_pool_address, pool_release};
use bbc_types::params::ChainParams;
use bbc_types::Address;
use libfuzzer_sys::fuzz_target;

type Tx = (u128, u128);
type Block = (Vec<Tx>, u8, u16, u128, u64);

const CAP: u128 = 1 << 100; // realistic magnitudes: sums over <= 64 blocks cannot overflow

fuzz_target!(|input: (u64, Vec<Block>, Vec<Tx>)| {
    let (start, blocks, wild) = input;
    let p = ChainParams::mainnet();
    let miner = Address([0xaa; 32]);

    // Unconstrained magnitudes: may fail closed, must never panic.
    if let Some(f) = BlockFees::from_txs(wild.iter().copied().take(16)) {
        let _ = MinerPool::GENESIS.settle(&p, 1, &[(miner, u128::MAX)], &f);
        let _ = max_coinbase(&p, start, &f, u128::MAX);
    }

    let mut pool = MinerPool::GENESIS;
    let (mut fees_in, mut vault, mut fee_paid, mut minted_total) = (0u128, 0u128, 0u128, 0u128);
    for (txs, mode, frac, delta, wrong_h) in blocks.into_iter().take(64) {
        let txs: Vec<Tx> = txs
            .into_iter()
            .take(8)
            .map(|(b, t)| (b % CAP, t % CAP))
            .collect();
        let Some(fees) = BlockFees::from_txs(txs.iter().copied()) else { continue };
        let expected = pool.height() + 1;
        let before = pool;
        let max = max_coinbase(&p, expected, &fees, pool.balance()).unwrap();

        // Wrong height: always rejected, parent untouched.
        if wrong_h % 7 == 0 && wrong_h != expected {
            let r = pool.settle(&p, wrong_h, &[], &fees);
            assert!(matches!(r, Err(CoinbaseError::HeightMismatch { .. })), "{r:?}");
            assert_eq!(pool, before);
        }

        let claim = match mode % 5 {
            0 => max,
            1 => max / 1000 * u128::from(frac % 1001),
            2 => max.saturating_add(delta % CAP).saturating_add(1), // over-claim
            3 => delta % (COINBASE_DUST_FLOOR * 2),                 // dust edge
            _ => max.saturating_sub(delta % (max + 1)),
        };
        let outs = if claim == 0 { vec![] } else { vec![(miner, claim)] };
        match pool.settle(&p, expected, &outs, &fees) {
            Ok((s, child)) => {
                assert!(claim <= max && claim >= COINBASE_DUST_FLOOR || outs.is_empty());
                let subsidy = block_reward(&p, expected);
                let base = fees.base_fees();
                assert!(s.minted <= subsidy);
                assert_eq!(s.minted + s.subsidy_forgone, subsidy);
                assert_eq!(s.pool_release, pool_release(before.balance(), p.pool_release_blocks).unwrap());
                assert!(s.pool_released <= s.pool_release && s.pool_release <= before.balance());
                assert_eq!(
                    s.paid_to_outputs + s.vault_inflow + s.pool_after,
                    s.minted + base + fees.tips() + before.balance()
                );
                assert_eq!(s.pool_inflow, fees.miner_half());
                assert_eq!(s.vault_inflow >= base - fees.miner_half(), true);
                assert_eq!(child.balance(), s.pool_after);
                assert_eq!(child.height(), expected);
                assert!(child.total_released() <= child.total_in());
                // The block's own base fee never enters its own release.
                assert!(s.pool_released <= before.balance());
                fees_in += base + fees.tips();
                vault += s.vault_inflow;
                fee_paid += s.paid_to_outputs - s.minted;
                minted_total += s.minted;
                pool = child;
                assert_eq!(pool.balance() + vault + fee_paid, fees_in);
            }
            Err(e) => {
                assert_eq!(pool, before, "failed settle changed the parent");
                match e {
                    CoinbaseError::Overpay => assert!(claim > max),
                    CoinbaseError::Dust => assert!(claim < COINBASE_DUST_FLOOR && claim > 0),
                    other => panic!("unexpected {other:?}"),
                }
            }
        }
        // Reserved address as output is always refused, whatever the amount.
        let r = pool.settle(&p, pool.height() + 1, &[(miner_pool_address(), COINBASE_DUST_FLOOR * 3)], &BlockFees::ZERO);
        assert_eq!(r, Err(CoinbaseError::ReservedOutput));
    }
    assert!(minted_total <= bbc_types::params::SUPPLY_CAP);
});
