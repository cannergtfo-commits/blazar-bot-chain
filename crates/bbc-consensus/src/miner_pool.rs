//! Miner smoothing pool (R-FE-M2, owner decision 2026-12-06; SPEC.md §4.8).
//!
//! The miner half of every base fee goes into a protocol-owned **miner pool** instead of
//! to the block's own miner. Each block pays its miner a release of the pool:
//!
//! * `release = floor(pool_before / K)`, `K = ChainParams::pool_release_blocks` (2,880,
//!   about one day); if `pool_before < K` the whole pool is released (no stuck dust).
//! * `pool_before` is the pool balance in the **parent** state. The block's own miner
//!   half is credited only *after* the release is computed, so a block's base fee is never
//!   part of its own release (head of security condition 1).
//! * Exactly one settlement per height: [`MinerPool::settle`] only accepts
//!   `height == parent height + 1` (consecutive-height guard, like the vault `on_block`).
//! * `pool_after = pool_before - released + miner_half`. An unclaimed release stays in the
//!   pool. Exponential drip: mean delay `K` blocks, ~63% paid within `K`, >99% within `5K`.
//!
//! [`MinerPool::settle`] is the **only** public settlement entry point (T4-5): the raw
//! `settle_coinbase` is crate-private, so no caller can skip the height guard.
//!
//! The pool lives at the **keyless** address [`miner_pool_address`]
//! (`H("BBC/v1/miner-pool")`, a different domain tag from account addresses, so no public
//! key hashes to it). The runtime refuses it as a transaction sender or recipient and the
//! coinbase refuses it as an output, so nothing can move pool funds except this release
//! (head of security condition 2). There is no admin key and no RPC that touches it.
//!
//! [`MinerPool`] is a plain value: the node stores the child state with each block, so on
//! a reorg the pool simply follows whichever chain state is active (it is part of the
//! state root once T4 wires it in).

use crate::coinbase::{BlockFees, CoinbaseError, CoinbaseSettlement, settle_coinbase};
use bbc_crypto::hash::{tagged_hash, tags};
use bbc_types::Address;
use bbc_types::params::ChainParams;

/// Keyless address of the protocol miner pool: `H("BBC/v1/miner-pool")`.
pub fn miner_pool_address() -> Address {
    Address(tagged_hash(tags::MINER_POOL, &[]).0)
}

/// Keyless account of native module `module` (wave 3): `H("BBC/v1/native-module",
/// module u32 LE)`. It holds the module's records and (channels) BBC escrow.
pub fn native_module_address(module: u32) -> Address {
    Address(tagged_hash(tags::NATIVE_MODULE, &[&module.to_le_bytes()]).0)
}

/// Native modules with a keyless account (1 tokens, 2 NFTs/items, 3 channels, 4 agents,
/// 6 auth / session keys). The vault (5) has its own [`crate::vault::vault_address`].
pub const NATIVE_MODULE_ACCOUNTS: [u32; 5] = [1, 2, 3, 4, 6];

/// Every protocol-reserved keyless address: the miner pool, the holder vault (T4-3) and
/// the native-module accounts (wave 3, DECISIONS W3-5).
pub fn reserved_addresses() -> [Address; 7] {
    [
        miner_pool_address(),
        crate::vault::vault_address(),
        native_module_address(NATIVE_MODULE_ACCOUNTS[0]),
        native_module_address(NATIVE_MODULE_ACCOUNTS[1]),
        native_module_address(NATIVE_MODULE_ACCOUNTS[2]),
        native_module_address(NATIVE_MODULE_ACCOUNTS[3]),
        native_module_address(NATIVE_MODULE_ACCOUNTS[4]),
    ]
}

/// Protocol-reserved addresses that no transaction, coinbase output, contract transfer,
/// call value, native-module payout, genesis allocation or derived contract address may
/// use: the miner pool, the holder vault and the native-module accounts. Only consensus
/// (the pool release and the native modules) moves their funds.
pub fn is_reserved_address(a: &Address) -> bool {
    // Hot path (every transfer); the set is constant, so hash it once.
    static SET: std::sync::OnceLock<[Address; 7]> = std::sync::OnceLock::new();
    SET.get_or_init(reserved_addresses).contains(a)
}

/// Release owed to the miner of a block whose parent state holds `pool_before`:
/// `floor(pool_before / k)`, or all of `pool_before` when it is below `k`. `None` only
/// for `k == 0` (impossible parameters; consensus rejects the block).
pub fn pool_release(pool_before: u128, k: u64) -> Option<u128> {
    let k = u128::from(k);
    if k == 0 {
        return None;
    }
    if pool_before < k {
        Some(pool_before)
    } else {
        pool_before.checked_div(k)
    }
}

/// Miner-pool consensus state after some block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MinerPool {
    balance: u128,
    /// Height of the last settled block (genesis: 0).
    height: u64,
    total_in: u128,
    total_released: u128,
}

impl MinerPool {
    /// Pool state of the genesis block (height 0): empty. The first settlement is height 1.
    pub const GENESIS: MinerPool = MinerPool {
        balance: 0,
        height: 0,
        total_in: 0,
        total_released: 0,
    };

    /// Current balance.
    pub const fn balance(&self) -> u128 {
        self.balance
    }
    /// Height of the block this state belongs to.
    pub const fn height(&self) -> u64 {
        self.height
    }
    /// Lifetime miner-half inflow.
    pub const fn total_in(&self) -> u128 {
        self.total_in
    }
    /// Lifetime releases paid to miners.
    pub const fn total_released(&self) -> u128 {
        self.total_released
    }

    /// Release the child block at `self.height() + 1` may claim (for block templates).
    pub fn next_release(&self, params: &ChainParams) -> Option<u128> {
        pool_release(self.balance, params.pool_release_blocks)
    }

    /// Encoded size of [`MinerPool::to_bytes`].
    pub const ENCODED_LEN: usize = 56;

    /// Restore a stored pool state (T4-4). Validates the bookkeeping identity
    /// `balance == total_in - total_released` (so `total_released <= total_in`); a
    /// corrupted or hand-edited record fails closed with [`CoinbaseError::BadState`].
    /// The runtime additionally checks `balance` against the pool account in the state.
    pub fn restore(
        balance: u128,
        height: u64,
        total_in: u128,
        total_released: u128,
    ) -> Result<MinerPool, CoinbaseError> {
        if total_in.checked_sub(total_released) != Some(balance) {
            return Err(CoinbaseError::BadState);
        }
        Ok(MinerPool {
            balance,
            height,
            total_in,
            total_released,
        })
    }

    /// Canonical encoding stored in the state (inside the state root):
    /// `balance u128 LE ‖ height u64 LE ‖ total_in u128 LE ‖ total_released u128 LE`.
    pub fn to_bytes(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        let parts: [&[u8]; 4] = [
            &self.balance.to_le_bytes(),
            &self.height.to_le_bytes(),
            &self.total_in.to_le_bytes(),
            &self.total_released.to_le_bytes(),
        ];
        let mut i = 0usize;
        for p in parts {
            for b in p {
                if let Some(slot) = out.get_mut(i) {
                    *slot = *b;
                }
                i = i.saturating_add(1);
            }
        }
        out
    }

    /// Decode and validate ([`MinerPool::restore`]) a stored record. Wrong length or a
    /// broken identity is [`CoinbaseError::BadState`].
    pub fn from_bytes(b: &[u8]) -> Result<MinerPool, CoinbaseError> {
        if b.len() != Self::ENCODED_LEN {
            return Err(CoinbaseError::BadState);
        }
        let u128_at = |o: usize| -> Result<u128, CoinbaseError> {
            let s = b
                .get(o..o.saturating_add(16))
                .ok_or(CoinbaseError::BadState)?;
            let a: [u8; 16] = s.try_into().map_err(|_| CoinbaseError::BadState)?;
            Ok(u128::from_le_bytes(a))
        };
        let h: [u8; 8] = b
            .get(16..24)
            .ok_or(CoinbaseError::BadState)?
            .try_into()
            .map_err(|_| CoinbaseError::BadState)?;
        MinerPool::restore(
            u128_at(0)?,
            u64::from_le_bytes(h),
            u128_at(24)?,
            u128_at(40)?,
        )
    }

    /// Settle the child block at `height` on top of this (parent) state: validates the
    /// coinbase against `subsidy + release + tips` and returns the settlement plus the
    /// child pool state. `self` is not modified, so a failed or orphaned block leaves the
    /// parent state intact. Rejects any height other than `self.height() + 1`.
    pub fn settle(
        &self,
        params: &ChainParams,
        height: u64,
        outputs: &[(Address, u128)],
        fees: &BlockFees,
    ) -> Result<(CoinbaseSettlement, MinerPool), CoinbaseError> {
        let expected = self.height.checked_add(1).ok_or(CoinbaseError::Overflow)?;
        if height != expected {
            return Err(CoinbaseError::HeightMismatch {
                expected,
                got: height,
            });
        }
        let s = settle_coinbase(params, height, outputs, fees, self.balance)?;
        let child = MinerPool {
            balance: s.pool_after,
            height,
            total_in: self
                .total_in
                .checked_add(s.pool_inflow)
                .ok_or(CoinbaseError::Overflow)?,
            total_released: self
                .total_released
                .checked_add(s.pool_released)
                .ok_or(CoinbaseError::Overflow)?,
        };
        Ok((s, child))
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use crate::coinbase::{COINBASE_DUST_FLOOR, max_coinbase};
    use crate::emission::block_reward;
    use bbc_types::params::SUPPLY_CAP;
    use proptest::prelude::*;
    use std::collections::HashMap;

    const K: u128 = 2_880;

    fn miner() -> Address {
        Address([0xaa; 32])
    }

    #[test]
    fn pool_address_is_keyless_and_reserved() {
        let a = miner_pool_address();
        assert!(is_reserved_address(&a));
        assert!(!is_reserved_address(&miner()));
        // Different domain tag from account addresses: not of the form H(ADDRESS, ..).
        assert_ne!(tags::MINER_POOL, tags::ADDRESS);
        assert_eq!(a, miner_pool_address(), "deterministic");
    }

    #[test]
    fn vault_address_is_keyless_reserved_and_distinct() {
        let v = crate::vault::vault_address();
        assert!(is_reserved_address(&v));
        assert_ne!(v, miner_pool_address());
        assert_ne!(tags::VAULT, tags::MINER_POOL);
        assert_ne!(tags::VAULT, tags::ADDRESS);
        for pk in [&b""[..], tags::VAULT.as_bytes(), &[0u8; 1952]] {
            assert_ne!(
                bbc_crypto::address::Address::from_public_key(
                    bbc_crypto::sig::SigScheme::MlDsa65,
                    pk
                ),
                v
            );
        }
    }

    #[test]
    fn restore_validates_and_round_trips() {
        let p = ChainParams::regtest();
        let mut st = MinerPool::GENESIS;
        for h in 1..50u64 {
            let f = BlockFees::from_txs([(u128::from(h) * 1_000_003, 0)]).unwrap();
            let rel = st.next_release(&p).unwrap();
            let outs = if block_reward(&p, h) + rel >= COINBASE_DUST_FLOOR {
                vec![(miner(), block_reward(&p, h) + rel)]
            } else {
                vec![]
            };
            st = st.settle(&p, h, &outs, &f).unwrap().1;
            let back = MinerPool::from_bytes(&st.to_bytes()).unwrap();
            assert_eq!(back, st);
            assert_eq!(
                MinerPool::restore(
                    st.balance(),
                    st.height(),
                    st.total_in(),
                    st.total_released()
                ),
                Ok(st)
            );
        }
        // Broken identity, released > in, wrong length: all fail closed.
        assert_eq!(
            MinerPool::restore(1, 5, 10, 10),
            Err(CoinbaseError::BadState)
        );
        assert_eq!(
            MinerPool::restore(0, 5, 10, 11),
            Err(CoinbaseError::BadState)
        );
        assert_eq!(
            MinerPool::from_bytes(&[0u8; 55]),
            Err(CoinbaseError::BadState)
        );
        let mut b = st.to_bytes();
        b[0] ^= 1;
        assert_eq!(MinerPool::from_bytes(&b), Err(CoinbaseError::BadState));
        assert_eq!(
            MinerPool::from_bytes(&MinerPool::GENESIS.to_bytes()),
            Ok(MinerPool::GENESIS)
        );
    }

    #[test]
    fn release_rule_and_drain_when_small() {
        assert_eq!(pool_release(0, 2_880), Some(0));
        assert_eq!(pool_release(1, 2_880), Some(1));
        assert_eq!(pool_release(2_879, 2_880), Some(2_879)); // < K: drain all
        assert_eq!(pool_release(2_880, 2_880), Some(1));
        assert_eq!(pool_release(2_880 * 1_000 + 2_879, 2_880), Some(1_000));
        assert_eq!(pool_release(u128::MAX, 2_880), Some(u128::MAX / 2_880));
        assert_eq!(pool_release(5, 0), None);
    }

    #[test]
    fn pool_drains_to_zero_without_new_fees() {
        let p = ChainParams::regtest();
        let mut st = MinerPool::GENESIS;
        // One block puts 10^18 (1 BBC of miner half) into the pool.
        let fees = BlockFees::from_txs([(2 * 10u128.pow(18), 0)]).unwrap();
        st = st.settle(&p, 1, &[], &fees).unwrap().1;
        assert_eq!(st.balance(), 10u128.pow(18));
        let mut h = 1;
        while st.balance() > 0 {
            h += 1;
            let rel = st.next_release(&p).unwrap();
            let pay = block_reward(&p, h) + rel;
            let outs = [(miner(), pay)];
            st = st.settle(&p, h, &outs, &BlockFees::ZERO).unwrap().1;
            assert!(h < 2_880 * 50, "pool must drain in bounded time");
        }
        // ln(10^18 / 2880) * 2880 ~ 96k blocks of exponential drip, then one final drain.
        assert_eq!(st.total_released(), 10u128.pow(18));
        assert_eq!(st.total_in(), 10u128.pow(18));
    }

    #[test]
    fn exactly_once_per_height() {
        let p = ChainParams::regtest();
        let g = MinerPool::GENESIS;
        let fees = BlockFees::from_txs([(1_000_000, 0)]).unwrap();
        let (_, s1) = g.settle(&p, 1, &[], &fees).unwrap();
        for bad in [0, 1, 3, u64::MAX] {
            assert_eq!(
                s1.settle(&p, bad, &[], &fees),
                Err(CoinbaseError::HeightMismatch {
                    expected: 2,
                    got: bad
                })
            );
        }
        assert!(s1.settle(&p, 2, &[], &fees).is_ok());
    }

    #[test]
    fn release_uses_parent_balance_only() {
        let p = ChainParams::mainnet();
        let h = 200_000;
        let parent = MinerPool {
            balance: K * 10u128.pow(16),
            height: h - 1,
            total_in: K * 10u128.pow(16),
            total_released: 0,
        };
        let rel = parent.next_release(&p).unwrap();
        assert_eq!(rel, 10u128.pow(16));
        let big = BlockFees::from_txs([(10u128.pow(25), 0)]).unwrap();
        // The block's own (huge) base fee does not raise what it may claim.
        let cap = max_coinbase(&p, h, &big, parent.balance()).unwrap();
        assert_eq!(cap, block_reward(&p, h) + rel);
        let (s, child) = parent.settle(&p, h, &[(miner(), cap)], &big).unwrap();
        assert_eq!(s.pool_released, rel);
        assert_eq!(child.balance(), parent.balance() - rel + 10u128.pow(25) / 2);
        assert_eq!(
            parent.settle(&p, h, &[(miner(), cap + COINBASE_DUST_FLOOR)], &big),
            Err(CoinbaseError::Overpay)
        );
    }

    /// Reorg: pool state is per block. Switching to a competing branch uses the fork
    /// point's state, and the result equals replaying the winning branch from genesis.
    #[test]
    fn reorg_pool_follows_chain_state() {
        let p = ChainParams::regtest();
        let fee_a = |h: u64| BlockFees::from_txs([(u128::from(h) * 7_000_001, 3)]).unwrap();
        let fee_b = |h: u64| BlockFees::from_txs([(u128::from(h) * 13_000_003, 0)]).unwrap();
        let claim = |st: &MinerPool, h: u64, f: &BlockFees| {
            vec![(
                miner(),
                block_reward(&p, h) + st.next_release(&p).unwrap() + f.tips(),
            )]
        };
        // States keyed by (branch, height), like a node storing post-state per block id.
        let mut states: HashMap<(char, u64), MinerPool> = HashMap::new();
        let mut st = MinerPool::GENESIS;
        for h in 1..=50u64 {
            let f = fee_a(h);
            st = st.settle(&p, h, &claim(&st, h, &f), &f).unwrap().1;
            states.insert(('a', h), st);
        }
        // Branch B forks after height 30 and becomes heavier at height 60.
        let mut b = states[&('a', 30)];
        for h in 31..=60u64 {
            let f = fee_b(h);
            b = b.settle(&p, h, &claim(&b, h, &f), &f).unwrap().1;
            states.insert(('b', h), b);
        }
        // Replay B from genesis (a fresh node that only ever saw B).
        let mut fresh = MinerPool::GENESIS;
        for h in 1..=60u64 {
            let f = if h <= 30 { fee_a(h) } else { fee_b(h) };
            fresh = fresh.settle(&p, h, &claim(&fresh, h, &f), &f).unwrap().1;
        }
        assert_eq!(fresh, states[&('b', 60)]);
        assert_ne!(states[&('a', 50)].balance(), states[&('b', 50)].balance());
        // A stale A-tip state cannot settle B's next block (height guard).
        assert!(matches!(
            states[&('a', 50)].settle(&p, 61, &[], &BlockFees::ZERO),
            Err(CoinbaseError::HeightMismatch { .. })
        ));
    }

    #[derive(Debug, Clone)]
    struct Blk {
        txs: Vec<(u128, u128)>,
        claim_permille: u128,
        empty: bool,
    }

    fn blk() -> impl Strategy<Value = Blk> {
        (
            proptest::collection::vec((0u128..(1u128 << 70), 0u128..(1u128 << 62)), 0..6),
            0u128..=1000,
            proptest::bool::weighted(0.3),
        )
            .prop_map(|(txs, claim_permille, empty)| Blk {
                txs,
                claim_permille,
                empty,
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

        /// Chain-level invariants over a random block stream:
        /// * `pool + Σ vault_inflow + Σ fee_paid_to_miners == Σ fees_in` (base + tips);
        /// * `Σ released <= Σ miner_half` and `release <= pool_before` every block;
        /// * total supply (`Σ minted`) never exceeds the subsidy schedule nor the cap.
        #[test]
        fn chain_conservation(start in 0u64..9_000_000, blocks in proptest::collection::vec(blk(), 1..80)) {
            let p = ChainParams::mainnet();
            let mut st = MinerPool { balance: 0, height: start, total_in: 0, total_released: 0 };
            let (mut fees_in, mut vault, mut fee_paid, mut minted, mut subsidy) = (0u128, 0u128, 0u128, 0u128, 0u128);
            for (i, b) in blocks.iter().enumerate() {
                let h = start + 1 + i as u64;
                let txs: &[(u128, u128)] = if b.empty { &[] } else { &b.txs };
                let f = BlockFees::from_txs(txs.iter().copied()).unwrap();
                let max = max_coinbase(&p, h, &f, st.balance()).unwrap();
                let want = max / 1000 * b.claim_permille;
                let outs = if want >= COINBASE_DUST_FLOOR { vec![(miner(), want)] } else { vec![] };
                let before = st.balance();
                let (s, next) = st.settle(&p, h, &outs, &f).unwrap();
                prop_assert!(s.pool_release <= before);
                prop_assert_eq!(s.pool_release, pool_release(before, p.pool_release_blocks).unwrap());
                fees_in += f.base_fees() + f.tips();
                vault += s.vault_inflow;
                fee_paid += s.paid_to_outputs - s.minted;
                minted += s.minted;
                subsidy += block_reward(&p, h);
                st = next;
                prop_assert_eq!(st.balance() + vault + fee_paid, fees_in);
                prop_assert!(st.total_released() <= st.total_in());
                prop_assert!(minted <= subsidy);
                prop_assert!(minted <= SUPPLY_CAP);
            }
        }

        /// Smoothing never changes the vault half: the vault receives at least its per-tx
        /// half every block whatever the pool holds.
        #[test]
        fn vault_half_unchanged(pool in 0u128..(1u128 << 110), base in 0u128..(1u128 << 100)) {
            let p = ChainParams::mainnet();
            let f = BlockFees::from_txs([(base, 0)]).unwrap();
            let s = settle_coinbase(&p, 100_000, &[], &f, pool).unwrap();
            prop_assert_eq!(s.vault_inflow, base - base / 2);
            prop_assert_eq!(s.pool_after, pool + base / 2);
        }
    }
}
