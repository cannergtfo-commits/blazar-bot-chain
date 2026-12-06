//! Holder-staking vault: parameters, accumulator math and the interface T4 implements.
//!
//! Spec: SPEC.md §4.8.1. Summary:
//! * A **native module** (not a contract). No admin key, no owner, no parameters that can
//!   be changed without a hard fork.
//! * Inflow: the vault half of every base fee plus any tips a miner left unclaimed
//!   ([`crate::coinbase`]). Nothing is burned. (The miner half goes to the miner
//!   smoothing pool, [`crate::miner_pool`]; an unclaimed pool release stays there.)
//! * Reward-per-share accumulator (Synthetix / MasterChef style): O(1) per action.
//!   `acc` is scaled by [`ACC_PRECISION`] = 10^30 and every division rounds **down**, so
//!   the sum of all claims can never exceed the inflow. Rounding dust and any inflow
//!   arriving while nothing is effectively staked stay in `carry` and are streamed out at
//!   `1/CARRY_DRIP_BLOCKS` per block once someone is staked (never burned, never lumped).
//! * Stake becomes *effective* (earns) only after [`WARMUP_BLOCKS`]; unstaking starts an
//!   [`UNBONDING_BLOCKS`] delay during which the stake earns nothing and cannot move.
//!   This stops just-in-time staking before fee-heavy blocks.
//! * Claim at any time.
//!
//! The state machine (accounts, warm-up and unbonding queues, persistence) is track T4's.
//! This module gives T4 the exact arithmetic, so the payout bound is proved once here.

use bbc_crypto::hash::{tagged_hash, tags};
use bbc_types::{Address, U256};

/// Keyless address of the holder-staking vault: `H("BBC/v1/vault")` (T4-3). Its own tag,
/// distinct from the miner pool's and from account addresses, so no public key hashes to
/// it. It holds all staked principal, unbonding funds and undistributed rewards; only the
/// vault native module moves them.
pub fn vault_address() -> Address {
    Address(tagged_hash(tags::VAULT, &[]).0)
}

/// Fixed-point scale of the accumulator: 10^30.
///
/// Overflow bound: `inflow · 10^30 < 2^128 · 10^30 < 2^256` always. `acc_per_share` grows
/// by at most `inflow · 10^30 / total_effective`; T4 must keep every effective position at
/// 0 or `>= MIN_STAKE` (10^16), so `acc <= total_in · 10^14`, and `stake · acc` stays below
/// 2^256 until lifetime vault inflow exceeds ~10^37 base units (~10^19 BBC, about 5·10^11
/// times the supply cap). Any overflow fails closed (`None`) rather than wrapping.
pub fn acc_precision() -> U256 {
    U256::from(10u8).pow(U256::from(30u8))
}
/// Decimal exponent of [`acc_precision`].
pub const ACC_PRECISION: u32 = 30;
/// Blocks a new stake waits before it earns (1 day at 30 s). Proposal; tuned on testnet.
pub const WARMUP_BLOCKS: u64 = 2_880;
/// Blocks between an unstake request and withdrawable funds (7 days). Proposal.
pub const UNBONDING_BLOCKS: u64 = 20_160;
/// Rollover is streamed, not lumped (security review R-FE-L1): each block pays out only
/// `1 / CARRY_DRIP_BLOCKS` of the undistributed carry (exponential drip, same window as the
/// warm-up: 2,880 blocks, 1 day). Without this, fees that piled up while nothing was
/// staked (at launch, or after everyone unbonded) would go in one lump to whoever became
/// effective first. Fresh inflow is still distributed immediately.
pub const CARRY_DRIP_BLOCKS: u64 = 2_880;
const _: () = assert!(WARMUP_BLOCKS == bbc_types::params::VAULT_WARMUP_BLOCKS);
const _: () = assert!(UNBONDING_BLOCKS == bbc_types::params::VAULT_UNBONDING_BLOCKS);

/// Minimum stake per position (0.01 BBC) so positions cannot be dust-griefed.
pub const MIN_STAKE: u128 = 10_000_000_000_000_000;

/// Global vault accumulator.
///
/// All fractional amounts are kept **scaled by 10^30 and exact** (`U256`), so the only
/// rounding happens when a position is paid, and it is always down. That gives the
/// invariant `Σ claims ≤ total_in − carry` exactly, with no MasterChef-style 1-unit leak.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VaultAcc {
    /// Reward per effective staked unit, scaled by 10^30.
    pub acc_per_share: U256,
    /// Not-yet-distributed inflow, scaled by 10^30 (exact remainder of the last division,
    /// or everything received while nothing was effectively staked). Rolls over.
    pub carry_scaled: U256,
    /// Sum of all effective (warmed-up, not unbonding) stakes.
    pub total_effective: u128,
    /// Total ever received.
    pub total_in: u128,
}

impl VaultAcc {
    /// Credit `inflow` (**once per block, including blocks with zero inflow**: the carry
    /// drip is per call) and distribute `inflow + carry / CARRY_DRIP_BLOCKS` over the
    /// effective stake. With nothing effectively staked everything rolls into the carry.
    /// `None` only on overflow.
    pub fn credit(&mut self, inflow: u128) -> Option<()> {
        self.total_in = self.total_in.checked_add(inflow)?;
        let fresh = U256::from(inflow).checked_mul(acc_precision())?;
        let pool = self.carry_scaled.checked_add(fresh)?;
        if self.total_effective == 0 {
            self.carry_scaled = pool;
            return Some(());
        }
        let drip = self
            .carry_scaled
            .checked_div(U256::from(CARRY_DRIP_BLOCKS))?;
        let distributable = fresh.checked_add(drip)?;
        let total = U256::from(self.total_effective);
        let delta = distributable.checked_div(total)?;
        self.acc_per_share = self.acc_per_share.checked_add(delta)?;
        self.carry_scaled = pool.checked_sub(delta.checked_mul(total)?)?;
        Some(())
    }

    /// Whole units still undistributed (rounded down).
    pub fn carry(&self) -> u128 {
        u128::try_from(
            self.carry_scaled
                .checked_div(acc_precision())
                .unwrap_or_default(),
        )
        .unwrap_or(u128::MAX)
    }
}

/// Exact scaled entitlement `stake · acc` (the value T4 stores as a position's debt).
pub fn entitlement_scaled(stake: u128, acc_per_share: U256) -> Option<U256> {
    U256::from(stake).checked_mul(acc_per_share)
}

/// Claimable reward: `floor((stake · acc − debt_scaled) / 10^30)`. T4 sets
/// `debt_scaled = entitlement_scaled(stake, acc)` whenever the position's effective
/// stake changes or it claims (settling `pending` first). The fractional remainder at
/// each settlement stays in the vault, so payouts never exceed inflows.
pub fn pending(stake: u128, acc_per_share: U256, debt_scaled: U256) -> Option<u128> {
    let e = entitlement_scaled(stake, acc_per_share)?;
    let v = e.saturating_sub(debt_scaled).checked_div(acc_precision())?;
    u128::try_from(v).ok()
}

/// What T4's native module must expose (interface only; implemented in `bbc-runtime`).
pub trait StakingVault {
    /// Error type.
    type Error;
    /// Lock `amount` (>= [`MIN_STAKE`]); it becomes effective after [`WARMUP_BLOCKS`].
    fn stake(
        &mut self,
        who: &bbc_types::Address,
        amount: u128,
        height: u64,
    ) -> Result<(), Self::Error>;
    /// Stop earning now; funds withdrawable after [`UNBONDING_BLOCKS`].
    fn unstake(
        &mut self,
        who: &bbc_types::Address,
        amount: u128,
        height: u64,
    ) -> Result<(), Self::Error>;
    /// Withdraw matured unbonded funds.
    fn withdraw(&mut self, who: &bbc_types::Address, height: u64) -> Result<u128, Self::Error>;
    /// Pay out pending rewards.
    fn claim(&mut self, who: &bbc_types::Address, height: u64) -> Result<u128, Self::Error>;
    /// Called once per block by block execution with the coinbase `vault_inflow`, after
    /// promoting stakes whose warm-up ended at this height.
    fn on_block(&mut self, inflow: u128, height: u64) -> Result<(), Self::Error>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn rollover_when_nothing_staked() {
        let mut v = VaultAcc::default();
        v.credit(1_000).unwrap();
        assert_eq!(v.carry(), 1_000);
        v.total_effective = 3;
        // Fresh inflow is distributed at once: 3000 over 3 units = 1000 each.
        v.credit(3_000).unwrap();
        assert_eq!(pending(1, v.acc_per_share, U256::ZERO), Some(1_000));
        // ... while the old carry (1000) streams: block 1 releases 1000/2880 < 1 unit.
        assert!(v.carry() >= 999);
    }

    #[test]
    fn rollover_streams_instead_of_lumping() {
        // A week of fees piles up with nothing staked, then one whale becomes effective.
        let mut v = VaultAcc::default();
        for _ in 0..20_160 {
            v.credit(1_000_000_000).unwrap();
        }
        let piled = v.carry();
        assert_eq!(piled, 20_160 * 1_000_000_000);
        let stake = MIN_STAKE;
        v.total_effective = stake;
        v.credit(0).unwrap();
        let first = pending(stake, v.acc_per_share, U256::ZERO).unwrap();
        // The first block pays at most 1/2880 of the pile (rounded up), not the pile.
        assert!(
            first <= piled / u128::from(CARRY_DRIP_BLOCKS) + 1,
            "{first}"
        );
        assert!(first * 1_000 < piled);
        // After one drip window about 63% is out; after five, over 99%.
        for _ in 1..CARRY_DRIP_BLOCKS {
            v.credit(0).unwrap();
        }
        let one_window = pending(stake, v.acc_per_share, U256::ZERO).unwrap();
        assert!(one_window > piled / 100 * 60 && one_window < piled / 100 * 66);
        for _ in 0..(4 * CARRY_DRIP_BLOCKS) {
            v.credit(0).unwrap();
        }
        let five = pending(stake, v.acc_per_share, U256::ZERO).unwrap();
        assert!(five > piled / 100 * 99 && five <= piled);
    }

    #[derive(Debug, Clone)]
    enum Ev {
        Credit(u128),
        Stake(usize, u128),
        Unstake(usize, u128),
        Claim(usize),
    }

    fn ev() -> impl Strategy<Value = Ev> {
        prop_oneof![
            (0u128..(1u128 << 90)).prop_map(Ev::Credit),
            (0usize..4, 1u128..(1u128 << 84)).prop_map(|(i, a)| Ev::Stake(i, a)),
            (0usize..4, 1u128..(1u128 << 84)).prop_map(|(i, a)| Ev::Unstake(i, a)),
            (0usize..4).prop_map(Ev::Claim),
        ]
    }

    proptest! {
        // R-FE-L1: whatever piled up while nothing was staked, the first staker's payout in
        // the first block is at most 1/CARRY_DRIP_BLOCKS of it, and after n blocks at most
        // the exponential-drip bound; never more than the pile.
        #[test]
        fn carry_is_never_paid_as_a_lump(
            pile in 1u128..(1u128 << 100),
            blocks in 1u64..200,
            stake in MIN_STAKE..(1u128 << 100),
        ) {
            let mut v = VaultAcc::default();
            v.credit(pile).unwrap();
            v.total_effective = stake;
            let drip = u128::from(CARRY_DRIP_BLOCKS);
            v.credit(0).unwrap();
            let first = pending(stake, v.acc_per_share, U256::ZERO).unwrap();
            prop_assert!(first <= pile / drip + 1);
            for _ in 1..blocks {
                v.credit(0).unwrap();
            }
            let after = pending(stake, v.acc_per_share, U256::ZERO).unwrap();
            // Linear upper bound: each block releases at most carry/drip <= pile/drip.
            prop_assert!(after <= (pile / drip + 1).saturating_mul(u128::from(blocks)).min(pile));
        }

        // Reference model of the T4 state machine (effective stake only): whatever the
        // order of credits, stake changes and claims, paid + still-claimable never exceeds
        // what the vault received minus what it still carries.
        #[test]
        fn payouts_never_exceed_inflows(events in proptest::collection::vec(ev(), 1..200)) {
            let mut v = VaultAcc::default();
            let mut stake = [0u128; 4];
            let mut debt = [U256::ZERO; 4];
            let mut owed = [0u128; 4]; // settled-but-unclaimed rewards
            let mut paid: u128 = 0;
            for e in events {
                match e {
                    Ev::Credit(x) => v.credit(x).unwrap(),
                    Ev::Stake(i, a) | Ev::Unstake(i, a) => {
                        // settle before changing stake
                        let p = pending(stake[i], v.acc_per_share, debt[i]).unwrap();
                        owed[i] += p;
                        let new = match e {
                            Ev::Stake(..) => stake[i] + a,
                            _ => stake[i].saturating_sub(a),
                        };
                        v.total_effective = v.total_effective - stake[i] + new;
                        stake[i] = new;
                        debt[i] = entitlement_scaled(stake[i], v.acc_per_share).unwrap();
                    }
                    Ev::Claim(i) => {
                        let p = pending(stake[i], v.acc_per_share, debt[i]).unwrap();
                        paid += owed[i] + p;
                        owed[i] = 0;
                        debt[i] = entitlement_scaled(stake[i], v.acc_per_share).unwrap();
                    }
                }
                let unclaimed: u128 = (0..4)
                    .map(|i| owed[i] + pending(stake[i], v.acc_per_share, debt[i]).unwrap())
                    .sum();
                // Exact: (paid + unclaimed) * 10^30 <= total_in * 10^30 - carry_scaled.
                let lhs = U256::from(paid + unclaimed) * acc_precision();
                let rhs = U256::from(v.total_in) * acc_precision() - v.carry_scaled;
                prop_assert!(lhs <= rhs);
            }
        }
    }
}
