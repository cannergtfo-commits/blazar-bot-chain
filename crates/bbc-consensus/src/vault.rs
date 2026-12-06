//! Holder-staking vault: parameters, accumulator math and the interface T4 implements.
//!
//! Spec: SPEC.md §4.8.1. Summary:
//! * A **native module** (not a contract). No admin key, no owner, no parameters that can
//!   be changed without a hard fork.
//! * Inflow: the vault half of every base fee plus any fees a miner left unclaimed
//!   ([`crate::coinbase`]). Nothing is burned.
//! * Reward-per-share accumulator (Synthetix / MasterChef style): O(1) per action.
//!   `acc` is scaled by [`ACC_PRECISION`] = 10^30 and every division rounds **down**, so
//!   the sum of all claims can never exceed the inflow. Rounding dust and any inflow
//!   arriving while nothing is effectively staked stay in `carry` and roll into the next
//!   distribution (never burned, never lost).
//! * Stake becomes *effective* (earns) only after [`WARMUP_BLOCKS`]; unstaking starts an
//!   [`UNBONDING_BLOCKS`] delay during which the stake earns nothing and cannot move.
//!   This stops just-in-time staking before fee-heavy blocks.
//! * Claim at any time.
//!
//! The state machine (accounts, warm-up and unbonding queues, persistence) is track T4's.
//! This module gives T4 the exact arithmetic, so the payout bound is proved once here.

use bbc_types::U256;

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
    /// Credit `inflow` (once per block, the coinbase settlement's `vault_inflow`) and
    /// distribute `carry + inflow` over the effective stake. `None` only on overflow.
    pub fn credit(&mut self, inflow: u128) -> Option<()> {
        self.total_in = self.total_in.checked_add(inflow)?;
        let pool = self
            .carry_scaled
            .checked_add(U256::from(inflow).checked_mul(acc_precision())?)?;
        if self.total_effective == 0 {
            self.carry_scaled = pool;
            return Some(());
        }
        let total = U256::from(self.total_effective);
        let delta = pool.checked_div(total)?;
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
        v.credit(0).unwrap();
        // 1000 over 3 units: each unit is owed 333.33.., paid 333.
        assert_eq!(v.carry(), 0);
        assert_eq!(pending(1, v.acc_per_share, U256::ZERO), Some(333));
        assert_eq!(pending(3, v.acc_per_share, U256::ZERO), Some(999));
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
