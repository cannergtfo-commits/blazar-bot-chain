//! Chain parameters. Values here are the Phase-1 proposal from SPEC.md and will be
//! tuned on testnet. Changing any of them after launch is a hard fork.

use crate::{BASE_UNITS_PER_BBC, Network, U256};

/// Which proof-of-work function validates headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowKind {
    /// ProgPoW 0.9.4 (GPU-oriented, memory-hard). Mainnet/testnet.
    ProgPow094,
    /// Plain SHA3-256 work, for unit tests and local regtest only. Consensus code must
    /// refuse this kind on any network other than [`Network::Regtest`].
    DevSha3,
}

impl PowKind {
    /// Algorithm label used in getwork v2 (`algo`) and miner telemetry.
    pub fn algo_name(self) -> &'static str {
        match self {
            PowKind::ProgPow094 => "progpow-0.9.4-bbc",
            PowKind::DevSha3 => "dev-sha3",
        }
    }
}

/// ProgPoW tuning knobs that are free to differ per chain without touching the kernel's
/// structure. `LANES` (16), `REGS` (32), `DAG_LOADS` (4) and the 16 KiB cache are fixed
/// at compile time in `bbc-pow`: they shape the GPU kernel (warp layout, register file,
/// shared memory) and changing them is a much larger, separately reviewed change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProgPowParams {
    /// Blocks per DAG epoch.
    pub epoch_length: u64,
    /// Blocks per random program (`PROGPOW_PERIOD`).
    pub period_length: u64,
    /// Main-loop iterations = DAG accesses per hash (`PROGPOW_CNT_DAG`).
    pub cnt_dag: u32,
    /// Cache (shared-memory) ops per loop (`PROGPOW_CNT_CACHE`).
    pub cnt_cache: u32,
    /// Random math ops per loop (`PROGPOW_CNT_MATH`).
    pub cnt_math: u32,
    /// Light-cache bytes at epoch 0.
    pub cache_bytes_init: u64,
    /// Light-cache growth per epoch.
    pub cache_bytes_growth: u64,
    /// DAG bytes at epoch 0.
    pub dataset_bytes_init: u64,
    /// DAG growth per epoch.
    pub dataset_bytes_growth: u64,
    /// Highest epoch a verifier evaluates; beyond it headers fail closed.
    pub max_epoch: u32,
}

const MIB: u64 = 1 << 20;

/// The published ProgPoW 0.9.4 parameters (Ethash sizes, 30,000-block epochs). Only used
/// to check the reference test vectors.
pub const PROGPOW_REFERENCE_0_9_4: ProgPowParams = ProgPowParams {
    epoch_length: 30_000,
    period_length: 10,
    cnt_dag: 64,
    cnt_cache: 11,
    cnt_math: 18,
    cache_bytes_init: 16 * MIB,
    cache_bytes_growth: 128 * 1024,
    dataset_bytes_init: 1024 * MIB,
    dataset_bytes_growth: 8 * MIB,
    max_epoch: 2047,
};

/// **PROPOSED, NOT FINAL (flagged for review, SPEC section 4.2.1)**: BBC-specific ProgPoW
/// parameters. Goal: off-the-shelf KawPow/ProgPoW kernels and rented rigs cannot point at
/// BBC unchanged, while an 8 GB consumer card (RTX 2070 Super class) stays viable for
/// about 15 years of DAG growth.
/// * 15,000-block epochs (~5.2 days at 30 s).
/// * Period 4 blocks (~2 min, the same wall-clock period as reference ProgPoW at 13 s).
/// * `cnt_cache` 12 / `cnt_math` 20 (reference 11 / 18): a different program shape, so
///   reference kernels produce wrong hashes; compute/bandwidth balance stays close.
/// * `cnt_dag` 64 unchanged (keeps memory bandwidth per hash, the memory-hard core).
/// * DAG 3 GiB at launch, +4 MiB per epoch (~280 MiB per year); light cache 1/64 of it.
pub const PROGPOW_BBC_PROPOSED: ProgPowParams = ProgPowParams {
    epoch_length: 15_000,
    period_length: 4,
    cnt_dag: 64,
    cnt_cache: 12,
    cnt_math: 20,
    cache_bytes_init: 48 * MIB,
    cache_bytes_growth: 64 * 1024,
    dataset_bytes_init: 3 * 1024 * MIB,
    dataset_bytes_growth: 4 * MIB,
    max_epoch: 2047,
};

/// Supply policy (owner decision D1, **decided 2026-12-06: hard cap, no tail emission**).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmissionPolicy {
    /// Halvings run to zero; supply converges under 21,000,000 BBC. The decided policy.
    HardCap,
    /// Perpetual floor reward per block once halvings fall below it. Not used: kept only so
    /// the mechanism stays tested and documented. Enabling it would be a hard fork and a
    /// reversal of decision D1.
    Tail {
        /// Floor reward per block, base units.
        per_block: u128,
    },
}

impl EmissionPolicy {
    /// Floor reward implied by the policy (0 for a hard cap).
    pub const fn tail_per_block(self) -> u128 {
        match self {
            EmissionPolicy::HardCap => 0,
            EmissionPolicy::Tail { per_block } => per_block,
        }
    }
}

/// The disabled tail-emission alternative (0.1 BBC per block), documented for reference.
pub const TAIL_0_1_BBC: EmissionPolicy = EmissionPolicy::Tail {
    per_block: BASE_UNITS_PER_BBC / 10,
};

/// The chain's supply policy. **Decided: hard cap** (SPEC.md §4.7, §12 D1).
pub const EMISSION_POLICY: EmissionPolicy = EmissionPolicy::HardCap;

/// Hard ceiling on total subsidy, enforced by tests and by `bbc-consensus` supply checks.
pub const SUPPLY_CAP: u128 = 21_000_000 * BASE_UNITS_PER_BBC;

/// Consensus parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainParams {
    /// Network.
    pub network: Network,
    /// Chain id (in every tx and header).
    pub chain_id: u32,
    /// PoW function.
    pub pow: PowKind,
    /// ProgPoW tuning (used when `pow` is [`PowKind::ProgPow094`]).
    pub progpow: ProgPowParams,
    /// Target seconds between blocks.
    pub target_block_time_secs: u64,
    /// ASERT difficulty half-life in seconds.
    pub asert_half_life_secs: u64,
    /// Easiest allowed target.
    pub pow_limit: U256,
    /// Max seconds a header timestamp may be ahead of local time.
    pub max_future_drift_secs: u64,
    /// Median-time-past window.
    pub mtp_window: usize,
    /// Blocks before a coinbase output can be spent.
    pub coinbase_maturity: u64,
    /// Block reward for era 0 (base units).
    pub initial_reward: u128,
    /// Blocks per halving era.
    pub halving_interval: u64,
    /// Slow-start: reward ramps linearly from ~0 to full over this many blocks, so the
    /// first few miners (before most gamers have the app) cannot capture a big share.
    pub slow_start_blocks: u64,
    /// Perpetual minimum reward per block once halvings fall below it (0 = hard cap).
    /// Always `EMISSION_POLICY.tail_per_block()` for the shipped networks.
    pub tail_emission: u128,
    /// Block gas limit.
    pub block_gas_limit: u64,
    /// Max encoded block size in bytes.
    pub max_block_bytes: usize,
    /// Minimum base fee per gas.
    pub min_base_fee: u128,
    /// EIP-1559 base-fee max change denominator (8 => +-12.5% per block).
    pub base_fee_change_denominator: u128,
    /// Gas target = limit / elasticity.
    pub gas_elasticity: u64,
    /// Miner smoothing pool release window `K` (R-FE-M2, owner decision 2026-12-06): each
    /// block pays its miner `floor(pool / K)` of the protocol miner pool (all of it when
    /// the pool holds fewer than `K` base units). Same value on every network.
    pub pool_release_blocks: u64,
    /// Holder-vault warm-up: blocks before a new stake earns (same on every network,
    /// head of security review of fedaba3). Must equal `bbc_consensus::vault::WARMUP_BLOCKS`.
    pub vault_warmup_blocks: u64,
    /// Holder-vault unbonding delay in blocks (same on every network). Must equal
    /// `bbc_consensus::vault::UNBONDING_BLOCKS`.
    pub vault_unbonding_blocks: u64,
}

/// [`ChainParams::vault_warmup_blocks`] for every shipped network: 2,880 (~1 day).
pub const VAULT_WARMUP_BLOCKS: u64 = 2_880;
/// [`ChainParams::vault_unbonding_blocks`] for every shipped network: 20,160 (~7 days).
pub const VAULT_UNBONDING_BLOCKS: u64 = 20_160;

/// A [`ChainParams`] value that consensus code must refuse to run with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadParams(pub &'static str);

/// [`ChainParams::pool_release_blocks`] for every shipped network: 2,880 blocks (~1 day).
pub const POOL_RELEASE_BLOCKS: u64 = 2_880;

/// Mainnet chain id (`0xBBC00001`).
pub const MAINNET_CHAIN_ID: u32 = 0xBBC0_0001;
/// Testnet chain id.
pub const TESTNET_CHAIN_ID: u32 = 0xBBC0_0002;
/// Regtest chain id.
pub const REGTEST_CHAIN_ID: u32 = 0xBBC0_0003;

/// Regtest genesis timestamp (2026-01-01T00:00:00Z); configurable per node for devnets.
pub const REGTEST_GENESIS_TIMESTAMP: u64 = 1_767_225_600;

/// The testnet genesis timestamp before the pre-beta regenesis (2026-01-01T00:00:00Z, the
/// old default; same value as regtest's). A testnet node that still carries it in its config
/// would silently stay on the retired chain's genesis, so config validation refuses it (PB-10).
pub const RETIRED_TESTNET_GENESIS_TIMESTAMP: u64 = 1_767_225_600;

/// Testnet genesis timestamp: **2026-12-08T00:00:00Z** (pre-beta regenesis, DECISIONS
/// W3-12 / P-1). Part of the genesis id, so nodes of this release do not join, and refuse
/// the data dirs of, the earlier testnet (2026-01-01), whose history the W3R3-a (session
/// item caps) and F6 (coinbase maturity from genesis) rules would reject.
pub const TESTNET_GENESIS_TIMESTAMP: u64 = 1_796_688_000;

/// Mainnet (beta) genesis timestamp. **Not pinned: mainnet is not launched.** Nodes
/// refuse `network = "mainnet"` until a release pins it here together with the release
/// anchors (docs/BETA-MAINNET-CHECKLIST.md). Pinning it is a launch decision for the
/// owner, not a code change to make casually.
pub const MAINNET_GENESIS_TIMESTAMP: Option<u64> = None;

/// 2.5 BBC: era-0 reward. With 4,200,000-block eras the halving series sums to
/// just under 21,000,000 BBC.
pub const INITIAL_REWARD: u128 = 2_500_000_000_000_000_000;

const _: () = assert!(INITIAL_REWARD == BASE_UNITS_PER_BBC.saturating_mul(5).saturating_div(2));

impl ChainParams {
    fn base(network: Network, chain_id: u32, pow: PowKind, pow_limit: U256) -> Self {
        ChainParams {
            network,
            chain_id,
            pow,
            progpow: PROGPOW_BBC_PROPOSED,
            target_block_time_secs: 30,
            asert_half_life_secs: 2 * 60 * 60,
            pow_limit,
            max_future_drift_secs: 120,
            mtp_window: 11,
            coinbase_maturity: 120,
            initial_reward: INITIAL_REWARD,
            halving_interval: 4_200_000,
            slow_start_blocks: 86_400, // ~30 days at 30 s
            tail_emission: EMISSION_POLICY.tail_per_block(),
            block_gas_limit: 30_000_000,
            max_block_bytes: 2 * 1024 * 1024,
            min_base_fee: 1_000_000_000,
            base_fee_change_denominator: 8,
            gas_elasticity: 2,
            pool_release_blocks: POOL_RELEASE_BLOCKS,
            vault_warmup_blocks: VAULT_WARMUP_BLOCKS,
            vault_unbonding_blocks: VAULT_UNBONDING_BLOCKS,
        }
    }

    /// Reject parameters that would make consensus math degenerate (fail closed before
    /// any block is processed): zero pool window, zero gas limit or elasticity, zero
    /// base-fee denominator, zero vault delays.
    pub fn validate(&self) -> Result<(), BadParams> {
        if self.pool_release_blocks == 0 {
            return Err(BadParams("pool_release_blocks must be > 0"));
        }
        if self.block_gas_limit == 0 || self.gas_elasticity == 0 {
            return Err(BadParams("gas limit and elasticity must be > 0"));
        }
        if self.base_fee_change_denominator == 0 {
            return Err(BadParams("base_fee_change_denominator must be > 0"));
        }
        if self.vault_warmup_blocks == 0 || self.vault_unbonding_blocks == 0 {
            return Err(BadParams("vault delays must be > 0"));
        }
        Ok(())
    }

    /// Mainnet (NOT LAUNCHED; values are proposals).
    pub fn mainnet() -> Self {
        Self::base(
            Network::Mainnet,
            MAINNET_CHAIN_ID,
            PowKind::ProgPow094,
            U256::MAX.wrapping_shr(32),
        )
    }

    /// Public testnet.
    pub fn testnet() -> Self {
        Self::base(
            Network::Testnet,
            TESTNET_CHAIN_ID,
            PowKind::ProgPow094,
            U256::MAX.wrapping_shr(24),
        )
    }

    /// Local regtest: trivial difficulty, dev PoW.
    pub fn regtest() -> Self {
        let mut p = Self::base(
            Network::Regtest,
            REGTEST_CHAIN_ID,
            PowKind::DevSha3,
            U256::MAX.wrapping_shr(1),
        );
        p.coinbase_maturity = 10;
        p.slow_start_blocks = 0;
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_regtest_uses_dev_pow() {
        assert_eq!(ChainParams::mainnet().pow, PowKind::ProgPow094);
        assert_eq!(ChainParams::testnet().pow, PowKind::ProgPow094);
        assert_eq!(ChainParams::regtest().pow, PowKind::DevSha3);
        assert_eq!(INITIAL_REWARD, 2_500_000_000_000_000_000);
    }

    #[test]
    fn supply_policy_is_hard_cap() {
        assert_eq!(EMISSION_POLICY, EmissionPolicy::HardCap);
        for p in [
            ChainParams::mainnet(),
            ChainParams::testnet(),
            ChainParams::regtest(),
        ] {
            assert_eq!(p.tail_emission, 0);
            assert_eq!(p.pool_release_blocks, 2_880);
            assert_eq!(p.vault_warmup_blocks, 2_880);
            assert_eq!(p.vault_unbonding_blocks, 20_160);
            assert_eq!(p.validate(), Ok(()));
        }
        assert_eq!(TAIL_0_1_BBC.tail_per_block(), 100_000_000_000_000_000);
    }

    #[test]
    fn degenerate_params_are_rejected() {
        let mut p = ChainParams::regtest();
        p.pool_release_blocks = 0;
        assert!(p.validate().is_err());
        let mut p = ChainParams::regtest();
        p.vault_unbonding_blocks = 0;
        assert!(p.validate().is_err());
    }
}
