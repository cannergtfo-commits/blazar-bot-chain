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
    /// Agent-features hard fork (batch, sponsored fees, delay-until, session GRANT_EXT).
    /// `None` = never activate. Mainnet and testnet stay `None` until the owner
    /// schedules a height. See docs/AGENT-ROADMAP.md.
    pub agent_fork_height: Option<u64>,
}

impl ChainParams {
    /// Whether the agent-features fork is active at `height`.
    pub fn agent_fork_active(&self, height: u64) -> bool {
        self.agent_fork_height.is_some_and(|h| height >= h)
    }
}

/// Agent-features fork lookup from a chain id (execution paths that only have
/// [`crate`] chain id + height). Unknown ids fail closed (fork off).
pub fn agent_fork_active_for_chain(chain_id: u32, height: u64) -> bool {
    match chain_id {
        REGTEST_CHAIN_ID => height >= 1,
        _ => false,
    }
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

// =====================================================================================
// MAINNET GENESIS PIN (beta mainnet launch, owner's decision; docs/BETA-MAINNET-CHECKLIST.md)
//
// Both values below are part of the mainnet genesis id. Mainnet starts only when BOTH are
// set (`mainnet_launched()`). Set the headline with `scripts/pin-genesis.sh "<headline>"`
// (it edits MAINNET_GENESIS_MESSAGE, prints the genesis id and rebuilds the release).
// Changing either after launch is a different chain.
// =====================================================================================

/// Mainnet (beta) genesis timestamp (Unix seconds), the owner's launch time. Written by
/// `scripts/pin-genesis.sh --timestamp EPOCH` together with the headline and the id (the id
/// commits it); the value in this file is the one the build uses. Nodes refuse
/// `network = "mainnet"` until [`MAINNET_GENESIS_MESSAGE`] and the id are pinned too.
// PIN-GENESIS-TIMESTAMP: the next statement is rewritten by scripts/pin-genesis.sh.
pub const MAINNET_GENESIS_TIMESTAMP: Option<u64> = Some(1_797_206_400);

/// Mainnet genesis headline (Bitcoin-style news headline, picked on launch day).
/// `None` = **PLACEHOLDER, not pinned**: mainnet stays refused. Committed into the genesis
/// id as the genesis header's `mix_hash` = `H("BBC/v1/genesis-message", message)`
/// ([`genesis_message_commitment`]); 1..=[`GENESIS_MESSAGE_MAX`] printable ASCII bytes.
// PIN-GENESIS-MESSAGE: the next statement is rewritten by scripts/pin-genesis.sh.
pub const MAINNET_GENESIS_MESSAGE: Option<&str> = Some(
    "CNBC 13/Dec/2026 What is neuralese? Why Microsoft is worried about how AI agents communicate",
);

/// Mainnet genesis id (64 lowercase hex digits) that this build expects: the node refuses to
/// start on mainnet with a different genesis, and the miner refuses templates from a node
/// on another genesis. `None` until `scripts/pin-genesis.sh` writes it (the script derives
/// it from [`MAINNET_GENESIS_MESSAGE`] and checks it with the tests). It is NOT part of the
/// genesis itself.
// PIN-GENESIS-ID: the next statement is rewritten by scripts/pin-genesis.sh.
pub const MAINNET_GENESIS_ID: Option<&str> =
    Some("738bb68601a098ef8b43da612ea0ffd414ddccbb2d5372c822780c050f2991bd");

/// Longest genesis headline, in bytes.
pub const GENESIS_MESSAGE_MAX: usize = 128;

/// Whether `m` is a valid genesis headline: 1..=128 bytes of printable ASCII
/// (`0x20..=0x7e`), not starting or ending with a space.
pub const fn valid_genesis_message(m: &str) -> bool {
    let b = m.as_bytes();
    if b.is_empty() || b.len() > GENESIS_MESSAGE_MAX {
        return false;
    }
    if let (Some(f), Some(l)) = (b.first(), b.last())
        && (*f == b' ' || *l == b' ')
    {
        return false;
    }
    let mut rest = b;
    while let [c, tail @ ..] = rest {
        if *c < 0x20 || *c > 0x7e {
            return false;
        }
        rest = tail;
    }
    true
}

// A pinned headline that breaks the rules does not compile.
const _: () = assert!(match MAINNET_GENESIS_MESSAGE {
    Some(m) => valid_genesis_message(m),
    None => true,
});

/// Whether `h` is a genesis id in the form of [`MAINNET_GENESIS_ID`]: 64 lowercase hex digits.
pub const fn valid_genesis_id(h: &str) -> bool {
    let b = h.as_bytes();
    if b.len() != 64 {
        return false;
    }
    let mut rest = b;
    while let [c, tail @ ..] = rest {
        if !matches!(*c, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
        rest = tail;
    }
    true
}

// A pinned genesis id that is not 64 lowercase hex digits does not compile.
const _: () = assert!(match MAINNET_GENESIS_ID {
    Some(h) => valid_genesis_id(h),
    None => true,
});

/// The expected mainnet genesis id ([`MAINNET_GENESIS_ID`]) as a hash, when pinned.
pub fn mainnet_genesis_id() -> Option<crate::Hash32> {
    parse_genesis_id(MAINNET_GENESIS_ID?)
}

/// Parse a genesis id: exactly 64 lowercase hex digits.
pub fn parse_genesis_id(h: &str) -> Option<crate::Hash32> {
    fn nib(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => c.checked_sub(b'0'),
            b'a'..=b'f' => c.checked_sub(b'a')?.checked_add(10),
            _ => None,
        }
    }
    let h = h.as_bytes();
    let mut out = [0u8; 32];
    for (b, [hi, lo]) in out.iter_mut().zip(h.as_chunks::<2>().0) {
        *b = nib(*hi)?.checked_mul(16)?.checked_add(nib(*lo)?)?;
    }
    (h.len() == 64).then_some(crate::Hash32(out))
}

/// What a build says about itself in `--version`: the source commit (`BBC_COMMIT`, set by
/// the release scripts; `unknown` for a plain `cargo build`) and whether it pins mainnet.
/// A pre-pin build (mainnet refused) and a launch build differ here.
pub fn build_info() -> String {
    let commit = option_env!("BBC_COMMIT").unwrap_or("unknown");
    let pin = if mainnet_launched() {
        match MAINNET_GENESIS_ID {
            Some(id) => format!("mainnet pinned, genesis {id}"),
            None => "mainnet pinned, genesis id not set".to_string(),
        }
    } else {
        "mainnet unpinned (testnet/regtest only)".to_string()
    };
    format!("(commit {commit}, {pin})")
}

/// `mix_hash` of a genesis header carrying headline `m`.
pub fn genesis_message_commitment(m: &str) -> crate::Hash32 {
    bbc_crypto::hash::tagged_hash(bbc_crypto::hash::tags::GENESIS_MESSAGE, &[m.as_bytes()])
}

/// The beta mainnet's genesis is defined in this build (timestamp and headline set): enough to
/// COMPUTE the mainnet genesis id (`--print-genesis`, used by `scripts/pin-genesis.sh` to
/// derive [`MAINNET_GENESIS_ID`]). It does not let a node run on mainnet.
pub const fn mainnet_genesis_defined() -> bool {
    MAINNET_GENESIS_TIMESTAMP.is_some() && MAINNET_GENESIS_MESSAGE.is_some()
}

/// The beta mainnet is pinned in this build (timestamp, headline AND expected genesis id all
/// set; LP-17): nodes, the miner and the miner app accept `mainnet` / `bbc1...` addresses
/// only then.
pub const fn mainnet_launched() -> bool {
    mainnet_genesis_defined() && MAINNET_GENESIS_ID.is_some()
}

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
            // Mainnet and testnet: unset until the owner schedules a fork.
            agent_fork_height: None,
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
        if self.target_block_time_secs == 0
            || self.asert_half_life_secs == 0
            || self.mtp_window == 0
            || self.pow_limit.is_zero()
        {
            return Err(BadParams(
                "block time, ASERT half-life, MTP window and pow_limit must be > 0",
            ));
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
        p.agent_fork_height = Some(1);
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
    fn mainnet_genesis_pin_is_well_formed() {
        // The owner's launch time (set by pin-genesis.sh): after the testnet genesis,
        // before the year 2100.
        let ts = MAINNET_GENESIS_TIMESTAMP.unwrap();
        assert!(ts > TESTNET_GENESIS_TIMESTAMP && ts < 4_102_444_800);
        assert!(valid_genesis_message(
            "The Times 03/Jan/2009 Chancellor on brink of second bailout for banks"
        ));
        assert!(valid_genesis_message(&"x".repeat(GENESIS_MESSAGE_MAX)));
        for bad in [
            "",
            " lead",
            "trail ",
            "tab\there",
            "new\nline",
            "caf\u{e9}",
            &"x".repeat(129),
        ] {
            assert!(!valid_genesis_message(bad), "{bad:?}");
        }
        assert_eq!(
            mainnet_launched(),
            MAINNET_GENESIS_MESSAGE.is_some() && MAINNET_GENESIS_ID.is_some()
        );
        // The expected genesis id: well formed when pinned, and a launch build has one
        // (scripts/pin-genesis.sh writes it; the node test checks it equals the real id).
        assert!(valid_genesis_id(&"ab".repeat(32)));
        assert!(!valid_genesis_id(&"AB".repeat(32)) && !valid_genesis_id("ab"));
        assert_eq!(mainnet_genesis_id().is_some(), MAINNET_GENESIS_ID.is_some());
        assert_eq!(
            parse_genesis_id(&"ab".repeat(32)),
            Some(crate::Hash32([0xab; 32]))
        );
        assert_eq!(parse_genesis_id(&"AB".repeat(32)), None);
        assert_eq!(parse_genesis_id(&"a".repeat(63)), None);
        assert_eq!(parse_genesis_id(&"g".repeat(64)), None);
        assert!(build_info().starts_with("(commit "));
        if mainnet_launched() {
            assert!(
                MAINNET_GENESIS_ID.is_some(),
                "launch build without MAINNET_GENESIS_ID: use scripts/pin-genesis.sh"
            );
        }
        assert_ne!(
            genesis_message_commitment("a"),
            genesis_message_commitment("b")
        );
        assert_ne!(genesis_message_commitment("a"), crate::Hash32::ZERO);
    }

    /// No test / dev value leaks into the mainnet profile.
    #[test]
    fn mainnet_params_carry_no_test_values() {
        let m = ChainParams::mainnet();
        let t = ChainParams::testnet();
        let r = ChainParams::regtest();
        assert_eq!(m.network, Network::Mainnet);
        assert_eq!(m.chain_id, MAINNET_CHAIN_ID);
        assert!(m.chain_id != t.chain_id && m.chain_id != r.chain_id);
        assert_eq!(m.pow, PowKind::ProgPow094);
        assert_eq!(m.progpow, PROGPOW_BBC_PROPOSED);
        assert_eq!(m.pow_limit, U256::MAX.wrapping_shr(32));
        assert!(m.pow_limit < t.pow_limit && t.pow_limit < r.pow_limit);
        assert_eq!(m.coinbase_maturity, 120);
        assert_eq!(m.slow_start_blocks, 86_400);
        assert_eq!(m.target_block_time_secs, 30);
        assert_eq!(m.asert_half_life_secs, 7_200);
        assert_eq!(m.initial_reward, INITIAL_REWARD);
        assert_eq!(m.halving_interval, 4_200_000);
        assert_eq!(m.tail_emission, 0);
        assert_eq!(m.max_future_drift_secs, 120);
        assert_eq!(m.mtp_window, 11);
        assert_eq!(m.block_gas_limit, 30_000_000);
        assert_eq!(m.max_block_bytes, 2 * 1024 * 1024);
        assert_eq!(m.min_base_fee, 1_000_000_000);
        // Mainnet differs from testnet only in network, chain id and pow_limit.
        let mut t2 = t.clone();
        t2.network = m.network;
        t2.chain_id = m.chain_id;
        t2.pow_limit = m.pow_limit;
        assert_eq!(t2, m);
        assert_eq!(m.agent_fork_height, None);
        assert_eq!(t.agent_fork_height, None);
        assert_eq!(r.agent_fork_height, Some(1));
        assert!(!m.agent_fork_active(u64::MAX));
        assert!(!t.agent_fork_active(u64::MAX));
        assert!(!r.agent_fork_active(0));
        assert!(r.agent_fork_active(1));
        assert!(!agent_fork_active_for_chain(MAINNET_CHAIN_ID, u64::MAX));
        assert!(!agent_fork_active_for_chain(TESTNET_CHAIN_ID, u64::MAX));
        assert!(agent_fork_active_for_chain(REGTEST_CHAIN_ID, 1));
        assert!(!agent_fork_active_for_chain(REGTEST_CHAIN_ID, 0));
        // Pinned genesis times differ per network.
        let ts = MAINNET_GENESIS_TIMESTAMP.unwrap();
        assert!(ts != TESTNET_GENESIS_TIMESTAMP && ts != REGTEST_GENESIS_TIMESTAMP);
        assert!(ts > TESTNET_GENESIS_TIMESTAMP);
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
