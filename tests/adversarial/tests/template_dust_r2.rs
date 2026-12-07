//! Recheck of template-dust @ 92bff25 (TD-2): empty coinbase is accepted only when the
//! official subsidy at `height` is below the dust floor, using the miner's configured
//! network, not a network or schedule the node can spoof. Defense-in-depth only.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use bbc_consensus::block_reward;
use bbc_consensus::coinbase::COINBASE_DUST_FLOOR as DUST;
use bbc_miner::MinerError;
use bbc_miner::job::{Job, WorkPolicy};
use bbc_rpc::backend::{Work, algo_name};
use bbc_types::params::ChainParams;
use bbc_types::{Address, BlockHeader, Hash32, Network, U256};
use serde_json::Value;

fn pay() -> Address {
    Address([7; 32])
}

fn genesis() -> Hash32 {
    Hash32([0xab; 32])
}

fn policy_for(p: &ChainParams) -> WorkPolicy<'static> {
    let network = match p.network {
        Network::Testnet => "testnet",
        Network::Regtest => "regtest",
        Network::Mainnet => "mainnet",
    };
    WorkPolicy {
        network,
        payout_network: p.network,
        chain_id: p.chain_id,
        algo: algo_name(p),
        epoch_length: p.progpow.epoch_length,
        payout: pay(),
        genesis: Some(genesis()),
    }
}

fn header(p: &ChainParams, height: u64) -> BlockHeader {
    BlockHeader {
        version: 1,
        chain_id: p.chain_id,
        height,
        prev_id: Hash32([1; 32]),
        timestamp: 1_800_000_000,
        tx_root: Hash32::ZERO,
        state_root: Hash32([2; 32]),
        receipts_root: Hash32([3; 32]),
        target: U256::from(1_000_000u64),
        base_fee: p.min_base_fee,
        gas_used: 0,
        gas_limit: p.block_gas_limit,
        nonce: 0,
        mix_hash: Hash32::ZERO,
    }
}

fn work(p: &ChainParams, height: u64, outs: &[(Address, u128)]) -> Value {
    let w = Work::build(
        p,
        &genesis(),
        &Hash32([5; 32]),
        header(p, height),
        outs,
        &[],
    );
    serde_json::to_value(&w).unwrap()
}

fn dust_err(e: MinerError) {
    assert!(
        matches!(e, MinerError::BadWork(ref m) if m.contains("dust floor")),
        "{e:?}"
    );
}

/// The dust check uses `policy.network` (from the miner's payout address / configured
/// network) and `ChainParams::{testnet,regtest}()`, never a schedule or network name
/// the node can pick to get an empty template accepted.
#[test]
fn empty_coinbase_uses_the_miners_network_not_the_nodes() {
    let tn = ChainParams::testnet();
    let rt = ChainParams::regtest();
    let pol_tn = policy_for(&tn);
    let pol_rt = policy_for(&rt);

    // Honest testnet height 1 (official subsidy below dust) is accepted.
    Job::from_work(&work(&tn, 1, &[]), &pol_tn).expect("testnet h1 empty");

    // A node that labels the same work "regtest" is a Config error (policy is testnet).
    let mut spoof = work(&tn, 1, &[]);
    spoof["network"] = serde_json::json!("regtest");
    assert!(
        matches!(
            Job::from_work(&spoof, &pol_tn).expect_err("spoofed regtest label"),
            MinerError::Config(_)
        ),
        "a node cannot opt into the regtest schedule by renaming the network"
    );

    // A well-formed regtest empty template at height 1 (full official subsidy) is
    // refused even though a testnet height-1 empty would be accepted.
    let e = Job::from_work(&work(&rt, 1, &[]), &pol_rt).expect_err("regtest h1 empty");
    dust_err(e);

    // Pointing a testnet miner at a consistent regtest template (wrong chain id /
    // network / algo) is Config or BadWork, never a successful mine.
    let e = Job::from_work(&work(&rt, 1, &[]), &pol_tn).expect_err("regtest work, testnet policy");
    assert!(
        matches!(e, MinerError::Config(_) | MinerError::BadWork(_)),
        "{e:?}"
    );

    // Extra fields that look like a custom schedule do not change official_params.
    let mut v = work(&tn, 4, &[]);
    v["slow_start_blocks"] = serde_json::json!(0);
    v["initial_reward"] = serde_json::json!("1");
    v["params"] = serde_json::json!({"slow_start_blocks": 0, "network": "regtest"});
    dust_err(Job::from_work(&v, &pol_tn).expect_err("custom fields must be ignored"));
}

/// Official testnet / regtest boundaries, including height 0, the dust crossover,
/// the first height of era 15 (halved subsidy drops below dust), and a very large height.
#[test]
fn empty_coinbase_follows_official_subsidy_boundaries() {
    let tn = ChainParams::testnet();
    let rt = ChainParams::regtest();
    let pol_tn = policy_for(&tn);
    let pol_rt = policy_for(&rt);

    assert_eq!(block_reward(&tn, 0), 0);
    assert!(block_reward(&tn, 3) < DUST);
    assert!(block_reward(&tn, 4) >= DUST);
    assert!(block_reward(&rt, 1) >= DUST);
    // Height 0 (genesis, not a getwork height): subsidy is 0, so the current rule
    // accepts an empty coinbase on every official network.
    Job::from_work(&work(&tn, 0, &[]), &pol_tn).expect("testnet h0 empty (subsidy 0)");
    Job::from_work(&work(&rt, 0, &[]), &pol_rt).expect("regtest h0 empty (subsidy 0)");

    for h in [1u64, 2, 3] {
        assert!(
            block_reward(&tn, h) < DUST,
            "testnet h{h} should be below dust"
        );
        Job::from_work(&work(&tn, h, &[]), &pol_tn)
            .unwrap_or_else(|e| panic!("testnet h{h} empty should be accepted: {e:?}"));
    }
    for h in [4u64, 5, 86_400, 86_401] {
        assert!(block_reward(&tn, h) >= DUST, "testnet h{h}");
        dust_err(Job::from_work(&work(&tn, h, &[]), &pol_tn).expect_err("must refuse"));
    }

    // Halving crossover on official testnet: era 14 still meets the floor; era 15 does not.
    let era15 = 15 * tn.halving_interval + 1; // 63_000_001
    let last_era14 = era15 - 1;
    assert!(block_reward(&tn, last_era14) >= DUST);
    assert!(block_reward(&tn, era15) < DUST);
    dust_err(Job::from_work(&work(&tn, last_era14, &[]), &pol_tn).expect_err("era 14"));
    Job::from_work(&work(&tn, era15, &[]), &pol_tn).expect("era 15 empty (subsidy below dust)");

    // Far future: subsidy is 0, empty is legitimate.
    Job::from_work(&work(&tn, u64::MAX, &[]), &pol_tn).expect("u64::MAX empty");

    // Regtest: no slow start, full subsidy from height 1, empty refused at 1 and after,
    // until the same official halving would drop below dust.
    for h in [1u64, 2, 5, 100, last_era14] {
        assert!(block_reward(&rt, h) >= DUST, "regtest h{h}");
        dust_err(Job::from_work(&work(&rt, h, &[]), &pol_rt).expect_err("regtest empty"));
    }
    Job::from_work(&work(&rt, era15, &[]), &pol_rt).expect("regtest era 15 empty");

    // Mainnet is not in official_params: an empty coinbase is refused (fail closed).
    let mn = ChainParams::mainnet();
    let e = Job::from_work(&work(&mn, 1, &[]), &policy_for(&mn)).expect_err("mainnet empty");
    assert!(
        matches!(e, MinerError::BadWork(ref m) if m.contains("unknown network") || m.contains("dust floor")),
        "{e:?}"
    );
}

/// Residual (INFO): a non-empty output below the dust floor still passes the miner;
/// consensus would refuse the block. Pinned so a future miner-side check is deliberate.
#[test]
fn finding_miner_still_accepts_non_empty_sub_dust_amounts() {
    let tn = ChainParams::testnet();
    let pol = policy_for(&tn);
    let e = Job::from_work(&work(&tn, 4, &[(pay(), 1)]), &pol)
        .expect("miner still accepts a 1-base-unit output at a height that should pay");
    assert_eq!(e.job.height, 4);
    Job::from_work(&work(&tn, 4, &[(pay(), DUST - 1)]), &pol).expect("miner still accepts DUST-1");
    // A zero amount is also a consensus-invalid non-empty output, and is likewise accepted.
    Job::from_work(&work(&tn, 4, &[(pay(), 0)]), &pol)
        .expect("miner still accepts a 0-amount output");
}
