//! Recheck of 2b55860 (TD2-a sub-dust outputs, TD2-b height 0) as merged in c29aa58.
//! Defense-in-depth only. No production-crate edits.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use bbc_consensus::coinbase::COINBASE_DUST_FLOOR as DUST;
use bbc_miner::MinerError;
use bbc_miner::job::{Job, WorkPolicy};
use bbc_rpc::backend::{Work, algo_name};
use bbc_types::params::ChainParams;
use bbc_types::{Address, BlockHeader, Hash32, Network, U256};

fn pay() -> Address {
    Address([7; 32])
}

fn thief() -> Address {
    Address([6; 32])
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

fn work(p: &ChainParams, height: u64, outs: &[(Address, u128)]) -> serde_json::Value {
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

fn is_dust(e: &MinerError) -> bool {
    matches!(e, MinerError::BadWork(m) if m.contains("dust floor"))
}

/// TD2-a: the per-output check applies to every output, not only the first.
/// Exactly the floor is accepted on every output. No sum is computed, so there is
/// no overflow path that could skip the per-output `< COINBASE_DUST_FLOOR` test.
#[test]
fn every_non_empty_output_below_dust_is_refused() {
    let tn = ChainParams::testnet();
    let pol = policy_for(&tn);
    let me = pay();
    for outs in [
        vec![(me, DUST), (me, 0)],
        vec![(me, DUST), (me, 1)],
        vec![(me, DUST), (me, DUST - 1)],
        vec![(me, 0), (me, DUST)],
    ] {
        let e = Job::from_work(&work(&tn, 4, &outs), &pol).unwrap_err();
        assert!(is_dust(&e), "{outs:?}: {e:?}");
    }
    Job::from_work(&work(&tn, 4, &[(me, DUST), (me, DUST)]), &pol)
        .expect("two outputs at the dust floor");
}

/// Payout-address mismatch is checked before the dust check, so paying someone
/// else stays a fatal Config error even when that amount is below dust.
#[test]
fn payout_mismatch_stays_config_when_amount_is_sub_dust() {
    let tn = ChainParams::testnet();
    let pol = policy_for(&tn);
    for outs in [
        vec![(thief(), 0)],
        vec![(thief(), 1)],
        vec![(pay(), DUST), (thief(), 1)],
        vec![(pay(), 0), (thief(), DUST)],
    ] {
        match Job::from_work(&work(&tn, 4, &outs), &pol) {
            Err(MinerError::Config(_)) => {}
            r => panic!("{outs:?}: expected Config, got {r:?}"),
        }
    }
}

/// TD2-b: height 0 is refused for an empty coinbase and for a paying coinbase.
/// A height-0 template that also pays someone else is BadWork (height), not Config,
/// because the height check runs before the coinbase payout loop.
#[test]
fn height_zero_is_refused_even_with_a_paying_output() {
    let tn = ChainParams::testnet();
    let pol = policy_for(&tn);
    for outs in [vec![], vec![(pay(), DUST)], vec![(pay(), 0)]] {
        let e = Job::from_work(&work(&tn, 0, &outs), &pol).unwrap_err();
        assert!(
            matches!(e, MinerError::BadWork(ref m) if m.contains("height 0")),
            "{outs:?}: {e:?}"
        );
    }
    let e = Job::from_work(&work(&tn, 0, &[(thief(), DUST)]), &pol).unwrap_err();
    assert!(
        matches!(e, MinerError::BadWork(ref m) if m.contains("height 0")),
        "height 0 before payout: {e:?}"
    );
}
