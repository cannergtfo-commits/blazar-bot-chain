//! Full-scope pre-beta audit @ e6f8064: invariant property tests (defense in depth).
//! Supply cap / no inflation, 50/50 fee split, dust floor, coinbase maturity 120,
//! max reorg depth 100, ML-DSA-65 sighash binding chain id + genesis, dual-verify.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use bbc_consensus::coinbase::{BlockFees, COINBASE_DUST_FLOOR as DUST, CoinbaseError};
use bbc_consensus::emission::total_issued;
use bbc_consensus::{MinerPool, block_reward, is_reserved_address, split_base_fee};
use bbc_crypto::sig::contexts;
use bbc_crypto::sig::signing::MlDsa65Keypair;
use bbc_crypto::{Address, Hash32};
use bbc_crypto::{SigScheme, verify_signature};
use bbc_types::params::{ChainParams, INITIAL_REWARD, SUPPLY_CAP};
use proptest::prelude::*;

fn nets() -> [ChainParams; 3] {
    [
        ChainParams::mainnet(),
        ChainParams::testnet(),
        ChainParams::regtest(),
    ]
}

/// Supply cap: issuance never exceeds 21M on any shipped network, and the subsidy never
/// exceeds the era-0 reward. Coinbase maturity is 120 on every shipped network.
#[test]
fn supply_cap_and_maturity_constants_all_networks() {
    for p in nets() {
        let total = total_issued(&p, u64::MAX).unwrap();
        assert!(total <= SUPPLY_CAP, "{:?} {total}", p.network);
        assert_eq!(p.tail_emission, 0);
        if p.network != bbc_types::Network::Regtest {
            assert_eq!(p.coinbase_maturity, 120, "{:?}", p.network);
        }
        assert_eq!(block_reward(&p, 0), 0, "no premine via a genesis subsidy");
        for h in [
            1u64,
            p.slow_start_blocks,
            p.halving_interval,
            p.halving_interval + 1,
        ] {
            assert!(block_reward(&p, h) <= INITIAL_REWARD);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    /// Running issuance is monotone and capped for arbitrary heights.
    #[test]
    fn issuance_monotone_and_capped(h in 0u64..u64::MAX, d in 0u64..1_000_000u64) {
        for p in nets() {
            let a = total_issued(&p, h).unwrap();
            let b = total_issued(&p, h.saturating_add(d)).unwrap();
            prop_assert!(a <= b);
            prop_assert!(b <= SUPPLY_CAP);
        }
    }

    /// 50/50 split: nothing created or burned; the odd unit goes to the vault.
    #[test]
    fn base_fee_split_is_exact(total in any::<u128>()) {
        let s = split_base_fee(total);
        prop_assert_eq!(s.miner.checked_add(s.vault), Some(total));
        prop_assert!(s.vault >= s.miner);
        prop_assert!(s.vault - s.miner <= 1);
        prop_assert_eq!(s.miner, total / 2);
    }

    /// Dust floor and no inflation at settlement: a settled coinbase never pays more than
    /// subsidy + pool release + tips, never an output below the floor, and the miner-pool
    /// books stay consistent.
    #[test]
    fn settlement_respects_dust_and_cap(
        h in 1u64..20_000_000,
        pool in 0u128..(1u128 << 80),
        txs in proptest::collection::vec((0u128..(1u128 << 70), 0u128..(1u128 << 70)), 0..8),
        outs in proptest::collection::vec(0u128..(4 * 2_500_000_000_000_000_000u128), 0..6),
    ) {
        let p = ChainParams::testnet();
        let parent = MinerPool::restore(pool, h - 1, pool, 0).unwrap();
        let fees = BlockFees::from_txs(txs.iter().copied()).unwrap();
        let who = Address([7; 32]);
        prop_assume!(!is_reserved_address(&who));
        let outputs: Vec<(Address, u128)> = outs.iter().map(|v| (who, *v)).collect();
        match parent.settle(&p, h, &outputs, &fees) {
            Ok((s, child)) => {
                for (_, v) in &outputs {
                    prop_assert!(*v >= DUST);
                }
                let max = block_reward(&p, h) + s.pool_release + fees.tips();
                prop_assert!(s.paid_to_outputs <= max);
                prop_assert!(s.minted <= block_reward(&p, h));
                prop_assert_eq!(s.minted + s.subsidy_forgone, block_reward(&p, h));
                prop_assert_eq!(fees.miner_half() + fees.vault_half(), fees.base_fees());
                prop_assert_eq!(child.balance(), child.total_in() - child.total_released());
                prop_assert_eq!(child.balance(), pool - s.pool_released + fees.miner_half());
            }
            Err(CoinbaseError::Dust) => {
                prop_assert!(outputs.iter().any(|(_, v)| *v < DUST));
            }
            Err(CoinbaseError::Overpay) => {
                prop_assert!(outputs.iter().all(|(_, v)| *v >= DUST));
            }
            Err(e) => prop_assert!(false, "unexpected {e:?}"),
        }
    }
}

/// Max reorg depth default is 100 on testnet and mainnet (1,000 on regtest), and the
/// recommended confirmations are strictly deeper.
#[test]
fn max_reorg_depth_defaults() {
    use bbc_node::config::{CONFIRMATION_MARGIN, default_max_reorg_depth};
    assert_eq!(default_max_reorg_depth("testnet"), 100);
    assert_eq!(default_max_reorg_depth("mainnet"), 100);
    assert_eq!(default_max_reorg_depth("regtest"), 1_000);
    let t = bbc_node::NodeConfig::from_toml("network = \"testnet\"").unwrap();
    assert_eq!(t.limits.max_reorg_depth, 100);
    assert_eq!(
        t.limits.recommended_confirmations(),
        100 + CONFIRMATION_MARGIN
    );
    assert!(bbc_node::NodeConfig::from_toml("network = \"mainnet\"").is_err());
}

/// ML-DSA-65 sighash: a signature over the signing message for (chain, genesis) never
/// verifies for another chain id or genesis, and dual-verify accepts honest signatures.
#[test]
fn sighash_binds_chain_id_and_genesis() {
    use bbc_types::tx::TxBody;
    let k = MlDsa65Keypair::from_seed(&[42; 32]);
    let pk = k.public_key();
    let body = TxBody {
        chain_id: bbc_types::params::TESTNET_CHAIN_ID,
        sender: Address([1; 32]),
        nonce: 0,
        valid_until: 100,
        gas_limit: 21_000,
        max_fee_per_gas: 2_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        action: bbc_types::Action::Transfer {
            to: Address([2; 32]),
            amount: bbc_types::amount::Amount(1),
        },
        max_storage_deposit: 0,
    };
    let g = Hash32([9; 32]);
    let msg = body.signing_message(&g);
    let sig = k.sign(msg.as_bytes(), contexts::TX).unwrap();
    verify_signature(SigScheme::MlDsa65, &pk, msg.as_bytes(), contexts::TX, &sig).unwrap();
    for chain in [
        bbc_types::params::MAINNET_CHAIN_ID,
        bbc_types::params::REGTEST_CHAIN_ID,
    ] {
        let other = TxBody {
            chain_id: chain,
            ..body.clone()
        };
        let m2 = other.signing_message(&g);
        assert_ne!(m2, msg);
        assert!(
            verify_signature(SigScheme::MlDsa65, &pk, m2.as_bytes(), contexts::TX, &sig).is_err()
        );
    }
    let m3 = body.signing_message(&Hash32([8; 32]));
    assert!(verify_signature(SigScheme::MlDsa65, &pk, m3.as_bytes(), contexts::TX, &sig).is_err());
    // A session-context signature never authorizes as the account key.
    let s2 = k.sign(msg.as_bytes(), contexts::SESSION_TX).unwrap();
    assert!(verify_signature(SigScheme::MlDsa65, &pk, msg.as_bytes(), contexts::TX, &s2).is_err());
}

// ---------------------------------------------------------------------------------------
// PB-01: a refused pre-F6 (no CHAIN file) foreign data dir is mutated before the refusal.
// ---------------------------------------------------------------------------------------

mod chain_dir {
    use bbc_node::NodeConfig;
    use bbc_node::node::{CHAIN_FILE, Node, unix_now};
    use bbc_types::Address;
    use std::path::{Path, PathBuf};

    const SPACING: u64 = 30;
    /// Above the header-log compaction threshold (`2 * active + 1024` records).
    pub const N: u64 = 1_100;

    fn cfg(dir: &Path, genesis: u64) -> NodeConfig {
        NodeConfig {
            p2p_bind: "127.0.0.1:0".parse().unwrap(),
            rpc: false,
            node_key_seed: Some(hex::encode([0xA1; 32])), // public test constant
            genesis_timestamp: genesis,
            data_dir: Some(dir.to_path_buf()),
            ..NodeConfig::default()
        }
    }

    fn grow(a: &Node, genesis: u64, to: u64) {
        let pow = a.verifier.pow().clone();
        for h in (a.tip().0 + 1)..=to {
            let ts = genesis + SPACING * h;
            let mut c = a.chain.lock().unwrap();
            let mut b = c.template(Address([3; 32]), ts).unwrap().block;
            let (nonce, o) = bbc_pow::search(pow.as_ref(), &b.header, 0, 1 << 24)
                .unwrap()
                .unwrap();
            b.header.nonce = nonce;
            b.header.mix_hash = o.mix_hash;
            c.insert_verified(b.header.clone(), ts, &a.gate).unwrap();
            c.accept_block(b).unwrap();
        }
    }

    fn digest(p: &Path) -> Option<[u8; 32]> {
        std::fs::read(p)
            .ok()
            .map(|b| *bbc_crypto::tagged_hash("pba/file", &[&b]).as_bytes())
    }

    pub struct Setup {
        pub dir: PathBuf,
        pub old: NodeConfig,
        pub other: NodeConfig,
    }

    /// An "old" chain of `N` blocks in a pre-F6 dir (CHAIN file removed), and a config for
    /// a different genesis (the regenesised release).
    pub fn setup(tag: &str) -> Setup {
        let dir = std::env::temp_dir().join(format!("pba-chaindir-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let g = unix_now() - SPACING * (N + 50);
        let old = cfg(&dir, g);
        let n = Node::new(old.clone()).unwrap();
        grow(&n, g, N);
        assert_eq!(n.tip().0, N);
        drop(n);
        std::fs::remove_file(dir.join(CHAIN_FILE)).unwrap();
        Setup {
            dir: dir.clone(),
            old,
            other: cfg(&dir, g + 1),
        }
    }

    /// Refused start on the foreign dir; returns (tip, headers.log) digests before/after.
    pub fn refused_start(s: &Setup) -> ([Option<[u8; 32]>; 2], [Option<[u8; 32]>; 2]) {
        let files = [s.dir.join("tip"), s.dir.join("headers.log")];
        let before = [digest(&files[0]), digest(&files[1])];
        assert!(before[0].is_some() && before[1].is_some());
        let e = Node::new(s.other.clone())
            .err()
            .expect("must refuse")
            .to_string();
        assert!(e.contains("do not connect"), "{e}");
        let after = [digest(&files[0]), digest(&files[1])];
        (before, after)
    }

    /// Start the ORIGINAL config again: `Ok(tip)` or the refusal message.
    pub fn old_tip_after(s: &Setup) -> Result<u64, String> {
        let n = Node::new(s.old.clone()).map_err(|e| e.to_string())?;
        let t = n.tip().0;
        drop(n);
        Ok(t)
    }
}

/// PB-01 (LOW), documents the gap at e6f8064 (passes while it exists; flip when fixed):
/// the refused start rewrote the stored tip and compacted the header log of the old chain,
/// so the old binary/config can no longer recover its chain from the moved-aside dir.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_pb01_refused_foreign_dir_is_mutated_before_refusal() {
    let s = chain_dir::setup("finding");
    let (before, after) = chain_dir::refused_start(&s);
    let tip_changed = before[0] != after[0];
    let log_changed = before[1] != after[1];
    let recovered = chain_dir::old_tip_after(&s);
    eprintln!(
        "PB-01: tip changed={tip_changed} headers.log changed={log_changed} original config afterwards: {recovered:?} (chain had {} blocks)",
        chain_dir::N
    );
    // Observed at e6f8064: both files rewritten, and the ORIGINAL config is now refused
    // too ("do not connect") because the stored tip points at the other genesis and the
    // compacted header log no longer holds the old chain.
    assert!(
        tip_changed && log_changed,
        "gap fixed? flip to the expected_ test"
    );
    assert!(recovered.is_err(), "gap fixed? flip to the expected_ test");
    let _ = std::fs::remove_dir_all(&s.dir);
}

/// PB-01 expected behaviour (fails at e6f8064): a refused start leaves the dir untouched
/// and the old chain recoverable. Run with `--ignored`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "PB-01 open: fails until the pre-F6 adoption check runs before recover() writes"]
async fn expected_pb01_refused_foreign_dir_is_untouched() {
    let s = chain_dir::setup("expected");
    let (before, after) = chain_dir::refused_start(&s);
    assert_eq!(before, after, "refused start modified the data dir");
    assert_eq!(chain_dir::old_tip_after(&s), Ok(chain_dir::N));
    let _ = std::fs::remove_dir_all(&s.dir);
}
