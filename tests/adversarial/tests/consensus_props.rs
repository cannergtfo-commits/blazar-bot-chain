//! Consensus-rule properties: ASERT, emission, base fee, header validation fail-closed.

use bbc_consensus::difficulty::{AsertAnchor, next_target, work_from_target};
use bbc_consensus::emission::{block_reward, total_issued};
use bbc_consensus::fees::next_base_fee;
use bbc_consensus::validate::{HeaderError, validate_header};
use bbc_crypto::Hash32;
use bbc_pow::{DevSha3, PowError, search, verifier_for};
use bbc_types::header::HEADER_VERSION;
use bbc_types::{BASE_UNITS_PER_BBC, BlockHeader, ChainParams, U256};
use proptest::prelude::*;

const T: u64 = 30;
const HL: u64 = 7_200;

fn limit() -> U256 {
    U256::MAX >> 32
}

fn anchor() -> AsertAnchor {
    AsertAnchor {
        height: 0,
        parent_time: 1_000_000 - T,
        target: U256::from(1u8) << 200,
    }
}

proptest! {
    #[test]
    fn asert_monotone_in_time(h in 0u64..50_000_000, t in 0u64..(1 << 40), dt in 0u64..(1 << 20)) {
        let a = anchor();
        prop_assert!(next_target(&a, h, t + dt, T, HL, limit()) >= next_target(&a, h, t, T, HL, limit()));
    }

    #[test]
    fn asert_monotone_in_height(h in 0u64..50_000_000, t in 0u64..(1 << 40), dh in 0u64..10_000) {
        let a = anchor();
        prop_assert!(next_target(&a, h + dh, t, T, HL, limit()) <= next_target(&a, h, t, T, HL, limit()));
    }

    /// A miner that controls timestamps can move difficulty by at most the future-drift
    /// allowance for one block: 120 s of a 2 h half-life is < 1.2 % easier.
    #[test]
    fn asert_future_drift_gain_bounded(h in 1u64..10_000_000) {
        let a = anchor();
        let on = a.parent_time + T * (h + 1);
        let honest = next_target(&a, h, on, T, HL, limit());
        let drift = next_target(&a, h, on + 120, T, HL, limit());
        // drift/honest <= 2^(120/7200) ~ 1.01162; allow for fixed-point rounding.
        prop_assert!(drift * U256::from(10_000u32) <= honest * U256::from(10_118u32));
    }

    #[test]
    fn emission_closed_form_matches_running_sum(h in 1u64..u64::MAX) {
        let p = ChainParams::mainnet();
        let a = total_issued(&p, h - 1).expect("total");
        let b = total_issued(&p, h).expect("total");
        prop_assert_eq!(a + block_reward(&p, h), b);
        prop_assert!(b <= 21_000_000 * BASE_UNITS_PER_BBC);
    }

    #[test]
    fn base_fee_bounded(parent in 1_000_000_000u128..(1u128 << 96), used in 0u64..=30_000_000) {
        let p = ChainParams::mainnet();
        let n = next_base_fee(&p, parent, used);
        prop_assert!(n >= p.min_base_fee);
        prop_assert!(n <= parent + parent / 8 + 1);
        prop_assert!(n + parent / 8 + 1 >= parent);
    }
}

#[test]
fn work_strictly_decreasing_in_target_samples() {
    let mut prev = work_from_target(U256::from(1u8));
    for s in 1..255usize {
        let w = work_from_target(U256::from(1u8) << s);
        assert!(w < prev, "shift {s}");
        prev = w;
    }
}

fn genesis(p: &ChainParams) -> BlockHeader {
    BlockHeader {
        version: HEADER_VERSION,
        chain_id: p.chain_id,
        height: 0,
        prev_id: Hash32::ZERO,
        timestamp: 1_000_000,
        tx_root: Hash32::ZERO,
        state_root: Hash32::ZERO,
        receipts_root: Hash32::ZERO,
        target: p.pow_limit,
        base_fee: p.min_base_fee,
        gas_used: 0,
        gas_limit: p.block_gas_limit,
        nonce: 0,
        mix_hash: Hash32::ZERO,
    }
}

fn child(p: &ChainParams, a: &AsertAnchor, g: &BlockHeader) -> BlockHeader {
    let mut h = g.clone();
    h.height = 1;
    h.prev_id = g.id();
    h.timestamp = g.timestamp + T;
    h.target = next_target(a, 0, g.timestamp, T, p.asert_half_life_secs, p.pow_limit);
    h.base_fee = next_base_fee(p, g.base_fee, g.gas_used);
    let (n, out) = search(&DevSha3, &h, 0, 100_000)
        .expect("search")
        .expect("found");
    h.nonce = n;
    h.mix_hash = out.mix_hash;
    h
}

#[test]
fn no_header_validates_off_regtest_in_phase1() {
    for p in [ChainParams::mainnet(), ChainParams::testnet()] {
        let pow = verifier_for(&p).expect("verifier");
        let g = genesis(&p);
        let a = AsertAnchor {
            height: 0,
            parent_time: g.timestamp - T,
            target: g.target,
        };
        let mut h = g.clone();
        h.height = 1;
        h.prev_id = g.id();
        h.timestamp = g.timestamp + T;
        h.target = next_target(&a, 0, g.timestamp, T, p.asert_half_life_secs, p.pow_limit);
        let r = validate_header(&p, &a, &g, &h, &[g.timestamp], h.timestamp, pow.as_ref());
        // ProgPoW is now real (T2): the header carries no valid work, so it is rejected by
        // the PoW check (was `NotImplemented` while ProgPoW was a stub).
        // Gate-B review: pin the reason. A "work" failure only; never NotAllowed /
        // NotImplemented / EpochTooHigh, which would mean the verifier was not really run.
        assert!(
            matches!(
                r,
                Err(HeaderError::Pow(
                    PowError::BadMix | PowError::InsufficientWork
                ))
            ),
            "{r:?}"
        );
    }
}

/// R27-L1 (review-27d0059.md), fixed on wave1-crypto-consensus: `validate_header` now
/// checks `pow.binds_to(params)`, so dev SHA3 work handed in with mainnet params is
/// rejected (`HeaderError::PowMismatch`). Was an ignored GAP test.
#[test]
fn dev_pow_cannot_validate_mainnet_headers_even_if_passed_in() {
    let mut p = ChainParams::mainnet();
    p.pow_limit = U256::MAX >> 1; // make dev-PoW search instant; network stays Mainnet
    let g = genesis(&p);
    let a = AsertAnchor {
        height: 0,
        parent_time: g.timestamp - T,
        target: g.target,
    };
    let h = child(&p, &a, &g);
    let r = validate_header(&p, &a, &g, &h, &[g.timestamp], h.timestamp, &DevSha3);
    assert_eq!(
        r,
        Err(HeaderError::PowMismatch),
        "mainnet header with dev PoW"
    );
}

#[test]
fn regtest_child_valid_and_every_field_tamper_rejected() {
    let p = ChainParams::regtest();
    let g = genesis(&p);
    let a = AsertAnchor {
        height: 0,
        parent_time: g.timestamp - T,
        target: g.target,
    };
    let h = child(&p, &a, &g);
    let ok =
        |x: &BlockHeader| validate_header(&p, &a, &g, x, &[g.timestamp], h.timestamp, &DevSha3);
    assert_eq!(ok(&h), Ok(()));
    // Flip every byte of the encoded header (except nonce/mix, covered by PoW) and require
    // rejection: no header field is unchecked or outside the PoW pre-image.
    use bbc_types::encode::Canonical;
    let bytes = h.to_canonical_bytes();
    let pow_fields = 8 + 32;
    for i in 0..bytes.len() - pow_fields {
        let mut b = bytes.clone();
        b[i] ^= 0x01;
        if let Ok(x) = BlockHeader::from_canonical_bytes(&b) {
            let r = ok(&x);
            // tx_root/state_root/receipts_root are only checked against the body at block
            // execution; here they must at least break the PoW.
            assert!(r.is_err(), "byte {i} tamper accepted");
        }
    }
}
