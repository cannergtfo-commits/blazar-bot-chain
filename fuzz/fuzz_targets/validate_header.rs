#![no_main]
//! Contextual header validation on hostile input.
//!
//! Properties: never panics; anything accepted on regtest really is a child of the parent
//! with the ASERT target and valid dev PoW; and in Phase 1 **no header validates on
//! mainnet or testnet** (ProgPoW stub fails closed).
use bbc_consensus::difficulty::{AsertAnchor, next_target};
use bbc_consensus::validate::validate_header;
use bbc_pow::verifier_for;
use bbc_types::encode::Canonical;
use bbc_types::{BlockHeader, ChainParams};
use libfuzzer_sys::fuzz_target;

const HDR: usize = 4 + 4 + 8 + 32 + 8 + 32 * 3 + 32 + 16 + 8 + 8 + 8 + 32;

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 * HDR + 8 {
        return;
    }
    let (a, rest) = data.split_at(HDR);
    let (b, rest) = rest.split_at(HDR);
    let (now, times) = rest.split_at(8);
    let (Ok(parent), Ok(child)) = (
        BlockHeader::from_canonical_bytes(a),
        BlockHeader::from_canonical_bytes(b),
    ) else {
        return;
    };
    let now = u64::from_le_bytes(now.try_into().unwrap_or([0; 8]));
    let recent: Vec<u64> = times
        .chunks_exact(8)
        .take(11)
        .map(|c| u64::from_le_bytes(c.try_into().unwrap_or([0; 8])))
        .collect();
    for p in [
        ChainParams::regtest(),
        ChainParams::testnet(),
        ChainParams::mainnet(),
    ] {
        let Ok(pow) = verifier_for(&p) else { continue };
        let anchor = AsertAnchor {
            height: 0,
            parent_time: parent.timestamp.saturating_sub(p.target_block_time_secs),
            target: p.pow_limit,
        };
        let r = validate_header(&p, &anchor, &parent, &child, &recent, now, pow.as_ref());
        if r.is_ok() {
            assert_eq!(
                p.network,
                bbc_types::Network::Regtest,
                "header validated off regtest"
            );
            assert_eq!(Some(child.height), parent.height.checked_add(1));
            assert_eq!(child.prev_id, parent.id());
            assert_eq!(child.chain_id, p.chain_id);
            assert!(child.gas_used <= child.gas_limit);
            assert_eq!(
                child.target,
                next_target(
                    &anchor,
                    parent.height,
                    parent.timestamp,
                    p.target_block_time_secs,
                    p.asert_half_life_secs,
                    p.pow_limit
                )
            );
            assert!(pow.verify(&child).is_ok());
        }
    }
});
