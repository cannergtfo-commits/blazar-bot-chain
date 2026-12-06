#![no_main]
//! T2: ProgPoW header verification with the BBC configuration on hostile input.
//!
//! Properties:
//! * never panics for any height (including far beyond `MAX_EPOCH`), nonce, mix, target;
//! * `verify` is consistent with `evaluate`: it accepts iff the recomputed mix equals the
//!   header's mix and the value is <= target (a claimed mix whose implied value exceeds
//!   the target is `InsufficientWork` before the mix is bound, R-FE-M1); and the returned value is the evaluated one;
//! * a header whose mix was copied from the evaluation but whose target is below the
//!   value is `InsufficientWork`, never accepted.
//!
//! Heights for full evaluation are kept in epochs 0-1 so the (3 GiB-DAG, 48 MiB) light
//! caches are built once; other heights exercise the epoch-cap refusal path.
use bbc_crypto::Hash32;
use bbc_pow::{PowAlgorithm, PowError, ProgPow094, progpow};
use bbc_types::header::HEADER_VERSION;
use bbc_types::{BlockHeader, U256};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 8 + 8 + 32 + 32 + 32 + 1 {
        return;
    }
    let u64_at = |i: usize| u64::from_le_bytes(data[i..i + 8].try_into().unwrap_or([0; 8]));
    let b32 = |i: usize| -> [u8; 32] { data[i..i + 32].try_into().unwrap_or([0; 32]) };
    let raw_height = u64_at(0);
    let nonce = u64_at(8);
    let pre = b32(16);
    let mix = b32(48);
    let target = U256::from_be_bytes(b32(80));
    let flags = data[112];

    let algo = ProgPow094::default();
    let epoch_len = progpow::BBC.params.epoch_length;
    let height = if flags & 1 == 0 {
        raw_height % (2 * epoch_len)
    } else {
        // Anything, mostly far-future epochs: must fail closed or evaluate, not panic.
        let h = raw_height;
        if progpow::epoch_of(&progpow::BBC, h).is_ok() && h >= 2 * epoch_len {
            return; // valid but expensive epoch: skip to keep the run fast
        }
        h
    };

    let header = BlockHeader {
        version: HEADER_VERSION,
        chain_id: 0xBBC0_0001,
        height,
        prev_id: Hash32(pre),
        timestamp: nonce.rotate_left(17),
        tx_root: Hash32::ZERO,
        state_root: Hash32::ZERO,
        receipts_root: Hash32::ZERO,
        target,
        base_fee: 0,
        gas_used: 0,
        gas_limit: 0,
        nonce,
        mix_hash: Hash32(mix),
    };
    let ev = algo.evaluate(&header.pow_preimage_hash(), height, nonce);
    let v = algo.verify(&header);
    match ev {
        Err(e) => {
            assert_eq!(e, PowError::EpochTooHigh);
            assert_eq!(v, Err(PowError::EpochTooHigh));
        }
        Ok(out) => {
            // R-FE-M1 order: the claimed-mix target check runs before the mix is bound.
            let claimed = algo.claimed_value(&header);
            let expect = if claimed.is_some_and(|c| c > header.target) {
                Err(PowError::InsufficientWork)
            } else if out.mix_hash != header.mix_hash {
                Err(PowError::BadMix)
            } else if out.value > header.target {
                Err(PowError::InsufficientWork)
            } else {
                Ok(out.value)
            };
            assert_eq!(v, expect);
            // Correct mix: accepted iff value <= target.
            let mut h2 = header.clone();
            h2.mix_hash = out.mix_hash;
            let pre2 = h2.pow_preimage_hash();
            if pre2 == header.pow_preimage_hash() {
                let r = algo.verify(&h2);
                if out.value > target {
                    assert_eq!(r, Err(PowError::InsufficientWork));
                } else {
                    assert_eq!(r, Ok(out.value));
                }
            }
        }
    }
});
