#![no_main]
//! ML-DSA-65 verification through `bbc_crypto::verify_signature`.
//!
//! Properties:
//! * never panics on arbitrary scheme ids, key, message, context and signature bytes;
//! * strong unforgeability smoke test: any change to a known-good (pk, msg, ctx, sig)
//!   tuple must fail verification. A mutated signature that still verifies would be a
//!   signature-malleability finding (FIPS 204 hint-encoding strictness) and crashes here.
use bbc_crypto::sig::signing::MlDsa65Keypair;
use bbc_crypto::sig::{ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN, SigScheme, contexts, verify_signature};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

struct Fixture {
    pk: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        // Public test-only seed; not a real key.
        let kp = MlDsa65Keypair::from_seed(&[0x42; 32]);
        let msg = vec![0x11; 32];
        let sig = kp
            .sign_deterministic(&msg, contexts::TX)
            .unwrap_or_default();
        Fixture {
            pk: kp.public_key(),
            msg,
            sig,
        }
    })
}

/// Fill `len` bytes by cycling `src` (or zeros if empty).
fn cycle(src: &[u8], len: usize) -> Vec<u8> {
    if src.is_empty() {
        return vec![0; len];
    }
    src.iter().copied().cycle().take(len).collect()
}

/// Apply (u16 index, u8 xor) edits from `edits` to `buf`.
fn mutate(buf: &mut [u8], edits: &[u8]) {
    for e in edits.chunks_exact(3) {
        let idx = usize::from(u16::from_le_bytes([e[0], e[1]])) % buf.len();
        buf[idx] ^= e[2];
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let f = fixture();
    assert_eq!(f.sig.len(), ML_DSA_65_SIG_LEN);
    match mode % 5 {
        // Arbitrary everything, any lengths.
        0 => {
            let scheme = rest.first().copied().unwrap_or(0);
            let third = rest.len() / 3;
            let (a, b) = rest.split_at(third);
            let (c, d) = b.split_at(b.len() / 2);
            if let Ok(s) = SigScheme::from_id(scheme) {
                let _ = verify_signature(s, a, c, contexts::TX, d);
                let _ = verify_signature(s, a, c, a, d);
            }
        }
        // Correct lengths, arbitrary bytes: reaches the ML-DSA decoder and verifier.
        1 => {
            let pk = cycle(rest, ML_DSA_65_PK_LEN);
            let sig = cycle(rest.get(rest.len() / 2..).unwrap_or(&[]), ML_DSA_65_SIG_LEN);
            let r = verify_signature(SigScheme::MlDsa65, &pk, &f.msg, contexts::TX, &sig);
            assert!(r.is_err(), "random signature verified");
        }
        // Mutated known-good signature must fail.
        2 => {
            let mut sig = f.sig.clone();
            mutate(&mut sig, rest);
            if sig != f.sig {
                let r = verify_signature(SigScheme::MlDsa65, &f.pk, &f.msg, contexts::TX, &sig);
                assert!(
                    r.is_err(),
                    "mutated ML-DSA signature verified (malleability)"
                );
            }
        }
        // Mutated public key must fail.
        3 => {
            let mut pk = f.pk.clone();
            mutate(&mut pk, rest);
            if pk != f.pk {
                let r = verify_signature(SigScheme::MlDsa65, &pk, &f.msg, contexts::TX, &f.sig);
                assert!(
                    r.is_err(),
                    "signature verified under a different public key"
                );
            }
        }
        // Different message or context must fail (domain separation).
        _ => {
            let split = usize::from(rest.first().copied().unwrap_or(0)).min(rest.len());
            let (ctx, msg) = rest.split_at(split);
            if ctx != contexts::TX || msg != f.msg.as_slice() {
                let r = verify_signature(SigScheme::MlDsa65, &f.pk, msg, ctx, &f.sig);
                assert!(r.is_err(), "signature verified for another message/context");
            }
        }
    }
});
