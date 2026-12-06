#![no_main]
//! T1: differential ML-DSA-65 verification, `bbc_crypto::verify_signature` (RustCrypto
//! `ml-dsa`, the consensus path) vs `libcrux-ml-dsa` 0.0.12 (portable; post
//! RUSTSEC-2026-0076/0077 fixes). Any accept/reject disagreement crashes.
//!
//! Inputs are mutations of a known-good tuple (so the fuzzer reaches the deep verify
//! paths: hint decoding, norm checks, challenge comparison), plus fully arbitrary bytes.
use bbc_crypto::sig::signing::MlDsa65Keypair;
use bbc_crypto::sig::{SigScheme, verify_signature};
use libcrux_ml_dsa::ml_dsa_65 as lc;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

struct Fixture {
    pk: [u8; 1952],
    sig: [u8; 3309],
}

const MSG: &[u8] = b"bbc differential fuzz";
const CTX: &[u8] = b"BBC/v1/tx";

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        // Public test-only seed; not a real key.
        let kp = MlDsa65Keypair::from_seed(&[0x5A; 32]);
        let sig = kp.sign_deterministic(MSG, CTX).unwrap_or_default();
        Fixture {
            pk: kp.public_key().try_into().unwrap_or([0; 1952]),
            sig: sig.try_into().unwrap_or([0; 3309]),
        }
    })
}

fn both(pk: &[u8; 1952], msg: &[u8], ctx: &[u8], sig: &[u8; 3309]) {
    let a = verify_signature(SigScheme::MlDsa65, pk, msg, ctx, sig).is_ok();
    let b = lc::verify(
        &lc::MLDSA65VerificationKey::new(*pk),
        msg,
        ctx,
        &lc::MLDSA65Signature::new(*sig),
    )
    .is_ok();
    assert_eq!(a, b, "ml-dsa vs libcrux disagreement");
}

fuzz_target!(|data: &[u8]| {
    let f = fixture();
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 4 {
        // Sparse edits to the good signature: (offset u16, xor byte) pairs.
        0 => {
            let mut sig = f.sig;
            for c in rest.chunks_exact(3).take(16) {
                let off = usize::from(u16::from_le_bytes([c[0], c[1]])) % sig.len();
                sig[off] ^= c[2];
            }
            both(&f.pk, MSG, CTX, &sig);
        }
        // Overwrite the tail (hint encoding region) with fuzzer bytes.
        1 => {
            let mut sig = f.sig;
            let n = rest.len().min(80);
            let start = sig.len() - n;
            sig[start..].copy_from_slice(&rest[..n]);
            both(&f.pk, MSG, CTX, &sig);
        }
        // Sparse edits to the public key.
        2 => {
            let mut pk = f.pk;
            for c in rest.chunks_exact(3).take(16) {
                let off = usize::from(u16::from_le_bytes([c[0], c[1]])) % pk.len();
                pk[off] ^= c[2];
            }
            both(&pk, MSG, CTX, &f.sig);
        }
        // Arbitrary message / context against the good signature.
        _ => {
            let (ctx, msg) = rest.split_at(rest.len().min(usize::from(rest.first().copied().unwrap_or(0))));
            if ctx.len() <= 255 {
                both(&f.pk, msg, ctx, &f.sig);
            }
        }
    }
});
