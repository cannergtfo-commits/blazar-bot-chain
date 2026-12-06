//! ML-DSA-65 conformance (security review R27-M1):
//! 1. NIST ACVP keyGen / sigGen / sigVer vectors (`tests/vectors`, see SOURCE.md),
//!    run through `bbc-crypto` where the path exists (external/pure with context) and
//!    through `ml-dsa` internals otherwise; keyGen is cross-checked against libcrux too.
//! 2. Differential testing against `libcrux-ml-dsa` 0.0.12 (portable backend; after the
//!    RUSTSEC-2026-0076/0077 fixes in 0.0.8 and the AVX2 fixes in 0.0.9).
//! 3. 10^4 random / mutated invalid signatures never panic and never verify.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    deprecated
)]

use bbc_crypto::{CryptoError, SigScheme, verify_signature};
use libcrux_ml_dsa::ml_dsa_65 as lc;
use ml_dsa::{B32, ExpandedSigningKey, MlDsa65, Signature, VerifyingKey};

fn hex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn rows(text: &'static str) -> impl Iterator<Item = Vec<&'static str>> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split(' ').collect())
}

/// Key pair via `ml-dsa` directly (the `signing` module is feature-gated in the crate).
struct Kp(ExpandedSigningKey<MlDsa65>);
impl Kp {
    fn from_seed(seed: &[u8; 32]) -> Self {
        Kp(ExpandedSigningKey::<MlDsa65>::from_seed(&B32::from(*seed)))
    }
    fn public_key(&self) -> Vec<u8> {
        self.0.verifying_key().encode().as_slice().to_vec()
    }
    fn sign_deterministic(&self, m: &[u8], c: &[u8]) -> Result<Vec<u8>, ()> {
        self.0
            .sign_deterministic(m, c)
            .map(|s| s.encode().as_slice().to_vec())
            .map_err(|_| ())
    }
}

fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
    v.try_into().unwrap()
}

/// The vector files cannot be swapped silently: pinned SHA3-256 (also listed in
/// `vectors/SOURCE.md`). Regenerate only through a reviewed commit.
#[test]
fn vector_files_match_pinned_hashes() {
    use sha3::{Digest, Sha3_256};
    let pins: [(&str, &str, &str); 3] = [
        (
            "keygen",
            include_str!("vectors/mldsa65_keygen.txt"),
            "32619d850795bbde4becc2ffb5e4df4b5fc7e6f66f98e42bf80984526fa5ed62",
        ),
        (
            "siggen",
            include_str!("vectors/mldsa65_siggen.txt"),
            "64633a3ee06b9ff9a01eb7ecf481595d9ecc90052f891f15f6208a731f4bdf89",
        ),
        (
            "sigver",
            include_str!("vectors/mldsa65_sigver.txt"),
            "0045397dda7132e6b3827e4cd7f9804b06bc500906f7b5b3ba10bbc169cd1d19",
        ),
    ];
    for (name, text, want) in pins {
        let got: String = Sha3_256::digest(text.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(got, want, "{name} vector file changed");
    }
}

#[test]
fn acvp_keygen() {
    let mut n = 0;
    for r in rows(include_str!("vectors/mldsa65_keygen.txt")) {
        let (seed, pk, sk) = (hex(r[1]), hex(r[2]), hex(r[3]));
        let kp = Kp::from_seed(&arr(&seed));
        assert_eq!(kp.public_key(), pk, "tcId {}", r[0]);
        let esk = ExpandedSigningKey::<MlDsa65>::from_seed(&B32::from(arr::<32>(&seed)));
        assert_eq!(esk.to_expanded().as_slice(), sk.as_slice(), "tcId {}", r[0]);
        // Second implementation agrees on the same vectors.
        let l = lc::generate_key_pair(arr(&seed));
        assert_eq!(l.verification_key.as_slice(), pk.as_slice());
        assert_eq!(l.signing_key.as_slice(), sk.as_slice());
        n += 1;
    }
    assert_eq!(n, 25);
}

#[test]
fn acvp_siggen() {
    let mut n = 0;
    for r in rows(include_str!("vectors/mldsa65_siggen.txt")) {
        let (iface, det, tc) = (r[1], r[2] == "1", r[3]);
        let (sk, msg, ctx, rnd, want) = (hex(r[4]), hex(r[5]), hex(r[6]), hex(r[7]), hex(r[8]));
        let esk = ExpandedSigningKey::<MlDsa65>::from_expanded(&arr::<4032>(&sk).into());
        let rnd: [u8; 32] = if det { [0; 32] } else { arr(&rnd) };
        let sig = match iface {
            "external" => {
                // FIPS 204 Algorithm 2: M' = 0 || |ctx| || ctx || M.
                let hdr = [0u8, ctx.len() as u8];
                let s = esk.sign_internal(&[&hdr, &ctx, &msg], &B32::from(rnd));
                if det {
                    // The public deterministic API gives the same bytes.
                    let d = esk.sign_deterministic(&msg, &ctx).unwrap();
                    assert_eq!(d.encode().as_slice(), s.encode().as_slice(), "tcId {tc}");
                }
                s
            }
            "internal" => esk.sign_internal(&[&msg], &B32::from(rnd)),
            other => panic!("{other}"),
        };
        assert_eq!(sig.encode().as_slice(), want.as_slice(), "tcId {tc}");
        n += 1;
    }
    assert_eq!(n, 60);
}

#[test]
fn acvp_sigver() {
    let (mut pass, mut fail) = (0, 0);
    for r in rows(include_str!("vectors/mldsa65_sigver.txt")) {
        let (iface, tc, expected) = (r[1], r[2], r[3] == "1");
        let (pk, msg, ctx, sig) = (hex(r[4]), hex(r[5]), hex(r[6]), hex(r[7]));
        let got = match iface {
            // The exact consensus path.
            "external" => verify_signature(SigScheme::MlDsa65, &pk, &msg, &ctx, &sig).is_ok(),
            "internal" => {
                let vk = VerifyingKey::<MlDsa65>::decode(&arr::<1952>(&pk).into());
                match Signature::<MlDsa65>::try_from(sig.as_slice()) {
                    Ok(s) => vk.verify_internal(&msg, &s),
                    Err(_) => false,
                }
            }
            other => panic!("{other}"),
        };
        assert_eq!(got, expected, "tcId {tc}");
        if iface == "external" && sig.len() == 3309 {
            let l = lc::verify(
                &lc::MLDSA65VerificationKey::new(arr(&pk)),
                &msg,
                &ctx,
                &lc::MLDSA65Signature::new(arr(&sig)),
            );
            assert_eq!(l.is_ok(), expected, "libcrux tcId {tc}");
        }
        if expected { pass += 1 } else { fail += 1 }
    }
    assert_eq!((pass, fail), (6, 24));
}

/// Small deterministic PRNG (splitmix64) so failures reproduce.
struct Rng(u64);
impl Rng {
    fn u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.u64() % n as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.u64() as u8).collect()
    }
}

/// One differential case: keygen, sign (both deterministic and with the same rnd), verify
/// valid + mutated signatures; the two implementations must agree on every bit.
fn differential_case(rng: &mut Rng) {
    let seed: [u8; 32] = arr(&rng.bytes(32));
    let ours = Kp::from_seed(&seed);
    let theirs = lc::generate_key_pair(seed);
    let pk = ours.public_key();
    assert_eq!(pk.as_slice(), theirs.verification_key.as_slice());

    let ml = rng.below(300);
    let msg = rng.bytes(ml);
    let cl = rng.below(64);
    let ctx = rng.bytes(cl);
    let rnd: [u8; 32] = if rng.below(2) == 0 {
        [0; 32]
    } else {
        arr(&rng.bytes(32))
    };
    let esk = ExpandedSigningKey::<MlDsa65>::from_seed(&B32::from(seed));
    let hdr = [0u8, ctx.len() as u8];
    let s1 = esk.sign_internal(&[&hdr, &ctx, &msg], &B32::from(rnd));
    let s1 = s1.encode().as_slice().to_vec();
    let s2 = lc::sign(&theirs.signing_key, &msg, &ctx, rnd).unwrap();
    assert_eq!(s1.as_slice(), s2.as_slice(), "signatures differ");

    let lc_vk = &theirs.verification_key;
    let agree = |m: &[u8], c: &[u8], s: &[u8]| {
        let a = verify_signature(SigScheme::MlDsa65, &pk, m, c, s).is_ok();
        let b = lc::verify(lc_vk, m, c, &lc::MLDSA65Signature::new(arr(s))).is_ok();
        assert_eq!(a, b, "verify disagreement");
        a
    };
    assert!(agree(&msg, &ctx, &s1));
    // Mutations: flip a bit anywhere (c~, z or hint region), wrong msg, wrong ctx.
    let mut m = s1.clone();
    let i = rng.below(m.len());
    m[i] ^= 1 << rng.below(8);
    assert!(!agree(&msg, &ctx, &m));
    let mut m = s1.clone();
    let i = 3309 - 1 - rng.below(61); // hint encoding (omega + k bytes)
    m[i] = rng.u64() as u8;
    let _ = agree(&msg, &ctx, &m);
    let mut msg2 = msg.clone();
    msg2.push(1);
    assert!(!agree(&msg2, &ctx, &s1));
    if ctx.len() < 255 {
        let mut ctx2 = ctx.clone();
        ctx2.push(0);
        assert!(!agree(&msg, &ctx2, &s1));
    }
}

/// 10^3 keys x (sign + 5 verifies) in the debug `cargo test` (debug builds of the crypto
/// crates are ~7x slower). `scripts/ci.sh` additionally runs **10^4 as a required step in
/// release mode** (`BBC_DIFF_CASES=10000`, ~40 s); the ignored test below runs 10^5 in
/// release CI.
#[test]
fn differential_vs_libcrux() {
    let n: u64 = std::env::var("BBC_DIFF_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1_000);
    let mut rng = Rng(0xBBC0_0001);
    for _ in 0..n {
        differential_case(&mut rng);
    }
}

/// I-FE-2: the production (hedged) `bbc-crypto` signer's output must verify under the
/// independent implementation too, not only the deterministic internal path.
#[cfg(feature = "signing")]
#[test]
fn hedged_bbc_crypto_signatures_verify_under_libcrux() {
    use bbc_crypto::sig::signing::MlDsa65Keypair;
    let mut rng = Rng(0xBBC0_0004);
    for _ in 0..200 {
        let seed: [u8; 32] = arr(&rng.bytes(32));
        let kp = MlDsa65Keypair::from_seed(&seed);
        let ml = rng.below(200);
        let msg = rng.bytes(ml);
        let sig = kp.sign(&msg, b"BBC/v1/tx").unwrap();
        let vk = lc::MLDSA65VerificationKey::new(arr(&kp.public_key()));
        assert!(
            lc::verify(
                &vk,
                &msg,
                b"BBC/v1/tx",
                &lc::MLDSA65Signature::new(arr(&sig))
            )
            .is_ok()
        );
    }
}

#[test]
#[ignore = "long: 10^5 differential cases"]
fn differential_vs_libcrux_long() {
    let mut rng = Rng(0xBBC0_0002);
    for _ in 0..100_000 {
        differential_case(&mut rng);
    }
}

/// 10^4 random invalid signatures (random bytes, wrong lengths, random keys, mutated
/// valid signatures) never panic and never verify.
#[test]
fn invalid_signatures_never_panic() {
    let kp = Kp::from_seed(&[0x11; 32]);
    let pk = kp.public_key();
    let good = kp.sign_deterministic(b"msg", b"BBC/v1/tx").unwrap();
    let mut rng = Rng(0xBBC0_0003);
    for i in 0..10_000u32 {
        let (key, sig): (Vec<u8>, Vec<u8>) = match i % 5 {
            0 => (pk.clone(), rng.bytes(3309)),
            1 => {
                let l = rng.below(8000);
                (pk.clone(), rng.bytes(l))
            }
            2 => (rng.bytes(1952), good.clone()),
            3 => {
                let mut s = good.clone();
                for _ in 0..1 + rng.below(8) {
                    let j = rng.below(s.len());
                    s[j] = rng.u64() as u8;
                }
                (pk.clone(), s)
            }
            _ => {
                // All-0xFF / all-zero hint regions and saturated coefficients.
                let mut s = good.clone();
                let fill = if rng.below(2) == 0 { 0xFF } else { 0x00 };
                let start = rng.below(s.len());
                for b in &mut s[start..] {
                    *b = fill;
                }
                (pk.clone(), s)
            }
        };
        let r = verify_signature(SigScheme::MlDsa65, &key, b"msg", b"BBC/v1/tx", &sig);
        if sig != good || key != pk {
            assert!(r.is_err(), "case {i} verified");
        }
        if sig.len() != 3309 {
            assert_eq!(r, Err(CryptoError::BadSignatureLength));
        }
    }
}
