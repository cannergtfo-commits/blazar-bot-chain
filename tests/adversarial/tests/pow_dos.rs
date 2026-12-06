//! Gate-B review (review-fedaba3.md, item 6): ProgPoW verification cost and the
//! old-epoch cache-build DoS surface.
//!
//! * `final_hash_is_checkable_from_the_claimed_mix_without_an_epoch_context` shows the
//!   cheap pre-check is sound for 0.9.4 (final = Keccak-f800(hash_init ‖ mix)): a node can
//!   reject a header whose claimed mix does not meet the target **before** building any
//!   light cache. Recommended (R-FE-M1) as the first PoW step.
//! * The ignored `measure_*` tests print build/verify costs for the proposed parameters.

use bbc_pow::progpow::{self, BBC, keccak_f800_progpow};
use std::time::Instant;

fn words(b: &[u8; 32]) -> [u32; 8] {
    let mut w = [0u32; 8];
    for (i, x) in w.iter_mut().enumerate() {
        *x = u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
    }
    w
}

fn bytes(w: &[u32; 8]) -> [u8; 32] {
    let mut b = [0u8; 32];
    for (i, x) in w.iter().enumerate() {
        b[4 * i..4 * i + 4].copy_from_slice(&x.to_le_bytes());
    }
    b
}

/// Keccak-f800(header ‖ nonce) with the 0.9.4 (published-vector) layout: no padding.
fn hash_init(header: &[u8; 32], nonce: u64) -> [u32; 8] {
    let mut st = [0u32; 25];
    st[..8].copy_from_slice(&words(header));
    st[8] = nonce as u32;
    st[9] = (nonce >> 32) as u32;
    keccak_f800_progpow(st)
}

/// The cheap check: final hash from hash_init and the *claimed* mix only.
fn final_from_claimed_mix(header: &[u8; 32], nonce: u64, mix: &[u8; 32]) -> [u8; 32] {
    let mut st = [0u32; 25];
    st[..8].copy_from_slice(&hash_init(header, nonce));
    st[8..16].copy_from_slice(&words(mix));
    bytes(&keccak_f800_progpow(st))
}

#[test]
fn final_hash_is_checkable_from_the_claimed_mix_without_an_epoch_context() {
    for (height, nonce, hdr) in [
        (0u64, 0u64, [7u8; 32]),
        (3, 1, [9; 32]),
        (14_999, 0x1234_5678_9abc_def0, [0xA5; 32]),
    ] {
        let r = progpow::evaluate(&BBC, height, &hdr, nonce).expect("evaluate");
        assert_eq!(bytes(&hash_init(&hdr, nonce)), r.hash_init);
        assert_eq!(
            final_from_claimed_mix(&hdr, nonce, &r.mix_hash),
            r.final_hash
        );
    }
}

#[test]
#[ignore = "measurement: run with --release --ignored --nocapture"]
fn measure_light_cache_build_and_verify() {
    let t = Instant::now();
    let ctx = progpow::context_for(&BBC, 0).expect("ctx");
    let build = t.elapsed();
    let t = Instant::now();
    let n = 20u64;
    for nonce in 0..n {
        let _ = progpow::hash(&ctx, 1, &[3u8; 32], nonce);
    }
    let per = t.elapsed() / n as u32;
    let t = Instant::now();
    for nonce in 0..10_000u64 {
        let _ = final_from_claimed_mix(&[3u8; 32], nonce, &[0u8; 32]);
    }
    let pre = t.elapsed() / 10_000;
    println!(
        "BBC epoch-0 light cache build {build:?}; light verify {per:?}/header; claimed-mix pre-check {pre:?}"
    );
    // Thrash: 4 distinct epochs cycle through a 3-slot FIFO, so every call rebuilds.
    let t = Instant::now();
    for h in [15_000u64, 30_000, 45_000, 0] {
        let _ = progpow::evaluate(&BBC, h, &[1u8; 32], 0).expect("eval");
    }
    println!("4 epoch switches (cache thrash) {:?}", t.elapsed());
}
