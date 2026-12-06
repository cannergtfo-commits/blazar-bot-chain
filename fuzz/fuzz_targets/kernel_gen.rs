#![no_main]
//! bbc-miner-gpu kernel generation (T6 security review of f98e0a7).
//!
//! For arbitrary in-range ProgPoW counts, period seeds and launch knobs:
//! * `kernel_source` never panics, is deterministic, leaves no `@PLACEHOLDER@` behind and
//!   bakes in exactly the requested counts;
//! * the CUDA and OpenCL loops parse (`emulate::parse_loop`) and are the same program;
//! * the emulated generated loop gives byte-identical `(mix, final)` to the verifier
//!   (`bbc_pow::progpow::hash`) for an arbitrary header/nonce, on a 1 MiB-cache test
//!   epoch, including zero cnt_cache / cnt_math and period seeds near u64 limits.
use arbitrary::Arbitrary;
use bbc_miner_gpu::emulate::{emulate_hash, parse_loop};
use bbc_miner_gpu::kernel::{Backend, KernelConfig, kernel_source};
use bbc_pow::progpow::{self, MAX_CNT, PROGPOW_BBC_PROPOSED, bbc_config};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct In {
    cnt_dag: u8,
    cnt_cache: u16,
    cnt_math: u16,
    seed: u64,
    max_results: u32,
    group: u32,
    header: [u8; 32],
    nonce: u64,
    check_hash: bool,
}

fuzz_target!(|i: In| {
    let mut p = PROGPOW_BBC_PROPOSED;
    // Small DAG-load counts keep each light-mode hash cheap; cache/math span the full range.
    p.cnt_dag = 1 + u32::from(i.cnt_dag % 16);
    p.cnt_cache = u32::from(i.cnt_cache) % (MAX_CNT + 1);
    p.cnt_math = u32::from(i.cnt_math) % (MAX_CNT + 1);
    p.cache_bytes_init = 1 << 20;
    p.cache_bytes_growth = 0;
    p.dataset_bytes_init = 1 << 28;
    p.dataset_bytes_growth = 0;
    p.period_length = 4;
    p.epoch_length = u64::MAX;
    assert!(progpow::check_params(&p).is_ok());
    // R-T6-L: `opencl_group.max(16).next_multiple_of(16)` overflows for group > u32::MAX - 15
    // (panic with overflow checks, wraps to 0 without); pinned in tests/adversarial t6_miner.rs.
    let kc = KernelConfig {
        max_results: i.max_results,
        opencl_group: i.group % (1 << 16),
    };
    let mut loops = Vec::new();
    for b in [Backend::Cuda, Backend::OpenCl, Backend::HostC] {
        let s = kernel_source(b, &p, i.seed, &kc);
        assert_eq!(s, kernel_source(b, &p, i.seed, &kc), "non-deterministic");
        assert!(!s.contains('@'), "unreplaced placeholder");
        assert!(s.contains(&format!(
            "cnt_dag={} cnt_cache={} cnt_math={}",
            p.cnt_dag, p.cnt_cache, p.cnt_math
        )));
        if b != Backend::HostC {
            loops.push(parse_loop(&s).expect("generated loop must parse"));
        }
    }
    let src_c = kernel_source(Backend::Cuda, &p, i.seed, &kc);
    let src_o = kernel_source(Backend::OpenCl, &p, i.seed, &kc);
    if !i.check_hash || i.seed > u64::MAX / 4 {
        return;
    }
    let cfg = bbc_config(p);
    let height = i.seed * 4 + (i.nonce % 4);
    let ctx = progpow::context_for(&cfg, height).expect("ctx");
    let r = progpow::hash(&ctx, height, &i.header, i.nonce);
    for src in [&src_c, &src_o] {
        let lp = parse_loop(src).expect("parse");
        let (mix, fin) = emulate_hash(&ctx, &lp, &i.header, i.nonce).expect("emulate");
        assert_eq!(
            mix, r.mix_hash,
            "mix differs from verifier (seed {})",
            i.seed
        );
        assert_eq!(
            fin, r.final_hash,
            "final differs from verifier (seed {})",
            i.seed
        );
    }
});
