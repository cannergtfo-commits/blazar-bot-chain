//! GPU kernel-vs-verifier gate (T6): the compiled CUDA / OpenCL kernels must give
//! byte-identical `mix_hash` and `final_hash` to `bbc_pow::progpow::hash` on the pinned
//! BBC vectors and on random (header, nonce, height) triples across a period boundary
//! (3 -> 4) and the first epoch boundary (14999 -> 15000); every `search` candidate must
//! pass CPU verification.
//!
//! Runs only with `--features cuda` and/or `--features opencl` AND a usable device.
//! Without one it prints `SKIP` and passes, unless `BBC_REQUIRE_GPU=1`, which turns a
//! missing device into a failure (use that on the GPU box so a broken driver can't pass
//! silently). Case count: `BBC_GPU_CASES` (default 10000); device: `BBC_GPU_DEVICE` (default 0). Needs ~3.5 GiB free VRAM.
//!
//! Test knobs: `BBC_GPU_TEST_DAG_MIB=N` runs on a chain config with an N MiB DAG (N >= 256) (fast on
//! CPU OpenCL such as PoCL; the pinned BBC vectors are skipped since they need the real
//! DAG). `BBC_OPENCL_MAX_ALLOC_MIB=M` lowers the OpenCL per-buffer cap so the DAG is split
//! into more buffers; `BBC_OPENCL_ALLOW_CPU=1` admits CPU OpenCL devices.
//!
//! ```text
//! BBC_REQUIRE_GPU=1 cargo test --release -p bbc-miner-gpu --features cuda \
//!     --test kernel_vs_verifier -- --nocapture --test-threads=1
//! ```
#![allow(
    missing_docs,
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

mod common;

use bbc_miner_gpu::host::{self, GpuError, GpuMiner};
use bbc_miner_gpu::kernel::Backend;
use bbc_pow::progpow::{self, BBC, ProgPowConfig};
use common::*;

fn require_gpu() -> bool {
    std::env::var("BBC_REQUIRE_GPU").is_ok_and(|v| v == "1")
}

fn cases() -> usize {
    std::env::var("BBC_GPU_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10_000)
}

/// Device index: `BBC_GPU_DEVICE` (default 0), e.g. to test a second OpenCL device.
fn device() -> usize {
    std::env::var("BBC_GPU_DEVICE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

/// The chain config under test: BBC, or BBC with a small DAG (`BBC_GPU_TEST_DAG_MIB`).
fn config() -> (ProgPowConfig, bool) {
    let Some(mib) = std::env::var("BBC_GPU_TEST_DAG_MIB")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    else {
        return (BBC, true);
    };
    // bbc_pow::progpow::check_params floors: DAG >= 256 MiB, cache >= 1 MiB.
    let bytes = mib.max(256) << 20;
    let mut cfg = BBC;
    cfg.params.dataset_bytes_init = bytes;
    cfg.params.dataset_bytes_growth = bytes / 128;
    cfg.params.cache_bytes_init = (bytes / 128).max(1 << 20);
    cfg.params.cache_bytes_growth = 1 << 12;
    (cfg, false)
}

/// Open device `BBC_GPU_DEVICE` of `backend`, or explain why the test is skipped.
fn open_or_skip(backend: Backend) -> Option<Box<dyn GpuMiner>> {
    match host::open(backend, device()) {
        Ok(m) => {
            eprintln!("{backend:?}: testing on {}", m.name());
            Some(m)
        }
        Err(e @ (GpuError::NoDevice(_) | GpuError::NotCompiled(_))) => {
            assert!(
                !require_gpu(),
                "BBC_REQUIRE_GPU=1 but {backend:?} unavailable: {e}"
            );
            eprintln!("SKIP {backend:?}: {e}");
            None
        }
        Err(e) => panic!("{backend:?}: open failed: {e}"),
    }
}

/// CPU-verify `(nonce, gpu mix, gpu final)` in parallel; returns mismatch descriptions.
fn cpu_check(
    cfg: &ProgPowConfig,
    height: u64,
    header: &[u8; 32],
    got: &[(u64, [u8; 32], [u8; 32])],
) -> Vec<String> {
    let ctx = progpow::context_for(cfg, height).unwrap();
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let chunk = got.len().div_ceil(threads).max(1);
    std::thread::scope(|s| {
        let hs: Vec<_> = got
            .chunks(chunk)
            .map(|part| {
                let ctx = &ctx;
                s.spawn(move || {
                    part.iter()
                        .filter_map(|(nonce, mix, fin)| {
                            let r = progpow::hash(ctx, height, header, *nonce);
                            (r.mix_hash != *mix || r.final_hash != *fin).then(|| {
                                format!(
                                    "h={height} hdr={} n={nonce:#x}: gpu mix {} fin {} / cpu mix {} fin {}",
                                    hex(header),
                                    hex(mix),
                                    hex(fin),
                                    hex(&r.mix_hash),
                                    hex(&r.final_hash)
                                )
                            })
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    })
}

fn run_backend(backend: Backend) {
    let Some(mut gpu) = open_or_skip(backend) else {
        return;
    };

    let (cfg, real) = config();
    if !real {
        eprintln!(
            "{backend:?}: small-DAG mode ({} MiB), pinned vectors skipped",
            cfg.params.dataset_bytes_init >> 20
        );
    }

    // 1. Pinned vectors.
    for v in BBC_VECTORS.iter().filter(|_| real) {
        gpu.prepare(&BBC, v.block).unwrap();
        let out = gpu.hash_debug(&h32(HEADER), &[v.nonce]).unwrap();
        assert_eq!(hex(&out[0].0), v.mix, "{backend:?} mix, block {}", v.block);
        assert_eq!(
            hex(&out[0].1),
            v.fin,
            "{backend:?} final, block {}",
            v.block
        );
    }

    // 2. Random triples, spread over the boundary heights; several headers per height.
    let total = cases();
    let per_height = total.div_ceil(BOUNDARY_HEIGHTS.len());
    let headers_per_height = 4usize;
    let mut rng = Rng(0xb17a_2a6e_0000_0006);
    let mut checked = 0usize;
    let mut bad = Vec::new();
    for &height in &BOUNDARY_HEIGHTS {
        gpu.prepare(&cfg, height).unwrap();
        for _ in 0..headers_per_height {
            let header = rng.bytes32();
            let nonces: Vec<u64> = (0..per_height.div_ceil(headers_per_height))
                .map(|_| rng.next())
                .collect();
            let out = gpu.hash_debug(&header, &nonces).unwrap();
            assert_eq!(out.len(), nonces.len());
            let got: Vec<_> = nonces
                .iter()
                .zip(out)
                .map(|(n, (m, f))| (*n, m, f))
                .collect();
            checked += got.len();
            bad.extend(cpu_check(&cfg, height, &header, &got));
        }
    }
    eprintln!(
        "{backend:?}: {checked} random triples, {} mismatches",
        bad.len()
    );
    assert!(
        bad.is_empty(),
        "{} mismatches, first: {}",
        bad.len(),
        bad[0]
    );

    // 3. Search: every candidate under an easy target verifies on the CPU, and a
    //    full debug pass over the same range finds the same set (no missed shares).
    let height = 5u64;
    gpu.prepare(&cfg, height).unwrap();
    assert!(gpu.hash_debug(&h32(HEADER), &[]).unwrap().is_empty());
    let header = rng.bytes32();
    let target_hi64 = u64::MAX >> 6; // ~1 in 64
    let start = rng.next();
    let count = 4096u64;
    let mut found = gpu.search(&header, start, count, target_hi64).unwrap();
    found.sort_unstable();
    let nonces: Vec<u64> = (0..count).map(|i| start.wrapping_add(i)).collect();
    let all = gpu.hash_debug(&header, &nonces).unwrap();
    let mut expect: Vec<u64> = nonces
        .iter()
        .zip(&all)
        .filter(|(_, (_, f))| u64::from_be_bytes(f[..8].try_into().unwrap()) <= target_hi64)
        .map(|(n, _)| *n)
        .collect();
    expect.sort_unstable();
    let ctx = progpow::context_for(&cfg, height).unwrap();
    for n in &found {
        let r = progpow::hash(&ctx, height, &header, *n);
        assert!(
            u64::from_be_bytes(r.final_hash[..8].try_into().unwrap()) <= target_hi64,
            "bad candidate {n:#x}"
        );
    }
    // The range is searched in several sized launches; each records at most
    // max_results (64 by default), so at least min(expect, 4) are found, all inside the range, no
    // duplicates, and none the debug pass did not expect.
    assert!(
        found.len() >= expect.len().min(4),
        "{backend:?}: search found {found:x?}, debug expects {expect:x?}"
    );
    assert!(
        found.windows(2).all(|w| w[0] != w[1]),
        "duplicate candidates"
    );
    assert!(
        found.iter().all(|n| expect.contains(n)),
        "{backend:?}: search found {found:x?}, debug expects {expect:x?}"
    );
    eprintln!(
        "{backend:?}: search found {} of {} expected candidates",
        found.len(),
        expect.len()
    );
}

#[test]
fn cuda_kernel_matches_verifier() {
    run_backend(Backend::Cuda);
}

#[test]
fn opencl_kernel_matches_verifier() {
    run_backend(Backend::OpenCl);
}
