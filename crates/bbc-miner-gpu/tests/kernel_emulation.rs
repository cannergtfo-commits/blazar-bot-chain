//! CPU-side proof that the generated per-period kernel loop computes the verifier's math:
//! the generated C text is parsed and interpreted (`bbc_miner_gpu::emulate`) inside the
//! kernel's lane/loop skeleton, and must give byte-identical `mix_hash` and `final_hash`
//! to `bbc_pow::progpow::hash` on the pinned BBC vectors and on random
//! (header, nonce, height) triples across a period boundary and an epoch boundary.
//!
//! CI runs 256 random triples; `BBC_EMU_CASES=10000` runs the full 10^4 of the T6 gate.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

mod common;

use bbc_miner_gpu::emulate::{LoopProgram, emulate_hash, parse_loop};
use bbc_miner_gpu::kernel::{Backend, KernelConfig, kernel_source, prog_seed_of};
use bbc_pow::progpow::{self, BBC, EpochContext};
use common::*;
use std::collections::HashMap;
use std::sync::Arc;

fn ctx(height: u64) -> Arc<EpochContext> {
    progpow::context_for(&BBC, height).unwrap()
}

fn loop_for(height: u64, backend: Backend) -> LoopProgram {
    let src = kernel_source(
        backend,
        &BBC.params,
        prog_seed_of(&BBC.params, height),
        &KernelConfig::default(),
    )
    .unwrap();
    parse_loop(&src).unwrap()
}

#[test]
fn pinned_vectors_match_bbc_pow() {
    let header = h32(HEADER);
    for v in &BBC_VECTORS {
        let r = progpow::evaluate(&BBC, v.block, &header, v.nonce).unwrap();
        assert_eq!(
            hex(&r.mix_hash),
            v.mix,
            "copied vector drifted at block {}",
            v.block
        );
        assert_eq!(hex(&r.final_hash), v.fin);
        // CUDA and OpenCL render the same loop text.
        for b in [Backend::Cuda, Backend::OpenCl] {
            let (mix, fin) =
                emulate_hash(&ctx(v.block), &loop_for(v.block, b), &header, v.nonce).unwrap();
            assert_eq!(hex(&mix), v.mix, "{b:?} block {}", v.block);
            assert_eq!(hex(&fin), v.fin, "{b:?} block {}", v.block);
        }
    }
}

#[test]
fn random_triples_across_period_and_epoch_boundaries() {
    let cases: usize = std::env::var("BBC_EMU_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(256);
    let loops: HashMap<u64, Arc<LoopProgram>> = BOUNDARY_HEIGHTS
        .iter()
        .map(|&h| (h, Arc::new(loop_for(h, Backend::Cuda))))
        .collect();
    let loops = Arc::new(loops);
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(8);
    let per = cases.div_ceil(threads);
    let handles: Vec<_> = (0..threads)
        .map(|t| {
            let loops = Arc::clone(&loops);
            std::thread::spawn(move || {
                let mut rng = Rng(0xbbc0_0000 + t as u64);
                let mut bad = Vec::new();
                for _ in 0..per {
                    let height =
                        BOUNDARY_HEIGHTS[(rng.next() % BOUNDARY_HEIGHTS.len() as u64) as usize];
                    let header = rng.bytes32();
                    let nonce = rng.next();
                    let c = ctx(height);
                    let want = progpow::hash(&c, height, &header, nonce);
                    let (mix, fin) = emulate_hash(&c, &loops[&height], &header, nonce).unwrap();
                    if mix != want.mix_hash || fin != want.final_hash {
                        bad.push(format!(
                            "height {height} nonce {nonce:#x} header {}",
                            hex(&header)
                        ));
                    }
                }
                bad
            })
        })
        .collect();
    let bad: Vec<String> = handles
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .collect();
    assert!(
        bad.is_empty(),
        "{} mismatches:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

#[test]
fn emulation_has_teeth() {
    // Changing one generated statement must change the hash: the comparison is not vacuous.
    let header = h32(HEADER);
    let src = kernel_source(Backend::Cuda, &BBC.params, 0, &KernelConfig::default()).unwrap();
    let line = src
        .lines()
        .find(|l| l.trim_start().starts_with("mix[") && l.contains("* 33u"))
        .unwrap();
    let mutated = src.replacen(line, &line.replace("* 33u", "* 31u"), 1);
    let good = emulate_hash(&ctx(0), &parse_loop(&src).unwrap(), &header, 0).unwrap();
    let bad = emulate_hash(&ctx(0), &parse_loop(&mutated).unwrap(), &header, 0).unwrap();
    assert_ne!(good, bad);
    // And the wrong period's loop does not verify.
    let other = emulate_hash(&ctx(4), &loop_for(0, Backend::Cuda), &header, 1).unwrap();
    let want = progpow::hash(&ctx(4), 4, &header, 1);
    assert_ne!(other.0, want.mix_hash);
}
