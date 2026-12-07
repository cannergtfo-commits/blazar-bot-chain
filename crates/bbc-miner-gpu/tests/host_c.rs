//! Compiles the kernel's fixed C helpers plus a generated period loop **for the host** and
//! checks them against the Rust verifier (`bbc-pow`, `sha3`, `keccak`): Keccak-f800 (full
//! state), hash_init, fill_mix, the period loop, the final pass and its 64-bit prefilter,
//! legacy Keccak-512, and Ethash dataset items (the GPU DAG generator).
//!
//! Needs a C compiler (`$CC` or `cc`). Without one the test prints SKIP and passes, unless
//! `BBC_REQUIRE_CC=1` (set in CI) makes a missing compiler a failure.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

mod common;

use bbc_miner_gpu::kernel::{Backend, KernelConfig, kernel_source};
use bbc_pow::ethash::LightCache;
use bbc_pow::progpow::{BBC, Op, fill_mix, keccak_f800_progpow, math, merge, period_program};
use common::Rng;
use sha3::Digest;
use std::io::Write;
use std::process::{Command, Stdio};

const HARNESS: &str = r#"
#include <stdio.h>
#include <stdlib.h>
static unsigned int rd(void) { unsigned long v; if (scanf("%lu", &v) != 1) exit(3); return (unsigned int)v; }
static void pr(const unsigned int *w, unsigned int n) {
    for (unsigned int i = 0; i < n; i++) { printf(i ? " %u" : "%u", w[i]); }
    printf("\n");
}
static unsigned int c_dag_h[PP_CACHE_WORDS];
static unsigned int *cache_h = 0;
static unsigned int cache_n = 0;
int main(void) {
    char cmd[4];
    while (scanf("%3s", cmd) == 1) {
        unsigned int w[64];
        switch (cmd[0]) {
        case 'k': for (int i = 0; i < 25; i++) { w[i] = rd(); } pp_keccak_f800(w); pr(w, 25); break;
        case 'i': { for (int i = 0; i < 10; i++) { w[i] = rd(); }
            unsigned long long n = (unsigned long long)w[8] | ((unsigned long long)w[9] << 32);
            unsigned int o[8]; pp_hash_init(w, n, o); pr(o, 8); break; }
        case 'm': { unsigned int lo = rd(), hi = rd(), lane = rd();
            unsigned int o[32]; pp_fill_mix((unsigned long long)lo | ((unsigned long long)hi << 32), lane, o);
            pr(o, 32); break; }
        case 'c': for (unsigned int i = 0; i < PP_CACHE_WORDS; i++) { c_dag_h[i] = rd(); } break;
        case 'l': for (int i = 0; i < 36; i++) { w[i] = rd(); }
            bbc_progpow_loop(w, c_dag_h, w[32], w[33], w[34], w[35]); pr(w, 32); break;
        case 'f': { for (int i = 0; i < 16; i++) { w[i] = rd(); }
            unsigned int o[10]; pp_hash_final(w, w + 8, o);
            unsigned long long hi = pp_final_hi64(o); o[8] = (unsigned int)(hi >> 32); o[9] = (unsigned int)hi;
            pr(o, 10); break; }
        case 'x': for (int i = 0; i < 16; i++) { w[i] = rd(); } pp_keccak512_item(w); pr(w, 16); break;
        case 'q': cache_n = rd(); cache_h = malloc(sizeof(unsigned int) * 16u * cache_n);
            if (!cache_h) return 4;
            for (unsigned int i = 0; i < 16u * cache_n; i++) { cache_h[i] = rd(); } break;
        case 'd': { unsigned int idx = rd(); pp_dataset_item(cache_h, cache_n, idx, w); pr(w, 16); break; }
        default: return 2;
        }
    }
    return 0;
}
"#;

fn compiler() -> Option<String> {
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    Command::new(&cc)
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|_| cc)
}

fn words_le(b: &[u8]) -> Vec<u32> {
    b.chunks(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect()
}

fn line(ws: &[u32]) -> String {
    ws.iter().map(u32::to_string).collect::<Vec<_>>().join(" ")
}

#[test]
fn host_compiled_kernel_helpers_match_the_verifier() {
    let Some(cc) = compiler() else {
        assert!(
            std::env::var("BBC_REQUIRE_CC").is_err(),
            "BBC_REQUIRE_CC set but no C compiler"
        );
        eprintln!("SKIP: no C compiler (set CC)");
        return;
    };
    let prog_seed = 3; // heights 12..15
    let src = format!(
        "{}\n{HARNESS}",
        kernel_source(
            Backend::HostC,
            &BBC.params,
            prog_seed,
            &KernelConfig::default()
        )
        .unwrap()
    );
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("bbc-t6-host-c");
    std::fs::create_dir_all(&dir).unwrap();
    let c_path = dir.join("harness.c");
    let bin = dir.join("harness");
    std::fs::write(&c_path, &src).unwrap();
    let out = Command::new(&cc)
        .args([
            "-std=c99",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-unused-function",
            "-o",
        ])
        .arg(&bin)
        .arg(&c_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "host compile failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut rng = Rng(0x7e57_c0de);
    let mut input = String::new();
    let mut expect: Vec<Vec<u32>> = Vec::new();

    // Keccak-f800, full 25-word state.
    for _ in 0..16 {
        let mut st = [0u32; 25];
        for w in st.iter_mut() {
            *w = rng.next() as u32;
        }
        input += &format!("k {}\n", line(&st));
        let mut e = st;
        keccak::Keccak::new().with_f800(|f| f(&mut e));
        expect.push(e.to_vec());
    }
    // hash_init and final pass (+ big-endian 64-bit prefix).
    for _ in 0..16 {
        let hdr = rng.bytes32();
        let nonce = rng.next();
        let hw = words_le(&hdr);
        input += &format!(
            "i {} {} {}\n",
            line(&hw),
            nonce as u32,
            (nonce >> 32) as u32
        );
        let mut st = [0u32; 25];
        st[..8].copy_from_slice(&hw);
        st[8] = nonce as u32;
        st[9] = (nonce >> 32) as u32;
        let hinit = keccak_f800_progpow(st);
        expect.push(hinit.to_vec());
        let digest: Vec<u32> = (0..8).map(|_| rng.next() as u32).collect();
        input += &format!("f {} {}\n", line(&hinit), line(&digest));
        let mut st = [0u32; 25];
        st[..8].copy_from_slice(&hinit);
        st[8..16].copy_from_slice(&digest);
        let fin = keccak_f800_progpow(st);
        let fb: Vec<u8> = fin.iter().flat_map(|w| w.to_le_bytes()).collect();
        let hi = u64::from_be_bytes(fb[..8].try_into().unwrap());
        let mut e = fin.to_vec();
        e.push((hi >> 32) as u32);
        e.push(hi as u32);
        expect.push(e);
    }
    // fill_mix.
    for lane in 0..16u32 {
        let seed = rng.next();
        input += &format!("m {} {} {lane}\n", seed as u32, (seed >> 32) as u32);
        expect.push(fill_mix(seed, lane).to_vec());
    }
    // The generated loop vs bbc-pow's program + merge/math.
    let cdag: Vec<u32> = (0..4096).map(|_| rng.next() as u32).collect();
    input += &format!("c {}\n", line(&cdag));
    let prog = period_program(&BBC.params, prog_seed);
    for _ in 0..32 {
        let mut mix = [0u32; 32];
        for w in mix.iter_mut() {
            *w = rng.next() as u32;
        }
        let d: Vec<u32> = (0..4).map(|_| rng.next() as u32).collect();
        input += &format!("l {} {}\n", line(&mix), line(&d));
        for op in &prog.ops {
            match *op {
                Op::Cache { src, dst, sel } => {
                    mix[dst] = merge(mix[dst], cdag[(mix[src] % 4096) as usize], sel);
                }
                Op::Math {
                    src1,
                    src2,
                    sel1,
                    dst,
                    sel2,
                } => {
                    mix[dst] = merge(mix[dst], math(mix[src1], mix[src2], sel1), sel2);
                }
            }
        }
        for (i, (dst, sel)) in prog.dag_merges.iter().enumerate() {
            mix[*dst] = merge(mix[*dst], d[i], *sel);
        }
        expect.push(mix.to_vec());
    }
    // Legacy Keccak-512 of one item.
    for _ in 0..8 {
        let item: Vec<u32> = (0..16).map(|_| rng.next() as u32).collect();
        input += &format!("x {}\n", line(&item));
        let bytes: Vec<u8> = item.iter().flat_map(|w| w.to_le_bytes()).collect();
        expect.push(words_le(&sha3::Keccak512::digest(&bytes)));
    }
    // Ethash dataset items from a small light cache (512 parents).
    let cache = LightCache::build(&rng.bytes32(), 64 * 1021).unwrap();
    let n = cache.items().len();
    let flat: Vec<u32> = cache.items().iter().flatten().copied().collect();
    input += &format!("q {n} {}\n", line(&flat));
    for idx in [0u32, 1, 2, 1020, 1021, 4093, 0xdead_beef, u32::MAX] {
        input += &format!("d {idx}\n");
        expect.push(cache.dataset_item(idx, 512).to_vec());
    }

    let mut child = Command::new(&bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "harness exited {:?}", out.status);
    let got: Vec<Vec<u32>> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| l.split(' ').map(|x| x.parse().unwrap()).collect())
        .collect();
    assert_eq!(got.len(), expect.len());
    for (i, (g, e)) in got.iter().zip(expect.iter()).enumerate() {
        assert_eq!(g, e, "mismatch on harness line {i}");
    }
}
