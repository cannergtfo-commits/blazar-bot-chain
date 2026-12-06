//! Per-period ProgPoW kernel source generation.
//!
//! The fixed parts (Keccak-f800/f1600, KISS99, FNV, fill_mix, DAG items) live in
//! `kernels/progpow_common.h`; the per-period part, `bbc_progpow_loop`, is generated here
//! from [`period_program`] with every `merge`/`math` selector resolved to straight-line C,
//! the way the ProgPoW reference miners do. The generator never invents ops: it only
//! renders the verifier's program.

use bbc_pow::progpow::{CACHE_WORDS, Op, ProgPowParams, Program, period_program};
use core::fmt::Write as _;

/// Shared kernel helpers (C99 / CUDA / OpenCL C 1.2).
pub const COMMON_H: &str = include_str!("../kernels/progpow_common.h");
/// CUDA kernel template.
pub const CUDA_TEMPLATE: &str = include_str!("../kernels/progpow.cu.in");
/// OpenCL kernel template.
pub const OPENCL_TEMPLATE: &str = include_str!("../kernels/progpow.cl.in");

/// Marker lines around the generated loop (the CPU emulator parses between them).
pub const LOOP_BEGIN: &str = "/* BEGIN PERIOD LOOP";
/// End marker.
pub const LOOP_END: &str = "/* END PERIOD LOOP */";

/// Kernel entry points.
pub const ENTRY_SEARCH: &str = "bbc_progpow_search";
/// DAG generation entry point.
pub const ENTRY_DAG: &str = "bbc_dag_generate";
/// One-nonce-per-group debug entry (kernel-vs-verifier test).
pub const ENTRY_HASH_DEBUG: &str = "bbc_progpow_hash_debug";

/// Which compiler the source is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    /// CUDA C++ compiled with NVRTC.
    Cuda,
    /// OpenCL C 1.2.
    OpenCl,
    /// Host C99 (CPU-side tests only; no kernels, just the helpers and the loop).
    HostC,
}

/// Launch-shape knobs baked into the source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelConfig {
    /// Max candidates one search launch records (extra ones are counted, not stored).
    pub max_results: u32,
    /// OpenCL work-group size (multiple of 16).
    pub opencl_group: u32,
}

impl Default for KernelConfig {
    fn default() -> Self {
        Self {
            max_results: 4,
            opencl_group: 256,
        }
    }
}

const PRELUDE_CUDA: &str = "\
#define PP_FN __device__ __forceinline__
#define PP_U64 unsigned long long
#define PP_U64C(x) x##ULL
#define PP_CONST __constant__
#define PP_GLOBAL
#define PP_CDAG
#define PP_CLZ(x) __clz(x)
#define PP_POPC(x) __popc(x)
#define PP_MULHI(a, b) __umulhi((a), (b))
#define PP_UNROLL _Pragma(\"unroll\")
";

const PRELUDE_OPENCL: &str = "\
#define PP_FN
#define PP_U64 ulong
#define PP_U64C(x) x##UL
#define PP_CONST __constant
#define PP_GLOBAL __global
#define PP_CDAG __local
#define PP_CLZ(x) clz(x)
#define PP_POPC(x) popcount(x)
#define PP_MULHI(a, b) mul_hi((a), (b))
#define PP_UNROLL
";

const PRELUDE_HOST: &str = "\
#include <stdint.h>
#define PP_FN static inline
#define PP_U64 unsigned long long
#define PP_U64C(x) x##ULL
#define PP_CONST static const
#define PP_GLOBAL
#define PP_CDAG
#define PP_CLZ(x) __builtin_clz(x)
#define PP_POPC(x) __builtin_popcount(x)
#define PP_MULHI(a, b) ((unsigned int)(((unsigned long long)(a) * (unsigned long long)(b)) >> 32))
#define PP_UNROLL
";

/// Program seed (period number) of `height`: `height / period_length`.
pub fn prog_seed_of(params: &ProgPowParams, height: u64) -> u64 {
    height.checked_div(params.period_length).unwrap_or(0)
}

fn merge_stmt(out: &mut String, dst: usize, b: &str, r: u32) {
    let a = format!("mix[{dst}]");
    let k = ((r >> 16) % 31).wrapping_add(1);
    let _ = match r % 4 {
        0 => writeln!(out, "    {a} = ({a} * 33u) + {b};"),
        1 => writeln!(out, "    {a} = ({a} ^ {b}) * 33u;"),
        2 => writeln!(out, "    {a} = pp_rotl({a}, {k}u) ^ {b};"),
        _ => writeln!(out, "    {a} = pp_rotr({a}, {k}u) ^ {b};"),
    };
}

fn math_expr(a: usize, b: usize, r: u32) -> String {
    let (a, b) = (format!("mix[{a}]"), format!("mix[{b}]"));
    match r % 11 {
        0 => format!("{a} + {b}"),
        1 => format!("{a} * {b}"),
        2 => format!("pp_mul_hi({a}, {b})"),
        3 => format!("pp_min({a}, {b})"),
        4 => format!("pp_rotl({a}, {b})"),
        5 => format!("pp_rotr({a}, {b})"),
        6 => format!("{a} & {b}"),
        7 => format!("{a} | {b}"),
        8 => format!("{a} ^ {b}"),
        9 => format!("pp_clz({a}) + pp_clz({b})"),
        _ => format!("pp_popcount({a}) + pp_popcount({b})"),
    }
}

/// Render a program as the `bbc_progpow_loop` C function (one statement per line).
pub fn render_loop(prog: &Program, prog_seed: u64, params: &ProgPowParams) -> String {
    let mut s = String::with_capacity(4096);
    let _ = writeln!(
        s,
        "{LOOP_BEGIN}: prog_seed={prog_seed} cnt_cache={} cnt_math={} */",
        params.cnt_cache, params.cnt_math
    );
    s.push_str(
        "PP_FN void bbc_progpow_loop(unsigned int *mix, PP_CDAG const unsigned int *c_dag,\n\
         \x20                           unsigned int d0, unsigned int d1, unsigned int d2,\n\
         \x20                           unsigned int d3) {\n\
         \x20   unsigned int data;\n\
         \x20   unsigned int offset;\n",
    );
    for op in &prog.ops {
        match *op {
            Op::Cache { src, dst, sel } => {
                let _ = writeln!(s, "    offset = mix[{src}] % {CACHE_WORDS}u;");
                s.push_str("    data = c_dag[offset];\n");
                merge_stmt(&mut s, dst, "data", sel);
            }
            Op::Math {
                src1,
                src2,
                sel1,
                dst,
                sel2,
            } => {
                let _ = writeln!(s, "    data = {};", math_expr(src1, src2, sel1));
                merge_stmt(&mut s, dst, "data", sel2);
            }
        }
    }
    for (i, (dst, sel)) in prog.dag_merges.iter().enumerate() {
        merge_stmt(&mut s, *dst, &format!("d{i}"), *sel);
    }
    s.push_str("    (void)data;\n    (void)offset;\n}\n");
    s.push_str(LOOP_END);
    s.push('\n');
    s
}

/// The generated per-period loop for `prog_seed` under `params`.
pub fn period_loop_source(params: &ProgPowParams, prog_seed: u64) -> String {
    render_loop(&period_program(params, prog_seed), prog_seed, params)
}

/// Full kernel source for `backend`, period `prog_seed` and `params`.
pub fn kernel_source(
    backend: Backend,
    params: &ProgPowParams,
    prog_seed: u64,
    cfg: &KernelConfig,
) -> String {
    let prelude = match backend {
        Backend::Cuda => PRELUDE_CUDA,
        Backend::OpenCl => PRELUDE_OPENCL,
        Backend::HostC => PRELUDE_HOST,
    };
    let mut s = String::with_capacity(32 * 1024);
    let _ = writeln!(
        s,
        "/* GENERATED by bbc-miner-gpu for ProgPoW 0.9.4 (BBC variant): period {prog_seed}, \
         cnt_dag={} cnt_cache={} cnt_math={} period_length={}. Do not edit. */",
        params.cnt_dag, params.cnt_cache, params.cnt_math, params.period_length
    );
    s.push_str(prelude);
    s.push_str(COMMON_H);
    s.push('\n');
    s.push_str(&period_loop_source(params, prog_seed));
    let body = match backend {
        Backend::Cuda => CUDA_TEMPLATE,
        Backend::OpenCl => OPENCL_TEMPLATE,
        Backend::HostC => "",
    };
    let group = cfg.opencl_group.max(16).next_multiple_of(16);
    s.push_str(
        &body
            .replace("@CNT_DAG@", &params.cnt_dag.to_string())
            .replace("@MAX_RESULTS@", &cfg.max_results.max(1).to_string())
            .replace("@GROUP@", &group.to_string()),
    );
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use bbc_pow::progpow::PROGPOW_BBC_PROPOSED;

    #[test]
    fn source_is_deterministic_and_period_specific() {
        let p = PROGPOW_BBC_PROPOSED;
        let a = kernel_source(Backend::Cuda, &p, 7, &KernelConfig::default());
        assert_eq!(
            a,
            kernel_source(Backend::Cuda, &p, 7, &KernelConfig::default())
        );
        assert_ne!(
            a,
            kernel_source(Backend::Cuda, &p, 8, &KernelConfig::default())
        );
        for b in [Backend::Cuda, Backend::OpenCl, Backend::HostC] {
            let s = kernel_source(b, &p, 0, &KernelConfig::default());
            assert!(!s.contains('@'), "unfilled placeholder in {b:?}");
            assert!(s.contains(LOOP_BEGIN) && s.contains(LOOP_END));
        }
        let cu = kernel_source(Backend::Cuda, &p, 0, &KernelConfig::default());
        assert!(cu.contains("#define PP_CNT_DAG 64u"));
        assert!(
            cu.contains(ENTRY_SEARCH) && cu.contains(ENTRY_DAG) && cu.contains(ENTRY_HASH_DEBUG)
        );
    }

    #[test]
    fn loop_has_one_statement_group_per_op() {
        let p = PROGPOW_BBC_PROPOSED;
        let src = period_loop_source(&p, 3);
        let merges = src
            .lines()
            .filter(|l| l.trim_start().starts_with("mix["))
            .count();
        assert_eq!(
            merges,
            usize::try_from(p.cnt_cache + p.cnt_math + 4).unwrap()
        );
        assert_eq!(src.matches("data = c_dag[offset];").count(), 12);
        assert_eq!(prog_seed_of(&p, 3), 0);
        assert_eq!(prog_seed_of(&p, 4), 1);
    }
}
