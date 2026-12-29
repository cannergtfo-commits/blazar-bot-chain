//! Per-period ProgPoW kernel source generation.
//!
//! The fixed parts (Keccak-f800/f1600, KISS99, FNV, fill_mix, DAG items) live in
//! `kernels/progpow_common.h`; the per-period part, `bbc_progpow_loop`, is generated here
//! from [`period_program`] with every `merge`/`math` selector resolved to straight-line C,
//! the way the ProgPoW reference miners do. The generator never invents ops: it only
//! renders the verifier's program.

use bbc_gpu_ffi::GpuError;
use bbc_gpu_ffi::source::{Banner, Shape, assemble};
use bbc_pow::progpow::{CACHE_WORDS, Op, ProgPowParams, Program, period_program};
use core::fmt::Write as _;

pub use bbc_gpu_ffi::source::{
    Backend, COMMON_H, CUDA_TEMPLATE, ENTRY_DAG, ENTRY_HASH_DEBUG, ENTRY_SEARCH, GROUP_MAX,
    GROUP_MIN, KernelSource, LOOP_BEGIN, LOOP_END, MAX_DAG_PARTS, MAX_RESULTS_LIMIT,
    OPENCL_TEMPLATE, clamp_group, clamp_max_results,
};

/// Launch-shape knobs baked into the source. Out-of-range values are clamped (R-T6-L1):
/// `opencl_group` to a multiple of 16 in `16..=1024`, `max_results` to `1..=64`.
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
            max_results: MAX_RESULTS_LIMIT,
            opencl_group: 256,
        }
    }
}

impl KernelConfig {
    /// The OpenCL work-group size actually used (clamped; never 0).
    pub fn group(&self) -> u32 {
        clamp_group(self.opencl_group)
    }
    /// The results capacity actually used (clamped to `1..=64`).
    pub fn max_results(&self) -> u32 {
        clamp_max_results(self.max_results)
    }
}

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

/// Full kernel source for `backend`, period `prog_seed` and `params`, for a DAG in
/// `dag_parts` buffers (OpenCL; 1 for CUDA and host C). The entry points come from the
/// `bbc-gpu-ffi` templates; this crate only supplies the generated loop and integers.
pub fn build_kernel(
    backend: Backend,
    params: &ProgPowParams,
    prog_seed: u64,
    cfg: &KernelConfig,
    dag_parts: u32,
) -> Result<KernelSource, GpuError> {
    // R-T6-L7: never render a program for parameters the verifier would refuse (huge
    // counts would mean a huge allocation here).
    bbc_pow::progpow::check_params(params)
        .map_err(|_| GpuError::Invalid("ProgPoW parameters out of range".into()))?;
    let banner = Banner {
        prog_seed,
        cnt_dag: params.cnt_dag,
        cnt_cache: params.cnt_cache,
        cnt_math: params.cnt_math,
        period_length: params.period_length,
    };
    let shape = Shape {
        max_results: cfg.max_results(),
        group: cfg.group(),
        dag_parts,
    };
    assemble(
        backend,
        banner,
        &period_loop_source(params, prog_seed),
        shape,
    )
}

/// Full kernel source text (one DAG buffer).
pub fn kernel_source(
    backend: Backend,
    params: &ProgPowParams,
    prog_seed: u64,
    cfg: &KernelConfig,
) -> Result<String, GpuError> {
    build_kernel(backend, params, prog_seed, cfg, 1).map(|k| k.text().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bbc_pow::progpow::PROGPOW_BBC_PROPOSED;

    #[test]
    fn out_of_range_params_are_refused() {
        let mut p = PROGPOW_BBC_PROPOSED;
        p.cnt_math = u32::MAX;
        assert!(build_kernel(Backend::OpenCl, &p, 0, &KernelConfig::default(), 1).is_err());
    }

    #[test]
    fn source_is_deterministic_and_period_specific() {
        let p = PROGPOW_BBC_PROPOSED;
        let ks = |b, seed| kernel_source(b, &p, seed, &KernelConfig::default()).unwrap();
        let a = ks(Backend::Cuda, 7);
        assert_eq!(a, ks(Backend::Cuda, 7));
        assert_ne!(a, ks(Backend::Cuda, 8));
        for b in [Backend::Cuda, Backend::OpenCl, Backend::HostC] {
            let s = ks(b, 0);
            assert!(!s.contains('@'), "unfilled placeholder in {b:?}");
            assert!(s.contains(LOOP_BEGIN) && s.contains(LOOP_END));
        }
        let cu = ks(Backend::Cuda, 0);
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

    #[test]
    fn config_is_clamped_and_every_generated_loop_validates() {
        let kc = KernelConfig {
            max_results: 0,
            opencl_group: u32::MAX,
        };
        assert_eq!((kc.group(), kc.max_results()), (1024, 1));
        let p = PROGPOW_BBC_PROPOSED;
        for seed in [0, 1, 2, 1000, u64::MAX] {
            for parts in [1, 2, 5, 16] {
                let k = build_kernel(Backend::OpenCl, &p, seed, &kc, parts).unwrap();
                assert!(k.text().contains("#define PP_GROUP 1024u"));
                assert_eq!(k.shape().dag_parts, parts);
            }
        }
        assert!(build_kernel(Backend::Cuda, &p, 0, &kc, 2).is_err());
    }
}
