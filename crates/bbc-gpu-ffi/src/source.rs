//! Kernel-source assembly.
//!
//! The kernel entry points (names, parameter lists, buffer accesses) come only from the
//! templates in `kernels/`. Callers provide the generated per-period loop
//! (`bbc_progpow_loop`), which must pass [`validate_loop`] (an identifier allowlist that
//! rules out preprocessor directives, extra functions and inline assembly, plus a
//! statement-shape check that bounds every index: R2-L2), plus integers.
//! The result is a [`KernelSource`], which has no public constructor, so the launch
//! wrappers in `cuda`/`opencl` can rely on the signature they bind arguments for.

use crate::GpuError;
use core::fmt::Write as _;

/// Shared kernel helpers (C99 / CUDA / OpenCL C 1.2).
pub const COMMON_H: &str = include_str!("../kernels/progpow_common.h");
/// CUDA kernel template.
pub const CUDA_TEMPLATE: &str = include_str!("../kernels/progpow.cu.in");
/// OpenCL kernel template.
pub const OPENCL_TEMPLATE: &str = include_str!("../kernels/progpow.cl.in");

/// Marker line opening the generated loop (the CPU emulator parses between the markers).
pub const LOOP_BEGIN: &str = "/* BEGIN PERIOD LOOP";
/// Marker line closing the generated loop.
pub const LOOP_END: &str = "/* END PERIOD LOOP */";

/// Search entry point.
pub const ENTRY_SEARCH: &str = "bbc_progpow_search";
/// DAG generation entry point.
pub const ENTRY_DAG: &str = "bbc_dag_generate";
/// One-nonce-per-lane-group debug entry (kernel-vs-verifier test).
pub const ENTRY_HASH_DEBUG: &str = "bbc_progpow_hash_debug";

/// Most DAG buffers an OpenCL kernel takes (`CL_DEVICE_MAX_MEM_ALLOC_SIZE` is often 1/4
/// of VRAM; 16 parts cover the largest epoch's ~11 GiB DAG with 1 GiB allocations).
pub const MAX_DAG_PARTS: u32 = 16;
/// Most candidates one search launch records.
pub const MAX_RESULTS_LIMIT: u32 = 64;
/// Smallest / largest OpenCL work-group size (always a multiple of 16).
pub const GROUP_MIN: u32 = 16;
/// Largest OpenCL work-group size.
pub const GROUP_MAX: u32 = 1024;
/// Words of the DAG prefix the kernels copy into shared/local memory (16 KiB = 64 entries).
pub const CDAG_WORDS: u32 = 4096;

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

/// Integers shown in the generated file's banner comment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Banner {
    /// Period number.
    pub prog_seed: u64,
    /// `CNT_DAG`.
    pub cnt_dag: u32,
    /// `CNT_CACHE`.
    pub cnt_cache: u32,
    /// `CNT_MATH`.
    pub cnt_math: u32,
    /// Blocks per period.
    pub period_length: u64,
}

/// Launch shape baked into a source (all clamped by [`assemble`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    /// Max candidates one search launch records, `1..=MAX_RESULTS_LIMIT`.
    pub max_results: u32,
    /// OpenCL work-group size, a multiple of 16 in `GROUP_MIN..=GROUP_MAX`.
    pub group: u32,
    /// OpenCL DAG buffers, `1..=MAX_DAG_PARTS` (always 1 for CUDA and host C).
    pub dag_parts: u32,
}

/// A complete kernel source built by [`assemble`]. No public constructor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelSource {
    text: String,
    backend: Backend,
    shape: Shape,
}

impl KernelSource {
    /// The source text.
    pub fn text(&self) -> &str {
        &self.text
    }
    /// The compiler it targets.
    pub fn backend(&self) -> Backend {
        self.backend
    }
    /// The (clamped) launch shape baked into it.
    pub fn shape(&self) -> Shape {
        self.shape
    }
}

/// Clamp a requested OpenCL work-group size to a multiple of 16 in `16..=1024` (R-T6-L1:
/// one place, used by both the source and the host launch).
pub fn clamp_group(group: u32) -> u32 {
    let g = group.clamp(GROUP_MIN, GROUP_MAX);
    g.saturating_sub(g % 16).max(GROUP_MIN)
}

/// Clamp `max_results` to `1..=MAX_RESULTS_LIMIT`.
pub fn clamp_max_results(m: u32) -> u32 {
    m.clamp(1, MAX_RESULTS_LIMIT)
}

/// Identifiers the generated per-period loop may contain.
const LOOP_IDENTS: &[&str] = &[
    "PP_FN",
    "PP_CDAG",
    "void",
    "unsigned",
    "int",
    "const",
    "bbc_progpow_loop",
    "mix",
    "c_dag",
    "data",
    "offset",
    "d0",
    "d1",
    "d2",
    "d3",
    "pp_rotl",
    "pp_rotr",
    "pp_mul_hi",
    "pp_min",
    "pp_clz",
    "pp_popcount",
    "BEGIN",
    "END",
    "PERIOD",
    "LOOP",
    "prog_seed",
    "cnt_cache",
    "cnt_math",
];

/// Check a generated per-period loop: ASCII, no preprocessor (`#`, `%:`, `??` trigraphs),
/// one function definition (`bbc_progpow_loop`), and only allowlisted identifiers. Numbers
/// are digits followed by letters/digits (`33u`). Then every line must have one of the
/// exact statement shapes the generator emits (see [`check_loop_shapes`]), so no index can
/// leave `mix[0..32]` or `c_dag[0..4096]` and there is no pointer arithmetic (R2-L2).
pub fn validate_loop(src: &str) -> Result<(), GpuError> {
    let bad = |m: &str| Err(GpuError::Invalid(format!("generated loop rejected: {m}")));
    if src.len() > 1 << 20 {
        return bad("too long");
    }
    if !src.starts_with(LOOP_BEGIN) || !src.trim_end().ends_with(LOOP_END) {
        return bad("missing BEGIN/END markers");
    }
    if src.contains('#') || src.contains("%:") || src.contains("??") || src.contains('\\') {
        return bad("preprocessor or escape characters");
    }
    if src.matches("bbc_progpow_loop").count() != 1 {
        return bad("must define bbc_progpow_loop exactly once");
    }
    let allowed_punct = |c: char| " \n\t()[]{}*+-^&|=;,/%:.<>!~".contains(c);
    let mut chars = src.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_alphabetic() || c == '_' {
            let mut id = String::from(c);
            while let Some(&n) = chars.peek() {
                if n.is_ascii_alphanumeric() || n == '_' {
                    id.push(n);
                    chars.next();
                } else {
                    break;
                }
            }
            if !LOOP_IDENTS.contains(&id.as_str()) {
                return bad(&format!("identifier {id:?} not allowed"));
            }
        } else if c.is_ascii_digit() {
            while chars.peek().is_some_and(|n| n.is_ascii_alphanumeric()) {
                chars.next();
            }
        } else if !allowed_punct(c) {
            return bad(&format!("character {c:?} not allowed"));
        }
    }
    check_loop_shapes(src).map_err(|m| GpuError::Invalid(format!("generated loop rejected: {m}")))
}

/// Registers in `mix` (`PP_REGS`).
const LOOP_REGS: u32 = 32;
/// The one function header the loop may have (whitespace-normalised).
const LOOP_HEADER: &str = "PP_FN void bbc_progpow_loop(unsigned int *mix, PP_CDAG const \
                           unsigned int *c_dag, unsigned int d0, unsigned int d1, unsigned int \
                           d2, unsigned int d3) {";

/// `mix[R]` with a decimal `R < 32`; returns `R`.
fn reg(s: &str) -> Option<u32> {
    let r = s.strip_prefix("mix[")?.strip_suffix(']')?;
    if r.is_empty() || r.len() > 2 || !r.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    r.parse::<u32>().ok().filter(|r| *r < LOOP_REGS)
}

/// `name(mix[A], mix[B])`.
fn call2(s: &str, name: &str) -> bool {
    s.strip_prefix(name)
        .and_then(|r| r.strip_prefix('('))
        .and_then(|r| r.strip_suffix(')'))
        .and_then(|r| r.split_once(", "))
        .is_some_and(|(a, b)| reg(a).is_some() && reg(b).is_some())
}

/// `name(mix[A]) + name(mix[B])`.
fn unary_sum(s: &str, name: &str) -> bool {
    let one = |x: &str| {
        x.strip_prefix(name)
            .and_then(|r| r.strip_prefix('('))
            .and_then(|r| r.strip_suffix(')'))
            .is_some_and(|r| reg(r).is_some())
    };
    s.split_once(" + ").is_some_and(|(a, b)| one(a) && one(b))
}

/// The right-hand side of `data = ...;` for a math op (the 11 ProgPoW math selectors).
fn math_rhs(s: &str) -> bool {
    for op in [" + ", " * ", " & ", " | ", " ^ "] {
        if s.split_once(op)
            .is_some_and(|(a, b)| reg(a).is_some() && reg(b).is_some())
        {
            return true;
        }
    }
    ["pp_mul_hi", "pp_min", "pp_rotl", "pp_rotr"]
        .iter()
        .any(|n| call2(s, n))
        || unary_sum(s, "pp_clz")
        || unary_sum(s, "pp_popcount")
}

/// A merge into `mix[R]` from `data` or `d0..d3` (the 4 ProgPoW merge selectors).
fn merge(dst: &str, rhs: &str) -> bool {
    let Some(r) = reg(dst) else { return false };
    let a = format!("mix[{r}]");
    let src_ok = |b: &str| matches!(b, "data" | "d0" | "d1" | "d2" | "d3");
    if let Some(b) = rhs.strip_prefix(&format!("({a} * 33u) + ")) {
        return src_ok(b);
    }
    if let Some(b) = rhs
        .strip_prefix(&format!("({a} ^ "))
        .and_then(|x| x.strip_suffix(") * 33u"))
    {
        return src_ok(b);
    }
    for rot in ["pp_rotl", "pp_rotr"] {
        let Some(rest) = rhs.strip_prefix(&format!("{rot}({a}, ")) else {
            continue;
        };
        let Some((k, b)) = rest.split_once("u) ^ ") else {
            return false;
        };
        let k_ok = !k.is_empty()
            && k.len() <= 2
            && k.bytes().all(|c| c.is_ascii_digit())
            && k.parse::<u32>().is_ok_and(|k| (1..=31).contains(&k));
        return k_ok && src_ok(b);
    }
    false
}

/// One body statement (already trimmed).
fn statement_ok(line: &str) -> bool {
    match line {
        "unsigned int data;"
        | "unsigned int offset;"
        | "(void)data;"
        | "(void)offset;"
        | "data = c_dag[offset];" => return true,
        _ => {}
    }
    let Some(stmt) = line.strip_suffix(';') else {
        return false;
    };
    let Some((lhs, rhs)) = stmt.split_once(" = ") else {
        return false;
    };
    match lhs {
        // Cache reads: the offset is always reduced mod the 4096-word cache.
        "offset" => rhs
            .strip_suffix(" % 4096u")
            .is_some_and(|r| reg(r).is_some()),
        "data" => math_rhs(rhs),
        _ => merge(lhs, rhs),
    }
}

/// Statement shapes of the per-period loop (R2-L2). After the marker line, the
/// (whitespace-normalised) header must be exactly [`LOOP_HEADER`]; each following line up
/// to `}` must be one of: the two declarations, `offset = mix[R] % 4096u;`,
/// `data = c_dag[offset];`, `data = <math of mix[A], mix[B]>;`, a merge
/// `mix[R] = (mix[R] * 33u) + S;` / `(mix[R] ^ S) * 33u;` / `pp_rotl|pp_rotr(mix[R], Ku) ^ S;`
/// with `S` in `data, d0..d3` and `K` in `1..=31`, or `(void)data;` / `(void)offset;`.
/// Every register index is a literal below 32, and each `data = c_dag[offset];` must follow
/// its own `offset = mix[R] % 4096u;` (R4-L2).
pub fn check_loop_shapes(src: &str) -> Result<(), String> {
    let mut lines = src.lines();
    let first = lines.next().unwrap_or("");
    if !first.starts_with(LOOP_BEGIN) || !first.ends_with("*/") || first.matches("*/").count() != 1
    {
        return Err("bad BEGIN marker line".into());
    }
    let mut header = String::new();
    for l in lines.by_ref() {
        if !header.is_empty() {
            header.push(' ');
        }
        header.push_str(l.trim());
        if l.trim_end().ends_with('{') {
            break;
        }
    }
    let header = header.split_whitespace().collect::<Vec<_>>().join(" ");
    let want = LOOP_HEADER.split_whitespace().collect::<Vec<_>>().join(" ");
    if header != want {
        return Err("unexpected function header".into());
    }
    let mut closed = false;
    let mut offset_ready = false;
    for l in lines {
        let t = l.trim();
        if closed {
            if t == LOOP_END || t.is_empty() {
                continue;
            }
            return Err(format!("text after the function: {t:?}"));
        }
        if t.is_empty() {
            continue;
        }
        if t == "}" {
            closed = true;
            continue;
        }
        if !statement_ok(t) {
            return Err(format!("statement shape not allowed: {t:?}"));
        }
        // R4-L2: a cache read must consume an `offset` assigned (and reduced % 4096u) by
        // the statement shape above since the last read; never an uninitialised or reused
        // offset. A (re)declaration resets it.
        if t == "data = c_dag[offset];" {
            if !offset_ready {
                return Err("cache read of an unassigned offset".into());
            }
            offset_ready = false;
        } else if t.starts_with("offset = ") {
            offset_ready = true;
        } else if t == "unsigned int offset;" {
            offset_ready = false;
        }
    }
    if closed {
        Ok(())
    } else {
        Err("function not closed".into())
    }
}

/// OpenCL DAG-buffer parameter list, argument list and part selection for `parts` buffers.
fn opencl_dag_text(parts: u32) -> (String, String, String) {
    let (mut params, mut args, mut pick) = (String::new(), String::new(), String::new());
    for i in 0..parts {
        if i > 0 {
            params.push_str(", ");
            args.push_str(", ");
            let _ = writeln!(pick, "        if (part == {i}u) dp = dag{i};");
        }
        let _ = write!(params, "__global const uint4 *dag{i}");
        let _ = write!(args, "dag{i}");
    }
    (params, args, pick)
}

/// The embedded kernel files with CRLF line endings turned into LF. `include_str!` embeds
/// the checkout's bytes as they are, and a Windows checkout with `core.autocrlf=true` has
/// CRLF in them, which broke the `@DAG_PICK@\n` placeholder match ("unfilled template
/// placeholder"). Normalising on use makes the generated source (and so its hash) the same
/// on every checkout; `.gitattributes` also pins `eol=lf` for the kernel files.
fn lf(s: &str) -> std::borrow::Cow<'_, str> {
    if s.contains('\r') {
        std::borrow::Cow::Owned(s.replace("\r\n", "\n"))
    } else {
        std::borrow::Cow::Borrowed(s)
    }
}

/// Assemble a complete source. `loop_src` must pass [`validate_loop`]; the shape is
/// clamped (and `dag_parts` must be 1 except for OpenCL).
pub fn assemble(
    backend: Backend,
    banner: Banner,
    loop_src: &str,
    shape: Shape,
) -> Result<KernelSource, GpuError> {
    assemble_from(
        (COMMON_H, CUDA_TEMPLATE, OPENCL_TEMPLATE),
        backend,
        banner,
        loop_src,
        shape,
    )
}

/// [`assemble`] over explicit `(common header, CUDA template, OpenCL template)` texts, so a
/// test can feed CRLF copies of the kernel files.
fn assemble_from(
    (common_h, cuda_tpl, opencl_tpl): (&str, &str, &str),
    backend: Backend,
    banner: Banner,
    loop_src: &str,
    shape: Shape,
) -> Result<KernelSource, GpuError> {
    validate_loop(loop_src)?;
    if banner.cnt_dag == 0 {
        return Err(GpuError::Invalid("cnt_dag must be > 0".into()));
    }
    let dag_parts = match backend {
        Backend::OpenCl if (1..=MAX_DAG_PARTS).contains(&shape.dag_parts) => shape.dag_parts,
        Backend::OpenCl => {
            return Err(GpuError::Invalid(format!(
                "OpenCL DAG parts must be 1..={MAX_DAG_PARTS}, got {}",
                shape.dag_parts
            )));
        }
        Backend::Cuda | Backend::HostC if shape.dag_parts == 1 => 1,
        Backend::Cuda | Backend::HostC => {
            return Err(GpuError::Invalid(
                "CUDA and host C use one DAG buffer".into(),
            ));
        }
    };
    let shape = Shape {
        max_results: clamp_max_results(shape.max_results),
        group: clamp_group(shape.group),
        dag_parts,
    };
    let (prelude, body) = match backend {
        Backend::Cuda => (PRELUDE_CUDA, lf(cuda_tpl)),
        Backend::OpenCl => (PRELUDE_OPENCL, lf(opencl_tpl)),
        Backend::HostC => (PRELUDE_HOST, std::borrow::Cow::Borrowed("")),
    };
    let mut s = String::with_capacity(48 * 1024);
    let _ = writeln!(
        s,
        "/* GENERATED by bbc-miner-gpu for ProgPoW 0.9.4 (BBC variant): period {}, \
         cnt_dag={} cnt_cache={} cnt_math={} period_length={}. Do not edit. */",
        banner.prog_seed, banner.cnt_dag, banner.cnt_cache, banner.cnt_math, banner.period_length
    );
    s.push_str(prelude);
    s.push_str(&lf(common_h));
    s.push('\n');
    let loop_src = lf(loop_src);
    s.push_str(&loop_src);
    if !loop_src.ends_with('\n') {
        s.push('\n');
    }
    let (params, args, pick) = opencl_dag_text(dag_parts);
    s.push_str(
        &body
            .replace("@CNT_DAG@", &banner.cnt_dag.to_string())
            .replace("@MAX_RESULTS@", &shape.max_results.to_string())
            .replace("@GROUP@", &shape.group.to_string())
            .replace("@DAG_PARTS@", &dag_parts.to_string())
            .replace("@DAG_PARAMS@", &params)
            .replace("@DAG_ARGS@", &args)
            .replace("@DAG_PICK@\n", &pick),
    );
    if s.contains('@') {
        return Err(GpuError::Invalid("unfilled template placeholder".into()));
    }
    Ok(KernelSource {
        text: s,
        backend,
        shape,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny_loop() -> String {
        format!(
            "{LOOP_BEGIN}: prog_seed=1 cnt_cache=1 cnt_math=1 */\n\
             PP_FN void bbc_progpow_loop(unsigned int *mix, PP_CDAG const unsigned int *c_dag,\n\
             unsigned int d0, unsigned int d1, unsigned int d2, unsigned int d3) {{\n\
             unsigned int data;\n    unsigned int offset;\n    offset = mix[0] % 4096u;\n\
             data = c_dag[offset];\n    mix[1] = pp_rotl(mix[1], 3u) ^ data;\n\
             mix[0] = (mix[0] * 33u) + d0;\n    (void)data;\n    (void)offset;\n}}\n{LOOP_END}\n"
        )
    }

    fn shape(parts: u32) -> Shape {
        Shape {
            max_results: 4,
            group: 256,
            dag_parts: parts,
        }
    }

    /// Windows checkouts with `core.autocrlf=true` embed the kernel files with CRLF: the
    /// generated source must be byte-identical to the LF one (no "unfilled template
    /// placeholder", no `\r` in the output), for every backend and part count.
    #[test]
    fn crlf_kernel_files_assemble_identically() {
        let crlf = |t: &str| t.replace("\r\n", "\n").replace('\n', "\r\n");
        let (h, c, o) = (crlf(COMMON_H), crlf(CUDA_TEMPLATE), crlf(OPENCL_TEMPLATE));
        assert!(o.contains("@DAG_PICK@\r\n"), "fixture really is CRLF");
        let loop_lf = tiny_loop();
        let b = Banner {
            cnt_dag: 64,
            ..Banner::default()
        };
        for (backend, parts) in [
            (Backend::Cuda, 1),
            (Backend::HostC, 1),
            (Backend::OpenCl, 1),
            (Backend::OpenCl, 2),
            (Backend::OpenCl, MAX_DAG_PARTS),
        ] {
            let want = assemble(backend, b, &loop_lf, shape(parts)).unwrap();
            let got = assemble_from((&h, &c, &o), backend, b, &loop_lf, shape(parts));
            let got = got.unwrap_or_else(|e| panic!("{backend:?} x{parts}: {e}"));
            assert_eq!(got.text(), want.text(), "{backend:?} x{parts}");
            assert!(!got.text().contains('\r'));
        }
    }

    #[test]
    fn group_clamp_is_total() {
        for (g, want) in [
            (0, 16),
            (1, 16),
            (17, 16),
            (256, 256),
            (1023, 1008),
            (1024, 1024),
            (u32::MAX, 1024),
            (u32::MAX - 7, 1024),
        ] {
            assert_eq!(clamp_group(g), want, "{g}");
            assert_eq!(clamp_group(g) % 16, 0);
        }
        assert_eq!(clamp_max_results(0), 1);
        assert_eq!(clamp_max_results(u32::MAX), MAX_RESULTS_LIMIT);
    }

    #[test]
    fn assembles_every_backend_and_part_count() {
        let l = tiny_loop();
        for b in [Backend::Cuda, Backend::HostC] {
            let s = assemble(
                b,
                Banner {
                    cnt_dag: 64,
                    ..Banner::default()
                },
                &l,
                shape(1),
            );
            assert!(s.is_ok_and(|s| !s.text().contains('@')));
        }
        for parts in 1..=MAX_DAG_PARTS {
            let s = assemble(
                Backend::OpenCl,
                Banner {
                    cnt_dag: 64,
                    ..Banner::default()
                },
                &l,
                Shape {
                    group: u32::MAX,
                    max_results: u32::MAX,
                    dag_parts: parts,
                },
            );
            let Ok(s) = s else { panic!("{parts}") };
            assert_eq!(s.shape().group, 1024);
            assert_eq!(s.shape().max_results, MAX_RESULTS_LIMIT);
            let last = parts.saturating_sub(1);
            assert!(
                s.text()
                    .contains(&format!("__global const uint4 *dag{last}"))
            );
            assert!(!s.text().contains(&format!("*dag{parts},")));
            assert!(s.text().contains("#define PP_GROUP 1024u"));
        }
        for bad in [0, MAX_DAG_PARTS.saturating_add(1)] {
            let b = Banner {
                cnt_dag: 64,
                ..Banner::default()
            };
            assert!(assemble(Backend::OpenCl, b, &l, shape(bad)).is_err());
        }
        let b = Banner {
            cnt_dag: 64,
            ..Banner::default()
        };
        assert!(assemble(Backend::Cuda, b, &l, shape(2)).is_err());
        assert!(assemble(Backend::Cuda, Banner::default(), &l, shape(1)).is_err());
    }

    #[test]
    fn loop_validator_rejects_injection() {
        let l = tiny_loop();
        assert!(validate_loop(&l).is_ok());
        let inject = |needle: &str, with: &str| l.replacen(needle, with, 1);
        for bad in [
            inject("(void)data;", "#define mix x\n"),
            inject("(void)data;", "%:define mix x\n"),
            inject("(void)data;", "??=define mix x\n"),
            inject("(void)data;", "asm(\"trap;\");"),
            inject("(void)data;", "__global__ void bbc_progpow_search() {}"),
            inject("(void)data;", "printf(\"x\");"),
            inject("(void)data;", "mix[0] = 1u; /* \\\n */"),
            inject("(void)data;", "\"str\";"),
            inject("PP_FN void", "PP_FN void bbc_progpow_loop(); PP_FN void"),
            l.replace(LOOP_END, ""),
            format!("x{l}"),
            inject("(void)data;", "é;"),
        ] {
            assert!(validate_loop(&bad).is_err(), "accepted: {bad}");
        }
    }

    #[test]
    fn loop_shapes_bound_every_index() {
        let l = tiny_loop();
        let body = |b: &str| l.replacen("    (void)data;", &format!("{b}\n    (void)data;"), 1);
        for ok in [
            "    mix[31] = (mix[31] ^ d3) * 33u;",
            "    mix[7] = pp_rotr(mix[7], 31u) ^ d2;",
            "    mix[0] = pp_rotl(mix[0], 1u) ^ data;",
            "    data = pp_popcount(mix[3]) + pp_popcount(mix[30]);",
            "    data = pp_clz(mix[3]) + pp_clz(mix[0]);",
            "    data = pp_mul_hi(mix[1], mix[2]);",
            "    data = mix[9] | mix[10];",
            "    offset = mix[31] % 4096u;",
        ] {
            assert!(validate_loop(&body(ok)).is_ok(), "rejected: {ok}");
        }
        for bad in [
            "    mix[32] = (mix[32] * 33u) + data;",
            "    mix[4096u] = d0;",
            "    mix[0u] = (mix[0u] * 33u) + data;",
            "    mix[007] = (mix[007] * 33u) + data;",
            "    *(mix + 100u) = d1;",
            "    data = c_dag[mix[0]];",
            "    data = c_dag[offset + 1u];",
            "    offset = mix[0];",
            "    offset = mix[0] % 4097u;",
            "    offset = mix[0] % 4096u + 1u;",
            "    mix[1] = (mix[2] * 33u) + data;",
            "    mix[1] = pp_rotl(mix[1], 0u) ^ data;",
            "    mix[1] = pp_rotl(mix[1], 32u) ^ data;",
            "    mix[1] = pp_rotl(mix[1], mix[2]) ^ data;",
            "    mix[1] = (mix[1] * 33u) + mix[2];",
            "    data = mix[1] - mix[2];",
            "    data = mix[1] + mix[2] + mix[3];",
            "    data = mix[1];",
            "    d0 = mix[1];",
            "    offset = 4095u; data = c_dag[offset];",
            "    {",
        ] {
            assert!(validate_loop(&body(bad)).is_err(), "accepted: {bad}");
        }
        // R4-L2: the cache read needs a fresh, reduced offset each time.
        let unassigned = format!(
            "{LOOP_BEGIN}: prog_seed=1 cnt_cache=1 cnt_math=1 */\n\
             PP_FN void bbc_progpow_loop(unsigned int *mix, PP_CDAG const unsigned int *c_dag,\n\
             unsigned int d0, unsigned int d1, unsigned int d2, unsigned int d3) {{\n\
             unsigned int data;\n    unsigned int offset;\n    data = c_dag[offset];\n\
             (void)data;\n    (void)offset;\n}}\n{LOOP_END}\n"
        );
        assert!(validate_loop(&unassigned).is_err());
        assert!(validate_loop(&body("    data = c_dag[offset];")).is_err()); // reused offset
        assert!(
            validate_loop(&body(
                "    offset = mix[2] % 4096u;\n    data = c_dag[offset];"
            ))
            .is_ok()
        );
        assert!(
            validate_loop(&body(
                "    offset = mix[2] % 4096u;\n    unsigned int offset;\n    data = c_dag[offset];"
            ))
            .is_err()
        );
        // Header and trailer are fixed.
        assert!(validate_loop(&l.replace("unsigned int *mix", "unsigned int *mix2")).is_err());
        assert!(validate_loop(&l.replace("}\n/* END", "}\n(void)data;\n/* END")).is_err());
        assert!(validate_loop(&l.replace("cnt_math=1 */", "cnt_math=1 */ (void)data;")).is_err());
    }
}
