//! # bbc-miner-gpu
//!
//! GPU side of the Blazar Bot Chain miner (track T6).
//!
//! * [`kernel`]: generates the per-period ProgPoW 0.9.4 kernel source (CUDA, OpenCL and a
//!   host-C build used by tests) from **the same** [`ProgPowParams`] and
//!   [`bbc_pow::progpow::period_program`] the verifier runs. Kernels are generated and
//!   compiled locally; nothing is downloaded at runtime (SPEC §9.1).
//! * [`emulate`]: a CPU interpreter for the generated per-period loop, so CI (which has no
//!   GPU) proves the generated source computes the verifier's math.
//! * GPU host code (`cuda`, `opencl` features, off by default) lands behind features; see
//!   docs/MINING.md for the status of each backend.
//!
//! Every candidate a GPU reports is re-verified on the CPU with `bbc-pow` before it is
//! submitted, so a kernel bug can cost hashrate but never produces an invalid block.
//!
//! [`ProgPowParams`]: bbc_pow::progpow::ProgPowParams

#[cfg(feature = "cuda")]
mod cuda;
pub mod emulate;
pub mod host;
pub mod kernel;
#[cfg(feature = "opencl")]
mod opencl;
