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
//! * [`host`]: the backend-neutral [`host::GpuMiner`] interface; the CUDA and OpenCL miners
//!   (`cuda`, `opencl` features, off by default) are built on the primitives of
//!   `bbc-gpu-ffi`, the only crate in the workspace allowed `unsafe` (R-T6-M1).
//! * [`layout`]: OpenCL DAG split and launch sizing (no launch near the Windows TDR limit).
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
pub mod layout;
#[cfg(feature = "opencl")]
mod opencl;
