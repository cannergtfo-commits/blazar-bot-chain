//! # bbc-gpu-ffi
//!
//! The **only** crate in the workspace that may use `unsafe` (R-T6-M1). It is kept small
//! on purpose so the whole crate is the audit unit:
//!
//! * [`source`]: assembles complete kernel sources. The kernel entry points and their
//!   signatures come only from this crate's templates (`kernels/`); callers supply the
//!   per-period loop, which is checked against a token allowlist, and integers. A
//!   [`source::KernelSource`] can only be built here, so the launch wrappers below always
//!   bind arguments that match the kernel they launch.
//! * [`dll`]: Windows DLL-search hardening (R-T6-M2) and NVRTC location discovery.
//! * `cuda` (feature `cuda`): CUDA driver API via `cudarc` plus NVRTC loaded from an
//!   absolute, verified path (`nvrtc`, and `authenticode` on Windows).
//! * `opencl` (feature `opencl`): OpenCL via `opencl3`, with the DAG split across up to
//!   [`source::MAX_DAG_PARTS`] buffers.
//!
//! Every launch wrapper is a safe function that checks buffer sizes against the kernel's
//! documented accesses before the `unsafe` launch. Mining logic (epochs, periods, launch
//! sizing, DAG layout) lives in `bbc-miner-gpu`, which is `unsafe_code = "forbid"`.

pub mod dll;
pub mod error;
pub mod results;
pub mod source;

#[cfg(all(windows, feature = "cuda"))]
mod authenticode;
#[cfg(feature = "cuda")]
pub mod cuda;
#[cfg(feature = "cuda")]
pub mod nvrtc;
#[cfg(feature = "opencl")]
pub mod opencl;

pub use error::GpuError;
