//! VM gas schedule (Phase-1 proposal, consensus-critical once launched).
//!
//! * Wasm instructions are charged by wasmi fuel, 1 fuel = 1 gas, using wasmi 2.0.5's
//!   built-in per-instruction costs (the crate is pinned exactly for that reason).
//! * Every host function charges [`HOST_CALL`] plus its own cost **before** doing any
//!   work, and per-byte costs **before** copying.
//! * Instantiation charges per code byte on every call (no compiled-module cache yet), so
//!   validating/compiling a 192 KiB module is always paid for.
//!
//! The numbers are first estimates; T5 benchmarks (see `tests/bench_worst_case.rs`)
//! refine them so a full 30 M-gas block of worst-case work stays under 1 s on the
//! reference 5700G-class CPU.

/// Fixed cost of instantiating a module for a call frame.
pub const INSTANTIATE_BASE: u64 = 20_000;
/// Per byte of code instantiated (validation + translation).
pub const PER_CODE_BYTE: u64 = 4;
/// Per 64 KiB page of linear memory, charged for a frame's **initial** pages at
/// instantiation (before any allocation) at exactly the price `memory.grow` pays in wasmi
/// 2.0.5 fuel (`65_536 bytes / 64 bytes-per-fuel`). A test pins the equality.
pub const MEMORY_PAGE: u64 = 1_024;
/// Fixed surcharge when a module declares more than one initial page: stands in for the
/// instructions a contract would execute to `memory.grow` the same pages (measured at ~22
/// gas), so declaring memory up front is never cheaper than growing it.
pub const MEMORY_GROW_CALL: u64 = 32;
/// Base cost of any host function call.
pub const HOST_CALL: u64 = 100;
/// Per byte copied between linear memory and the host (either direction).
pub const PER_BYTE_COPY: u64 = 3;
/// Storage read.
pub const STORAGE_READ: u64 = 2_500;
/// Storage write.
pub const STORAGE_WRITE: u64 = 20_000;
/// Per byte of key + value written.
pub const STORAGE_PER_BYTE: u64 = 40;
/// Storage delete.
pub const STORAGE_REMOVE: u64 = 5_000;
/// Event emission.
pub const EMIT: u64 = 1_500;
/// Per byte of event data.
pub const EMIT_PER_BYTE: u64 = 8;
/// Native transfer.
pub const TRANSFER: u64 = 9_000;
/// Contract-to-contract call (plus the callee's own instantiation cost).
pub const CALL: u64 = 5_000;
/// Native-module call.
pub const NATIVE: u64 = 5_000;
/// Per byte of native-module arguments.
pub const NATIVE_PER_BYTE: u64 = 8;
/// Hash base cost.
pub const HASH: u64 = 300;
/// Hash per input byte.
pub const HASH_PER_BYTE: u64 = 6;
/// PQ signature verification (matches `bbc_runtime::gas::SIG_VERIFY`).
pub const VERIFY_SIG: u64 = 30_000;

/// `base + per_byte * len`, saturating (a saturated cost always fails `charge`).
pub fn cost(base: u64, per_byte: u64, len: usize) -> u64 {
    let len = u64::try_from(len).unwrap_or(u64::MAX);
    base.saturating_add(per_byte.saturating_mul(len))
}
