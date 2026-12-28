//! # bbc-vm
//!
//! Deterministic smart-contract VM (track T5). Contracts are WebAssembly executed by the
//! **wasmi** interpreter (no JIT, so no JIT-miscompile VM-escape class) with fuel metering.
//!
//! Layers, outermost first:
//! 1. [`validate`]: deploy-time validator (and re-run on every instantiation). Rejects
//!    floats, SIMD, threads, bulk-memory, reference types, multi-memory, memory64, tail
//!    calls, start functions, unbounded tables, oversized modules and any import outside
//!    the `bbc` allowlist in [`bbc_contract_sdk::abi`].
//! 2. [`exec::WasmiVm`]: runs one entry point with fuel = remaining gas, a store limiter
//!    capping memory/tables/instances, fixed stack/recursion limits, gas-first host calls,
//!    the reentrancy guard and a per-frame revert journal (via [`HostApi::checkpoint`]).
//! 3. [`HostApi`]: the state the VM talks to. `bbc-runtime` (T4) implements it over real
//!    state; [`memory_host::MemoryHost`] is a journaled in-memory implementation for tests
//!    and simulation sandboxes.
//!
//! Invariant: any error from [`Vm::call`] leaves **no** state writes (the VM rolls back
//! its top-level checkpoint), and gas used never exceeds the meter's limit.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod exec;
pub mod gas;
pub mod memory_host;
pub mod validate;

pub use exec::WasmiVm;
pub use validate::{ModuleInfo, custom_sections, validate};

use bbc_types::{Address, Amount, Hash32};

/// Hard VM limits (consensus-critical).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmLimits {
    /// Max linear memory pages (64 KiB each) per frame; also the cap a module may declare.
    pub max_memory_pages: u32,
    /// Max linear memory pages (64 KiB each) alive at once across **all frames of one
    /// top-level call** (the call stack's parents stay allocated while children run).
    /// 512 pages = 32 MiB: two maximal frames, or dozens of ordinary 1 MiB frames. See
    /// `docs/VM-ABI.md` for the sizing argument.
    pub max_tx_memory_pages: u32,
    /// Max call depth (contract -> contract).
    pub max_call_depth: u32,
    /// Max value-stack height in the interpreter (cells).
    pub max_stack_height: u32,
    /// Max bytes per storage value.
    pub max_storage_value_bytes: u32,
    /// Max events per top-level call (all frames).
    pub max_events: u32,
}

impl Default for VmLimits {
    fn default() -> Self {
        VmLimits {
            max_memory_pages: 256,    // 16 MiB per frame
            max_tx_memory_pages: 512, // 32 MiB per top-level call
            max_call_depth: 64,
            max_stack_height: 64 * 1024,
            max_storage_value_bytes: 16 * 1024,
            max_events: 256,
        }
    }
}

/// VM errors. Any error reverts all state changes of the failing call frame.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VmError {
    /// Gas exhausted.
    #[error("out of gas")]
    OutOfGas,
    /// Module failed deploy-time validation.
    #[error("invalid module: {0}")]
    InvalidModule(&'static str),
    /// Entry point missing, not `() -> ()`, or a bad name.
    #[error("bad entry point")]
    BadEntry,
    /// Contract trapped (unreachable, bounds, div by zero, stack overflow...).
    #[error("trap")]
    Trap,
    /// Explicit revert by the contract.
    #[error("reverted")]
    Revert(Vec<u8>),
    /// Call would re-enter a contract already on the stack that did not opt in.
    #[error("reentrancy denied")]
    ReentrancyDenied,
    /// Call depth limit.
    #[error("call depth exceeded")]
    CallDepth,
    /// A per-call limit (argument size, events, return data...) was exceeded.
    #[error("limit exceeded: {0}")]
    LimitExceeded(&'static str),
    /// Sender balance too small for a transfer.
    #[error("insufficient funds")]
    InsufficientFunds,
    /// No contract at the target address.
    #[error("no contract")]
    NoContract,
    /// A native module rejected the call.
    #[error("native module call failed")]
    NativeFailed,
    /// Host-side fault that is not the contract's fault (fail closed).
    #[error("host error")]
    Host,
    /// Not implemented in this phase.
    #[error("vm not implemented")]
    NotImplemented,
    /// A transfer or call value named a protocol-reserved keyless address (miner pool or
    /// holder vault, T4-3). Fatal for the frame: only consensus moves those funds.
    #[error("reserved protocol address")]
    ReservedAddress,
}

/// Checked gas meter. Never wraps; exhausting gas is an error, not a panic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GasMeter {
    limit: u64,
    used: u64,
}

impl GasMeter {
    /// New meter with `limit`.
    pub fn new(limit: u64) -> Self {
        GasMeter { limit, used: 0 }
    }
    /// Charge `amount`; on failure the meter is pinned at the limit.
    pub fn charge(&mut self, amount: u64) -> Result<(), VmError> {
        match self.used.checked_add(amount) {
            Some(n) if n <= self.limit => {
                self.used = n;
                Ok(())
            }
            _ => {
                self.used = self.limit;
                Err(VmError::OutOfGas)
            }
        }
    }
    /// Gas used.
    pub fn used(&self) -> u64 {
        self.used
    }
    /// Gas limit.
    pub fn limit(&self) -> u64 {
        self.limit
    }
    /// Gas remaining.
    pub fn remaining(&self) -> u64 {
        self.limit.saturating_sub(self.used)
    }
}

/// Reentrancy policy per contract. Declared in the code itself (custom section
/// [`bbc_contract_sdk::abi::REENTRANCY_SECTION`]), so it is fixed at deploy and immutable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Reentrancy {
    /// Default: a contract cannot be called while it is already on the call stack.
    #[default]
    Deny,
    /// Contract explicitly opts in (and accepts the risk).
    Allow,
}

/// Execution context of one call frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallContext {
    /// Immediate caller.
    pub caller: Address,
    /// Contract being executed.
    pub contract: Address,
    /// Native value transferred with the call (already moved by the runtime for the
    /// top-level call; moved by the VM for sub-calls).
    pub value: Amount,
    /// Block height.
    pub height: u64,
    /// Block timestamp (miner-influenced within consensus bounds: do not use for randomness).
    pub timestamp: u64,
    /// Current call depth.
    pub depth: u32,
}

/// Opaque journal position returned by [`HostApi::checkpoint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint(pub u64);

/// State access for contracts. The VM charges the consensus gas schedule ([`gas`])
/// **before** calling any of these; an implementation may charge extra (for example
/// per-trie-level costs) through `gas`, but must never do unmetered unbounded work.
///
/// The VM passes the executing contract's address explicitly, so a contract can only
/// ever touch its own storage and spend its own balance.
pub trait HostApi {
    /// Read `contract`'s storage slot.
    fn storage_get(
        &mut self,
        gas: &mut GasMeter,
        contract: &Address,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, VmError>;
    /// Write (`Some`) or delete (`None`) `contract`'s storage slot. Storage deposits are
    /// the runtime's job.
    fn storage_set(
        &mut self,
        gas: &mut GasMeter,
        contract: &Address,
        key: &[u8],
        value: Option<&[u8]>,
    ) -> Result<(), VmError>;
    /// Move native BBC. `InsufficientFunds` if `from` cannot cover it.
    fn transfer(
        &mut self,
        gas: &mut GasMeter,
        from: &Address,
        to: &Address,
        amount: Amount,
    ) -> Result<(), VmError>;
    /// Record an event.
    fn emit(
        &mut self,
        gas: &mut GasMeter,
        contract: &Address,
        topic: &Hash32,
        data: &[u8],
    ) -> Result<(), VmError>;
    /// Verify a PQ signature (ML-DSA-65) inside a contract (game moves, channels).
    fn verify_signature(
        &mut self,
        gas: &mut GasMeter,
        scheme: u8,
        pk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
    ) -> Result<bool, VmError>;
    /// Call a protocol-native module (tokens, NFTs/items, channels, agents) as `caller`.
    /// `NativeFailed` for a rejected call; the VM wraps it in a checkpoint.
    fn native_call(
        &mut self,
        gas: &mut GasMeter,
        caller: &Address,
        module: u32,
        method: u32,
        args: &[u8],
    ) -> Result<Vec<u8>, VmError>;
    /// Deployed code at `addr`, if any.
    fn contract_code(
        &mut self,
        gas: &mut GasMeter,
        addr: &Address,
    ) -> Result<Option<Vec<u8>>, VmError>;
    /// Open a nested revert scope.
    fn checkpoint(&mut self) -> Checkpoint;
    /// Undo every write since `cp` and close it (and any scope opened after it).
    fn rollback(&mut self, cp: Checkpoint);
    /// Close `cp`, keeping its writes (an outer rollback still undoes them).
    fn commit(&mut self, cp: Checkpoint);
}

/// Result of a successful call.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct CallOutcome {
    /// Return data.
    pub output: Vec<u8>,
    /// Gas used.
    pub gas_used: u64,
}

/// What to run.
#[derive(Clone, Copy, Debug)]
pub struct CallRequest<'a> {
    /// Contract code (re-validated before instantiation).
    pub code: &'a [u8],
    /// Exported entry point (`() -> ()`).
    pub entry: &'a str,
    /// Arguments (read by the contract through `input_len`/`input_read`).
    pub args: &'a [u8],
}

/// A contract VM.
pub trait Vm {
    /// Validate code at deploy time; returns the code hash.
    fn validate(&self, code: &[u8], limits: &VmLimits) -> Result<Hash32, VmError>;
    /// Execute `req.entry` of `req.code`. On `Err`, no state writes remain.
    fn call(
        &self,
        req: &CallRequest<'_>,
        ctx: &CallContext,
        host: &mut dyn HostApi,
        gas: &mut GasMeter,
        limits: &VmLimits,
    ) -> Result<CallOutcome, VmError>;
}

/// Phase-1 stub: rejects everything (fail closed). Kept for nodes built without a VM.
#[derive(Debug, Default, Clone, Copy)]
pub struct StubVm;

impl Vm for StubVm {
    fn validate(&self, _code: &[u8], _limits: &VmLimits) -> Result<Hash32, VmError> {
        Err(VmError::NotImplemented)
    }
    fn call(
        &self,
        _req: &CallRequest<'_>,
        _ctx: &CallContext,
        _host: &mut dyn HostApi,
        _gas: &mut GasMeter,
        _limits: &VmLimits,
    ) -> Result<CallOutcome, VmError> {
        Err(VmError::NotImplemented)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gas_meter_never_overflows() {
        let mut g = GasMeter::new(100);
        g.charge(60).unwrap();
        assert_eq!(g.charge(41), Err(VmError::OutOfGas));
        assert_eq!(g.remaining(), 0);
        let mut g = GasMeter::new(u64::MAX);
        g.charge(u64::MAX).unwrap();
        assert_eq!(g.charge(1), Err(VmError::OutOfGas));
    }

    #[test]
    fn reentrancy_denied_by_default() {
        assert_eq!(Reentrancy::default(), Reentrancy::Deny);
    }
}
