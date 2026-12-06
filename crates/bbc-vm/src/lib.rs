//! # bbc-vm
//!
//! Smart-contract execution interface. Decision (SPEC.md section 5): contracts are
//! WebAssembly executed by the **wasmi** interpreter (no JIT, so no JIT-compiler VM-escape
//! class; fuel metering built in; used in production by Polkadot/ink! tooling), with a
//! deploy-time validator that rejects floats, SIMD, threads, and other nondeterminism.
//! Phase 1 ships: limits, the gas meter, the host API trait, the reentrancy policy and a
//! fail-closed stub executor. Track T5 wires in wasmi.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

use bbc_types::{Address, Amount, Hash32};

/// Hard VM limits (consensus-critical).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmLimits {
    /// Max linear memory pages (64 KiB each).
    pub max_memory_pages: u32,
    /// Max call depth (contract -> contract).
    pub max_call_depth: u32,
    /// Max value-stack height in the interpreter.
    pub max_stack_height: u32,
    /// Max bytes per storage value.
    pub max_storage_value_bytes: u32,
    /// Max events per call.
    pub max_events: u32,
}

impl Default for VmLimits {
    fn default() -> Self {
        VmLimits {
            max_memory_pages: 256, // 16 MiB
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
    /// Contract trapped (unreachable, bounds, div by zero...).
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
    /// Not implemented in this phase.
    #[error("vm not implemented")]
    NotImplemented,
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
    /// Gas remaining.
    pub fn remaining(&self) -> u64 {
        self.limit.saturating_sub(self.used)
    }
}

/// Reentrancy policy per contract (declared at deploy, immutable).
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
    /// Native value transferred with the call.
    pub value: Amount,
    /// Block height.
    pub height: u64,
    /// Block timestamp (miner-influenced within consensus bounds: do not use for randomness).
    pub timestamp: u64,
    /// Current call depth.
    pub depth: u32,
}

/// Host functions a contract may call. Every method charges gas before doing work.
pub trait HostApi {
    /// Read own storage.
    fn storage_get(&mut self, gas: &mut GasMeter, key: &[u8]) -> Result<Option<Vec<u8>>, VmError>;
    /// Write own storage (storage deposit is charged/refunded by the runtime).
    fn storage_set(
        &mut self,
        gas: &mut GasMeter,
        key: &[u8],
        value: Option<&[u8]>,
    ) -> Result<(), VmError>;
    /// Transfer native BBC from the contract.
    fn transfer(&mut self, gas: &mut GasMeter, to: &Address, amount: Amount)
    -> Result<(), VmError>;
    /// Emit an event (topic + data).
    fn emit(&mut self, gas: &mut GasMeter, topic: &Hash32, data: &[u8]) -> Result<(), VmError>;
    /// Verify a PQ signature (ML-DSA-65) inside a contract (e.g. game moves, channels).
    fn verify_signature(
        &mut self,
        gas: &mut GasMeter,
        scheme: u8,
        pk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
    ) -> Result<bool, VmError>;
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
    /// Validated contract code.
    pub code: &'a [u8],
    /// Exported entry point.
    pub entry: &'a str,
    /// Arguments.
    pub args: &'a [u8],
}

/// A contract VM.
pub trait Vm {
    /// Validate (and instrument) code at deploy time.
    fn validate(&self, code: &[u8], limits: &VmLimits) -> Result<Hash32, VmError>;
    /// Execute `req.entry` of `req.code`.
    fn call(
        &self,
        req: &CallRequest<'_>,
        ctx: &CallContext,
        host: &mut dyn HostApi,
        gas: &mut GasMeter,
        limits: &VmLimits,
    ) -> Result<CallOutcome, VmError>;
}

/// Phase-1 stub: rejects everything (fail closed).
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
