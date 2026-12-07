//! Errors and the documented process exit codes.

use bbc_pow::PowError;

/// Exit codes (stable; documented in docs/MINING.md and `bbc-miner info`).
pub mod exit {
    /// Success (asked-for blocks found, bench/selftest passed).
    pub const OK: i32 = 0;
    /// Bad command line.
    pub const USAGE: i32 = 2;
    /// Bad configuration: payout address, network, URL policy.
    pub const CONFIG: i32 = 3;
    /// Node unreachable or transport failure (after retries).
    pub const NODE_UNREACHABLE: i32 = 4;
    /// The node answered with an error (for example writes disabled) or bad work.
    pub const NODE_REJECTED: i32 = 5;
    /// Proof-of-work or self-test failure (a found solution failed re-verification, or the
    /// node keeps calling verified work invalid: parameter mismatch).
    pub const POW: i32 = 6;
    /// Requested backend not available in this build or no device found.
    pub const BACKEND_UNAVAILABLE: i32 = 7;
}

/// Miner failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MinerError {
    /// Bad arguments.
    Usage(String),
    /// Bad configuration (address, network, URL).
    Config(String),
    /// Could not talk to the node.
    Transport(String),
    /// JSON-RPC error object from the node.
    Rpc {
        /// JSON-RPC error code.
        code: i64,
        /// Message (untrusted text from the node; never interpreted).
        message: String,
    },
    /// The work template is malformed.
    BadWork(String),
    /// PoW evaluation failed.
    Pow(String),
    /// Backend not available.
    Backend(String),
}

impl MinerError {
    /// Process exit code for this error.
    pub fn exit_code(&self) -> i32 {
        match self {
            MinerError::Usage(_) => exit::USAGE,
            MinerError::Config(_) => exit::CONFIG,
            MinerError::Transport(_) => exit::NODE_UNREACHABLE,
            MinerError::Rpc { .. } | MinerError::BadWork(_) => exit::NODE_REJECTED,
            MinerError::Pow(_) => exit::POW,
            MinerError::Backend(_) => exit::BACKEND_UNAVAILABLE,
        }
    }

    /// Short machine-readable kind (telemetry `error.kind`).
    pub fn kind(&self) -> &'static str {
        match self {
            MinerError::Usage(_) => "usage",
            MinerError::Config(_) => "config",
            MinerError::Transport(_) => "transport",
            MinerError::Rpc { .. } => "rpc",
            MinerError::BadWork(_) => "bad_work",
            MinerError::Pow(_) => "pow",
            MinerError::Backend(_) => "backend",
        }
    }
}

impl core::fmt::Display for MinerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            MinerError::Usage(m) => write!(f, "usage: {m}"),
            MinerError::Config(m) => write!(f, "config: {m}"),
            MinerError::Transport(m) => write!(f, "node unreachable: {m}"),
            MinerError::Rpc { code, message } => write!(f, "node error {code}: {message}"),
            MinerError::BadWork(m) => write!(f, "bad work template: {m}"),
            MinerError::Pow(m) => write!(f, "pow: {m}"),
            MinerError::Backend(m) => write!(f, "backend: {m}"),
        }
    }
}

impl std::error::Error for MinerError {}

impl From<PowError> for MinerError {
    fn from(e: PowError) -> Self {
        MinerError::Pow(e.to_string())
    }
}
