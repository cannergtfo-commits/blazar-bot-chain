//! GPU error type shared by the FFI layer and `bbc-miner-gpu`.

/// GPU failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GpuError {
    /// This build has no such backend (rebuild with the cargo feature).
    NotCompiled(&'static str),
    /// Driver library or device not found.
    NoDevice(String),
    /// Kernel compile failure (log attached).
    Compile(String),
    /// Driver/runtime error.
    Driver(String),
    /// Bad request (sizes, epoch).
    Invalid(String),
}

impl core::fmt::Display for GpuError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            GpuError::NotCompiled(b) => write!(
                f,
                "this bbc-miner was built without the {b} backend (cargo build --release --features {b})"
            ),
            GpuError::NoDevice(m) => write!(f, "no usable GPU: {m}"),
            GpuError::Compile(m) => write!(f, "kernel compile failed: {m}"),
            GpuError::Driver(m) => write!(f, "GPU driver error: {m}"),
            GpuError::Invalid(m) => write!(f, "invalid GPU request: {m}"),
        }
    }
}

impl std::error::Error for GpuError {}

/// Map any driver error to [`GpuError::Driver`].
pub fn driver(e: impl core::fmt::Display) -> GpuError {
    GpuError::Driver(e.to_string())
}
