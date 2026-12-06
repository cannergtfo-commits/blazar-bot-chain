//! Backend-neutral GPU host interface. The CUDA (`cuda` feature) and OpenCL (`opencl`
//! feature) implementations live in their own modules; without the features [`open`]
//! reports that the backend was not compiled in, so the default build has no GPU code.

use crate::kernel::Backend;
use bbc_pow::progpow::ProgPowConfig;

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

/// Result of one debug hash: `(mix_hash, final_hash)` as the verifier encodes them.
pub type DebugHash = ([u8; 32], [u8; 32]);

/// One GPU device prepared for mining.
pub trait GpuMiner: Send {
    /// Device description.
    fn name(&self) -> String;
    /// Make the device ready for `height`: (re)generate the epoch DAG on the GPU if the
    /// epoch changed and compile the period kernel if the period changed. Returns seconds
    /// spent.
    fn prepare(&mut self, cfg: &ProgPowConfig, height: u64) -> Result<f64, GpuError>;
    /// Hash `count` nonces from `start`; return nonces whose final hash's top 64 bits are
    /// `<= target_hi64`. Callers must re-verify every candidate on the CPU.
    fn search(
        &mut self,
        header: &[u8; 32],
        start: u64,
        count: u64,
        target_hi64: u64,
    ) -> Result<Vec<u64>, GpuError>;
    /// Full `(mix, final)` for each nonce (kernel-vs-verifier test).
    fn hash_debug(&mut self, header: &[u8; 32], nonces: &[u64])
    -> Result<Vec<DebugHash>, GpuError>;
}

/// Open device `index` of `backend`.
pub fn open(backend: Backend, index: usize) -> Result<Box<dyn GpuMiner>, GpuError> {
    match backend {
        #[cfg(feature = "cuda")]
        Backend::Cuda => {
            crate::cuda::CudaMiner::open(index).map(|m| Box::new(m) as Box<dyn GpuMiner>)
        }
        #[cfg(not(feature = "cuda"))]
        Backend::Cuda => {
            let _ = index;
            Err(GpuError::NotCompiled("cuda"))
        }
        #[cfg(feature = "opencl")]
        Backend::OpenCl => {
            crate::opencl::OpenClMiner::open(index).map(|m| Box::new(m) as Box<dyn GpuMiner>)
        }
        #[cfg(not(feature = "opencl"))]
        Backend::OpenCl => Err(GpuError::NotCompiled("opencl")),
        Backend::HostC => Err(GpuError::Invalid(
            "host-C is a test build, not a device".into(),
        )),
    }
}

/// Device names for `backend` (empty when the backend is compiled but no device exists).
pub fn devices(backend: Backend) -> Result<Vec<String>, GpuError> {
    match backend {
        #[cfg(feature = "cuda")]
        Backend::Cuda => crate::cuda::devices(),
        #[cfg(not(feature = "cuda"))]
        Backend::Cuda => Err(GpuError::NotCompiled("cuda")),
        #[cfg(feature = "opencl")]
        Backend::OpenCl => crate::opencl::devices(),
        #[cfg(not(feature = "opencl"))]
        Backend::OpenCl => Err(GpuError::NotCompiled("opencl")),
        Backend::HostC => Ok(Vec::new()),
    }
}

/// Top 64 bits of a 256-bit big-endian target (the on-GPU prefilter bound).
pub fn target_hi64(target_be: &[u8; 32]) -> u64 {
    let mut b = [0u8; 8];
    if let Some(head) = target_be.first_chunk::<8>() {
        b = *head;
    }
    u64::from_be_bytes(b)
}

/// DAG geometry for an epoch: `(dataset_bytes, num_entries, dag_items)`.
pub fn dag_geometry(cfg: &ProgPowConfig, epoch: u32) -> Result<(u64, u32, u32), GpuError> {
    let p = &cfg.params;
    let bytes =
        bbc_pow::ethash::dataset_size_with(p.dataset_bytes_init, p.dataset_bytes_growth, epoch)
            .ok_or_else(|| GpuError::Invalid("dataset size".into()))?;
    let entries = u32::try_from(
        bytes
            .checked_div(bbc_pow::progpow::ENTRY_BYTES)
            .unwrap_or(0),
    )
    .map_err(|_| GpuError::Invalid("entries".into()))?;
    let items = u32::try_from(bytes.checked_div(64).unwrap_or(0))
        .map_err(|_| GpuError::Invalid("items".into()))?;
    Ok((bytes, entries, items))
}

/// Split `16 * n` little-endian kernel output words into `(mix, final)` byte pairs.
pub fn split_debug_words(words: &[u32], n: usize) -> Vec<DebugHash> {
    let (chunks, _) = words.as_chunks::<16>();
    chunks
        .iter()
        .take(n)
        .map(|c| {
            let mut mix = [0u8; 32];
            let mut fin = [0u8; 32];
            for (dst, src) in mix.as_chunks_mut::<4>().0.iter_mut().zip(c.iter().take(8)) {
                *dst = src.to_le_bytes();
            }
            for (dst, src) in fin.as_chunks_mut::<4>().0.iter_mut().zip(c.iter().skip(8)) {
                *dst = src.to_le_bytes();
            }
            (mix, fin)
        })
        .collect()
}

/// Little-endian `u32` words of a 32-byte header (the kernels' header layout).
pub fn header_words(header: &[u8; 32]) -> [u32; 8] {
    let mut w = [0u32; 8];
    for (dst, c) in w.iter_mut().zip(header.as_chunks::<4>().0) {
        *dst = u32::from_le_bytes(*c);
    }
    w
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn debug_words_and_header_layout() {
        let w: Vec<u32> = (0..32u32).collect();
        let v = split_debug_words(&w, 2);
        assert_eq!(v.len(), 2);
        assert_eq!(&v[0].0[..8], &[0, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(&v[1].1[..4], &[24, 0, 0, 0]);
        let mut h = [0u8; 32];
        h[0] = 1;
        h[31] = 0x80;
        let hw = header_words(&h);
        assert_eq!(hw[0], 1);
        assert_eq!(hw[7], 0x8000_0000);
    }
}
