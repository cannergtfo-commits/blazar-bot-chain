//! Backend-neutral GPU host interface. The CUDA (`cuda` feature) and OpenCL (`opencl`
//! feature) implementations live in their own modules on top of the `bbc-gpu-ffi`
//! primitives (this crate has no `unsafe`); without the features [`open`]
//! reports that the backend was not compiled in, so the default build has no GPU code.

use crate::kernel::Backend;
use bbc_pow::progpow::ProgPowConfig;
use std::path::PathBuf;

pub use bbc_gpu_ffi::GpuError;
pub use bbc_gpu_ffi::dll::{DLL_HARDEN_FAILED, harden_dll_search};

/// Device-open options (CLI flags and test knobs).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GpuOptions {
    /// NVRTC location (absolute file or directory); `None`: `BBC_NVRTC_PATH`, then
    /// `CUDA_PATH` (see docs/MINING.md "NVRTC").
    pub nvrtc_path: Option<PathBuf>,
    /// OpenCL: list every device type, not only GPUs (tests on CPU OpenCL such as PoCL).
    pub opencl_include_cpu: bool,
    /// OpenCL: lower the per-buffer allocation cap below the device's
    /// `CL_DEVICE_MAX_MEM_ALLOC_SIZE` (bytes; can only lower it). Tests the DAG split.
    pub opencl_max_alloc_cap: Option<u64>,
}

impl GpuOptions {
    /// Options from the environment: `BBC_OPENCL_ALLOW_CPU=1`, `BBC_OPENCL_MAX_ALLOC_MIB`.
    /// (`BBC_NVRTC_PATH` is read when NVRTC is loaded.)
    pub fn from_env() -> Self {
        Self {
            nvrtc_path: None,
            opencl_include_cpu: std::env::var("BBC_OPENCL_ALLOW_CPU").is_ok_and(|v| v == "1"),
            opencl_max_alloc_cap: std::env::var("BBC_OPENCL_MAX_ALLOC_MIB")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map(|m| m.saturating_mul(1 << 20)),
        }
    }
}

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
    /// Hash `count` nonces from `start` in launches sized to the backend's target (CUDA
    /// 250 ms, OpenCL 100 ms, lowered by `BBC_LAUNCH_MS`; never one long launch: R-T6-L4,
    /// see `layout::LaunchSizer`); return up to 256 nonces in `[start, start + count)` whose final
    /// hash's top 64 bits are `<= target_hi64`. Callers must re-verify every candidate.
    fn search(
        &mut self,
        header: &[u8; 32],
        start: u64,
        count: u64,
        target_hi64: u64,
    ) -> Result<Vec<u64>, GpuError>;
    /// Take the overflow accumulated since the previous call.
    fn take_overflow(&mut self) -> crate::layout::SearchOverflow {
        crate::layout::SearchOverflow::default()
    }

    /// Full `(mix, final)` for each nonce (kernel-vs-verifier test).
    fn hash_debug(&mut self, header: &[u8; 32], nonces: &[u64])
    -> Result<Vec<DebugHash>, GpuError>;
}

/// Open device `index` of `backend` with [`GpuOptions::from_env`].
pub fn open(backend: Backend, index: usize) -> Result<Box<dyn GpuMiner>, GpuError> {
    open_with(backend, index, &GpuOptions::from_env())
}

/// Open device `index` of `backend`.
pub fn open_with(
    backend: Backend,
    index: usize,
    opts: &GpuOptions,
) -> Result<Box<dyn GpuMiner>, GpuError> {
    let _ = (index, opts);
    match backend {
        #[cfg(feature = "cuda")]
        Backend::Cuda => crate::cuda::CudaMiner::open(index, opts.nvrtc_path.as_deref())
            .map(|m| Box::new(m) as Box<dyn GpuMiner>),
        #[cfg(not(feature = "cuda"))]
        Backend::Cuda => Err(GpuError::NotCompiled("cuda")),
        #[cfg(feature = "opencl")]
        Backend::OpenCl => {
            crate::opencl::OpenClMiner::open(index, opts).map(|m| Box::new(m) as Box<dyn GpuMiner>)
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
    devices_with(backend, &GpuOptions::from_env())
}

/// Device names for `backend` with explicit options.
pub fn devices_with(backend: Backend, opts: &GpuOptions) -> Result<Vec<String>, GpuError> {
    let _ = opts;
    match backend {
        #[cfg(feature = "cuda")]
        Backend::Cuda => bbc_gpu_ffi::cuda::devices(),
        #[cfg(not(feature = "cuda"))]
        Backend::Cuda => Err(GpuError::NotCompiled("cuda")),
        #[cfg(feature = "opencl")]
        Backend::OpenCl => bbc_gpu_ffi::opencl::devices(opts.opencl_include_cpu),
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
    debug_hashes(chunks.iter().take(n))
}

/// `(mix, final)` byte pairs from per-nonce `[mix(8) | final(8)]` kernel words.
pub fn debug_hashes<'a>(rows: impl IntoIterator<Item = &'a [u32; 16]>) -> Vec<DebugHash> {
    rows.into_iter()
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

/// Light-cache words (16 per 64-byte item) for the epoch of `height`.
pub fn light_cache_words(cfg: &ProgPowConfig, height: u64) -> Result<Vec<u32>, GpuError> {
    let ctx =
        bbc_pow::progpow::context_for(cfg, height).map_err(|e| GpuError::Invalid(e.to_string()))?;
    Ok(ctx
        .light_cache()
        .items()
        .iter()
        .flatten()
        .copied()
        .collect())
}

/// Run `f` over `nonces` in chunks of at most
/// [`crate::layout::DEBUG_NONCES_PER_LAUNCH`] (R-T6-L4); empty input returns at once.
pub fn debug_in_chunks(
    nonces: &[u64],
    mut f: impl FnMut(&[u64]) -> Result<Vec<[u32; 16]>, GpuError>,
) -> Result<Vec<DebugHash>, GpuError> {
    let mut out = Vec::with_capacity(nonces.len());
    for c in nonces.chunks(crate::layout::DEBUG_NONCES_PER_LAUNCH) {
        let rows = f(c)?;
        if rows.len() != c.len() {
            return Err(GpuError::Driver(
                "debug launch returned a short result".into(),
            ));
        }
        out.extend(debug_hashes(rows.iter()));
    }
    Ok(out)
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
