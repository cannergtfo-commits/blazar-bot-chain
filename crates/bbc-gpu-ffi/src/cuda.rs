//! CUDA primitives (feature `cuda`): driver API through `cudarc` (driver library opened
//! at runtime by bare name, which after [`crate::dll::harden_dll_search`] means System32
//! on Windows), NVRTC through [`crate::nvrtc`] (absolute, verified path).
//!
//! Each launch wrapper is safe: it checks that the kernels, DAG and cache belong to this
//! device and that every buffer is at least as large as the accesses the templated kernel
//! in `kernels/progpow.cu.in` makes for the given arguments, then performs the one
//! `unsafe` launch, whose argument list is written next to that kernel's signature.

use crate::GpuError;
use crate::error::driver as d;
use crate::nvrtc::Nvrtc;
pub use crate::results::{SearchHits, decode_results, results_words};
use crate::source::{Backend, ENTRY_DAG, ENTRY_HASH_DEBUG, ENTRY_SEARCH, KernelSource, Shape};
use cudarc::driver::{
    CudaContext, CudaFunction, CudaSlice, CudaStream, LaunchConfig, PushKernelArg,
};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Threads per block for search/debug launches.
pub const BLOCK: u32 = 256;
/// Hashes per block (16 threads per hash).
pub const HASHES_PER_BLOCK: u32 = BLOCK / 16;
/// Most hashes one search launch may cover (2^24; the miner's launch sizer stays far
/// below this to keep each launch well under 1 s).
pub const MAX_SEARCH_HASHES: u32 = 1 << 24;
/// Most DAG items one generation launch may cover.
pub const MAX_DAG_ITEMS: u32 = 1 << 18;
/// Most nonces one debug launch may cover.
pub const MAX_DEBUG_NONCES: usize = 1 << 16;
/// DAG entries the kernels read unconditionally (the 16 KiB shared-memory prefix).
pub const MIN_DAG_ENTRIES: u32 = 64;
/// DAG generation threads per block.
const DAG_BLOCK: u32 = 128;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn require_driver() -> Result<(), GpuError> {
    crate::dll::require_hardened_dll_search()?;
    // SAFETY: dlopen()s the NVIDIA driver library by its standard names (System32 only on
    // Windows after harden_dll_search), running its initialisers; cudarc does the same
    // load on first use and would panic instead of returning an error.
    if unsafe { cudarc::driver::sys::is_culib_present() } {
        Ok(())
    } else {
        Err(GpuError::NoDevice(
            "NVIDIA driver library (libcuda / nvcuda.dll) not found".into(),
        ))
    }
}

/// Names of CUDA devices (empty if the driver loads but has no devices).
pub fn devices() -> Result<Vec<String>, GpuError> {
    require_driver()?;
    let n = CudaContext::device_count().map_err(|e| GpuError::NoDevice(e.to_string()))?;
    let mut out = Vec::new();
    for i in 0..usize::try_from(n).unwrap_or(0) {
        let ctx = CudaContext::new(i).map_err(d)?;
        let name = ctx.name().map_err(d)?;
        let mem = ctx.total_mem().map_err(d)? >> 20;
        let (ma, mi) = ctx.compute_capability().map_err(d)?;
        out.push(format!("{name} ({mem} MiB, sm_{ma}{mi})"));
    }
    Ok(out)
}

/// One CUDA device with a verified NVRTC.
pub struct CudaDevice {
    id: u64,
    ctx: Arc<CudaContext>,
    stream: Arc<CudaStream>,
    name: String,
    arch: String,
    nvrtc: Nvrtc,
}

/// Compiled kernels of one period plus their header/results buffers.
pub struct CudaKernels {
    dev: u64,
    shape: Shape,
    search: CudaFunction,
    debug: CudaFunction,
    dag_gen: CudaFunction,
    header: CudaSlice<u32>,
    results: CudaSlice<u32>,
}

impl CudaKernels {
    /// The launch shape baked into these kernels.
    pub fn shape(&self) -> Shape {
        self.shape
    }
}

/// Light cache on the device (`n_items` 64-byte items).
pub struct CudaCache {
    dev: u64,
    buf: CudaSlice<u32>,
    n_items: u32,
}

/// Full DAG on the device (`entries` 256-byte entries).
pub struct CudaDag {
    dev: u64,
    buf: CudaSlice<u32>,
    entries: u32,
}

impl CudaDag {
    /// Entries held.
    pub fn entries(&self) -> u32 {
        self.entries
    }
}

fn invalid(m: &str) -> GpuError {
    GpuError::Invalid(m.into())
}

impl CudaDevice {
    /// Open device `index`, loading NVRTC from `nvrtc` (absolute file or directory) or the
    /// default locations (see [`crate::dll::nvrtc_candidates`]).
    pub fn open(index: usize, nvrtc: Option<&Path>) -> Result<Self, GpuError> {
        require_driver()?;
        let nvrtc = Nvrtc::load(nvrtc)?;
        let ctx = CudaContext::new(index).map_err(|e| GpuError::NoDevice(e.to_string()))?;
        let stream = ctx.default_stream();
        let (ma, mi) = ctx.compute_capability().map_err(d)?;
        Ok(Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            name: ctx.name().map_err(d)?,
            arch: format!("--gpu-architecture=compute_{ma}{mi}"),
            ctx,
            stream,
            nvrtc,
        })
    }

    /// Device name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Where NVRTC was loaded from, its version and why it was trusted.
    pub fn nvrtc_origin(&self) -> &str {
        &self.nvrtc.origin
    }

    /// Free device memory in bytes.
    pub fn free_mem(&self) -> Result<usize, GpuError> {
        Ok(self.ctx.mem_get_info().map_err(d)?.0)
    }

    /// Compile a CUDA [`KernelSource`] and allocate its header/results buffers.
    pub fn compile(&self, src: &KernelSource, name: &str) -> Result<CudaKernels, GpuError> {
        if src.backend() != Backend::Cuda {
            return Err(invalid("not a CUDA kernel source"));
        }
        let opts = [self.arch.clone(), "--std=c++14".into()];
        let ptx = self.nvrtc.compile(src.text(), name, &opts)?;
        let module = self
            .ctx
            .load_module(cudarc::nvrtc::Ptx::from_src(ptx))
            .map_err(d)?;
        let shape = src.shape();
        Ok(CudaKernels {
            dev: self.id,
            shape,
            search: module.load_function(ENTRY_SEARCH).map_err(d)?,
            debug: module.load_function(ENTRY_HASH_DEBUG).map_err(d)?,
            dag_gen: module.load_function(ENTRY_DAG).map_err(d)?,
            header: self.stream.alloc_zeros::<u32>(8).map_err(d)?,
            results: self
                .stream
                .alloc_zeros::<u32>(results_words(shape.max_results))
                .map_err(d)?,
        })
    }

    /// Upload the light cache (`16 * n_items` words).
    pub fn upload_cache(&self, words: &[u32]) -> Result<CudaCache, GpuError> {
        let n_items = u32::try_from(words.len() / 16).map_err(|_| invalid("cache size"))?;
        if n_items == 0 || !words.len().is_multiple_of(16) || n_items.checked_mul(16).is_none() {
            return Err(invalid(
                "cache must be a non-empty whole number of 64-byte items",
            ));
        }
        Ok(CudaCache {
            dev: self.id,
            buf: self.stream.clone_htod(words).map_err(d)?,
            n_items,
        })
    }

    /// Allocate a DAG of `entries` entries (64 words each).
    pub fn alloc_dag(&self, entries: u32) -> Result<CudaDag, GpuError> {
        if entries < MIN_DAG_ENTRIES || entries.checked_mul(4).is_none() {
            return Err(invalid("DAG entries out of range"));
        }
        let words = usize::try_from(entries)
            .ok()
            .and_then(|e| e.checked_mul(64))
            .ok_or_else(|| invalid("DAG size"))?;
        Ok(CudaDag {
            dev: self.id,
            buf: self.stream.alloc_zeros::<u32>(words).map_err(d)?,
            entries,
        })
    }

    /// Generate DAG items `[start_item, start_item + count)` and wait for completion.
    pub fn dag_generate(
        &self,
        k: &CudaKernels,
        cache: &CudaCache,
        dag: &mut CudaDag,
        start_item: u32,
        count: u32,
    ) -> Result<(), GpuError> {
        if k.dev != self.id || cache.dev != self.id || dag.dev != self.id {
            return Err(invalid("objects from another device"));
        }
        let items = dag.entries.checked_mul(4).ok_or_else(|| invalid("items"))?;
        let end = start_item
            .checked_add(count)
            .ok_or_else(|| invalid("range"))?;
        if count == 0 || count > MAX_DAG_ITEMS || end > items {
            return Err(invalid("DAG item range out of bounds"));
        }
        let lc = LaunchConfig {
            grid_dim: (count.div_ceil(DAG_BLOCK), 1, 1),
            block_dim: (DAG_BLOCK, 1, 1),
            shared_mem_bytes: 0,
        };
        let mut b = self.stream.launch_builder(&k.dag_gen);
        b.arg(&cache.buf)
            .arg(&cache.n_items)
            .arg(&mut dag.buf)
            .arg(&start_item)
            .arg(&count);
        // SAFETY: `bbc_dag_generate(const uint*, uint n_items, uint4*, uint start_item,
        // uint count)`. Threads with gid >= count return; the rest read cache items
        // < n_items (cache holds 16 * n_items words, index computed mod n_items) and write
        // dag words [16 * start_item, 16 * end) with end <= 4 * entries, inside the
        // 64 * entries words of `dag`. All buffers belong to this context.
        unsafe { b.launch(lc) }.map_err(d)?;
        self.stream.synchronize().map_err(d)
    }

    /// Hash `hashes` nonces from `start` (a multiple of [`HASHES_PER_BLOCK`], at most
    /// [`MAX_SEARCH_HASHES`]); return those whose final hash's top 64 bits are
    /// `<= target_hi64`.
    pub fn search(
        &self,
        k: &mut CudaKernels,
        dag: &CudaDag,
        header: &[u32; 8],
        start: u64,
        hashes: u32,
        target_hi64: u64,
    ) -> Result<SearchHits, GpuError> {
        if k.dev != self.id || dag.dev != self.id {
            return Err(invalid("objects from another device"));
        }
        if hashes == 0
            || hashes > MAX_SEARCH_HASHES
            || !hashes.is_multiple_of(HASHES_PER_BLOCK)
            || start.checked_add(u64::from(hashes)).is_none()
        {
            return Err(invalid("search size"));
        }
        self.stream.memcpy_htod(header, &mut k.header).map_err(d)?;
        self.stream.memset_zeros(&mut k.results).map_err(d)?;
        let lc = LaunchConfig {
            grid_dim: (hashes / HASHES_PER_BLOCK, 1, 1),
            block_dim: (BLOCK, 1, 1),
            shared_mem_bytes: 0,
        };
        let mut b = self.stream.launch_builder(&k.search);
        b.arg(&dag.buf)
            .arg(&dag.entries)
            .arg(&k.header)
            .arg(&start)
            .arg(&target_hi64)
            .arg(&mut k.results);
        // SAFETY: `bbc_progpow_search(const uint4*, uint num_entries, const uint* header,
        // u64 start, u64 target_hi64, uint* results)`. The kernel reads dag entries
        // < num_entries == dag.entries (>= 64, so the 4096-word prefix is in bounds),
        // 8 header words (k.header has 8), and writes results[0] plus 2 words per slot
        // < PP_MAX_RESULTS == k.shape.max_results (k.results has 1 + 2 * max_results).
        unsafe { b.launch(lc) }.map_err(d)?;
        let r = self.stream.clone_dtoh(&k.results).map_err(d)?;
        Ok(decode_results(&r, k.shape.max_results))
    }

    /// `[mix(8) | final(8)]` words for each nonce (1..=[`MAX_DEBUG_NONCES`] nonces).
    pub fn hash_debug(
        &self,
        k: &mut CudaKernels,
        dag: &CudaDag,
        header: &[u32; 8],
        nonces: &[u64],
    ) -> Result<Vec<[u32; 16]>, GpuError> {
        if k.dev != self.id || dag.dev != self.id {
            return Err(invalid("objects from another device"));
        }
        if nonces.is_empty() || nonces.len() > MAX_DEBUG_NONCES {
            return Err(invalid("debug nonce count"));
        }
        let n = u32::try_from(nonces.len()).map_err(|_| invalid("nonces"))?;
        self.stream.memcpy_htod(header, &mut k.header).map_err(d)?;
        let nb = self.stream.clone_htod(nonces).map_err(d)?;
        let words = nonces
            .len()
            .checked_mul(16)
            .ok_or_else(|| invalid("nonces"))?;
        let mut out = self.stream.alloc_zeros::<u32>(words).map_err(d)?;
        let lc = LaunchConfig {
            grid_dim: (n.div_ceil(HASHES_PER_BLOCK), 1, 1),
            block_dim: (BLOCK, 1, 1),
            shared_mem_bytes: 0,
        };
        let mut b = self.stream.launch_builder(&k.debug);
        b.arg(&dag.buf)
            .arg(&dag.entries)
            .arg(&k.header)
            .arg(&nb)
            .arg(&n)
            .arg(&mut out);
        // SAFETY: `bbc_progpow_hash_debug(const uint4*, uint num_entries, const uint*,
        // const u64* nonces, uint n, uint* out)`. n >= 1, so the clamped hid 0 is a valid
        // nonce index; it reads nonces[hid < n] (nb has n) and writes out[16*hid..16*hid+16]
        // only for hid < n (out has 16 * n words). DAG and header as in `search`.
        unsafe { b.launch(lc) }.map_err(d)?;
        let w = self.stream.clone_dtoh(&out).map_err(d)?;
        Ok(w.as_chunks::<16>().0.to_vec())
    }
}
