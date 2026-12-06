//! CUDA host backend (feature `cuda`): NVRTC-compiled per-period kernels via `cudarc`
//! (driver library loaded at runtime; nothing downloaded, no toolkit needed to build).
//!
//! The only `unsafe` is the kernel launch itself, which `cudarc` cannot check: argument
//! types and order must match the kernel signature in `kernels/progpow.cu.in`. Each launch
//! site states that contract. **Untested on hardware so far** (the dev box has no GPU);
//! `tests/kernel_vs_verifier.rs` is the gate before any release.
#![allow(unsafe_code)]

use crate::host::{DebugHash, GpuError, GpuMiner, dag_geometry};
use crate::kernel::{self, Backend, ENTRY_DAG, ENTRY_HASH_DEBUG, ENTRY_SEARCH, KernelConfig};
use bbc_pow::progpow::{self, ProgPowConfig};
use cudarc::driver::{
    CudaContext, CudaFunction, CudaSlice, CudaStream, LaunchConfig, PushKernelArg,
};
use cudarc::nvrtc::{CompileOptions, compile_ptx_with_opts};
use std::sync::Arc;
use std::time::Instant;

/// Threads per block for search/debug (16 hashes per block).
const BLOCK: u32 = 256;
/// Hashes per block.
const HASHES_PER_BLOCK: u64 = (BLOCK / 16) as u64;
/// Items generated per DAG launch (keeps each launch short for display GPUs).
const DAG_ITEMS_PER_LAUNCH: u32 = 1 << 18;
/// VRAM kept free beyond the DAG.
const HEADROOM: usize = 256 << 20;

fn d(e: impl core::fmt::Display) -> GpuError {
    GpuError::Driver(e.to_string())
}

/// `cudarc` panics if a library it needs cannot be loaded, so probe first and turn a
/// missing driver / NVRTC into a clean [`GpuError::NoDevice`].
fn require_libs(nvrtc: bool) -> Result<(), GpuError> {
    // SAFETY: probing dlopen()s the vendor library by its standard names, which runs that
    // library's initialisers; this is the same load cudarc performs on first use.
    if !unsafe { cudarc::driver::sys::is_culib_present() } {
        return Err(GpuError::NoDevice(
            "NVIDIA driver library (libcuda / nvcuda.dll) not found".into(),
        ));
    }
    // SAFETY: as above, for the NVRTC runtime compiler library.
    if nvrtc && !unsafe { cudarc::nvrtc::sys::is_culib_present() } {
        return Err(GpuError::NoDevice(
            "NVRTC (libnvrtc / nvrtc64_*.dll, CUDA 12.x) not found; see docs/MINING.md".into(),
        ));
    }
    Ok(())
}

/// Names of CUDA devices (empty if the driver loads but has no devices).
pub fn devices() -> Result<Vec<String>, GpuError> {
    require_libs(false)?;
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

struct Period {
    seed: u64,
    search: CudaFunction,
    debug: CudaFunction,
    dag_gen: CudaFunction,
}

/// One CUDA device.
pub struct CudaMiner {
    ctx: Arc<CudaContext>,
    stream: Arc<CudaStream>,
    name: String,
    arch: String,
    cfg: Option<ProgPowConfig>,
    epoch: Option<u32>,
    dag: Option<CudaSlice<u32>>,
    num_entries: u32,
    period: Option<Period>,
    header: CudaSlice<u32>,
    results: CudaSlice<u32>,
    kcfg: KernelConfig,
}

impl CudaMiner {
    /// Open device `index`.
    pub fn open(index: usize) -> Result<Self, GpuError> {
        require_libs(true)?;
        let ctx = CudaContext::new(index).map_err(|e| GpuError::NoDevice(e.to_string()))?;
        let stream = ctx.default_stream();
        let (ma, mi) = ctx.compute_capability().map_err(d)?;
        let kcfg = KernelConfig::default();
        let results_len =
            usize::try_from(kcfg.max_results.saturating_mul(2).saturating_add(1)).unwrap_or(9);
        Ok(Self {
            name: ctx.name().map_err(d)?,
            arch: format!("--gpu-architecture=compute_{ma}{mi}"),
            header: stream.alloc_zeros::<u32>(8).map_err(d)?,
            results: stream.alloc_zeros::<u32>(results_len).map_err(d)?,
            ctx,
            stream,
            cfg: None,
            epoch: None,
            dag: None,
            num_entries: 0,
            period: None,
            kcfg,
        })
    }

    fn compile(&self, cfg: &ProgPowConfig, seed: u64) -> Result<Period, GpuError> {
        let src = kernel::kernel_source(Backend::Cuda, &cfg.params, seed, &self.kcfg);
        let opts = CompileOptions {
            options: vec![self.arch.clone(), "--std=c++14".into()],
            name: Some(format!("bbc_progpow_p{seed}.cu")),
            ..Default::default()
        };
        let ptx =
            compile_ptx_with_opts(src, opts).map_err(|e| GpuError::Compile(format!("{e:?}")))?;
        let module = self.ctx.load_module(ptx).map_err(d)?;
        Ok(Period {
            seed,
            search: module.load_function(ENTRY_SEARCH).map_err(d)?,
            debug: module.load_function(ENTRY_HASH_DEBUG).map_err(d)?,
            dag_gen: module.load_function(ENTRY_DAG).map_err(d)?,
        })
    }

    fn build_dag(&mut self, cfg: &ProgPowConfig, height: u64, epoch: u32) -> Result<(), GpuError> {
        let (bytes, entries, items) = dag_geometry(cfg, epoch)?;
        self.dag = None; // free the old epoch first
        let (free, _) = self.ctx.mem_get_info().map_err(d)?;
        let need = usize::try_from(bytes).map_err(|_| GpuError::Invalid("dag size".into()))?;
        if free < need.saturating_add(HEADROOM) {
            return Err(GpuError::NoDevice(format!(
                "{} needs {} MiB free for the epoch {epoch} DAG, has {} MiB",
                self.name,
                need.saturating_add(HEADROOM) >> 20,
                free >> 20
            )));
        }
        let ctx =
            progpow::context_for(cfg, height).map_err(|e| GpuError::Invalid(e.to_string()))?;
        let cache_words: Vec<u32> = ctx
            .light_cache()
            .items()
            .iter()
            .flatten()
            .copied()
            .collect();
        let n_items = u32::try_from(ctx.light_cache().items().len())
            .map_err(|_| GpuError::Invalid("cache".into()))?;
        let cache = self.stream.clone_htod(&cache_words).map_err(d)?;
        let mut dag = self.stream.alloc_zeros::<u32>(need / 4).map_err(d)?;
        let gen_fn = self
            .period
            .as_ref()
            .map(|p| p.dag_gen.clone())
            .ok_or_else(|| GpuError::Invalid("no kernel".into()))?;
        let mut start = 0u32;
        while start < items {
            let count = items.saturating_sub(start).min(DAG_ITEMS_PER_LAUNCH);
            let lc = LaunchConfig {
                grid_dim: (count.div_ceil(128), 1, 1),
                block_dim: (128, 1, 1),
                shared_mem_bytes: 0,
            };
            let mut b = self.stream.launch_builder(&gen_fn);
            b.arg(&cache)
                .arg(&n_items)
                .arg(&mut dag)
                .arg(&start)
                .arg(&count);
            // SAFETY: argument list matches `bbc_dag_generate(const uint*, uint, uint4*, uint,
            // uint)`; the kernel writes items [start, start+count) < `items`, inside `dag`
            // (items * 16 words == need / 4).
            unsafe { b.launch(lc) }.map_err(d)?;
            self.stream.synchronize().map_err(d)?;
            start = start.saturating_add(count);
        }
        self.dag = Some(dag);
        self.num_entries = entries;
        self.epoch = Some(epoch);
        Ok(())
    }
}

impl GpuMiner for CudaMiner {
    fn name(&self) -> String {
        self.name.clone()
    }

    fn prepare(&mut self, cfg: &ProgPowConfig, height: u64) -> Result<f64, GpuError> {
        let t = Instant::now();
        let epoch = progpow::epoch_of(cfg, height).map_err(|e| GpuError::Invalid(e.to_string()))?;
        let seed = kernel::prog_seed_of(&cfg.params, height);
        let same_cfg = self.cfg.as_ref() == Some(cfg);
        if !same_cfg || self.period.as_ref().map(|p| p.seed) != Some(seed) {
            self.period = Some(self.compile(cfg, seed)?);
        }
        if !same_cfg || self.epoch != Some(epoch) {
            self.build_dag(cfg, height, epoch)?;
        }
        self.cfg = Some(*cfg);
        Ok(t.elapsed().as_secs_f64())
    }

    fn search(
        &mut self,
        header: &[u8; 32],
        start: u64,
        count: u64,
        target_hi64: u64,
    ) -> Result<Vec<u64>, GpuError> {
        let (Some(p), Some(dag)) = (self.period.as_ref(), self.dag.as_ref()) else {
            return Err(GpuError::Invalid("prepare() first".into()));
        };
        let hw = crate::host::header_words(header);
        self.stream.memcpy_htod(&hw, &mut self.header).map_err(d)?;
        self.stream.memset_zeros(&mut self.results).map_err(d)?;
        let blocks = u32::try_from(count.div_ceil(HASHES_PER_BLOCK))
            .map_err(|_| GpuError::Invalid("count".into()))?;
        let lc = LaunchConfig {
            grid_dim: (blocks.max(1), 1, 1),
            block_dim: (BLOCK, 1, 1),
            shared_mem_bytes: 0,
        };
        let mut b = self.stream.launch_builder(&p.search);
        b.arg(dag)
            .arg(&self.num_entries)
            .arg(&self.header)
            .arg(&start)
            .arg(&target_hi64)
            .arg(&mut self.results);
        // SAFETY: matches `bbc_progpow_search(const uint4*, uint, const uint*, u64, u64, uint*)`;
        // `dag` holds num_entries * 64 words; `results` has 1 + 2 * max_results words and
        // the kernel bounds its writes by PP_MAX_RESULTS.
        unsafe { b.launch(lc) }.map_err(d)?;
        let r = self.stream.clone_dtoh(&self.results).map_err(d)?;
        let n = usize::try_from(r.first().copied().unwrap_or(0))
            .unwrap_or(0)
            .min(usize::try_from(self.kcfg.max_results).unwrap_or(0));
        Ok((0..n)
            .filter_map(|i| {
                let lo = *r.get(i.checked_mul(2)?.checked_add(1)?)?;
                let hi = *r.get(i.checked_mul(2)?.checked_add(2)?)?;
                Some(u64::from(lo) | (u64::from(hi) << 32))
            })
            .collect())
    }

    fn hash_debug(
        &mut self,
        header: &[u8; 32],
        nonces: &[u64],
    ) -> Result<Vec<DebugHash>, GpuError> {
        let (Some(p), Some(dag)) = (self.period.as_ref(), self.dag.as_ref()) else {
            return Err(GpuError::Invalid("prepare() first".into()));
        };
        let n =
            u32::try_from(nonces.len()).map_err(|_| GpuError::Invalid("too many nonces".into()))?;
        let hw = crate::host::header_words(header);
        self.stream.memcpy_htod(&hw, &mut self.header).map_err(d)?;
        let nb = self.stream.clone_htod(nonces).map_err(d)?;
        let mut out = self
            .stream
            .alloc_zeros::<u32>(nonces.len().saturating_mul(16).max(16))
            .map_err(d)?;
        let blocks = u32::try_from(u64::from(n).div_ceil(HASHES_PER_BLOCK))
            .unwrap_or(1)
            .max(1);
        let lc = LaunchConfig {
            grid_dim: (blocks, 1, 1),
            block_dim: (BLOCK, 1, 1),
            shared_mem_bytes: 0,
        };
        let mut b = self.stream.launch_builder(&p.debug);
        b.arg(dag)
            .arg(&self.num_entries)
            .arg(&self.header)
            .arg(&nb)
            .arg(&n)
            .arg(&mut out);
        // SAFETY: matches `bbc_progpow_hash_debug(const uint4*, uint, const uint*, const u64*,
        // uint, uint*)`; the kernel reads nonces[hid] only for hid < n and writes 16 words
        // per valid hid into `out` (16 * n words).
        unsafe { b.launch(lc) }.map_err(d)?;
        let w = self.stream.clone_dtoh(&out).map_err(d)?;
        Ok(crate::host::split_debug_words(&w, nonces.len()))
    }
}
