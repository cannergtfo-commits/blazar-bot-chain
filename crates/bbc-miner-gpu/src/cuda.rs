//! CUDA miner (feature `cuda`) on the `bbc-gpu-ffi` CUDA primitives. No `unsafe` here.

use crate::host::{DebugHash, GpuError, GpuMiner, dag_geometry, debug_in_chunks, header_words};
use crate::kernel::{self, Backend, KernelConfig};
use crate::layout::{DAG_ITEMS_PER_LAUNCH, LaunchBackend, LaunchSizer, chunked_search_counted};
use bbc_gpu_ffi::cuda::{CudaDag, CudaDevice, CudaKernels};
use bbc_pow::progpow::{self, ProgPowConfig};
use std::path::Path;
use std::time::Instant;

/// VRAM kept free beyond the DAG.
const HEADROOM: usize = 256 << 20;

/// One CUDA device.
pub struct CudaMiner {
    dev: CudaDevice,
    kcfg: KernelConfig,
    cfg: Option<ProgPowConfig>,
    epoch: Option<u32>,
    dag: Option<CudaDag>,
    period: Option<(u64, CudaKernels)>,
    sizer: LaunchSizer,
    overflow: crate::layout::SearchOverflow,
}

impl CudaMiner {
    /// Open device `index` (NVRTC from `nvrtc`, else the default locations).
    pub fn open(index: usize, nvrtc: Option<&Path>) -> Result<Self, GpuError> {
        let dev = CudaDevice::open(index, nvrtc)?;
        Ok(Self {
            dev,
            kcfg: KernelConfig::default(),
            cfg: None,
            epoch: None,
            dag: None,
            period: None,
            sizer: LaunchSizer::for_backend(LaunchBackend::Cuda),
            overflow: crate::layout::SearchOverflow::default(),
        })
    }

    fn build_dag(&mut self, cfg: &ProgPowConfig, height: u64, epoch: u32) -> Result<(), GpuError> {
        let (bytes, entries, _items) = dag_geometry(cfg, epoch)?;
        // The kernel reads whole 256-byte entries (index mod `entries`). The ethash size is
        // an odd multiple of 128 bytes, so `bytes / 64` items overshoot by a half entry
        // that is never read and has no room in the `entries`-sized buffer: generate only
        // the `4 * entries` items the DAG holds (as the OpenCL path does).
        let items = entries
            .checked_mul(4)
            .ok_or_else(|| GpuError::Invalid("DAG items".into()))?;
        self.dag = None; // free the old epoch first
        let free = self.dev.free_mem()?;
        let need = usize::try_from(bytes).map_err(|_| GpuError::Invalid("dag size".into()))?;
        if free < need.saturating_add(HEADROOM) {
            return Err(GpuError::NoDevice(format!(
                "{} needs {} MiB free for the epoch {epoch} DAG, has {} MiB",
                self.dev.name(),
                need.saturating_add(HEADROOM) >> 20,
                free >> 20
            )));
        }
        let cache = self
            .dev
            .upload_cache(&crate::host::light_cache_words(cfg, height)?)?;
        let mut dag = self.dev.alloc_dag(entries)?;
        let (_, k) = self
            .period
            .as_ref()
            .ok_or_else(|| GpuError::Invalid("no kernel".into()))?;
        let mut start = 0u32;
        while start < items {
            let count = items.saturating_sub(start).min(DAG_ITEMS_PER_LAUNCH);
            self.dev.dag_generate(k, &cache, &mut dag, start, count)?;
            start = start.saturating_add(count);
        }
        self.dag = Some(dag);
        self.epoch = Some(epoch);
        Ok(())
    }
}

impl GpuMiner for CudaMiner {
    fn name(&self) -> String {
        format!("{} [NVRTC {}]", self.dev.name(), self.dev.nvrtc_origin())
    }

    fn prepare(&mut self, cfg: &ProgPowConfig, height: u64) -> Result<f64, GpuError> {
        let t = Instant::now();
        let epoch = progpow::epoch_of(cfg, height).map_err(|e| GpuError::Invalid(e.to_string()))?;
        let seed = kernel::prog_seed_of(&cfg.params, height);
        let same_cfg = self.cfg.as_ref() == Some(cfg);
        if !same_cfg || self.period.as_ref().map(|p| p.0) != Some(seed) {
            let src = kernel::build_kernel(Backend::Cuda, &cfg.params, seed, &self.kcfg, 1)?;
            let k = self.dev.compile(&src, &format!("bbc_progpow_p{seed}.cu"))?;
            self.period = Some((seed, k));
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
        let (Some((_, k)), Some(dag)) = (self.period.as_mut(), self.dag.as_ref()) else {
            return Err(GpuError::Invalid("prepare() first".into()));
        };
        let hw = header_words(header);
        let dev = &self.dev;
        let (hits, overflow) = chunked_search_counted(&mut self.sizer, start, count, |s, h| {
            dev.search(k, dag, &hw, s, h, target_hi64)
        })?;
        self.overflow.add(overflow);
        Ok(hits)
    }

    fn take_overflow(&mut self) -> crate::layout::SearchOverflow {
        std::mem::take(&mut self.overflow)
    }

    fn hash_debug(
        &mut self,
        header: &[u8; 32],
        nonces: &[u64],
    ) -> Result<Vec<DebugHash>, GpuError> {
        if nonces.is_empty() {
            return Ok(Vec::new());
        }
        let (Some((_, k)), Some(dag)) = (self.period.as_mut(), self.dag.as_ref()) else {
            return Err(GpuError::Invalid("prepare() first".into()));
        };
        let hw = header_words(header);
        let dev = &self.dev;
        debug_in_chunks(nonces, |c| dev.hash_debug(k, dag, &hw, c))
    }
}
