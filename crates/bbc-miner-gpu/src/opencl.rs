//! OpenCL miner (feature `opencl`) on the `bbc-gpu-ffi` OpenCL primitives. No `unsafe`
//! here. The DAG is split into as few power-of-two buffers as
//! `CL_DEVICE_MAX_MEM_ALLOC_SIZE` (or the lower test cap) allows, up to
//! [`crate::kernel::MAX_DAG_PARTS`]; the kernel is rebuilt for the part count.

use crate::host::{
    DebugHash, GpuError, GpuMiner, GpuOptions, dag_geometry, debug_in_chunks, header_words,
};
use crate::kernel::{self, Backend, KernelConfig, MAX_DAG_PARTS};
use crate::layout::{
    DAG_ITEMS_PER_LAUNCH, DagLayout, LaunchBackend, LaunchSizer, chunked_search_counted, dag_layout,
};
use bbc_gpu_ffi::opencl::{ClDag, ClDevice, ClKernels};
use bbc_pow::progpow::{self, ProgPowConfig};
use std::time::Instant;

/// Device memory kept free beyond the DAG.
const HEADROOM: u64 = 256 << 20;

/// One OpenCL device.
pub struct OpenClMiner {
    dev: ClDevice,
    max_alloc: u64,
    kcfg: KernelConfig,
    cfg: Option<ProgPowConfig>,
    epoch: Option<u32>,
    dag: Option<ClDag>,
    layout: Option<DagLayout>,
    period: Option<(u64, u32, ClKernels)>,
    sizer: LaunchSizer,
    overflow: crate::layout::SearchOverflow,
}

impl OpenClMiner {
    /// Open device `index`.
    pub fn open(index: usize, opts: &GpuOptions) -> Result<Self, GpuError> {
        let dev = ClDevice::open(index, opts.opencl_include_cpu)?;
        let dev_max = dev.max_alloc()?;
        let max_alloc = opts
            .opencl_max_alloc_cap
            .map_or(dev_max, |c| c.min(dev_max));
        Ok(Self {
            dev,
            max_alloc,
            kcfg: KernelConfig::default(),
            cfg: None,
            epoch: None,
            dag: None,
            layout: None,
            period: None,
            sizer: LaunchSizer::for_backend(LaunchBackend::OpenCl),
            overflow: crate::layout::SearchOverflow::default(),
        })
    }

    fn build_dag(
        &mut self,
        cfg: &ProgPowConfig,
        height: u64,
        epoch: u32,
        layout: DagLayout,
    ) -> Result<(), GpuError> {
        let (bytes, entries, _items) = dag_geometry(cfg, epoch)?;
        self.dag = None;
        self.layout = None;
        let global = self.dev.global_mem()?;
        if bytes.saturating_add(HEADROOM) > global {
            return Err(GpuError::NoDevice(format!(
                "{}: epoch {epoch} DAG needs {} MiB; device has {} MiB",
                self.dev.name(),
                bytes.saturating_add(HEADROOM) >> 20,
                global >> 20
            )));
        }
        let cache = self
            .dev
            .upload_cache(&crate::host::light_cache_words(cfg, height)?)?;
        let mut dag = self.dev.alloc_dag(entries, layout.part_shift)?;
        let (_, _, k) = self
            .period
            .as_mut()
            .ok_or_else(|| GpuError::Invalid("no kernel".into()))?;
        for (first, n) in dag.part_ranges() {
            let mut start = first.saturating_mul(4);
            let end = first.saturating_add(n).saturating_mul(4);
            while start < end {
                let count = end.saturating_sub(start).min(DAG_ITEMS_PER_LAUNCH);
                self.dev.dag_generate(k, &cache, &mut dag, start, count)?;
                start = start.saturating_add(count);
            }
        }
        self.dag = Some(dag);
        self.layout = Some(layout);
        self.epoch = Some(epoch);
        Ok(())
    }
}

impl GpuMiner for OpenClMiner {
    fn name(&self) -> String {
        self.dev.name().to_owned()
    }

    fn prepare(&mut self, cfg: &ProgPowConfig, height: u64) -> Result<f64, GpuError> {
        let t = Instant::now();
        let epoch = progpow::epoch_of(cfg, height).map_err(|e| GpuError::Invalid(e.to_string()))?;
        let (_, entries, _) = dag_geometry(cfg, epoch)?;
        let layout = dag_layout(entries, self.max_alloc, MAX_DAG_PARTS).map_err(|e| match e {
            GpuError::NoDevice(m) => GpuError::NoDevice(format!(
                "{}: {m} (AMD: try GPU_MAX_ALLOC_PERCENT=100)",
                self.dev.name()
            )),
            other => other,
        })?;
        let seed = kernel::prog_seed_of(&cfg.params, height);
        let same_cfg = self.cfg.as_ref() == Some(cfg);
        if !same_cfg || self.period.as_ref().map(|p| (p.0, p.1)) != Some((seed, layout.parts)) {
            let src =
                kernel::build_kernel(Backend::OpenCl, &cfg.params, seed, &self.kcfg, layout.parts)?;
            let k = self.dev.compile(&src)?;
            self.period = Some((seed, layout.parts, k));
        }
        if !same_cfg || self.epoch != Some(epoch) || self.layout != Some(layout) {
            self.build_dag(cfg, height, epoch, layout)?;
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
        let (Some((_, _, k)), Some(dag)) = (self.period.as_mut(), self.dag.as_ref()) else {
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
        let (Some((_, _, k)), Some(dag)) = (self.period.as_mut(), self.dag.as_ref()) else {
            return Err(GpuError::Invalid("prepare() first".into()));
        };
        let hw = header_words(header);
        let dev = &self.dev;
        debug_in_chunks(nonces, |c| dev.hash_debug(k, dag, &hw, c))
    }
}
