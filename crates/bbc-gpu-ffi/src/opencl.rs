//! OpenCL host backend (feature `opencl`) via `opencl3` with the ICD loader opened at
//! runtime (`dynamic`), so building needs no OpenCL SDK.
//!
//! The DAG is kept in two buffers because many drivers (AMD and NVIDIA alike) report a
//! `CL_DEVICE_MAX_MEM_ALLOC_SIZE` of 1/4 of VRAM, below the 3 GiB BBC DAG on 8 GB cards.
//!
//! `unsafe` is confined to the `opencl3` calls that cannot be checked (buffer creation,
//! kernel argument binding, enqueue). Each states its contract. **Untested on hardware so
//! far**; `tests/kernel_vs_verifier.rs` is the gate.
#![allow(unsafe_code)]

use crate::host::{DebugHash, GpuError, GpuMiner, dag_geometry};
use crate::kernel::{self, Backend, ENTRY_DAG, ENTRY_HASH_DEBUG, ENTRY_SEARCH, KernelConfig};
use bbc_pow::progpow::{self, ProgPowConfig};
use opencl3::command_queue::CommandQueue;
use opencl3::context::Context;
use opencl3::device::{CL_DEVICE_TYPE_GPU, Device, get_all_devices};
use opencl3::kernel::{ExecuteKernel, Kernel};
use opencl3::memory::{Buffer, CL_MEM_READ_ONLY, CL_MEM_READ_WRITE};
use opencl3::program::Program;
use opencl3::types::{CL_BLOCKING, cl_uint, cl_ulong};
use std::ptr;
use std::time::Instant;

const DAG_ITEMS_PER_LAUNCH: u32 = 1 << 18;
const DAG_LOCAL: usize = 128;

fn d(e: impl core::fmt::Display) -> GpuError {
    GpuError::Driver(e.to_string())
}

fn gpu_ids() -> Result<Vec<opencl3::types::cl_device_id>, GpuError> {
    get_all_devices(CL_DEVICE_TYPE_GPU).map_err(|e| GpuError::NoDevice(format!("OpenCL: {e}")))
}

/// Names of OpenCL GPU devices across all platforms.
pub fn devices() -> Result<Vec<String>, GpuError> {
    let mut out = Vec::new();
    for id in gpu_ids()? {
        let dev = Device::new(id);
        let name = dev.name().map_err(d)?;
        let mem = dev.global_mem_size().map_err(d)? >> 20;
        let max = dev.max_mem_alloc_size().map_err(d)? >> 20;
        out.push(format!("{name} ({mem} MiB, max alloc {max} MiB)"));
    }
    Ok(out)
}

struct Period {
    seed: u64,
    _program: Program,
    search: Kernel,
    debug: Kernel,
    dag_gen: Kernel,
}

struct Dag {
    lo: Buffer<cl_uint>,
    hi: Buffer<cl_uint>,
    split: u32,
    entries: u32,
}

/// One OpenCL GPU.
pub struct OpenClMiner {
    device: Device,
    context: Context,
    queue: CommandQueue,
    name: String,
    cfg: Option<ProgPowConfig>,
    epoch: Option<u32>,
    dag: Option<Dag>,
    period: Option<Period>,
    header: Buffer<cl_uint>,
    results: Buffer<cl_uint>,
    kcfg: KernelConfig,
}

// SAFETY: OpenCL 1.2+ objects (context, queue, buffers, programs) are thread-safe except
// `cl_kernel` argument setting; kernels are only used through `&mut self`, so at most one
// thread binds arguments at a time.
unsafe impl Send for OpenClMiner {}

fn buffer(context: &Context, flags: u64, words: usize) -> Result<Buffer<cl_uint>, GpuError> {
    // SAFETY: no host pointer is passed (null), so the driver owns the allocation.
    unsafe { Buffer::<cl_uint>::create(context, flags, words.max(1), ptr::null_mut()) }.map_err(d)
}

impl OpenClMiner {
    /// Open GPU `index` (counting GPUs across all platforms).
    pub fn open(index: usize) -> Result<Self, GpuError> {
        let id = *gpu_ids()?
            .get(index)
            .ok_or_else(|| GpuError::NoDevice(format!("no OpenCL GPU #{index}")))?;
        let device = Device::new(id);
        let context = Context::from_device(&device).map_err(d)?;
        #[allow(deprecated)] // clCreateCommandQueue keeps OpenCL 1.2 drivers working
        let queue = CommandQueue::create_default(&context, 0).map_err(d)?;
        let kcfg = KernelConfig::default();
        let rl = usize::try_from(kcfg.max_results.saturating_mul(2).saturating_add(1)).unwrap_or(9);
        Ok(Self {
            name: device.name().map_err(d)?,
            header: buffer(&context, CL_MEM_READ_ONLY, 8)?,
            results: buffer(&context, CL_MEM_READ_WRITE, rl)?,
            device,
            context,
            queue,
            cfg: None,
            epoch: None,
            dag: None,
            period: None,
            kcfg,
        })
    }

    fn group(&self) -> usize {
        usize::try_from(self.kcfg.opencl_group).unwrap_or(256)
    }

    fn compile(&self, cfg: &ProgPowConfig, seed: u64) -> Result<Period, GpuError> {
        let src = kernel::kernel_source(Backend::OpenCl, &cfg.params, seed, &self.kcfg);
        let program = Program::create_and_build_from_source(&self.context, &src, "-cl-std=CL1.2")
            .map_err(GpuError::Compile)?;
        Ok(Period {
            seed,
            search: Kernel::create(&program, ENTRY_SEARCH).map_err(d)?,
            debug: Kernel::create(&program, ENTRY_HASH_DEBUG).map_err(d)?,
            dag_gen: Kernel::create(&program, ENTRY_DAG).map_err(d)?,
            _program: program,
        })
    }

    fn write(&self, buf: &mut Buffer<cl_uint>, data: &[cl_uint]) -> Result<(), GpuError> {
        // SAFETY: blocking write of `data` (fully read before return) into a buffer created
        // with at least `data.len()` words by this struct.
        unsafe {
            self.queue
                .enqueue_write_buffer(buf, CL_BLOCKING, 0, data, &[])
        }
        .map_err(d)?;
        Ok(())
    }

    fn read(&self, buf: &Buffer<cl_uint>, out: &mut [cl_uint]) -> Result<(), GpuError> {
        // SAFETY: blocking read into `out`; the buffer holds at least `out.len()` words.
        unsafe {
            self.queue
                .enqueue_read_buffer(buf, CL_BLOCKING, 0, out, &[])
        }
        .map_err(d)?;
        Ok(())
    }

    fn build_dag(&mut self, cfg: &ProgPowConfig, height: u64, epoch: u32) -> Result<(), GpuError> {
        let (bytes, entries, _items) = dag_geometry(cfg, epoch)?;
        self.dag = None;
        let split = entries.div_ceil(2);
        let hi_entries = entries.saturating_sub(split).max(1);
        let part_bytes = u64::from(split).saturating_mul(bbc_pow::progpow::ENTRY_BYTES);
        let max_alloc = self.device.max_mem_alloc_size().map_err(d)?;
        let global = self.device.global_mem_size().map_err(d)?;
        if part_bytes > max_alloc || bytes.saturating_add(256 << 20) > global {
            return Err(GpuError::NoDevice(format!(
                "{}: epoch {epoch} DAG needs {} MiB in two {} MiB buffers; device has {} MiB, \
                 max single allocation {} MiB (AMD: try GPU_MAX_ALLOC_PERCENT=100)",
                self.name,
                bytes >> 20,
                part_bytes >> 20,
                global >> 20,
                max_alloc >> 20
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
        let mut cache = buffer(&self.context, CL_MEM_READ_ONLY, cache_words.len())?;
        self.write(&mut cache, &cache_words)?;
        let words = |e: u32| usize::try_from(u64::from(e).saturating_mul(64)).unwrap_or(usize::MAX);
        let lo = buffer(&self.context, CL_MEM_READ_WRITE, words(split))?;
        let hi = buffer(&self.context, CL_MEM_READ_WRITE, words(hi_entries))?;
        let gen_k = &self
            .period
            .as_ref()
            .ok_or_else(|| GpuError::Invalid("no kernel".into()))?
            .dag_gen;
        // Each entry is 4 dataset items.
        for (part, base_entry, part_entries) in [
            (&lo, 0u32, split),
            (&hi, split, entries.saturating_sub(split)),
        ] {
            let base_item = base_entry.saturating_mul(4);
            let end_item = base_item.saturating_add(part_entries.saturating_mul(4));
            let mut start = base_item;
            while start < end_item {
                let count = end_item.saturating_sub(start).min(DAG_ITEMS_PER_LAUNCH);
                let gsz = usize::try_from(count)
                    .unwrap_or(0)
                    .div_ceil(DAG_LOCAL)
                    .saturating_mul(DAG_LOCAL);
                // SAFETY: arguments match `bbc_dag_generate(__global const uint*, uint,
                // __global uint4*, uint, uint, uint)`; work-items with gid >= count return,
                // and the rest write items [start, start+count) of this part, all inside
                // `part` (part_entries * 64 words).
                let ev = unsafe {
                    ExecuteKernel::new(gen_k)
                        .set_arg(&cache)
                        .set_arg(&n_items)
                        .set_arg(part)
                        .set_arg(&base_item)
                        .set_arg(&start)
                        .set_arg(&count)
                        .set_global_work_size(gsz)
                        .set_local_work_size(DAG_LOCAL)
                        .enqueue_nd_range(&self.queue)
                }
                .map_err(d)?;
                ev.wait().map_err(d)?;
                start = start.saturating_add(count);
            }
        }
        self.dag = Some(Dag {
            lo,
            hi,
            split,
            entries,
        });
        self.epoch = Some(epoch);
        Ok(())
    }
}

impl GpuMiner for OpenClMiner {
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
        let mut hb = buffer(&self.context, CL_MEM_READ_ONLY, 8)?;
        self.write(&mut hb, &crate::host::header_words(header))?;
        self.header = hb;
        let mut rb = buffer(&self.context, CL_MEM_READ_WRITE, self.kcfg_results_len())?;
        self.write(&mut rb, &vec![0u32; self.kcfg_results_len()])?;
        self.results = rb;
        let (Some(p), Some(dag)) = (self.period.as_ref(), self.dag.as_ref()) else {
            return Err(GpuError::Invalid("prepare() first".into()));
        };
        let group = self.group();
        let threads = usize::try_from(count.saturating_mul(16))
            .map_err(|_| GpuError::Invalid("count".into()))?;
        let gsz = threads.div_ceil(group).max(1).saturating_mul(group);
        let start_nonce: cl_ulong = start;
        let tgt: cl_ulong = target_hi64;
        // SAFETY: arguments match `bbc_progpow_search(__global const uint4*, __global const
        // uint4*, uint, uint, __global const uint*, ulong, ulong, __global volatile uint*)`;
        // the DAG parts hold split / (entries - split) entries; `results` has
        // 1 + 2 * max_results words and the kernel bounds writes by PP_MAX_RESULTS.
        let ev = unsafe {
            ExecuteKernel::new(&p.search)
                .set_arg(&dag.lo)
                .set_arg(&dag.hi)
                .set_arg(&dag.split)
                .set_arg(&dag.entries)
                .set_arg(&self.header)
                .set_arg(&start_nonce)
                .set_arg(&tgt)
                .set_arg(&self.results)
                .set_global_work_size(gsz)
                .set_local_work_size(group)
                .enqueue_nd_range(&self.queue)
        }
        .map_err(d)?;
        ev.wait().map_err(d)?;
        let mut r = vec![0u32; self.kcfg_results_len()];
        self.read(&self.results, &mut r)?;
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
        let n =
            u32::try_from(nonces.len()).map_err(|_| GpuError::Invalid("too many nonces".into()))?;
        let mut hb = buffer(&self.context, CL_MEM_READ_ONLY, 8)?;
        self.write(&mut hb, &crate::host::header_words(header))?;
        let nonce_words: Vec<u32> = nonces
            .iter()
            .flat_map(|x| {
                [
                    u32::try_from(x & 0xffff_ffff).unwrap_or(0),
                    u32::try_from(x >> 32).unwrap_or(0),
                ]
            })
            .collect();
        let mut nb = buffer(&self.context, CL_MEM_READ_ONLY, nonce_words.len())?;
        self.write(&mut nb, &nonce_words)?;
        let out_words = nonces.len().saturating_mul(16).max(16);
        let ob = buffer(&self.context, CL_MEM_READ_WRITE, out_words)?;
        let (Some(p), Some(dag)) = (self.period.as_ref(), self.dag.as_ref()) else {
            return Err(GpuError::Invalid("prepare() first".into()));
        };
        let group = self.group();
        let gsz = nonces
            .len()
            .saturating_mul(16)
            .div_ceil(group)
            .max(1)
            .saturating_mul(group);
        // SAFETY: arguments match `bbc_progpow_hash_debug(__global const uint4*, __global
        // const uint4*, uint, uint, __global const uint*, __global const ulong*, uint,
        // __global uint*)`; `nb` holds n ulongs (as 2n little-endian uints), `ob` 16n
        // words, and the kernel ignores hash slots >= n.
        let ev = unsafe {
            ExecuteKernel::new(&p.debug)
                .set_arg(&dag.lo)
                .set_arg(&dag.hi)
                .set_arg(&dag.split)
                .set_arg(&dag.entries)
                .set_arg(&hb)
                .set_arg(&nb)
                .set_arg(&n)
                .set_arg(&ob)
                .set_global_work_size(gsz)
                .set_local_work_size(group)
                .enqueue_nd_range(&self.queue)
        }
        .map_err(d)?;
        ev.wait().map_err(d)?;
        let mut w = vec![0u32; out_words];
        self.read(&ob, &mut w)?;
        Ok(crate::host::split_debug_words(&w, nonces.len()))
    }
}

impl OpenClMiner {
    fn kcfg_results_len(&self) -> usize {
        usize::try_from(self.kcfg.max_results.saturating_mul(2).saturating_add(1)).unwrap_or(9)
    }
}
