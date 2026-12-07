//! OpenCL primitives (feature `opencl`) via `opencl3` with the ICD loader opened at
//! runtime (`dynamic`; System32 only on Windows after [`crate::dll::harden_dll_search`]).
//!
//! The DAG lives in up to [`MAX_DAG_PARTS`] buffers of `2^part_shift` entries each (the
//! last may be shorter), so it fits under any `CL_DEVICE_MAX_MEM_ALLOC_SIZE`; the miner
//! picks the layout. Each launch wrapper checks ownership and every buffer size against
//! the accesses of the templated kernel (`kernels/progpow.cl.in`) before the `unsafe`
//! argument binding and enqueue.

use crate::GpuError;
use crate::error::driver as d;
use crate::source::{
    Backend, ENTRY_DAG, ENTRY_HASH_DEBUG, ENTRY_SEARCH, KernelSource, MAX_DAG_PARTS, Shape,
};
use opencl3::command_queue::CommandQueue;
use opencl3::context::Context;
use opencl3::device::{CL_DEVICE_TYPE_ALL, CL_DEVICE_TYPE_GPU, Device, get_all_devices};
use opencl3::kernel::{ExecuteKernel, Kernel};
use opencl3::memory::{Buffer, CL_MEM_READ_ONLY, CL_MEM_READ_WRITE};
use opencl3::program::Program;
use opencl3::types::{CL_BLOCKING, cl_uint, cl_ulong};
use std::sync::atomic::{AtomicU64, Ordering};

pub use crate::results::{SearchHits, decode_results, results_words};

/// Most hashes one search launch may cover.
pub const MAX_SEARCH_HASHES: u32 = 1 << 24;
/// Most DAG items one generation launch may cover.
pub const MAX_DAG_ITEMS: u32 = 1 << 18;
/// Most nonces one debug launch may cover.
pub const MAX_DEBUG_NONCES: usize = 1 << 16;
/// Entries part 0 must hold (the 16 KiB local-memory prefix).
pub const MIN_PART0_ENTRIES: u32 = 64;
const DAG_LOCAL: usize = 128;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn invalid(m: &str) -> GpuError {
    GpuError::Invalid(m.into())
}

fn device_ids(include_cpu: bool) -> Result<Vec<opencl3::types::cl_device_id>, GpuError> {
    crate::dll::require_hardened_dll_search()?;
    let ty = if include_cpu {
        CL_DEVICE_TYPE_ALL
    } else {
        CL_DEVICE_TYPE_GPU
    };
    get_all_devices(ty).map_err(|e| GpuError::NoDevice(format!("OpenCL: {e}")))
}

/// Names of OpenCL GPU devices across all platforms (`include_cpu`: every device type,
/// for testing on CPU implementations such as PoCL).
pub fn devices(include_cpu: bool) -> Result<Vec<String>, GpuError> {
    let mut out = Vec::new();
    for id in device_ids(include_cpu)? {
        let dev = Device::new(id);
        let name = dev.name().map_err(d)?;
        let mem = dev.global_mem_size().map_err(d)? >> 20;
        let max = dev.max_mem_alloc_size().map_err(d)? >> 20;
        out.push(format!("{name} ({mem} MiB, max alloc {max} MiB)"));
    }
    Ok(out)
}

/// One OpenCL device.
pub struct ClDevice {
    id: u64,
    device: Device,
    context: Context,
    queue: CommandQueue,
    name: String,
}

// SAFETY: OpenCL 1.2+ contexts, queues and memory objects are thread-safe; only
// `clSetKernelArg` on a shared `cl_kernel` is not, and kernels live in `ClKernels`, whose
// launches take `&mut ClKernels`.
unsafe impl Send for ClDevice {}

/// Compiled kernels of one period plus their header/results buffers.
pub struct ClKernels {
    dev: u64,
    shape: Shape,
    search: Kernel,
    debug: Kernel,
    dag_gen: Kernel,
    header: Buffer<cl_uint>,
    results: Buffer<cl_uint>,
    _program: Program,
}

// SAFETY: see `ClDevice`; argument binding happens only through `&mut ClKernels`.
unsafe impl Send for ClKernels {}

impl ClKernels {
    /// The launch shape baked into these kernels.
    pub fn shape(&self) -> Shape {
        self.shape
    }
}

/// Light cache on the device.
pub struct ClCache {
    dev: u64,
    buf: Buffer<cl_uint>,
    n_items: u32,
}

// SAFETY: a memory object; thread-safe per the OpenCL 1.2 spec.
unsafe impl Send for ClCache {}

/// DAG split into parts of `2^part_shift` entries (the last may be shorter).
pub struct ClDag {
    dev: u64,
    parts: Vec<Buffer<cl_uint>>,
    part_entries: Vec<u32>,
    part_shift: u32,
    entries: u32,
}

// SAFETY: memory objects; thread-safe per the OpenCL 1.2 spec.
unsafe impl Send for ClDag {}

impl ClDag {
    /// Entries held.
    pub fn entries(&self) -> u32 {
        self.entries
    }
    /// Number of buffers.
    pub fn parts(&self) -> u32 {
        u32::try_from(self.parts.len()).unwrap_or(u32::MAX)
    }
    /// `(first_entry, entries)` of every part.
    pub fn part_ranges(&self) -> Vec<(u32, u32)> {
        self.part_entries
            .iter()
            .scan(0u32, |base, n| {
                let b = *base;
                *base = base.saturating_add(*n);
                Some((b, *n))
            })
            .collect()
    }
}

/// Entries per part for `entries` split at `2^part_shift` (validated like the kernel needs:
/// `part_shift <= 31`, 1..=[`MAX_DAG_PARTS`] parts, part 0 >= [`MIN_PART0_ENTRIES`]).
pub fn split_parts(entries: u32, part_shift: u32) -> Result<Vec<u32>, GpuError> {
    if part_shift > 31 {
        return Err(invalid("part_shift > 31"));
    }
    let per = 1u32 << part_shift;
    let mut out = Vec::new();
    let mut left = entries;
    while left > 0 {
        let n = left.min(per);
        out.push(n);
        left = left.saturating_sub(n);
    }
    let first = out.first().copied().unwrap_or(0);
    if out.is_empty() || out.len() > usize::try_from(MAX_DAG_PARTS).unwrap_or(0) {
        return Err(invalid("DAG needs 1..=16 parts"));
    }
    if first < MIN_PART0_ENTRIES {
        return Err(invalid("DAG part 0 must hold the 64-entry prefix"));
    }
    Ok(out)
}

impl ClDevice {
    /// Open device `index` (GPUs across all platforms; every device type if
    /// `include_cpu`).
    pub fn open(index: usize, include_cpu: bool) -> Result<Self, GpuError> {
        let id = *device_ids(include_cpu)?
            .get(index)
            .ok_or_else(|| GpuError::NoDevice(format!("no OpenCL device #{index}")))?;
        let device = Device::new(id);
        let context = Context::from_device(&device).map_err(d)?;
        #[allow(deprecated)] // clCreateCommandQueue keeps OpenCL 1.2 drivers working
        let queue = CommandQueue::create_default(&context, 0).map_err(d)?;
        Ok(Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            name: device.name().map_err(d)?,
            device,
            context,
            queue,
        })
    }

    /// Device name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// `CL_DEVICE_MAX_MEM_ALLOC_SIZE` in bytes.
    pub fn max_alloc(&self) -> Result<u64, GpuError> {
        self.device.max_mem_alloc_size().map_err(d)
    }

    /// `CL_DEVICE_GLOBAL_MEM_SIZE` in bytes.
    pub fn global_mem(&self) -> Result<u64, GpuError> {
        self.device.global_mem_size().map_err(d)
    }

    fn buffer(&self, flags: u64, words: usize) -> Result<Buffer<cl_uint>, GpuError> {
        // SAFETY: no host pointer is passed (null), so the driver owns the allocation.
        unsafe {
            Buffer::<cl_uint>::create(&self.context, flags, words.max(1), core::ptr::null_mut())
        }
        .map_err(d)
    }

    fn write(
        &self,
        buf: &mut Buffer<cl_uint>,
        cap: usize,
        data: &[cl_uint],
    ) -> Result<(), GpuError> {
        if data.len() > cap {
            return Err(invalid("write larger than buffer"));
        }
        // SAFETY: blocking write of `data` (fully read before return) into a buffer this
        // module created with `cap >= data.len()` words.
        unsafe {
            self.queue
                .enqueue_write_buffer(buf, CL_BLOCKING, 0, data, &[])
        }
        .map_err(d)?;
        Ok(())
    }

    fn read(&self, buf: &Buffer<cl_uint>, cap: usize, out: &mut [cl_uint]) -> Result<(), GpuError> {
        if out.len() > cap {
            return Err(invalid("read larger than buffer"));
        }
        // SAFETY: blocking read into `out`; the buffer holds `cap >= out.len()` words.
        unsafe {
            self.queue
                .enqueue_read_buffer(buf, CL_BLOCKING, 0, out, &[])
        }
        .map_err(d)?;
        Ok(())
    }

    /// Build an OpenCL [`KernelSource`] and allocate its header/results buffers.
    pub fn compile(&self, src: &KernelSource) -> Result<ClKernels, GpuError> {
        if src.backend() != Backend::OpenCl {
            return Err(invalid("not an OpenCL kernel source"));
        }
        let program =
            Program::create_and_build_from_source(&self.context, src.text(), "-cl-std=CL1.2")
                .map_err(GpuError::Compile)?;
        let shape = src.shape();
        Ok(ClKernels {
            dev: self.id,
            shape,
            search: Kernel::create(&program, ENTRY_SEARCH).map_err(d)?,
            debug: Kernel::create(&program, ENTRY_HASH_DEBUG).map_err(d)?,
            dag_gen: Kernel::create(&program, ENTRY_DAG).map_err(d)?,
            header: self.buffer(CL_MEM_READ_ONLY, 8)?,
            results: self.buffer(CL_MEM_READ_WRITE, results_words(shape.max_results))?,
            _program: program,
        })
    }

    /// Upload the light cache (`16 * n_items` words).
    pub fn upload_cache(&self, words: &[u32]) -> Result<ClCache, GpuError> {
        let n_items = u32::try_from(words.len() / 16).map_err(|_| invalid("cache size"))?;
        if n_items == 0 || !words.len().is_multiple_of(16) || n_items.checked_mul(16).is_none() {
            return Err(invalid(
                "cache must be a non-empty whole number of 64-byte items",
            ));
        }
        let mut buf = self.buffer(CL_MEM_READ_ONLY, words.len())?;
        self.write(&mut buf, words.len(), words)?;
        Ok(ClCache {
            dev: self.id,
            buf,
            n_items,
        })
    }

    /// Allocate a DAG of `entries` split at `2^part_shift` entries per buffer.
    pub fn alloc_dag(&self, entries: u32, part_shift: u32) -> Result<ClDag, GpuError> {
        let part_entries = split_parts(entries, part_shift)?;
        let mut parts = Vec::with_capacity(part_entries.len());
        for n in &part_entries {
            let words = usize::try_from(*n)
                .ok()
                .and_then(|n| n.checked_mul(64))
                .ok_or_else(|| invalid("DAG size"))?;
            parts.push(self.buffer(CL_MEM_READ_WRITE, words)?);
        }
        Ok(ClDag {
            dev: self.id,
            parts,
            part_entries,
            part_shift,
            entries,
        })
    }

    /// Generate DAG items `[start_item, start_item + count)` (DAG-global item numbers, all
    /// inside one part) and wait for completion.
    pub fn dag_generate(
        &self,
        k: &mut ClKernels,
        cache: &ClCache,
        dag: &mut ClDag,
        start_item: u32,
        count: u32,
    ) -> Result<(), GpuError> {
        if k.dev != self.id || cache.dev != self.id || dag.dev != self.id {
            return Err(invalid("objects from another device"));
        }
        let end = start_item
            .checked_add(count)
            .ok_or_else(|| invalid("range"))?;
        if count == 0 || count > MAX_DAG_ITEMS {
            return Err(invalid("DAG item count"));
        }
        let ranges = dag.part_ranges();
        let (pi, base_item) = ranges
            .iter()
            .enumerate()
            .find_map(|(i, (b, n))| {
                let lo = b.checked_mul(4)?;
                let hi = b.checked_add(*n)?.checked_mul(4)?;
                (start_item >= lo && end <= hi).then_some((i, lo))
            })
            .ok_or_else(|| invalid("DAG item range must lie inside one part"))?;
        let part = dag.parts.get(pi).ok_or_else(|| invalid("part"))?;
        let gsz = usize::try_from(count)
            .map_err(|_| invalid("count"))?
            .div_ceil(DAG_LOCAL)
            .checked_mul(DAG_LOCAL)
            .ok_or_else(|| invalid("count"))?;
        // SAFETY: `bbc_dag_generate(__global const uint* cache, uint n_items, __global
        // uint4* dag_part, uint part_base_item, uint start_item, uint count)`. Work-items
        // with gid >= count return; the rest read cache items < n_items (16 * n_items
        // words) and write uint4s [(start - base) * 4, (end - base) * 4) of this part,
        // where [start, end) lies inside the part's items (it holds 64 words per entry =
        // 16 words per item).
        let ev = unsafe {
            ExecuteKernel::new(&k.dag_gen)
                .set_arg(&cache.buf)
                .set_arg(&cache.n_items)
                .set_arg(part)
                .set_arg(&base_item)
                .set_arg(&start_item)
                .set_arg(&count)
                .set_global_work_size(gsz)
                .set_local_work_size(DAG_LOCAL)
                .enqueue_nd_range(&self.queue)
        }
        .map_err(d)?;
        ev.wait().map_err(d)
    }

    fn check_launch(&self, k: &ClKernels, dag: &ClDag) -> Result<(), GpuError> {
        if k.dev != self.id || dag.dev != self.id {
            return Err(invalid("objects from another device"));
        }
        if k.shape.dag_parts != dag.parts() {
            return Err(invalid("kernel compiled for a different DAG part count"));
        }
        if dag.entries == 0
            || dag
                .part_entries
                .first()
                .is_none_or(|n| *n < MIN_PART0_ENTRIES)
        {
            return Err(invalid("DAG layout"));
        }
        Ok(())
    }

    /// Hash `hashes` nonces from `start` (a multiple of `group / 16`, at most
    /// [`MAX_SEARCH_HASHES`]); return those whose final hash's top 64 bits are
    /// `<= target_hi64`.
    pub fn search(
        &self,
        k: &mut ClKernels,
        dag: &ClDag,
        header: &[u32; 8],
        start: u64,
        hashes: u32,
        target_hi64: u64,
    ) -> Result<SearchHits, GpuError> {
        self.check_launch(k, dag)?;
        let per_group = k.shape.group / 16;
        if hashes == 0
            || hashes > MAX_SEARCH_HASHES
            || per_group == 0
            || !hashes.is_multiple_of(per_group)
            || start.checked_add(u64::from(hashes)).is_none()
        {
            return Err(invalid("search size"));
        }
        let rw = results_words(k.shape.max_results);
        self.write(&mut k.header, 8, header)?;
        self.write(&mut k.results, rw, &vec![0u32; rw])?;
        let gsz = usize::try_from(hashes)
            .ok()
            .and_then(|h| h.checked_mul(16))
            .ok_or_else(|| invalid("search size"))?;
        let group = usize::try_from(k.shape.group).map_err(|_| invalid("group"))?;
        let start_nonce: cl_ulong = start;
        let tgt: cl_ulong = target_hi64;
        // SAFETY: `bbc_progpow_search(dag0..dag{P-1}, uint part_shift, uint num_entries,
        // __global const uint* header, ulong start, ulong target_hi64, __global volatile
        // uint* results)` with P == k.shape.dag_parts == dag.parts() buffers, bound in
        // order. For base < num_entries == dag.entries the kernel reads part
        // base >> part_shift < P at index base - (part << part_shift) < that part's
        // entries (split_parts); part 0 holds >= 64 entries for the local prefix. It reads
        // 8 header words and writes results[0] plus 2 words per slot < max_results (the
        // buffer has 1 + 2 * max_results). gsz is a multiple of the required group size.
        let ev = unsafe {
            let mut ek = ExecuteKernel::new(&k.search);
            for p in &dag.parts {
                ek.set_arg(p);
            }
            ek.set_arg(&dag.part_shift)
                .set_arg(&dag.entries)
                .set_arg(&k.header)
                .set_arg(&start_nonce)
                .set_arg(&tgt)
                .set_arg(&k.results)
                .set_global_work_size(gsz)
                .set_local_work_size(group)
                .enqueue_nd_range(&self.queue)
        }
        .map_err(d)?;
        ev.wait().map_err(d)?;
        let mut r = vec![0u32; rw];
        self.read(&k.results, rw, &mut r)?;
        Ok(decode_results(&r, k.shape.max_results))
    }

    /// `[mix(8) | final(8)]` words for each nonce (1..=[`MAX_DEBUG_NONCES`] nonces).
    pub fn hash_debug(
        &self,
        k: &mut ClKernels,
        dag: &ClDag,
        header: &[u32; 8],
        nonces: &[u64],
    ) -> Result<Vec<[u32; 16]>, GpuError> {
        self.check_launch(k, dag)?;
        if nonces.is_empty() || nonces.len() > MAX_DEBUG_NONCES {
            return Err(invalid("debug nonce count"));
        }
        let n = u32::try_from(nonces.len()).map_err(|_| invalid("nonces"))?;
        self.write(&mut k.header, 8, header)?;
        let nonce_words: Vec<u32> = nonces
            .iter()
            .flat_map(|x| {
                let b = x.to_le_bytes();
                let (lo, hi) = b.split_at(4);
                [lo, hi].map(|h| u32::from_le_bytes(h.try_into().unwrap_or([0; 4])))
            })
            .collect();
        let mut nb = self.buffer(CL_MEM_READ_ONLY, nonce_words.len())?;
        self.write(&mut nb, nonce_words.len(), &nonce_words)?;
        let out_words = nonces
            .len()
            .checked_mul(16)
            .ok_or_else(|| invalid("nonces"))?;
        let ob = self.buffer(CL_MEM_READ_WRITE, out_words)?;
        let group = usize::try_from(k.shape.group).map_err(|_| invalid("group"))?;
        let gsz = out_words
            .div_ceil(group)
            .checked_mul(group)
            .ok_or_else(|| invalid("nonces"))?;
        // SAFETY: `bbc_progpow_hash_debug(dag0..dag{P-1}, uint part_shift, uint
        // num_entries, __global const uint* header, __global const ulong* nonces, uint n,
        // __global uint* out)`; DAG and header as in `search`. n >= 1 so the clamped hid 0
        // is valid; it reads nonces[hid < n] (nb holds n ulongs as 2n little-endian words)
        // and writes 16 words per hid < n into `ob` (16 n words).
        let ev = unsafe {
            let mut ek = ExecuteKernel::new(&k.debug);
            for p in &dag.parts {
                ek.set_arg(p);
            }
            ek.set_arg(&dag.part_shift)
                .set_arg(&dag.entries)
                .set_arg(&k.header)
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
        self.read(&ob, out_words, &mut w)?;
        Ok(w.as_chunks::<16>().0.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_parts_matches_kernel_contract() {
        assert_eq!(split_parts(100, 31), Ok(vec![100]));
        assert_eq!(split_parts(1000, 8), Ok(vec![256, 256, 256, 232]));
        assert_eq!(split_parts(1024, 8), Ok(vec![256; 4]));
        assert!(split_parts(0, 8).is_err());
        assert!(split_parts(63, 31).is_err()); // prefix does not fit
        assert!(split_parts(1000, 5).is_err()); // part 0 = 32 entries
        assert!(split_parts(1000, 32).is_err());
        assert!(split_parts(17 * 64, 6).is_err()); // 17 parts
        assert_eq!(split_parts(16 * 64, 6).map(|v| v.len()), Ok(16));
        // Every entry maps into a part, at an index below that part's size.
        for (entries, shift) in [(1000u32, 8u32), (12_582_912, 22), (5000, 9)] {
            let parts = split_parts(entries, shift).unwrap_or_default();
            for base in [0, 1, entries / 2, entries - 1] {
                let p = base >> shift;
                let idx = base - (p << shift);
                assert!(idx < parts[usize::try_from(p).unwrap()]);
            }
        }
    }
}
