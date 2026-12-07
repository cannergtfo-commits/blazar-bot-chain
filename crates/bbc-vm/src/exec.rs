//! wasmi-backed executor.
//!
//! Host functions never touch [`HostApi`] from inside wasmi. A host function that needs
//! state validates and copies its arguments out of linear memory (charging gas first),
//! parks a [`Pending`] request in the store and yields with a host trap. The executor loop
//! then charges the schedule, calls [`HostApi`], writes any result back into memory and
//! resumes the instance. This keeps the store `'static`, keeps all state access on one
//! code path, and makes nested calls ordinary recursion on that path.
//!
//! Gas is the single source of truth: before running wasm, the store's fuel is set to
//! `gas.remaining()`; at every yield and at the end, consumed fuel is charged to `gas`.

use crate::gas::{self, cost};
use crate::{
    CallContext, CallOutcome, CallRequest, GasMeter, HostApi, Reentrancy, Vm, VmError, VmLimits,
    validate,
};
use bbc_contract_sdk::abi::{self, status};
use bbc_crypto::hash::tagged_hash;
use bbc_types::tx::MAX_ARGS_BYTES;
use bbc_types::{Address, Amount, Hash32};
use core::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use wasmi::errors::HostError;

use wasmi::errors::{LimiterError, MemoryError, TableError};
use wasmi::{
    AsContext, AsContextMut, Caller, CompilationMode, Config, EnforcedLimits, Engine, Linker,
    Memory, Module, ResourceLimiter, Store, StoreLimits, StoreLimitsBuilder, TrapCode,
    TypedResumableCall, Val,
};

/// Max wasm-level recursion depth inside one frame.
pub const MAX_RECURSION_DEPTH: usize = 1_024;

#[derive(Debug)]
struct Yield;
impl fmt::Display for Yield {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bbc host yield")
    }
}
impl HostError for Yield {}

/// A host request parked by a host function.
#[derive(Debug)]
enum Pending {
    Fatal(VmError),
    Revert(Vec<u8>),
    StorageRead {
        key: Vec<u8>,
        out_ptr: usize,
        out_cap: usize,
    },
    StorageWrite {
        key: Vec<u8>,
        value: Vec<u8>,
    },
    StorageRemove {
        key: Vec<u8>,
    },
    Emit {
        topic: Hash32,
        data: Vec<u8>,
    },
    Transfer {
        to: Address,
        amount: u128,
    },
    Call {
        to: Address,
        value: u128,
        entry: Vec<u8>,
        args: Vec<u8>,
        gas: i64,
    },
    Native {
        module: u32,
        method: u32,
        args: Vec<u8>,
    },
    VerifySig {
        scheme: u8,
        pk: Vec<u8>,
        msg: Vec<u8>,
        ctx: Vec<u8>,
        sig: Vec<u8>,
    },
}

/// Per-frame resource limiter: the static per-frame limits plus accounting of linear
/// memory against the **per-top-level-call** budget shared by every live frame. Memory is
/// returned to the budget when the frame's store is dropped, so a finished sub-call frees
/// room for the next one while parents stay counted.
#[derive(Debug)]
struct FrameLimiter {
    inner: StoreLimits,
    tx_total: Arc<AtomicUsize>,
    tx_cap: usize,
    mine: usize,
}

impl ResourceLimiter for FrameLimiter {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool, LimiterError> {
        if !self.inner.memory_growing(current, desired, maximum)? {
            return Ok(false);
        }
        let delta = desired.saturating_sub(current);
        // Single-threaded per call, so load/store is race-free; saturating on purpose.
        let total = self.tx_total.load(Ordering::Relaxed);
        let new_total = total.saturating_add(delta);
        if new_total > self.tx_cap {
            return Ok(false);
        }
        self.tx_total.store(new_total, Ordering::Relaxed);
        self.mine = self.mine.saturating_add(delta);
        Ok(true)
    }

    fn memory_grow_failed(&mut self, e: &MemoryError) -> Result<(), LimiterError> {
        self.inner.memory_grow_failed(e)
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool, LimiterError> {
        self.inner.table_growing(current, desired, maximum)
    }

    fn table_grow_failed(&mut self, e: &TableError) -> Result<(), LimiterError> {
        self.inner.table_grow_failed(e)
    }

    fn instances(&self) -> usize {
        self.inner.instances()
    }

    fn tables(&self) -> usize {
        self.inner.tables()
    }

    fn memories(&self) -> usize {
        self.inner.memories()
    }
}

impl Drop for FrameLimiter {
    fn drop(&mut self) {
        let total = self.tx_total.load(Ordering::Relaxed);
        self.tx_total
            .store(total.saturating_sub(self.mine), Ordering::Relaxed);
    }
}

/// Per-frame store data.
#[derive(Debug)]
struct Frame {
    ctx: CallContext,
    input: Vec<u8>,
    ret: Vec<u8>,
    last_return: Vec<u8>,
    pending: Option<Pending>,
    memory: Option<Memory>,
    limiter: FrameLimiter,
    value_cap: usize,
}

type C<'a> = Caller<'a, Frame>;
type HResult<T> = Result<T, wasmi::Error>;

fn park(c: &mut C<'_>, p: Pending) -> wasmi::Error {
    c.data_mut().pending = Some(p);
    wasmi::Error::host(Yield)
}

fn fatal(c: &mut C<'_>, e: VmError) -> wasmi::Error {
    park(c, Pending::Fatal(e))
}

/// Charge `amount` of fuel inside a host function, before doing the work.
fn charge(c: &mut C<'_>, amount: u64) -> HResult<()> {
    let fuel = match c.get_fuel() {
        Ok(f) => f,
        Err(_) => return Err(fatal(c, VmError::Host)),
    };
    match fuel.checked_sub(amount) {
        Some(left) => match c.set_fuel(left) {
            Ok(()) => Ok(()),
            Err(_) => Err(fatal(c, VmError::Host)),
        },
        None => {
            let _ = c.set_fuel(0);
            Err(fatal(c, VmError::OutOfGas))
        }
    }
}

fn to_usize(v: i32) -> Option<usize> {
    u32::try_from(v).ok().and_then(|u| usize::try_from(u).ok())
}

fn memory(c: &mut C<'_>) -> HResult<Memory> {
    match c.data().memory {
        Some(m) => Ok(m),
        None => Err(fatal(c, VmError::Trap)),
    }
}

/// Copy `len` bytes at `ptr` out of linear memory. The length is capped and gas is
/// charged before any allocation or copy.
fn read_mem(c: &mut C<'_>, ptr: i32, len: i32, cap: usize, what: &'static str) -> HResult<Vec<u8>> {
    let (Some(p), Some(n)) = (to_usize(ptr), to_usize(len)) else {
        return Err(fatal(c, VmError::Trap));
    };
    if n > cap {
        return Err(fatal(c, VmError::LimitExceeded(what)));
    }
    charge(c, cost(0, gas::PER_BYTE_COPY, n))?;
    let mem = memory(c)?;
    let mut buf = vec![0u8; n];
    if mem.read(c.as_context(), p, &mut buf).is_err() {
        return Err(fatal(c, VmError::Trap));
    }
    Ok(buf)
}

fn read_array<const N: usize>(c: &mut C<'_>, ptr: i32) -> HResult<[u8; N]> {
    let n = i32::try_from(N).unwrap_or(i32::MAX);
    let v = read_mem(c, ptr, n, N, "fixed")?;
    let mut out = [0u8; N];
    out.copy_from_slice(&v);
    Ok(out)
}

fn write_mem(c: &mut C<'_>, ptr: i32, data: &[u8]) -> HResult<()> {
    let Some(p) = to_usize(ptr) else {
        return Err(fatal(c, VmError::Trap));
    };
    charge(c, cost(0, gas::PER_BYTE_COPY, data.len()))?;
    let mem = memory(c)?;
    if mem.write(c.as_context_mut(), p, data).is_err() {
        return Err(fatal(c, VmError::Trap));
    }
    Ok(())
}

fn len_i32(c: &mut C<'_>, n: usize) -> HResult<i32> {
    match i32::try_from(n) {
        Ok(v) => Ok(v),
        Err(_) => Err(fatal(c, VmError::Host)),
    }
}

fn i64_of(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn status_i32(s: u32) -> i32 {
    i32::try_from(s).unwrap_or(i32::MAX)
}

fn linker_err<E>(_: E) -> VmError {
    VmError::Host
}

/// Define every import of [`abi::IMPORTS`] (and nothing else).
fn build_linker(engine: &Engine) -> Result<Linker<Frame>, VmError> {
    let m = abi::MODULE;
    let mut l: Linker<Frame> = Linker::new(engine);
    l.func_wrap(m, "input_len", |mut c: C<'_>| -> HResult<i32> {
        charge(&mut c, gas::HOST_CALL)?;
        let n = c.data().input.len();
        len_i32(&mut c, n)
    })
    .map_err(linker_err)?;
    l.func_wrap(m, "input_read", |mut c: C<'_>, ptr: i32| -> HResult<()> {
        charge(&mut c, gas::HOST_CALL)?;
        let input = core::mem::take(&mut c.data_mut().input);
        let r = write_mem(&mut c, ptr, &input);
        c.data_mut().input = input;
        r
    })
    .map_err(linker_err)?;
    l.func_wrap(
        m,
        "set_return",
        |mut c: C<'_>, ptr: i32, len: i32| -> HResult<()> {
            charge(&mut c, gas::HOST_CALL)?;
            let data = read_mem(&mut c, ptr, len, abi::MAX_RETURN_BYTES, "return data")?;
            c.data_mut().ret = data;
            Ok(())
        },
    )
    .map_err(linker_err)?;
    l.func_wrap(
        m,
        "revert",
        |mut c: C<'_>, ptr: i32, len: i32| -> HResult<()> {
            charge(&mut c, gas::HOST_CALL)?;
            let data = read_mem(&mut c, ptr, len, abi::MAX_RETURN_BYTES, "revert data")?;
            Err(park(&mut c, Pending::Revert(data)))
        },
    )
    .map_err(linker_err)?;
    l.func_wrap(m, "caller", |mut c: C<'_>, ptr: i32| -> HResult<()> {
        charge(&mut c, gas::HOST_CALL)?;
        let a = c.data().ctx.caller.0;
        write_mem(&mut c, ptr, &a)
    })
    .map_err(linker_err)?;
    l.func_wrap(m, "self_address", |mut c: C<'_>, ptr: i32| -> HResult<()> {
        charge(&mut c, gas::HOST_CALL)?;
        let a = c.data().ctx.contract.0;
        write_mem(&mut c, ptr, &a)
    })
    .map_err(linker_err)?;
    l.func_wrap(m, "value", |mut c: C<'_>, ptr: i32| -> HResult<()> {
        charge(&mut c, gas::HOST_CALL)?;
        let v = c.data().ctx.value.0.to_le_bytes();
        write_mem(&mut c, ptr, &v)
    })
    .map_err(linker_err)?;
    l.func_wrap(m, "block_height", |mut c: C<'_>| -> HResult<i64> {
        charge(&mut c, gas::HOST_CALL)?;
        Ok(i64_of(c.data().ctx.height))
    })
    .map_err(linker_err)?;
    l.func_wrap(m, "block_timestamp", |mut c: C<'_>| -> HResult<i64> {
        charge(&mut c, gas::HOST_CALL)?;
        Ok(i64_of(c.data().ctx.timestamp))
    })
    .map_err(linker_err)?;
    l.func_wrap(m, "gas_left", |mut c: C<'_>| -> HResult<i64> {
        charge(&mut c, gas::HOST_CALL)?;
        match c.get_fuel() {
            Ok(f) => Ok(i64_of(f)),
            Err(_) => Err(fatal(&mut c, VmError::Host)),
        }
    })
    .map_err(linker_err)?;
    l.func_wrap(
        m,
        "storage_read",
        |mut c: C<'_>, kp: i32, kl: i32, op: i32, oc: i32| -> HResult<i32> {
            charge(&mut c, gas::HOST_CALL)?;
            let key = read_mem(&mut c, kp, kl, abi::MAX_KEY_BYTES, "storage key")?;
            let (Some(out_ptr), Some(out_cap)) = (to_usize(op), to_usize(oc)) else {
                return Err(fatal(&mut c, VmError::Trap));
            };
            Err(park(
                &mut c,
                Pending::StorageRead {
                    key,
                    out_ptr,
                    out_cap,
                },
            ))
        },
    )
    .map_err(linker_err)?;
    l.func_wrap(
        m,
        "storage_write",
        |mut c: C<'_>, kp: i32, kl: i32, vp: i32, vl: i32| -> HResult<()> {
            charge(&mut c, gas::HOST_CALL)?;
            let key = read_mem(&mut c, kp, kl, abi::MAX_KEY_BYTES, "storage key")?;
            let cap = c.data().limiter_value_cap();
            let value = read_mem(&mut c, vp, vl, cap, "storage value")?;
            Err(park(&mut c, Pending::StorageWrite { key, value }))
        },
    )
    .map_err(linker_err)?;
    l.func_wrap(
        m,
        "storage_remove",
        |mut c: C<'_>, kp: i32, kl: i32| -> HResult<()> {
            charge(&mut c, gas::HOST_CALL)?;
            let key = read_mem(&mut c, kp, kl, abi::MAX_KEY_BYTES, "storage key")?;
            Err(park(&mut c, Pending::StorageRemove { key }))
        },
    )
    .map_err(linker_err)?;
    l.func_wrap(
        m,
        "emit",
        |mut c: C<'_>, tp: i32, dp: i32, dl: i32| -> HResult<()> {
            charge(&mut c, gas::HOST_CALL)?;
            let topic = Hash32(read_array::<32>(&mut c, tp)?);
            let data = read_mem(&mut c, dp, dl, abi::MAX_EVENT_DATA_BYTES, "event data")?;
            Err(park(&mut c, Pending::Emit { topic, data }))
        },
    )
    .map_err(linker_err)?;
    l.func_wrap(
        m,
        "transfer",
        |mut c: C<'_>, to: i32, amt: i32| -> HResult<i32> {
            charge(&mut c, gas::HOST_CALL)?;
            let to = Address(read_array::<32>(&mut c, to)?);
            let amount = u128::from_le_bytes(read_array::<16>(&mut c, amt)?);
            Err(park(&mut c, Pending::Transfer { to, amount }))
        },
    )
    .map_err(linker_err)?;
    l.func_wrap(
        m,
        "call",
        |mut c: C<'_>,
         to: i32,
         val: i32,
         ep: i32,
         el: i32,
         ap: i32,
         al: i32,
         g: i64|
         -> HResult<i32> {
            charge(&mut c, gas::HOST_CALL)?;
            let to = Address(read_array::<32>(&mut c, to)?);
            let value = u128::from_le_bytes(read_array::<16>(&mut c, val)?);
            let entry = read_mem(&mut c, ep, el, abi::MAX_ENTRY_BYTES, "entry name")?;
            let args = read_mem(&mut c, ap, al, abi::MAX_ARGS_BYTES, "call args")?;
            Err(park(
                &mut c,
                Pending::Call {
                    to,
                    value,
                    entry,
                    args,
                    gas: g,
                },
            ))
        },
    )
    .map_err(linker_err)?;
    l.func_wrap(m, "return_data_len", |mut c: C<'_>| -> HResult<i32> {
        charge(&mut c, gas::HOST_CALL)?;
        let n = c.data().last_return.len();
        len_i32(&mut c, n)
    })
    .map_err(linker_err)?;
    l.func_wrap(
        m,
        "return_data_read",
        |mut c: C<'_>, ptr: i32| -> HResult<()> {
            charge(&mut c, gas::HOST_CALL)?;
            let data = core::mem::take(&mut c.data_mut().last_return);
            let r = write_mem(&mut c, ptr, &data);
            c.data_mut().last_return = data;
            r
        },
    )
    .map_err(linker_err)?;
    l.func_wrap(
        m,
        "native",
        |mut c: C<'_>, module: i32, method: i32, ap: i32, al: i32| -> HResult<i32> {
            charge(&mut c, gas::HOST_CALL)?;
            let (Ok(module), Ok(method)) = (u32::try_from(module), u32::try_from(method)) else {
                return Ok(status_i32(status::INVALID));
            };
            let args = read_mem(&mut c, ap, al, abi::MAX_ARGS_BYTES, "native args")?;
            Err(park(
                &mut c,
                Pending::Native {
                    module,
                    method,
                    args,
                },
            ))
        },
    )
    .map_err(linker_err)?;
    l.func_wrap(
        m,
        "hash",
        |mut c: C<'_>, p: i32, n: i32, out: i32| -> HResult<()> {
            let len = to_usize(n).unwrap_or(usize::MAX);
            if len > abi::MAX_HASH_INPUT_BYTES {
                return Err(fatal(&mut c, VmError::LimitExceeded("hash input")));
            }
            charge(
                &mut c,
                cost(
                    gas::HOST_CALL.saturating_add(gas::HASH),
                    gas::HASH_PER_BYTE,
                    len,
                ),
            )?;
            let data = read_mem(&mut c, p, n, abi::MAX_HASH_INPUT_BYTES, "hash input")?;
            let h = tagged_hash(abi::HASH_TAG, &[&data]);
            write_mem(&mut c, out, &h.0)
        },
    )
    .map_err(linker_err)?;
    l.func_wrap(
        m,
        "verify_sig",
        |mut c: C<'_>,
         scheme: i32,
         pkp: i32,
         pkl: i32,
         mp: i32,
         ml: i32,
         cp: i32,
         cl: i32,
         sp: i32,
         sl: i32|
         -> HResult<i32> {
            charge(&mut c, gas::HOST_CALL.saturating_add(gas::VERIFY_SIG))?;
            let pk = read_mem(&mut c, pkp, pkl, abi::MAX_PK_BYTES, "public key")?;
            let msg = read_mem(&mut c, mp, ml, abi::MAX_SIG_MSG_BYTES, "message")?;
            let ctx = read_mem(&mut c, cp, cl, 255, "signature context")?;
            let sig = read_mem(&mut c, sp, sl, abi::MAX_SIG_BYTES, "signature")?;
            let Ok(scheme) = u8::try_from(scheme) else {
                return Ok(0);
            };
            Err(park(
                &mut c,
                Pending::VerifySig {
                    scheme,
                    pk,
                    msg,
                    ctx,
                    sig,
                },
            ))
        },
    )
    .map_err(linker_err)?;
    Ok(l)
}

impl Frame {
    fn limiter_value_cap(&self) -> usize {
        self.value_cap
    }
}

/// The production VM: wasmi with fuel, strict limits and the `bbc` host ABI.
pub struct WasmiVm {
    engine: Engine,
    linker: Linker<Frame>,
    limits: VmLimits,
}

impl fmt::Debug for WasmiVm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmiVm")
            .field("limits", &self.limits)
            .finish()
    }
}

/// Engine configuration. Feature switches mirror [`validate::features`].
fn config(limits: &VmLimits) -> Config {
    let mut c = Config::default();
    c.consume_fuel(true)
        .floats(false)
        .wasm_mutable_global(true)
        .wasm_sign_extension(true)
        .wasm_multi_value(true)
        .wasm_saturating_float_to_int(false)
        .wasm_bulk_memory(false)
        .wasm_reference_types(false)
        .wasm_multi_memory(false)
        .wasm_tail_call(false)
        .wasm_extended_const(false)
        .wasm_custom_page_sizes(false)
        .wasm_wide_arithmetic(false)
        .allow_start_fn(false)
        .ignore_custom_sections(true)
        .compilation_mode(CompilationMode::Eager)
        .enforced_limits(EnforcedLimits::strict())
        .set_max_recursion_depth(MAX_RECURSION_DEPTH)
        .set_max_stack_height(usize::try_from(limits.max_stack_height).unwrap_or(usize::MAX));
    c
}

/// Shared state of one top-level call.
struct Run<'h> {
    host: &'h mut dyn HostApi,
    stack: Vec<Address>,
    events: u32,
    /// Linear-memory bytes held by live frames (see [`FrameLimiter`]).
    tx_memory: Arc<AtomicUsize>,
}

impl WasmiVm {
    /// Build a VM for `limits`. Calls with different limits are refused.
    pub fn new(limits: VmLimits) -> Result<Self, VmError> {
        let engine = Engine::new(&config(&limits));
        let linker = build_linker(&engine)?;
        Ok(WasmiVm {
            engine,
            linker,
            limits,
        })
    }

    /// The limits this VM enforces.
    pub fn limits(&self) -> &VmLimits {
        &self.limits
    }

    fn top_level(
        &self,
        req: &CallRequest<'_>,
        ctx: &CallContext,
        run: &mut Run<'_>,
        gas: &mut GasMeter,
    ) -> Result<Vec<u8>, VmError> {
        if ctx.depth >= self.limits.max_call_depth {
            return Err(VmError::CallDepth);
        }
        if req.args.len() > MAX_ARGS_BYTES {
            return Err(VmError::LimitExceeded("call args"));
        }
        gas.charge(cost(
            gas::INSTANTIATE_BASE,
            gas::PER_CODE_BYTE,
            req.code.len(),
        ))?;
        let info = validate(req.code, &self.limits)?;
        if !info.entries.iter().any(|e| e == req.entry) {
            return Err(VmError::BadEntry);
        }
        run.stack.push(ctx.contract);
        self.run_frame(
            req.code,
            info.initial_pages,
            req.entry,
            req.args.to_vec(),
            ctx.clone(),
            run,
            gas,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_frame(
        &self,
        code: &[u8],
        initial_pages: u32,
        entry: &str,
        input: Vec<u8>,
        ctx: CallContext,
        run: &mut Run<'_>,
        gas: &mut GasMeter,
    ) -> Result<Vec<u8>, VmError> {
        // Initial pages are paid for exactly like `memory.grow`, and checked against the
        // per-call memory budget, BEFORE anything is compiled or allocated (R-B1-M1).
        let mut mem_gas = gas::MEMORY_PAGE.saturating_mul(u64::from(initial_pages));
        if initial_pages > 1 {
            mem_gas = mem_gas.saturating_add(gas::MEMORY_GROW_CALL);
        }
        gas.charge(mem_gas)?;
        let page = 65_536usize;
        let tx_cap = usize::try_from(self.limits.max_tx_memory_pages)
            .ok()
            .and_then(|p| p.checked_mul(page))
            .ok_or(VmError::Host)?;
        let initial_bytes = usize::try_from(initial_pages)
            .ok()
            .and_then(|p| p.checked_mul(page))
            .ok_or(VmError::Host)?;
        if run
            .tx_memory
            .load(Ordering::Relaxed)
            .saturating_add(initial_bytes)
            > tx_cap
        {
            return Err(VmError::LimitExceeded("transaction memory"));
        }
        let module =
            Module::new(&self.engine, code).map_err(|_| VmError::InvalidModule("compile"))?;
        let mem_bytes = usize::try_from(self.limits.max_memory_pages)
            .ok()
            .and_then(|p| p.checked_mul(page))
            .ok_or(VmError::Host)?;
        let inner = StoreLimitsBuilder::new()
            .memory_size(mem_bytes)
            .table_elements(usize::try_from(validate::MAX_TABLE_ELEMENTS).unwrap_or(0))
            .instances(1)
            .tables(1)
            .memories(1)
            .trap_on_grow_failure(false)
            .build();
        let limiter = FrameLimiter {
            inner,
            tx_total: Arc::clone(&run.tx_memory),
            tx_cap,
            mine: 0,
        };
        let value_cap = usize::try_from(self.limits.max_storage_value_bytes).unwrap_or(0);
        let mut store = Store::new(
            &self.engine,
            Frame {
                ctx,
                input,
                ret: Vec::new(),
                last_return: Vec::new(),
                pending: None,
                memory: None,
                limiter,
                value_cap,
            },
        );
        store.limiter(|f| &mut f.limiter);
        let mut mark = gas.remaining();
        store.set_fuel(mark).map_err(|_| VmError::Host)?;
        let instance = match self.linker.instantiate_and_start(&mut store, &module) {
            Ok(i) => i,
            Err(e) => {
                sync(&store, &mut mark, gas)?;
                return Err(map_trap(&e, gas));
            }
        };
        sync(&store, &mut mark, gas)?;
        let mem = instance.get_memory(&store, "memory");
        store.data_mut().memory = mem;
        let func = instance
            .get_typed_func::<(), ()>(&store, entry)
            .map_err(|_| VmError::BadEntry)?;

        let mut call = func.call_resumable(&mut store, ());
        loop {
            match call {
                Err(e) => {
                    sync(&store, &mut mark, gas)?;
                    return Err(map_trap(&e, gas));
                }
                Ok(TypedResumableCall::Finished(())) => {
                    sync(&store, &mut mark, gas)?;
                    return Ok(core::mem::take(&mut store.data_mut().ret));
                }
                Ok(TypedResumableCall::OutOfFuel(_)) => {
                    let _ = gas.charge(u64::MAX); // pin at the limit
                    return Err(VmError::OutOfGas);
                }
                Ok(TypedResumableCall::HostTrap(inv)) => {
                    sync(&store, &mut mark, gas)?;
                    if inv.host_error().downcast_ref::<Yield>().is_none() {
                        return Err(VmError::Trap);
                    }
                    let pending = store.data_mut().pending.take().ok_or(VmError::Host)?;
                    let results = self.service(pending, &mut store, run, gas)?;
                    mark = gas.remaining();
                    store.set_fuel(mark).map_err(|_| VmError::Host)?;
                    call = inv.resume(&mut store, &results);
                }
            }
        }
    }

    /// Serve one parked host request. Gas is charged before the host does any work.
    fn service(
        &self,
        pending: Pending,
        store: &mut Store<Frame>,
        run: &mut Run<'_>,
        gas: &mut GasMeter,
    ) -> Result<Vec<Val>, VmError> {
        let me = store.data().ctx.contract;
        match pending {
            Pending::Fatal(e) => Err(e),
            Pending::Revert(data) => Err(VmError::Revert(data)),
            Pending::StorageRead {
                key,
                out_ptr,
                out_cap,
            } => {
                gas.charge(gas::STORAGE_READ)?;
                match run.host.storage_get(gas, &me, &key)? {
                    None => Ok(vec![Val::I32(abi::ABSENT)]),
                    Some(v) => {
                        let n = i32::try_from(v.len()).map_err(|_| VmError::Host)?;
                        if v.len() <= out_cap {
                            gas.charge(cost(0, gas::PER_BYTE_COPY, v.len()))?;
                            let mem = store.data().memory.ok_or(VmError::Trap)?;
                            mem.write(&mut *store, out_ptr, &v)
                                .map_err(|_| VmError::Trap)?;
                        }
                        Ok(vec![Val::I32(n)])
                    }
                }
            }
            Pending::StorageWrite { key, value } => {
                let bytes = key.len().saturating_add(value.len());
                gas.charge(cost(gas::STORAGE_WRITE, gas::STORAGE_PER_BYTE, bytes))?;
                run.host.storage_set(gas, &me, &key, Some(&value))?;
                Ok(Vec::new())
            }
            Pending::StorageRemove { key } => {
                gas.charge(gas::STORAGE_REMOVE)?;
                run.host.storage_set(gas, &me, &key, None)?;
                Ok(Vec::new())
            }
            Pending::Emit { topic, data } => {
                run.events = run.events.saturating_add(1);
                if run.events > self.limits.max_events {
                    return Err(VmError::LimitExceeded("events"));
                }
                gas.charge(cost(gas::EMIT, gas::EMIT_PER_BYTE, data.len()))?;
                run.host.emit(gas, &me, &topic, &data)?;
                Ok(Vec::new())
            }
            Pending::Transfer { to, amount } => {
                gas.charge(gas::TRANSFER)?;
                let cp = run.host.checkpoint();
                match run.host.transfer(gas, &me, &to, Amount(amount)) {
                    Ok(()) => {
                        run.host.commit(cp);
                        Ok(vec![Val::I32(status_i32(status::OK))])
                    }
                    Err(VmError::InsufficientFunds) => {
                        run.host.rollback(cp);
                        Ok(vec![Val::I32(status_i32(status::INSUFFICIENT_FUNDS))])
                    }
                    Err(e) => {
                        run.host.rollback(cp);
                        Err(e)
                    }
                }
            }
            Pending::Native {
                module,
                method,
                args,
            } => {
                if !abi::native::ALL.contains(&module) {
                    return Ok(vec![Val::I32(status_i32(status::INVALID))]);
                }
                gas.charge(cost(gas::NATIVE, gas::NATIVE_PER_BYTE, args.len()))?;
                let cp = run.host.checkpoint();
                let st = match run.host.native_call(gas, &me, module, method, &args) {
                    Ok(out) if out.len() <= abi::MAX_RETURN_BYTES => {
                        run.host.commit(cp);
                        store.data_mut().last_return = out;
                        status::OK
                    }
                    Ok(_) => {
                        run.host.rollback(cp);
                        return Err(VmError::Host);
                    }
                    Err(VmError::NativeFailed) => {
                        run.host.rollback(cp);
                        store.data_mut().last_return.clear();
                        status::NATIVE_FAILED
                    }
                    Err(VmError::InsufficientFunds) => {
                        run.host.rollback(cp);
                        store.data_mut().last_return.clear();
                        status::INSUFFICIENT_FUNDS
                    }
                    Err(e) => {
                        run.host.rollback(cp);
                        return Err(e);
                    }
                };
                Ok(vec![Val::I32(status_i32(st))])
            }
            Pending::VerifySig {
                scheme,
                pk,
                msg,
                ctx,
                sig,
            } => {
                // VERIFY_SIG was charged in the host function, before copying.
                let ok = run
                    .host
                    .verify_signature(gas, scheme, &pk, &msg, &ctx, &sig)?;
                Ok(vec![Val::I32(i32::from(ok))])
            }
            Pending::Call {
                to,
                value,
                entry,
                args,
                gas: g,
            } => {
                gas.charge(gas::CALL)?;
                let parent = store.data().ctx.clone();
                let (st, out) = self.sub_call(&parent, to, value, &entry, args, g, run, gas)?;
                store.data_mut().last_return = out;
                Ok(vec![Val::I32(status_i32(st))])
            }
        }
    }

    /// A contract-to-contract call in its own revert scope and gas allowance. Returns the
    /// status code and return (or revert) data. Only host faults propagate as `Err`.
    #[allow(clippy::too_many_arguments)]
    fn sub_call(
        &self,
        parent: &CallContext,
        to: Address,
        value: u128,
        entry: &[u8],
        args: Vec<u8>,
        requested_gas: i64,
        run: &mut Run<'_>,
        gas: &mut GasMeter,
    ) -> Result<(u32, Vec<u8>), VmError> {
        let depth = parent.depth.saturating_add(1);
        if depth >= self.limits.max_call_depth {
            return Ok((status::CALL_DEPTH, Vec::new()));
        }
        let Ok(entry) = core::str::from_utf8(entry) else {
            return Ok((status::INVALID, Vec::new()));
        };
        // 63/64 rule (wave 3, docs/DECISIONS.md W3-3): a callee never gets the caller's
        // last 1/64 of remaining gas, so the caller can always observe and handle a
        // failed sub-call, and nested calls shrink geometrically. `gas <= 0` asks for the
        // maximum forwardable amount.
        let remaining = gas.remaining();
        let forwardable = remaining.saturating_sub(remaining / 64);
        let allowance = match u64::try_from(requested_gas) {
            Ok(g) if g > 0 => g.min(forwardable),
            _ => forwardable,
        };
        let mut sub = GasMeter::new(allowance);
        let events_before = run.events;
        let cp = run.host.checkpoint();
        let r = self.sub_call_inner(parent, to, value, entry, args, depth, run, &mut sub);
        // The allowance never exceeds what remains, so this charge cannot fail.
        gas.charge(sub.used())?;
        match r {
            Ok(out) => {
                run.host.commit(cp);
                Ok((status::OK, out))
            }
            Err(e) => {
                run.host.rollback(cp);
                // The failed frame's events were rolled back with the host state, so they
                // must not count against the per-call event cap either.
                run.events = events_before;
                let st = match e {
                    VmError::Revert(d) => return Ok((status::REVERTED, d)),
                    VmError::OutOfGas => status::OUT_OF_GAS,
                    VmError::ReentrancyDenied => status::REENTRANCY_DENIED,
                    VmError::CallDepth => status::CALL_DEPTH,
                    VmError::NoContract => status::NO_CONTRACT,
                    VmError::InsufficientFunds => status::INSUFFICIENT_FUNDS,
                    VmError::NativeFailed => status::NATIVE_FAILED,
                    VmError::InvalidModule(_)
                    | VmError::BadEntry
                    | VmError::LimitExceeded(_)
                    | VmError::ReservedAddress => status::INVALID,
                    VmError::Trap => status::TRAP,
                    VmError::Host | VmError::NotImplemented => return Err(e),
                };
                Ok((st, Vec::new()))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn sub_call_inner(
        &self,
        parent: &CallContext,
        to: Address,
        value: u128,
        entry: &str,
        args: Vec<u8>,
        depth: u32,
        run: &mut Run<'_>,
        gas: &mut GasMeter,
    ) -> Result<Vec<u8>, VmError> {
        let code = run
            .host
            .contract_code(gas, &to)?
            .ok_or(VmError::NoContract)?;
        gas.charge(cost(gas::INSTANTIATE_BASE, gas::PER_CODE_BYTE, code.len()))?;
        let info = validate(&code, &self.limits)?;
        if run.stack.contains(&to) && info.reentrancy == Reentrancy::Deny {
            return Err(VmError::ReentrancyDenied);
        }
        if !info.entries.iter().any(|e| e == entry) {
            return Err(VmError::BadEntry);
        }
        if value > 0 {
            gas.charge(gas::TRANSFER)?;
            run.host
                .transfer(gas, &parent.contract, &to, Amount(value))?;
        }
        let ctx = CallContext {
            caller: parent.contract,
            contract: to,
            value: Amount(value),
            height: parent.height,
            timestamp: parent.timestamp,
            depth,
        };
        run.stack.push(to);
        let r = self.run_frame(&code, info.initial_pages, entry, args, ctx, run, gas);
        run.stack.pop();
        r
    }
}

/// Charge fuel consumed since `mark` to `gas`.
fn sync(store: &Store<Frame>, mark: &mut u64, gas: &mut GasMeter) -> Result<(), VmError> {
    let left = store.get_fuel().map_err(|_| VmError::Host)?;
    let used = mark.saturating_sub(left);
    *mark = left;
    gas.charge(used)
}

fn map_trap(e: &wasmi::Error, gas: &mut GasMeter) -> VmError {
    if e.as_trap_code() == Some(TrapCode::OutOfFuel) {
        let _ = gas.charge(u64::MAX); // pin at the limit
        return VmError::OutOfGas;
    }
    VmError::Trap
}

impl Vm for WasmiVm {
    fn validate(&self, code: &[u8], limits: &VmLimits) -> Result<Hash32, VmError> {
        if *limits != self.limits {
            return Err(VmError::InvalidModule("limits mismatch"));
        }
        validate(code, limits).map(|i| i.code_hash)
    }

    fn call(
        &self,
        req: &CallRequest<'_>,
        ctx: &CallContext,
        host: &mut dyn HostApi,
        gas: &mut GasMeter,
        limits: &VmLimits,
    ) -> Result<CallOutcome, VmError> {
        if *limits != self.limits {
            return Err(VmError::InvalidModule("limits mismatch"));
        }
        let start = gas.used();
        let cp = host.checkpoint();
        let mut run = Run {
            host,
            stack: Vec::new(),
            events: 0,
            tx_memory: Arc::new(AtomicUsize::new(0)),
        };
        let r = self.top_level(req, ctx, &mut run, gas);
        let host = run.host;
        match r {
            Ok(output) => {
                host.commit(cp);
                Ok(CallOutcome {
                    output,
                    gas_used: gas.used().saturating_sub(start),
                })
            }
            Err(e) => {
                host.rollback(cp);
                Err(e)
            }
        }
    }
}
