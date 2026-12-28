//! Deploy-time module validator. Runs before every instantiation as well, so a module
//! that slipped in some other way still cannot execute.
//!
//! Accepted feature set: WebAssembly 1.0 integer subset + mutable globals + sign
//! extension + multi-value. Everything else is rejected, in particular every float
//! instruction and type (nondeterministic NaN payloads), SIMD, threads/atomics/shared
//! memory, bulk memory, reference types, multi-memory, memory64, tail calls, exceptions
//! and GC. Structural rules on top of the wasmparser validator are listed on [`validate`].

use crate::{Reentrancy, VmError, VmLimits};
use bbc_contract_sdk::abi;
use bbc_crypto::hash::tagged_hash;
use bbc_types::Hash32;
use bbc_types::tx::MAX_CODE_BYTES;
use wasmparser::{
    ExternalKind, FuncType, Parser, Payload, TypeRef, ValType, Validator, WasmFeatures,
};

/// Domain tag for contract code hashes.
pub const CODE_HASH_TAG: &str = "BBC/v1/contract-code";
/// Max functions (defined + imported).
pub const MAX_FUNCTIONS: u32 = 8_192;
/// Max locals per function.
pub const MAX_LOCALS: u32 = 2_048;
/// Max globals.
pub const MAX_GLOBALS: u32 = 256;
/// Max table elements (one table only, and it must declare a maximum).
pub const MAX_TABLE_ELEMENTS: u64 = 8_192;
/// Max data segments.
pub const MAX_DATA_SEGMENTS: u32 = 1_024;
/// Max element segments.
pub const MAX_ELEMENT_SEGMENTS: u32 = 1_024;
/// Max exports.
pub const MAX_EXPORTS: u32 = 256;

/// What the validator learned about a module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleInfo {
    /// `H("BBC/v1/contract-code", code)`.
    pub code_hash: Hash32,
    /// Declared reentrancy policy.
    pub reentrancy: Reentrancy,
    /// Names of exported functions with signature `() -> ()` (callable entry points).
    pub entries: Vec<String>,
    /// Initial linear-memory pages (0 without a memory); charged at instantiation.
    pub initial_pages: u32,
}

/// The exact wasm feature set the chain accepts. Shared with the wasmi engine config.
pub fn features() -> WasmFeatures {
    WasmFeatures::GC_TYPES // needed for the MVP `funcref` table type, not for GC itself
        | WasmFeatures::MUTABLE_GLOBAL
        | WasmFeatures::SIGN_EXTENSION
        | WasmFeatures::MULTI_VALUE
}

fn bad(why: &'static str) -> VmError {
    VmError::InvalidModule(why)
}

fn abi_ty(t: &ValType) -> Option<abi::Ty> {
    match t {
        ValType::I32 => Some(abi::Ty::I32),
        ValType::I64 => Some(abi::Ty::I64),
        _ => None,
    }
}

fn sig_matches(f: &FuncType, imp: &abi::Import) -> bool {
    let p: Option<Vec<abi::Ty>> = f.params().iter().map(abi_ty).collect();
    let r: Option<Vec<abi::Ty>> = f.results().iter().map(abi_ty).collect();
    p.as_deref() == Some(imp.params) && r.as_deref() == Some(imp.results)
}

/// First custom section named `name`, or `None`. Advisory only: validation ignores
/// unknown custom sections. Duplicate names return the first.
pub fn custom_section<'a>(code: &'a [u8], name: &str) -> Option<&'a [u8]> {
    for payload in Parser::new(0).parse_all(code) {
        let Ok(payload) = payload else { return None };
        if let Payload::CustomSection(c) = payload
            && c.name() == name
        {
            return Some(c.data());
        }
    }
    None
}

/// Validate `code`. Rules (all fail closed):
/// * `1 <= len <= MAX_CODE_BYTES` (192 KiB), checked before parsing;
/// * passes the wasmparser validator with exactly [`features`];
/// * imports: functions only, module `bbc`, names and signatures exactly as in
///   [`abi::IMPORTS`], no duplicates;
/// * at most one memory, defined (not imported), 32-bit, not shared, with a **declared
///   maximum**; initial and maximum `<= limits.max_memory_pages`; if present it must be exported as `memory`;
/// * at most one table, with a declared maximum `<= MAX_TABLE_ELEMENTS`;
/// * no start function;
/// * caps on functions, locals, globals, data/element segments and exports;
/// * exports: functions, the memory and globals only; names `<= 64` bytes;
/// * at most one `bbc.reentrancy` custom section, whose content must be `allow`.
pub fn validate(code: &[u8], limits: &VmLimits) -> Result<ModuleInfo, VmError> {
    if code.is_empty() {
        return Err(bad("empty"));
    }
    if code.len() > MAX_CODE_BYTES {
        return Err(bad("module too large"));
    }
    Validator::new_with_features(features())
        .validate_all(code)
        .map_err(|_| bad("wasm validation failed"))?;

    let mut types: Vec<FuncType> = Vec::new();
    let mut func_types: Vec<u32> = Vec::new(); // type index per function (imports first)
    let mut seen_imports: Vec<&str> = Vec::new();
    let mut memories = 0u32;
    let mut initial_pages = 0u32;
    let mut memory_exported = false;
    let mut tables = 0u32;
    let mut reentrancy: Option<Reentrancy> = None;
    let mut exported_funcs: Vec<(String, u32)> = Vec::new();

    for payload in Parser::new(0).parse_all(code) {
        let payload = payload.map_err(|_| bad("parse"))?;
        match payload {
            Payload::TypeSection(r) => {
                for rec in r.into_iter_err_on_gc_types() {
                    types.push(rec.map_err(|_| bad("type"))?);
                }
            }
            Payload::ImportSection(r) => {
                for imp in r {
                    let imp = imp.map_err(|_| bad("import"))?;
                    if imp.module != abi::MODULE {
                        return Err(bad("import outside the bbc module"));
                    }
                    let spec = abi::import(imp.name).ok_or(bad("import not in allowlist"))?;
                    if seen_imports.contains(&imp.name) {
                        return Err(bad("duplicate import"));
                    }
                    seen_imports.push(imp.name);
                    let TypeRef::Func(ti) = imp.ty else {
                        return Err(bad("only function imports are allowed"));
                    };
                    let ft = usize::try_from(ti)
                        .ok()
                        .and_then(|i| types.get(i))
                        .ok_or(bad("import type"))?;
                    if !sig_matches(ft, spec) {
                        return Err(bad("import signature mismatch"));
                    }
                    func_types.push(ti);
                }
            }
            Payload::FunctionSection(r) => {
                if r.count() > MAX_FUNCTIONS {
                    return Err(bad("too many functions"));
                }
                for f in r {
                    func_types.push(f.map_err(|_| bad("function"))?);
                }
                if func_types.len() > usize::try_from(MAX_FUNCTIONS).unwrap_or(usize::MAX) {
                    return Err(bad("too many functions"));
                }
            }
            Payload::TableSection(r) => {
                for t in r {
                    let t = t.map_err(|_| bad("table"))?;
                    tables = tables.saturating_add(1);
                    match t.ty.maximum {
                        Some(m) if m <= MAX_TABLE_ELEMENTS && t.ty.initial <= m => {}
                        Some(_) => return Err(bad("table too large")),
                        None => return Err(bad("unbounded table")),
                    }
                    if t.ty.table64 {
                        return Err(bad("table64"));
                    }
                }
                if tables > 1 {
                    return Err(bad("more than one table"));
                }
            }
            Payload::MemorySection(r) => {
                for m in r {
                    let m = m.map_err(|_| bad("memory"))?;
                    memories = memories.saturating_add(1);
                    let cap = u64::from(limits.max_memory_pages);
                    if m.memory64 || m.shared || m.page_size_log2.is_some() {
                        return Err(bad("memory kind"));
                    }
                    // A declared maximum is mandatory (ABI rule): modules state their
                    // worst case up front instead of relying on the runtime cap.
                    let Some(max) = m.maximum else {
                        return Err(bad("memory without declared maximum"));
                    };
                    if m.initial > cap || max > cap {
                        return Err(bad("memory too large"));
                    }
                    initial_pages = u32::try_from(m.initial).map_err(|_| bad("memory"))?;
                }
                if memories > 1 {
                    return Err(bad("more than one memory"));
                }
            }
            Payload::GlobalSection(r) => {
                if r.count() > MAX_GLOBALS {
                    return Err(bad("too many globals"));
                }
            }
            Payload::StartSection { .. } => return Err(bad("start function")),
            Payload::DataSection(r) => {
                if r.count() > MAX_DATA_SEGMENTS {
                    return Err(bad("too many data segments"));
                }
            }
            Payload::ElementSection(r) => {
                if r.count() > MAX_ELEMENT_SEGMENTS {
                    return Err(bad("too many element segments"));
                }
            }
            Payload::ExportSection(r) => {
                if r.count() > MAX_EXPORTS {
                    return Err(bad("too many exports"));
                }
                for e in r {
                    let e = e.map_err(|_| bad("export"))?;
                    if e.name.len() > abi::MAX_ENTRY_BYTES {
                        return Err(bad("export name too long"));
                    }
                    match e.kind {
                        ExternalKind::Func => exported_funcs.push((e.name.to_string(), e.index)),
                        ExternalKind::Memory => {
                            if e.name != "memory" {
                                return Err(bad("memory must be exported as `memory`"));
                            }
                            memory_exported = true;
                        }
                        ExternalKind::Global => {}
                        _ => return Err(bad("export kind")),
                    }
                }
            }
            Payload::CodeSectionEntry(body) => {
                let mut total = 0u32;
                let locals = body.get_locals_reader().map_err(|_| bad("locals"))?;
                for l in locals {
                    let (n, _) = l.map_err(|_| bad("locals"))?;
                    total = total.saturating_add(n);
                }
                if total > MAX_LOCALS {
                    return Err(bad("too many locals"));
                }
            }
            Payload::CustomSection(c) if c.name() == abi::REENTRANCY_SECTION => {
                if reentrancy.is_some() {
                    return Err(bad("duplicate reentrancy section"));
                }
                if c.data() != abi::REENTRANCY_ALLOW {
                    return Err(bad("reentrancy section must be `allow`"));
                }
                reentrancy = Some(Reentrancy::Allow);
            }
            _ => {}
        }
    }
    if memories == 1 && !memory_exported {
        return Err(bad("memory must be exported as `memory`"));
    }

    let mut entries = Vec::new();
    for (name, idx) in exported_funcs {
        let ty = usize::try_from(idx)
            .ok()
            .and_then(|i| func_types.get(i))
            .and_then(|t| usize::try_from(*t).ok())
            .and_then(|t| types.get(t));
        if ty.is_some_and(|t| t.params().is_empty() && t.results().is_empty()) {
            entries.push(name);
        }
    }

    Ok(ModuleInfo {
        code_hash: tagged_hash(CODE_HASH_TAG, &[code]),
        reentrancy: reentrancy.unwrap_or_default(),
        entries,
        initial_pages,
    })
}
