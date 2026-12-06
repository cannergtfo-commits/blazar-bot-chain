#![no_main]
//! T5: wasm module loading and execution.
//!
//! Input byte 0 selects the mode:
//! * even: the rest is raw module bytes (validator / loader robustness);
//! * odd: the rest drives `wasm-smith`, configured with exactly the `bbc` host imports and
//!   the export shape the VM accepts, so most modules validate and actually execute.
//!
//! Properties: never panics or overflows the host stack; anything the validator accepts
//! executes within the gas limit (gas used <= limit); execution is deterministic (two runs
//! on identical state give identical results, gas, and resulting state).

use arbitrary::Unstructured;
use bbc_contract_sdk::abi::{IMPORTS, MODULE, Ty};
use bbc_types::{Address, Amount};
use bbc_vm::memory_host::MemoryHost;
use bbc_vm::{CallContext, CallRequest, GasMeter, Vm, VmLimits, WasmiVm, validate};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const ME: Address = Address([0xAA; 32]);
const GAS: u64 = 300_000;

struct Fixture {
    vm: WasmiVm,
    imports: Vec<u8>,
    exports: Vec<u8>,
}

fn ty(t: Ty) -> &'static str {
    match t {
        Ty::I32 => "i32",
        Ty::I64 => "i64",
    }
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let mut imports = String::from("(module\n");
        for imp in IMPORTS {
            let params: Vec<&str> = imp.params.iter().map(|t| ty(*t)).collect();
            let results: Vec<&str> = imp.results.iter().map(|t| ty(*t)).collect();
            imports.push_str(&format!(
                "  (import \"{MODULE}\" \"{}\" (func (param {}) (result {})))\n",
                imp.name,
                params.join(" "),
                results.join(" ")
            ));
        }
        imports.push(')');
        // wasm-smith cannot take memory exports from this module; `export_memory` adds one.
        let exports = r#"(module
            (func (export "a"))
            (func (export "b"))
            (func (export "c")))"#;
        Fixture {
            vm: WasmiVm::new(VmLimits::default()).expect("vm"),
            imports: wat::parse_str(&imports).expect("imports wat"),
            exports: wat::parse_str(exports).expect("exports wat"),
        }
    })
}

fn smith(data: &[u8]) -> Option<Vec<u8>> {
    let f = fixture();
    let cfg = wasm_smith::Config {
        available_imports: Some(f.imports.clone()),
        exports: Some(f.exports.clone()),
        allow_start_export: false,
        allow_floats: false,
        bulk_memory_enabled: false,
        exceptions_enabled: false,
        gc_enabled: false,
        multi_value_enabled: true,
        reference_types_enabled: false,
        relaxed_simd_enabled: false,
        simd_enabled: false,
        saturating_float_to_int_enabled: false,
        sign_extension_ops_enabled: true,
        tail_call_enabled: false,
        threads_enabled: false,
        extended_const_enabled: false,
        wide_arithmetic_enabled: false,
        custom_page_sizes_enabled: false,
        memory_max_size_required: true,
        table_max_size_required: true,
        max_table_elements: 8192,
        max_memories: 1,
        max_tables: 1,
        max_funcs: 64,
        max_instructions: 400,
        max_imports: 21,
        ..wasm_smith::Config::default()
    };
    let mut u = Unstructured::new(data);
    wasm_smith::Module::new(cfg, &mut u)
        .ok()
        .map(|m| export_memory(&m.to_bytes()))
}

/// Re-encode `code` with memory 0 exported as "memory" (the VM's required export).
fn export_memory(code: &[u8]) -> Vec<u8> {
    use wasm_encoder::{ExportKind, ExportSection, Module, RawSection};
    use wasmparser::{ExternalKind, Parser, Payload};
    let mut has_memory = false;
    let mut out = Module::new();
    for payload in Parser::new(0).parse_all(code) {
        let Ok(payload) = payload else {
            return code.to_vec();
        };
        match &payload {
            Payload::MemorySection(r) if r.count() > 0 => has_memory = true,
            Payload::ExportSection(r) => {
                let mut ex = ExportSection::new();
                for e in r.clone() {
                    let Ok(e) = e else { return code.to_vec() };
                    let kind = match e.kind {
                        ExternalKind::Func => ExportKind::Func,
                        ExternalKind::Memory => ExportKind::Memory,
                        ExternalKind::Global => ExportKind::Global,
                        ExternalKind::Table => ExportKind::Table,
                        ExternalKind::Tag => ExportKind::Tag,
                    };
                    ex.export(e.name, kind, e.index);
                }
                if has_memory {
                    ex.export("memory", ExportKind::Memory, 0);
                }
                out.section(&ex);
                continue;
            }
            _ => {}
        }
        if let Some((id, range)) = payload.as_section() {
            if let Some(data) = code.get(range) {
                out.section(&RawSection { id, data });
            }
        }
    }
    out.finish()
}

fn run(code: &[u8], entry: &str, args: &[u8]) -> (String, u64, String) {
    let f = fixture();
    let mut host = MemoryHost::new();
    host.deploy(ME, code.to_vec());
    host.set_balance(ME, 1_000);
    let ctx = CallContext {
        caller: Address([0x11; 32]),
        contract: ME,
        value: Amount(0),
        height: 7,
        timestamp: 1_700_000_000,
        depth: 0,
    };
    let mut gas = GasMeter::new(GAS);
    let r = f.vm.call(
        &CallRequest { code, entry, args },
        &ctx,
        &mut host,
        &mut gas,
        &VmLimits::default(),
    );
    assert!(gas.used() <= GAS, "gas used above limit");
    if let Ok(o) = &r {
        assert_eq!(o.gas_used, gas.used());
    }
    (format!("{r:?}"), gas.used(), format!("{host:?}"))
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let code = if mode % 2 == 0 {
        rest.to_vec()
    } else {
        match smith(rest) {
            Some(c) => c,
            None => return,
        }
    };
    let Ok(info) = validate(&code, &VmLimits::default()) else {
        return;
    };
    let args = rest.get(..rest.len().min(64)).unwrap_or(&[]);
    for entry in info.entries.iter().take(3) {
        let a = run(&code, entry, args);
        let b = run(&code, entry, args);
        assert_eq!(a, b, "non-deterministic execution");
    }
});
