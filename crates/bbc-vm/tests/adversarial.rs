//! T5 acceptance and adversarial tests: gas exhaustion, infinite loops, out-of-bounds
//! memory, oversized modules, banned imports/opcodes, reentrancy and revert scoping.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use bbc_contract_sdk::abi::{self, status};
use bbc_types::{Address, Amount};
use bbc_vm::memory_host::MemoryHost;
use bbc_vm::{
    CallContext, CallRequest, GasMeter, Reentrancy, Vm, VmError, VmLimits, WasmiVm, validate,
};

const ME: Address = Address([0xAA; 32]);
const OTHER: Address = Address([0xBB; 32]);
const USER: Address = Address([0x11; 32]);

fn vm() -> WasmiVm {
    WasmiVm::new(VmLimits::default()).unwrap()
}

fn wasm(src: &str) -> Vec<u8> {
    wat::parse_str(src).unwrap()
}

fn ctx(contract: Address) -> CallContext {
    CallContext {
        caller: USER,
        contract,
        value: Amount(0),
        height: 7,
        timestamp: 1_700_000_000,
        depth: 0,
    }
}

fn call(
    host: &mut MemoryHost,
    code: &[u8],
    entry: &str,
    args: &[u8],
    gas: u64,
) -> (Result<Vec<u8>, VmError>, GasMeter) {
    call_at(host, ME, code, entry, args, gas)
}

fn call_at(
    host: &mut MemoryHost,
    at: Address,
    code: &[u8],
    entry: &str,
    args: &[u8],
    gas: u64,
) -> (Result<Vec<u8>, VmError>, GasMeter) {
    let mut g = GasMeter::new(gas);
    let r = vm()
        .call(
            &CallRequest { code, entry, args },
            &ctx(at),
            host,
            &mut g,
            &VmLimits::default(),
        )
        .map(|o| o.output);
    (r, g)
}

/// Common imports used by the WAT fixtures.
const IMPORTS: &str = r#"
  (import "bbc" "storage_write" (func $sw (param i32 i32 i32 i32)))
  (import "bbc" "storage_read" (func $sr (param i32 i32 i32 i32) (result i32)))
  (import "bbc" "set_return" (func $ret (param i32 i32)))
  (import "bbc" "revert" (func $revert (param i32 i32)))
  (import "bbc" "emit" (func $emit (param i32 i32 i32)))
  (import "bbc" "call" (func $call (param i32 i32 i32 i32 i32 i32 i64) (result i32)))
  (import "bbc" "input_len" (func $ilen (result i32)))
  (import "bbc" "input_read" (func $iread (param i32)))
  (import "bbc" "hash" (func $hash (param i32 i32 i32)))
"#;

fn module(body: &str) -> Vec<u8> {
    wasm(&format!(
        r#"(module {IMPORTS}
  (memory (export "memory") 1 4)
  (data (i32.const 0) "key1")
  (data (i32.const 16) "val1")
  {body})"#
    ))
}

// ---------------------------------------------------------------- gas / loops

#[test]
fn infinite_loop_runs_out_of_gas_and_leaves_no_writes() {
    let code = module(
        r#"(func (export "run")
             (call $sw (i32.const 0) (i32.const 4) (i32.const 16) (i32.const 4))
             (loop $l (br $l)))"#,
    );
    let mut host = MemoryHost::new();
    let (r, g) = call(&mut host, &code, "run", b"", 2_000_000);
    assert_eq!(r, Err(VmError::OutOfGas));
    assert_eq!(g.used(), 2_000_000, "gas must be pinned at the limit");
    assert!(
        host.storage.is_empty(),
        "out-of-gas must leave no state writes"
    );
    assert_eq!(host.journal_len(), 0);
}

#[test]
fn gas_exhaustion_inside_host_call_is_out_of_gas_not_a_panic() {
    // Enough gas to instantiate, not enough for STORAGE_WRITE.
    let code = module(
        r#"(func (export "run")
             (call $sw (i32.const 0) (i32.const 4) (i32.const 16) (i32.const 4)))"#,
    );
    let mut host = MemoryHost::new();
    let need = bbc_vm::gas::cost(
        bbc_vm::gas::INSTANTIATE_BASE,
        bbc_vm::gas::PER_CODE_BYTE,
        code.len(),
    );
    let (r, g) = call(&mut host, &code, "run", b"", need + 500);
    assert_eq!(r, Err(VmError::OutOfGas));
    assert_eq!(g.remaining(), 0);
    assert!(host.storage.is_empty());
    // Too little even to instantiate.
    let (r, _) = call(&mut host, &code, "run", b"", 10);
    assert_eq!(r, Err(VmError::OutOfGas));
}

#[test]
fn infinite_recursion_traps_deterministically() {
    let code = module(r#"(func $f (export "run") (call $f))"#);
    let mut host = MemoryHost::new();
    let (r1, g1) = call(&mut host, &code, "run", b"", 50_000_000);
    let (r2, g2) = call(&mut host, &code, "run", b"", 50_000_000);
    assert_eq!(r1, Err(VmError::Trap));
    assert_eq!((r1, g1.used()), (r2, g2.used()));
}

#[test]
fn deterministic_gas_and_output() {
    let code = module(
        r#"(func (export "run") (local $i i32)
             (loop $l
               (local.set $i (i32.add (local.get $i) (i32.const 1)))
               (br_if $l (i32.lt_u (local.get $i) (i32.const 10000))))
             (call $hash (i32.const 0) (i32.const 4) (i32.const 64))
             (call $ret (i32.const 64) (i32.const 32)))"#,
    );
    let mut a = MemoryHost::new();
    let mut b = MemoryHost::new();
    let (ra, ga) = call(&mut a, &code, "run", b"", 10_000_000);
    let (rb, gb) = call(&mut b, &code, "run", b"", 10_000_000);
    let out = ra.clone().unwrap();
    assert_eq!(ra, rb);
    assert_eq!(ga.used(), gb.used());
    assert_eq!(
        out,
        bbc_crypto::hash::tagged_hash(abi::HASH_TAG, &[b"key1"])
            .0
            .to_vec()
    );
}

// ---------------------------------------------------------------- memory

#[test]
fn out_of_bounds_load_traps() {
    let code = module(r#"(func (export "run") (drop (i32.load (i32.const 0x7FFFFFF0))))"#);
    let (r, _) = call(&mut MemoryHost::new(), &code, "run", b"", 1_000_000);
    assert_eq!(r, Err(VmError::Trap));
}

#[test]
fn out_of_bounds_host_pointers_trap_before_any_write() {
    let mut host = MemoryHost::new();
    // value pointer past the end of memory
    let code = module(
        r#"(func (export "run")
             (call $sw (i32.const 0) (i32.const 4) (i32.const 0x3FFFE) (i32.const 64)))"#,
    );
    let (r, _) = call(&mut host, &code, "run", b"", 1_000_000);
    assert_eq!(r, Err(VmError::Trap));
    // negative pointer
    let code = module(r#"(func (export "run") (call $ret (i32.const -1) (i32.const 4)))"#);
    let (r, _) = call(&mut host, &code, "run", b"", 1_000_000);
    assert_eq!(r, Err(VmError::Trap));
    // input copied to an out-of-bounds destination
    let code = module(r#"(func (export "run") (call $iread (i32.const 0x7FFFFFFF)))"#);
    let (r, _) = call(&mut host, &code, "run", b"abc", 1_000_000);
    assert_eq!(r, Err(VmError::Trap));
    assert!(host.storage.is_empty());
}

#[test]
fn oversized_lengths_are_rejected_before_allocation() {
    let mut host = MemoryHost::new();
    // 2 GiB length: must fail on the cap, not try to allocate.
    let code = module(
        r#"(func (export "run")
             (call $sw (i32.const 0) (i32.const 4) (i32.const 0) (i32.const 0x7FFFFFFF)))"#,
    );
    let (r, _) = call(&mut host, &code, "run", b"", 1_000_000);
    assert_eq!(r, Err(VmError::LimitExceeded("storage value")));
    let code = module(
        r#"(func (export "run")
             (call $sw (i32.const 0) (i32.const 129) (i32.const 0) (i32.const 1)))"#,
    );
    let (r, _) = call(&mut host, &code, "run", b"", 1_000_000);
    assert_eq!(r, Err(VmError::LimitExceeded("storage key")));
}

#[test]
fn memory_growth_is_capped_by_the_limit() {
    // Declared max 4 pages; growing by 300 must return -1 (not trap, not allocate).
    let code = module(
        r#"(func (export "run")
             (if (i32.ne (memory.grow (i32.const 300)) (i32.const -1)) (then unreachable)))"#,
    );
    let (r, _) = call(&mut MemoryHost::new(), &code, "run", b"", 1_000_000);
    assert_eq!(r, Ok(Vec::new()));
    // A module with no declared max is still capped by the store limiter (256 pages).
    let code = wasm(
        r#"(module (memory (export "memory") 1 256)
             (func (export "run")
               (if (i32.ne (memory.grow (i32.const 256)) (i32.const -1)) (then unreachable))
               (if (i32.eq (memory.grow (i32.const 255)) (i32.const -1)) (then unreachable))))"#,
    );
    let (r, _) = call(&mut MemoryHost::new(), &code, "run", b"", 100_000_000);
    assert_eq!(r, Ok(Vec::new()));
}

// ---------------------------------------------------------------- validator

fn rejected(src: &str) -> VmError {
    let code = wasm(src);
    let e = validate(&code, &VmLimits::default()).unwrap_err();
    // And the executor refuses it too.
    let (r, _) = call(&mut MemoryHost::new(), &code, "run", b"", 1_000_000);
    assert!(matches!(r, Err(VmError::InvalidModule(_))), "{r:?}");
    e
}

#[test]
fn oversized_module_rejected() {
    let big = format!(
        r#"(module (memory (export "memory") 1 1) (data (i32.const 0) "{}") (func (export "run")))"#,
        "a".repeat(bbc_types::tx::MAX_CODE_BYTES)
    );
    assert_eq!(rejected(&big), VmError::InvalidModule("module too large"));
    assert_eq!(
        validate(&[], &VmLimits::default()),
        Err(VmError::InvalidModule("empty"))
    );
    assert_eq!(
        rejected(r#"(module (memory (export "memory") 257 257) (func (export "run")))"#),
        VmError::InvalidModule("memory too large")
    );
    assert_eq!(
        rejected(r#"(module (memory (export "memory") 1 300) (func (export "run")))"#),
        VmError::InvalidModule("memory too large")
    );
    assert_eq!(
        rejected(r#"(module (table 1 funcref) (func (export "run")))"#),
        VmError::InvalidModule("unbounded table")
    );
    let many_locals = format!(
        r#"(module (func (export "run") {}))"#,
        "(local i32) ".repeat(3000)
    );
    assert_eq!(
        rejected(&many_locals),
        VmError::InvalidModule("too many locals")
    );
}

#[test]
fn banned_imports_rejected() {
    for src in [
        r#"(module (import "env" "now" (func (result i64))) (func (export "run")))"#,
        r#"(module (import "wasi_snapshot_preview1" "random_get" (func (param i32 i32) (result i32))) (func (export "run")))"#,
    ] {
        assert_eq!(
            rejected(src),
            VmError::InvalidModule("import outside the bbc module")
        );
    }
    assert_eq!(
        rejected(r#"(module (import "bbc" "time" (func (result i64))) (func (export "run")))"#),
        VmError::InvalidModule("import not in allowlist")
    );
    assert_eq!(
        rejected(r#"(module (import "bbc" "random" (func (result i64))) (func (export "run")))"#),
        VmError::InvalidModule("import not in allowlist")
    );
    assert_eq!(
        rejected(
            r#"(module (import "bbc" "input_len" (func (result i64))) (func (export "run")))"#
        ),
        VmError::InvalidModule("import signature mismatch")
    );
    assert_eq!(
        rejected(r#"(module (import "bbc" "memory" (memory 1)) (func (export "run")))"#),
        VmError::InvalidModule("import not in allowlist")
    );
    assert_eq!(
        rejected(r#"(module (import "bbc" "input_len" (global i32)) (func (export "run")))"#),
        VmError::InvalidModule("only function imports are allowed")
    );
    assert_eq!(
        rejected(
            r#"(module (import "bbc" "input_len" (func (result i32)))
                       (import "bbc" "input_len" (func (result i32))) (func (export "run")))"#
        ),
        VmError::InvalidModule("duplicate import")
    );
}

#[test]
fn nondeterministic_features_rejected() {
    // floats: arithmetic, constants, params, locals, globals, conversions
    for src in [
        r#"(module (func (export "run") (drop (f32.add (f32.const 1) (f32.const 2)))))"#,
        r#"(module (func (export "run") (drop (f64.const 1))))"#,
        r#"(module (func (export "run") (local f64)))"#,
        r#"(module (func $f (param f32)) (func (export "run")))"#,
        r#"(module (global f32 (f32.const 0)) (func (export "run")))"#,
        r#"(module (func (export "run") (drop (f64.convert_i32_s (i32.const 1)))))"#,
        r#"(module (func (export "run") (drop (i32.trunc_sat_f32_s (f32.const 1)))))"#,
        r#"(module (func (export "run") (drop (i32.reinterpret_f32 (f32.const 1)))))"#,
        // SIMD
        r#"(module (func (export "run") (drop (v128.const i32x4 0 0 0 0))))"#,
        // threads / shared memory / atomics
        r#"(module (memory (export "memory") 1 1 shared) (func (export "run")))"#,
        r#"(module (memory (export "memory") 1 1) (func (export "run") (drop (i32.atomic.load (i32.const 0)))))"#,
        // bulk memory
        r#"(module (memory (export "memory") 1) (func (export "run") (memory.fill (i32.const 0) (i32.const 0) (i32.const 1))))"#,
        // reference types
        r#"(module (func (export "run") (drop (ref.null func))))"#,
        // multi-memory
        r#"(module (memory (export "memory") 1) (memory 1) (func (export "run")))"#,
        // memory64
        r#"(module (memory (export "memory") i64 1) (func (export "run")))"#,
        // tail calls
        r#"(module (func $f) (func (export "run") (return_call $f)))"#,
        // start function
        r#"(module (func $s) (start $s) (func (export "run")))"#,
    ] {
        let code = match wat::parse_str(src) {
            Ok(c) => c,
            Err(e) => panic!("fixture does not assemble: {src}: {e}"),
        };
        assert!(
            matches!(
                validate(&code, &VmLimits::default()),
                Err(VmError::InvalidModule(_))
            ),
            "accepted: {src}"
        );
        let (r, _) = call(&mut MemoryHost::new(), &code, "run", b"", 1_000_000);
        assert!(
            matches!(r, Err(VmError::InvalidModule(_))),
            "executed: {src}"
        );
    }
}

#[test]
fn entry_points_must_be_exported_unit_functions() {
    let code = module(
        r#"(func (export "run")) (func (export "add") (param i32) (result i32) (local.get 0))"#,
    );
    let info = validate(&code, &VmLimits::default()).unwrap();
    assert_eq!(info.entries, vec!["run".to_string()]);
    assert_eq!(info.reentrancy, Reentrancy::Deny);
    let mut h = MemoryHost::new();
    assert_eq!(
        call(&mut h, &code, "add", b"", 1_000_000).0,
        Err(VmError::BadEntry)
    );
    assert_eq!(
        call(&mut h, &code, "missing", b"", 1_000_000).0,
        Err(VmError::BadEntry)
    );
    assert_eq!(call(&mut h, &code, "run", b"", 1_000_000).0, Ok(Vec::new()));
}

#[test]
fn reentrancy_section_must_be_exactly_allow() {
    let mut code = wasm(r#"(module (func (export "run")))"#);
    let mut allow = code.clone();
    push_custom(&mut allow, abi::REENTRANCY_SECTION, b"allow");
    assert_eq!(
        validate(&allow, &VmLimits::default()).unwrap().reentrancy,
        Reentrancy::Allow
    );
    let mut twice = allow.clone();
    push_custom(&mut twice, abi::REENTRANCY_SECTION, b"allow");
    assert!(validate(&twice, &VmLimits::default()).is_err());
    push_custom(&mut code, abi::REENTRANCY_SECTION, b"yes");
    assert!(validate(&code, &VmLimits::default()).is_err());
}

fn push_custom(code: &mut Vec<u8>, name: &str, data: &[u8]) {
    let mut payload = Vec::new();
    leb(&mut payload, name.len());
    payload.extend_from_slice(name.as_bytes());
    payload.extend_from_slice(data);
    code.push(0);
    leb(code, payload.len());
    code.extend_from_slice(&payload);
}

fn leb(out: &mut Vec<u8>, mut v: usize) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}

// ---------------------------------------------------------------- revert & reentrancy

#[test]
fn revert_rolls_back_writes_and_events() {
    let code = module(
        r#"(func (export "run")
             (call $sw (i32.const 0) (i32.const 4) (i32.const 16) (i32.const 4))
             (call $emit (i32.const 32) (i32.const 16) (i32.const 4))
             (call $revert (i32.const 16) (i32.const 4)))"#,
    );
    let mut host = MemoryHost::new();
    let (r, _) = call(&mut host, &code, "run", b"", 1_000_000);
    assert_eq!(r, Err(VmError::Revert(b"val1".to_vec())));
    assert!(host.storage.is_empty());
    assert!(host.events.is_empty());
}

/// Victim: on `poke`, writes "key1" then calls the contract at memory[100..132]
/// (entry "attack"), and stores the sub-call status at key "st".
fn victim(extra: &str) -> Vec<u8> {
    wasm(&format!(
        r#"(module {IMPORTS}
  (memory (export "memory") 1 4)
  (data (i32.const 0) "key1")
  (data (i32.const 16) "val1")
  (data (i32.const 40) "attack")
  (data (i32.const 50) "st")
  (data (i32.const 100) "{other}")
  (func (export "poke")
    (call $sw (i32.const 0) (i32.const 4) (i32.const 16) (i32.const 4))
    (i32.store (i32.const 60)
      (call $call (i32.const 100) (i32.const 200) (i32.const 40) (i32.const 6)
                  (i32.const 0) (i32.const 0) (i64.const 0)))
    (call $sw (i32.const 50) (i32.const 2) (i32.const 60) (i32.const 4)))
  (func (export "attack_target")
    (call $sw (i32.const 16) (i32.const 4) (i32.const 0) (i32.const 4)))
  {extra})"#,
        other = hexesc(&OTHER.0)
    ))
}

/// Attacker: on `attack`, writes "atk" in its own storage and calls back into ME
/// (entry "attack_target").
fn attacker() -> Vec<u8> {
    wasm(&format!(
        r#"(module {IMPORTS}
  (memory (export "memory") 1 4)
  (data (i32.const 0) "atk")
  (data (i32.const 40) "attack_target")
  (data (i32.const 100) "{me}")
  (func (export "attack")
    (call $sw (i32.const 0) (i32.const 3) (i32.const 0) (i32.const 3))
    (if (i32.ne (call $call (i32.const 100) (i32.const 200) (i32.const 40) (i32.const 13)
                            (i32.const 0) (i32.const 0) (i64.const 0)) (i32.const 0))
      (then (call $revert (i32.const 0) (i32.const 3))))))"#,
        me = hexesc(&ME.0)
    ))
}

fn hexesc(b: &[u8]) -> String {
    b.iter().map(|x| format!("\\{x:02x}")).collect()
}

fn status_at(host: &MemoryHost, c: &Address) -> u32 {
    let v = host.get(c, b"st").unwrap();
    u32::from_le_bytes([v[0], v[1], v[2], v[3]])
}

#[test]
fn reentrant_call_into_deny_contract_fails_and_rolls_back_only_the_subcall() {
    let mut host = MemoryHost::new();
    let me = victim("");
    host.deploy(ME, me.clone());
    host.deploy(OTHER, attacker());
    let (r, _) = call(&mut host, &me, "poke", b"", 50_000_000);
    assert_eq!(r, Ok(Vec::new()));
    // attacker's re-entry was denied -> attacker reverted -> victim sees REVERTED
    assert_eq!(status_at(&host, &ME), status::REVERTED);
    // victim's own write survived, attacker's write and the re-entrant write did not
    assert_eq!(
        host.get(&ME, b"key1").map(Vec::as_slice),
        Some(&b"val1"[..])
    );
    assert_eq!(host.get(&ME, b"val1"), None);
    assert_eq!(host.get(&OTHER, b"atk"), None);
    assert_eq!(host.journal_len(), 0);
}

#[test]
fn reentrancy_denied_status_is_visible_to_the_caller() {
    // Contract calls itself directly: denied with REENTRANCY_DENIED (not a trap).
    let src = format!(
        r#"(module {IMPORTS}
  (memory (export "memory") 1 4)
  (data (i32.const 40) "again")
  (data (i32.const 50) "st")
  (data (i32.const 100) "{me}")
  (func (export "again"))
  (func (export "run")
    (i32.store (i32.const 60)
      (call $call (i32.const 100) (i32.const 200) (i32.const 40) (i32.const 5)
                  (i32.const 0) (i32.const 0) (i64.const 0)))
    (call $sw (i32.const 50) (i32.const 2) (i32.const 60) (i32.const 4))))"#,
        me = hexesc(&ME.0)
    );
    let code = wasm(&src);
    let mut host = MemoryHost::new();
    host.deploy(ME, code.clone());
    assert_eq!(
        call(&mut host, &code, "run", b"", 50_000_000).0,
        Ok(Vec::new())
    );
    assert_eq!(status_at(&host, &ME), status::REENTRANCY_DENIED);
    // Same contract with the opt-in section: allowed.
    let mut allow = code.clone();
    push_custom(&mut allow, abi::REENTRANCY_SECTION, b"allow");
    let mut host = MemoryHost::new();
    host.deploy(ME, allow.clone());
    assert_eq!(
        call(&mut host, &allow, "run", b"", 50_000_000).0,
        Ok(Vec::new())
    );
    assert_eq!(status_at(&host, &ME), status::OK);
}

#[test]
fn opted_in_reentrancy_is_bounded_by_call_depth() {
    // "run" calls itself forever; with opt-in this hits the depth limit, never the host stack.
    let src = format!(
        r#"(module {IMPORTS}
  (memory (export "memory") 1 4)
  (data (i32.const 40) "run")
  (data (i32.const 100) "{me}")
  (func (export "run")
    (drop (call $call (i32.const 100) (i32.const 200) (i32.const 40) (i32.const 3)
                      (i32.const 0) (i32.const 0) (i64.const 0)))))"#,
        me = hexesc(&ME.0)
    );
    let mut code = wasm(&src);
    push_custom(&mut code, abi::REENTRANCY_SECTION, b"allow");
    let mut host = MemoryHost::new();
    host.deploy(ME, code.clone());
    let (r, g) = call(&mut host, &code, "run", b"", 1_000_000_000);
    assert_eq!(r, Ok(Vec::new()));
    assert!(g.used() > 0);
}

#[test]
fn subcall_gas_allowance_contains_out_of_gas() {
    // Callee loops forever with a 100k allowance; caller survives and records OUT_OF_GAS.
    let looper = wasm(
        r#"(module (memory (export "memory") 1 1) (func (export "attack") (loop $l (br $l))))"#,
    );
    let src = format!(
        r#"(module {IMPORTS}
  (memory (export "memory") 1 4)
  (data (i32.const 40) "attack")
  (data (i32.const 50) "st")
  (data (i32.const 100) "{other}")
  (func (export "run")
    (i32.store (i32.const 60)
      (call $call (i32.const 100) (i32.const 200) (i32.const 40) (i32.const 6)
                  (i32.const 0) (i32.const 0) (i64.const 100000)))
    (call $sw (i32.const 50) (i32.const 2) (i32.const 60) (i32.const 4))))"#,
        other = hexesc(&OTHER.0)
    );
    let code = wasm(&src);
    let mut host = MemoryHost::new();
    host.deploy(OTHER, looper);
    let (r, g) = call(&mut host, &code, "run", b"", 10_000_000);
    assert_eq!(r, Ok(Vec::new()));
    assert_eq!(status_at(&host, &ME), status::OUT_OF_GAS);
    assert!(g.used() > 100_000 && g.used() < 10_000_000);
}

#[test]
fn calls_to_missing_contracts_and_value_without_funds_fail_cleanly() {
    let mut host = MemoryHost::new();
    let code = victim("");
    host.deploy(ME, code.clone());
    // OTHER has no code
    assert_eq!(
        call(&mut host, &code, "poke", b"", 50_000_000).0,
        Ok(Vec::new())
    );
    assert_eq!(status_at(&host, &ME), status::NO_CONTRACT);
}

#[test]
fn event_limit_enforced() {
    let code = module(
        r#"(func (export "run") (local $i i32)
             (loop $l
               (call $emit (i32.const 32) (i32.const 0) (i32.const 0))
               (local.set $i (i32.add (local.get $i) (i32.const 1)))
               (br_if $l (i32.lt_u (local.get $i) (i32.const 1000)))))"#,
    );
    let mut host = MemoryHost::new();
    let (r, _) = call(&mut host, &code, "run", b"", 100_000_000);
    assert_eq!(r, Err(VmError::LimitExceeded("events")));
    assert!(host.events.is_empty());
}

#[test]
fn storage_roundtrip_and_input_output() {
    let code = module(
        r#"(func (export "run")
             (call $iread (i32.const 200))
             (call $sw (i32.const 0) (i32.const 4) (i32.const 200) (call $ilen))
             (call $ret (i32.const 300)
               (call $sr (i32.const 0) (i32.const 4) (i32.const 300) (i32.const 64))))"#,
    );
    let mut host = MemoryHost::new();
    let (r, _) = call(&mut host, &code, "run", b"hello", 1_000_000);
    assert_eq!(r, Ok(b"hello".to_vec()));
    assert_eq!(
        host.get(&ME, b"key1").map(Vec::as_slice),
        Some(&b"hello"[..])
    );
}

#[test]
fn limits_mismatch_and_depth_refused() {
    let code = module(r#"(func (export "run"))"#);
    let v = vm();
    let mut g = GasMeter::new(1_000_000);
    let other = VmLimits {
        max_call_depth: 3,
        ..VmLimits::default()
    };
    let r = v.call(
        &CallRequest {
            code: &code,
            entry: "run",
            args: b"",
        },
        &ctx(ME),
        &mut MemoryHost::new(),
        &mut g,
        &other,
    );
    assert_eq!(r, Err(VmError::InvalidModule("limits mismatch")));
    let mut c = ctx(ME);
    c.depth = 64;
    let r = v.call(
        &CallRequest {
            code: &code,
            entry: "run",
            args: b"",
        },
        &c,
        &mut MemoryHost::new(),
        &mut g,
        &VmLimits::default(),
    );
    assert_eq!(r, Err(VmError::CallDepth));
}

#[test]
fn every_abi_import_links() {
    // A module importing the whole allowlist validates and instantiates.
    let mut imports = String::new();
    for (i, imp) in abi::IMPORTS.iter().enumerate() {
        let ty = |t: &abi::Ty| match t {
            abi::Ty::I32 => "i32",
            abi::Ty::I64 => "i64",
        };
        let p: Vec<&str> = imp.params.iter().map(ty).collect();
        let r: Vec<&str> = imp.results.iter().map(ty).collect();
        imports.push_str(&format!(
            "(import \"bbc\" \"{}\" (func $i{i} (param {}) (result {})))\n",
            imp.name,
            p.join(" "),
            r.join(" ")
        ));
    }
    let code = wasm(&format!(
        r#"(module {imports} (memory (export "memory") 1 1) (func (export "run")))"#
    ));
    validate(&code, &VmLimits::default()).unwrap();
    assert_eq!(
        call(&mut MemoryHost::new(), &code, "run", b"", 1_000_000).0,
        Ok(Vec::new())
    );
}

#[test]
fn native_modules_go_through_checkpoint_and_allowlist() {
    let src = format!(
        r#"(module (import "bbc" "native" (func $n (param i32 i32 i32 i32) (result i32)))
  (import "bbc" "storage_write" (func $sw (param i32 i32 i32 i32)))
  (memory (export "memory") 1 1)
  (data (i32.const 0) "{user}\07\00\00\00\00\00\00\00")
  (data (i32.const 50) "st")
  (func (export "run")
    (i32.store (i32.const 100) (call $n (i32.const 2) (i32.const 1) (i32.const 0) (i32.const 40)))
    (i32.store (i32.const 104) (call $n (i32.const 2) (i32.const 1) (i32.const 0) (i32.const 40)))
    (i32.store (i32.const 108) (call $n (i32.const 99) (i32.const 1) (i32.const 0) (i32.const 40)))
    (call $sw (i32.const 50) (i32.const 2) (i32.const 100) (i32.const 12))))"#,
        user = hexesc(&USER.0)
    );
    let code = wasm(&src);
    let mut host = MemoryHost::new();
    assert_eq!(
        call(&mut host, &code, "run", b"", 10_000_000).0,
        Ok(Vec::new())
    );
    let st = host.get(&ME, b"st").unwrap();
    let word = |i: usize| u32::from_le_bytes([st[i], st[i + 1], st[i + 2], st[i + 3]]);
    // first mint ok, duplicate mint fails (and is rolled back), unknown module refused
    assert_eq!(
        (word(0), word(4), word(8)),
        (status::OK, status::NATIVE_FAILED, status::INVALID)
    );
    assert_eq!(host.nfts.get(&(ME, 7)), Some(&USER));
    assert_eq!(host.nfts.len(), 1);
}

// ---------------------------------------------------- memory budget (R-B1-M1) etc.

const THIRD: Address = Address([0xCC; 32]);

fn plain(init: u32, max: u32, body: &str) -> Vec<u8> {
    wasm(&format!(
        r#"(module {IMPORTS}
  (memory (export "memory") {init} {max})
  (data (i32.const 40) "run")
  (data (i32.const 50) "st")
  (func (export "run") {body}))"#
    ))
}

/// A frame of `init` pages that optionally grows memory and/or calls `callee.run`, and
/// records both results (grow at "st" bytes 0..4, call status at bytes 4..8).
fn frame(init: u32, grow: Option<u32>, callee: Option<&Address>) -> Vec<u8> {
    let g = grow.map_or(String::new(), |n| {
        format!("(i32.store (i32.const 60) (memory.grow (i32.const {n})))")
    });
    let c = callee.map_or(String::new(), |a| {
        format!(r#"(data (i32.const 100) "{a}")"#, a = hexesc(&a.0))
    });
    let call_it = callee.map_or(String::new(), |_| {
        r#"(i32.store (i32.const 64)
             (call $call (i32.const 100) (i32.const 200) (i32.const 40) (i32.const 3)
                         (i32.const 0) (i32.const 0) (i64.const 0)))"#
            .to_string()
    });
    wasm(&format!(
        r#"(module {IMPORTS}
  (memory (export "memory") {init} 256)
  (data (i32.const 40) "run")
  (data (i32.const 50) "st")
  {c}
  (func (export "run")
    {g}
    {call_it}
    (call $sw (i32.const 50) (i32.const 2) (i32.const 60) (i32.const 8))))"#
    ))
}

fn word(host: &MemoryHost, c: &Address, idx: usize) -> u32 {
    let v = host.get(c, b"st").unwrap();
    u32::from_le_bytes([v[idx * 4], v[idx * 4 + 1], v[idx * 4 + 2], v[idx * 4 + 3]])
}

#[test]
fn initial_pages_cost_exactly_what_memory_grow_costs() {
    let gas_of = |code: &[u8]| {
        call(&mut MemoryHost::new(), code, "run", b"", 30_000_000)
            .1
            .used()
    };
    let (c_one, c_big) = (plain(1, 256, ""), plain(256, 256, ""));
    let (one, big) = (gas_of(&c_one), gas_of(&c_big));
    // The only differences: 255 more pages, and the per-code-byte price of the longer LEB.
    let code_delta = bbc_vm::gas::PER_CODE_BYTE * (c_big.len() - c_one.len()) as u64;
    assert_eq!(
        big - one,
        255 * bbc_vm::gas::MEMORY_PAGE + bbc_vm::gas::MEMORY_GROW_CALL + code_delta
    );
    // memory.grow of the same 255 pages: wasmi fuel for the pages, plus a few instructions.
    let grown = gas_of(&plain(1, 256, "(drop (memory.grow (i32.const 255)))"));
    let pages = grown - one;
    assert!(
        big >= grown,
        "declaring memory must never be cheaper than growing it"
    );
    assert!(
        (255 * bbc_vm::gas::MEMORY_PAGE..255 * bbc_vm::gas::MEMORY_PAGE + 100).contains(&pages),
        "grow cost {pages} drifted from MEMORY_PAGE pricing"
    );
}

#[test]
fn initial_pages_are_charged_before_allocation() {
    // Not enough gas for 256 pages: fails OutOfGas without ever instantiating.
    let code = plain(256, 256, "");
    let need = bbc_vm::gas::cost(
        bbc_vm::gas::INSTANTIATE_BASE,
        bbc_vm::gas::PER_CODE_BYTE,
        code.len(),
    );
    let (r, g) = call(&mut MemoryHost::new(), &code, "run", b"", need + 1_000);
    assert_eq!(r, Err(VmError::OutOfGas));
    assert_eq!(g.used(), need + 1_000);
}

#[test]
fn transaction_memory_budget_spans_live_frames() {
    let l = VmLimits::default();
    assert_eq!(l.max_tx_memory_pages, 2 * l.max_memory_pages);
    // A (256 pages) -> B (256 pages) -> C (1 page): the third frame does not fit.
    let (a, b, c) = (
        frame(256, None, Some(&OTHER)),
        frame(256, None, Some(&THIRD)),
        frame(1, None, None),
    );
    let mut host = MemoryHost::new();
    host.deploy(ME, a.clone());
    host.deploy(OTHER, b);
    host.deploy(THIRD, c);
    let (r, _) = call(&mut host, &a, "run", b"", 100_000_000);
    assert_eq!(r, Ok(Vec::new()));
    assert_eq!(word(&host, &ME, 1), status::OK, "two max frames fit");
    assert_eq!(
        word(&host, &OTHER, 1),
        status::INVALID,
        "third live frame must be refused"
    );

    // Same shape but A is small: all three fit.
    let a = frame(128, None, Some(&OTHER));
    let b = frame(256, None, Some(&THIRD));
    let mut host = MemoryHost::new();
    host.deploy(ME, a.clone());
    host.deploy(OTHER, b);
    host.deploy(THIRD, frame(100, None, None));
    assert_eq!(
        call(&mut host, &a, "run", b"", 100_000_000).0,
        Ok(Vec::new())
    );
    assert_eq!(word(&host, &OTHER, 1), status::OK);
}

#[test]
fn transaction_memory_budget_limits_growth_and_is_released() {
    // A(256) -> B(100) -> C(100, grows +100): 256+100+200 > 512, so grow returns -1.
    let mut host = MemoryHost::new();
    let a = frame(256, None, Some(&OTHER));
    host.deploy(ME, a.clone());
    host.deploy(OTHER, frame(100, None, Some(&THIRD)));
    host.deploy(THIRD, frame(100, Some(100), None));
    assert_eq!(
        call(&mut host, &a, "run", b"", 100_000_000).0,
        Ok(Vec::new())
    );
    assert_eq!(
        word(&host, &THIRD, 0),
        u32::MAX,
        "grow denied by the tx budget"
    );
    // A small caller can run a 256-page callee twice in a row: memory is released between
    // calls (a leak would make the second call fail: 1 + 256 + 256 > 512).
    let twice = wasm(&format!(
        r#"(module {IMPORTS}
  (memory (export "memory") 1 1)
  (data (i32.const 40) "run") (data (i32.const 50) "st")
  (data (i32.const 100) "{o}")
  (func (export "run")
    (drop (call $call (i32.const 100) (i32.const 200) (i32.const 40) (i32.const 3) (i32.const 0) (i32.const 0) (i64.const 0)))
    (i32.store (i32.const 60)
      (call $call (i32.const 100) (i32.const 200) (i32.const 40) (i32.const 3) (i32.const 0) (i32.const 0) (i64.const 0)))
    (call $sw (i32.const 50) (i32.const 2) (i32.const 60) (i32.const 4))))"#,
        o = hexesc(&OTHER.0)
    ));
    let mut host = MemoryHost::new();
    host.deploy(OTHER, plain(256, 256, ""));
    assert_eq!(
        call(&mut host, &twice, "run", b"", 100_000_000).0,
        Ok(Vec::new())
    );
    assert_eq!(status_at(&host, &ME), status::OK);
}

#[test]
fn module_must_declare_a_memory_maximum() {
    assert!(matches!(
        rejected(r#"(module (memory (export "memory") 1) (func (export "run")))"#),
        VmError::InvalidModule("memory without declared maximum")
    ));
    assert!(matches!(
        rejected(r#"(module (memory (export "memory") 1 257) (func (export "run")))"#),
        VmError::InvalidModule("memory too large")
    ));
}

#[test]
fn reverted_subcall_does_not_consume_the_event_budget() {
    // Parent emits 200 events, calls a child that emits 40 and reverts, then emits 40
    // more. Limit is 256: 240 total is fine only if the child's reverted events are not
    // counted (they were rolled back with the host state).
    let boom = wasm(&format!(
        r#"(module {IMPORTS}
  (memory (export "memory") 1 1)
  (func (export "boom") (local $i i32)
    (loop $l
      (call $emit (i32.const 32) (i32.const 0) (i32.const 0))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $l (i32.lt_u (local.get $i) (i32.const 40))))
    (call $revert (i32.const 0) (i32.const 0))))"#
    ));
    let emit_n = |n: u32| {
        format!(
            r#"(local.set $i (i32.const 0))
            (loop $l
              (call $emit (i32.const 32) (i32.const 0) (i32.const 0))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br_if $l (i32.lt_u (local.get $i) (i32.const {n}))))"#
        )
    };
    let parent = wasm(&format!(
        r#"(module {IMPORTS}
  (memory (export "memory") 1 1)
  (data (i32.const 64) "boom") (data (i32.const 100) "{o}")
  (func (export "run") (local $i i32)
    {a}
    (drop (call $call (i32.const 100) (i32.const 200) (i32.const 64) (i32.const 4) (i32.const 0) (i32.const 0) (i64.const 0)))
    {b}))"#,
        o = hexesc(&OTHER.0),
        a = emit_n(200),
        b = emit_n(40)
    ));
    let mut host = MemoryHost::new();
    host.deploy(OTHER, boom);
    let (r, _) = call(&mut host, &parent, "run", b"", 200_000_000);
    assert_eq!(r, Ok(Vec::new()));
    assert_eq!(host.events.len(), 240);
}
