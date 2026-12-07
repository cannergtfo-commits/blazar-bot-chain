#![no_main]
//! T5 gas metering across host-call pauses (review-b1db21b.md).
//!
//! Builds a contract from a fuzzed op list (arithmetic, host calls with fuzzed lengths,
//! memory.grow, sub-calls into a reverting / successful callee) and checks:
//! * determinism: identical result, gas and state on two runs;
//! * exactness: limit G* (gas used with ample gas) succeeds and uses exactly G*;
//!   without sub-calls any limit below G* is OutOfGas, consumes the whole limit, and
//!   leaves no state; with sub-calls (allowance = min(requested, remaining)) a lower
//!   limit may legitimately change a sub-call's outcome, but usage never exceeds the
//!   limit and stays deterministic.

use arbitrary::{Arbitrary, Unstructured};
use bbc_types::{Address, Amount};
use bbc_vm::memory_host::MemoryHost;
use bbc_vm::{CallContext, CallRequest, GasMeter, Vm, VmError, VmLimits, WasmiVm};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const ME: Address = Address([0xAA; 32]);
const CALLEE: Address = Address([0xCC; 32]);
const AMPLE: u64 = 5_000_000;

#[derive(Arbitrary, Debug)]
enum Op {
    Arith(u8),
    Hash(u16),
    Write(u16),
    Read,
    Remove,
    Emit(u8),
    Grow(u8),
    GasLeft,
    CallOk(u32),
    CallRevert(u32),
}

fn vm() -> &'static WasmiVm {
    static V: OnceLock<WasmiVm> = OnceLock::new();
    V.get_or_init(|| WasmiVm::new(VmLimits::default()).expect("vm"))
}

fn callee() -> Vec<u8> {
    wat::parse_str(
        r#"(module
  (import "bbc" "storage_write" (func $sw (param i32 i32 i32 i32)))
  (import "bbc" "revert" (func $rv (param i32 i32)))
  (memory (export "memory") 1 1)
  (func (export "ok") (call $sw (i32.const 0) (i32.const 2) (i32.const 0) (i32.const 8)))
  (func (export "no") (call $sw (i32.const 0) (i32.const 3) (i32.const 0) (i32.const 8)) (call $rv (i32.const 0) (i32.const 1))))"#,
    )
    .expect("callee")
}

fn program(ops: &[Op]) -> Vec<u8> {
    let mut b = String::new();
    for o in ops {
        b.push_str(&match o {
            Op::Arith(n) => "(local.set $i (i32.add (local.get $i) (i32.const 3)))".repeat(usize::from(*n % 64)),
            Op::Hash(n) => format!("(call $hash (i32.const 128) (i32.const {}) (i32.const 8192))", n % 8000),
            Op::Write(n) => format!("(call $sw (i32.const 128) (i32.const 4) (i32.const 128) (i32.const {}))", n % 4096),
            Op::Read => "(drop (call $sr (i32.const 128) (i32.const 4) (i32.const 9000) (i32.const 4096)))".into(),
            Op::Remove => "(call $rm (i32.const 128) (i32.const 4))".into(),
            Op::Emit(n) => format!("(call $emit (i32.const 128) (i32.const 128) (i32.const {n}))"),
            Op::Grow(n) => format!("(drop (memory.grow (i32.const {})))", n % 4),
            Op::GasLeft => "(drop (call $gl))".into(),
            Op::CallOk(g) => format!("(drop (call $call (i32.const 0) (i32.const 32) (i32.const 64) (i32.const 2) (i32.const 0) (i32.const 0) (i64.const {})))", g % 200_000),
            Op::CallRevert(g) => format!("(drop (call $call (i32.const 0) (i32.const 32) (i32.const 66) (i32.const 2) (i32.const 0) (i32.const 0) (i64.const {})))", g % 200_000),
        });
    }
    let callee_hex: String = CALLEE.0.iter().map(|x| format!("\\{x:02x}")).collect();
    wat::parse_str(format!(
        r#"(module
  (import "bbc" "hash" (func $hash (param i32 i32 i32)))
  (import "bbc" "storage_write" (func $sw (param i32 i32 i32 i32)))
  (import "bbc" "storage_read" (func $sr (param i32 i32 i32 i32) (result i32)))
  (import "bbc" "storage_remove" (func $rm (param i32 i32)))
  (import "bbc" "emit" (func $emit (param i32 i32 i32)))
  (import "bbc" "gas_left" (func $gl (result i64)))
  (import "bbc" "call" (func $call (param i32 i32 i32 i32 i32 i32 i64) (result i32)))
  (memory (export "memory") 1 8)
  (data (i32.const 0) "{callee_hex}")
  (data (i32.const 64) "okno")
  (func (export "run") (local $i i32) {b}))"#
    ))
    .expect("wat")
}

fn exec(code: &[u8], gas: u64) -> (Result<Vec<u8>, VmError>, u64, MemoryHost) {
    let mut h = MemoryHost::new();
    h.deploy(CALLEE, callee());
    let ctx = CallContext {
        caller: Address([1; 32]),
        contract: ME,
        value: Amount(0),
        height: 1,
        timestamp: 1,
        depth: 0,
    };
    let mut g = GasMeter::new(gas);
    let r = vm()
        .call(
            &CallRequest {
                code,
                entry: "run",
                args: b"",
            },
            &ctx,
            &mut h,
            &mut g,
            &VmLimits::default(),
        )
        .map(|o| o.output);
    (r, g.used(), h)
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let Ok(ops) = Vec::<Op>::arbitrary(&mut u) else {
        return;
    };
    if ops.is_empty() || ops.len() > 48 {
        return;
    }
    let cut = u64::arbitrary(&mut u).unwrap_or(0);
    let code = program(&ops);
    let (r1, g1, h1) = exec(&code, AMPLE);
    let (r1b, g1b, h1b) = exec(&code, AMPLE);
    assert_eq!(
        (&r1, g1, &h1.storage, &h1.events),
        (&r1b, g1b, &h1b.storage, &h1b.events),
        "nondeterministic"
    );
    assert!(g1 <= AMPLE);
    if r1.is_err() {
        return;
    }
    let has_subcall = ops
        .iter()
        .any(|o| matches!(o, Op::CallOk(_) | Op::CallRevert(_)));
    let (r2, g2, h2) = exec(&code, g1);
    if has_subcall {
        // 63/64 rule (DECISIONS W3-3): at exactly G* the caller keeps 1/64 of what is left,
        // so a sub-call can get less than in the ample run, run out of gas (status code)
        // and the parent then succeeds with less gas used. Still deterministic and bounded.
        let (r2b, g2b, _) = exec(&code, g1);
        assert_eq!((&r2, g2), (&r2b, g2b));
        assert!(g2 <= g1, "used {g2} > limit {g1}");
        if r2.is_err() {
            assert_eq!(r2, Err(VmError::OutOfGas));
            assert_eq!(g2, g1);
        }
    } else {
        assert!(r2.is_ok(), "exact gas {g1} failed: {r2:?}");
        assert_eq!(g2, g1);
        assert_eq!(h2.storage, h1.storage);
    }
    let lim = g1.saturating_sub(1 + cut % g1.max(1));
    let (r3, g3, h3) = exec(&code, lim);
    assert!(g3 <= lim, "used {g3} > limit {lim}");
    if has_subcall {
        // A sub-call's allowance is min(requested, remaining), so a smaller limit can make a
        // sub-call fail (status code) while the parent still succeeds. Still deterministic:
        let (r3b, g3b, _) = exec(&code, lim);
        assert_eq!((&r3, g3), (&r3b, g3b));
        if r3.is_err() {
            assert_eq!(r3, Err(VmError::OutOfGas));
            assert_eq!(g3, lim);
        }
    } else {
        assert_eq!(
            r3,
            Err(VmError::OutOfGas),
            "limit {lim} < G* {g1}; used {g3}; ops {ops:?}"
        );
        assert_eq!(g3, lim);
    }
    if r3.is_err() {
        assert!(
            h3.storage.is_empty() && h3.events.is_empty(),
            "state left after OutOfGas"
        );
    }
});
