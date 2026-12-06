//! VM gas-metering properties (T5 gate, review-b1db21b.md).
//!
//! * Gas is exact across host-call pauses: a call with gas limit `g` succeeds iff
//!   `g >= G*` (the gas it uses with ample gas), and then uses exactly `G*`; otherwise it
//!   is `OutOfGas` with the whole limit consumed. Deterministic across repeated runs.
//! * Linear memory a frame allocates must be paid for (GAP R-B1-M1).

use bbc_types::{Address, Amount};
use bbc_vm::memory_host::MemoryHost;
use bbc_vm::{CallContext, CallRequest, GasMeter, Vm, VmError, VmLimits, WasmiVm};
use proptest::prelude::*;

const ME: Address = Address([0xAA; 32]);

fn ctx() -> CallContext {
    CallContext {
        caller: Address([0x11; 32]),
        contract: ME,
        value: Amount(0),
        height: 7,
        timestamp: 1_700_000_000,
        depth: 0,
    }
}

fn run(host: &mut MemoryHost, code: &[u8], gas: u64) -> (Result<Vec<u8>, VmError>, u64) {
    let vm = WasmiVm::new(VmLimits::default()).expect("vm");
    let mut g = GasMeter::new(gas);
    let r = vm
        .call(
            &CallRequest {
                code,
                entry: "run",
                args: b"",
            },
            &ctx(),
            host,
            &mut g,
            &VmLimits::default(),
        )
        .map(|o| o.output);
    (r, g.used())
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

fn with_custom(mut code: Vec<u8>, name: &str, data: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    leb(&mut payload, name.len());
    payload.extend_from_slice(name.as_bytes());
    payload.extend_from_slice(data);
    code.push(0);
    leb(&mut code, payload.len());
    code.extend_from_slice(&payload);
    code
}

#[derive(Debug, Clone)]
enum Op {
    Arith(u8),
    InputLen,
    Hash(u16),
    Write(u16),
    Read,
    Remove,
    Emit(u16),
    Grow(u8),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (1u8..50).prop_map(Op::Arith),
        Just(Op::InputLen),
        (0u16..4096).prop_map(Op::Hash),
        (0u16..2048).prop_map(Op::Write),
        Just(Op::Read),
        Just(Op::Remove),
        (0u16..512).prop_map(Op::Emit),
        (0u8..3).prop_map(Op::Grow),
    ]
}

fn program(ops: &[Op]) -> Vec<u8> {
    let mut body = String::new();
    for o in ops {
        match o {
            Op::Arith(n) => {
                for _ in 0..*n {
                    body.push_str("(local.set $i (i32.add (local.get $i) (i32.const 3)))");
                }
            }
            Op::InputLen => body.push_str("(drop (call $ilen))"),
            Op::Hash(n) => body.push_str(&format!(
                "(call $hash (i32.const 0) (i32.const {n}) (i32.const 8192))"
            )),
            Op::Write(n) => body.push_str(&format!(
                "(call $sw (i32.const 0) (i32.const 4) (i32.const 16) (i32.const {n}))"
            )),
            Op::Read => body.push_str(
                "(drop (call $sr (i32.const 0) (i32.const 4) (i32.const 9000) (i32.const 4096)))",
            ),
            Op::Remove => body.push_str("(call $rm (i32.const 0) (i32.const 4))"),
            Op::Emit(n) => body.push_str(&format!(
                "(call $emit (i32.const 0) (i32.const 0) (i32.const {n}))"
            )),
            Op::Grow(n) => body.push_str(&format!("(drop (memory.grow (i32.const {n})))")),
        }
    }
    let src = format!(
        r#"(module
  (import "bbc" "input_len" (func $ilen (result i32)))
  (import "bbc" "hash" (func $hash (param i32 i32 i32)))
  (import "bbc" "storage_write" (func $sw (param i32 i32 i32 i32)))
  (import "bbc" "storage_read" (func $sr (param i32 i32 i32 i32) (result i32)))
  (import "bbc" "storage_remove" (func $rm (param i32 i32)))
  (import "bbc" "emit" (func $emit (param i32 i32 i32)))
  (memory (export "memory") 1 16)
  (func (export "run") (local $i i32) {body}))"#
    );
    wat::parse_str(&src).expect("wat")
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    #[test]
    fn gas_is_exact_across_host_pauses(ops in proptest::collection::vec(op(), 1..40), cut in 0u64..1_000_000) {
        let code = program(&ops);
        let (r1, g_star) = run(&mut MemoryHost::new(), &code, 30_000_000);
        // Determinism.
        let (r1b, g_star_b) = run(&mut MemoryHost::new(), &code, 30_000_000);
        prop_assert_eq!(&r1, &r1b);
        prop_assert_eq!(g_star, g_star_b);
        let Ok(_) = r1 else { return Ok(()); }; // e.g. event cap hit: only determinism checked
        // Exactly enough gas succeeds with identical usage.
        let (r2, g2) = run(&mut MemoryHost::new(), &code, g_star);
        prop_assert!(r2.is_ok(), "exact gas failed: {:?}", r2);
        prop_assert_eq!(g2, g_star);
        // Any smaller limit fails with OutOfGas and consumes the whole limit, and leaves no state.
        let lim = g_star.saturating_sub(1 + cut % g_star.max(1));
        let mut h = MemoryHost::new();
        let (r3, g3) = run(&mut h, &code, lim);
        prop_assert_eq!(r3, Err(VmError::OutOfGas));
        prop_assert_eq!(g3, lim);
        prop_assert!(h.storage.is_empty() && h.events.is_empty(), "state left behind on OutOfGas");
    }
}

fn mem_module(initial: u32, touch: bool) -> Vec<u8> {
    let touch_loop = if touch {
        r#"(block $d (loop $l
             (br_if $d (i32.ge_u (local.get $p) (i32.mul (memory.size) (i32.const 65536))))
             (i32.store (i32.add (local.get $p) (i32.const 2048)) (i32.const 1))
             (local.set $p (i32.add (local.get $p) (i32.const 4096)))
             (br $l)))"#
    } else {
        ""
    };
    let src = format!(
        r#"(module
  (import "bbc" "call" (func $call (param i32 i32 i32 i32 i32 i32 i64) (result i32)))
  (import "bbc" "self_address" (func $self (param i32)))
  (memory (export "memory") {initial} 256)
  (func (export "run") (local $p i32)
    {touch_loop}
    (call $self (i32.const 0))
    (drop (call $call (i32.const 0) (i32.const 32) (i32.const 64) (i32.const 3) (i32.const 0) (i32.const 0) (i64.const 0))))
  (func (export "leaf"))
  (data (i32.const 64) "run"))"#
    );
    with_custom(
        wat::parse_str(&src).expect("wat"),
        "bbc.reentrancy",
        b"allow",
    )
}

fn single_frame(initial: u32) -> Vec<u8> {
    wat::parse_str(format!(
        r#"(module (memory (export "memory") {initial} 256) (func (export "run")))"#
    ))
    .expect("wat")
}

/// GAP R-B1-M1: a frame's initial linear memory is allocated without gas. Declaring
/// 256 initial pages (16 MiB) must cost at least what growing 255 pages costs.
#[test]
#[ignore = "GAP R-B1-M1: initial memory pages are not charged"]
fn initial_memory_is_paid_like_memory_grow() {
    let (_, g1) = run(&mut MemoryHost::new(), &single_frame(1), 30_000_000);
    let (_, g256) = run(&mut MemoryHost::new(), &single_frame(256), 30_000_000);
    let grow = wat::parse_str(r#"(module (memory (export "memory") 1 256) (func (export "run") (drop (memory.grow (i32.const 255)))))"#).expect("wat");
    let (_, g_grow) = run(&mut MemoryHost::new(), &grow, 30_000_000);
    println!("gas: initial=1 {g1}, initial=256 {g256}, grow 255 pages {g_grow}");
    assert!(
        g256 - g1 >= g_grow - g1,
        "16 MiB initial memory cost only {} more gas",
        g256 - g1
    );
}

fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines().find(|l| l.starts_with("VmHWM:")).map(|l| {
                l.split_whitespace()
                    .nth(1)
                    .unwrap_or("0")
                    .parse()
                    .unwrap_or(0)
            })
        })
        .unwrap_or(0)
}

/// Measurement (not an assertion): nested self-calls, each frame touching all of its
/// 16 MiB memory. Run alone: `cargo test --release --test vm_gas -- --ignored --nocapture nested_memory`.
#[test]
#[ignore = "measurement"]
fn nested_memory_pressure_probe() {
    let before = rss_kib();
    let mut host = MemoryHost::new();
    let code = mem_module(256, true);
    host.deploy(ME, code.clone());
    let t = std::time::Instant::now();
    let (r, used) = run(&mut host, &code, 30_000_000);
    println!(
        "nested 16 MiB frames: {:?}, gas {used}, {:.1} ms, peak RSS +{} MiB",
        r.map(|o| o.len()),
        t.elapsed().as_secs_f64() * 1e3,
        (rss_kib().saturating_sub(before)) / 1024
    );
}

/// Guards the property above against vacuity: a program using every op kind succeeds.
#[test]
fn every_op_kind_executes() {
    let ops = [
        Op::Arith(5),
        Op::InputLen,
        Op::Hash(100),
        Op::Write(64),
        Op::Read,
        Op::Emit(10),
        Op::Remove,
        Op::Grow(1),
    ];
    let (r, used) = run(&mut MemoryHost::new(), &program(&ops), 30_000_000);
    assert!(r.is_ok(), "{r:?}");
    assert!(used > 20_000);
}
