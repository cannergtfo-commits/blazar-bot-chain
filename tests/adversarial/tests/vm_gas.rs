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

// ---------------------------------------------------------------------------------------
// Re-check of the R-B1-M1 fix (review-81e1ef0.md, "Re-check 5fb2bc7").

/// Each frame grows by `grow` pages (a refused grow is not an error: the frame keeps its
/// smaller memory), emits an event only if it ended up with the full `initial + grow` pages,
/// then calls itself. Events = frames that obtained their full memory.
fn nesting_module(initial: u32, grow: u32) -> Vec<u8> {
    let want = initial + grow;
    let src = format!(
        r#"(module
  (import "bbc" "call" (func $call (param i32 i32 i32 i32 i32 i32 i64) (result i32)))
  (import "bbc" "self_address" (func $self (param i32)))
  (import "bbc" "emit" (func $emit (param i32 i32 i32)))
  (memory (export "memory") {initial} 256)
  (func (export "run")
    (drop (memory.grow (i32.const {grow})))
    (if (i32.eq (memory.size) (i32.const {want}))
      (then (call $emit (i32.const 0) (i32.const 0) (i32.const 0))))
    (call $self (i32.const 0))
    (drop (call $call (i32.const 0) (i32.const 32) (i32.const 64) (i32.const 3) (i32.const 0) (i32.const 0) (i64.const 0))))
  (data (i32.const 64) "run"))"#
    );
    with_custom(
        wat::parse_str(&src).expect("wat"),
        "bbc.reentrancy",
        b"allow",
    )
}

fn frames_started(initial: u32, grow: u32) -> usize {
    let mut host = MemoryHost::new();
    let code = nesting_module(initial, grow);
    host.deploy(ME, code.clone());
    let (r, _) = run(&mut host, &code, 30_000_000);
    r.expect("top-level call");
    host.events.len()
}

/// The per-tx budget is 512 pages. It must bind whether the pages are declared or grown,
/// and parents stay counted while children run.
#[test]
fn per_tx_memory_budget_binds_declared_and_grown_pages() {
    assert_eq!(
        frames_started(200, 0),
        2,
        "declared 200 pages: 2 frames fit in 512"
    );
    assert_eq!(
        frames_started(1, 199),
        2,
        "grown to 200 pages: 2 frames fit in 512"
    );
    assert_eq!(frames_started(100, 0), 5, "100 pages: 5 frames fit in 512");
    assert_eq!(frames_started(256, 0), 2, "two maximal frames");
    // Small frames are not penalised: depth limit (64) binds first.
    assert!(frames_started(1, 0) >= 60);
    // Growth past the budget is refused (memory.grow returns -1), never granted.
    assert_eq!(
        frames_started(1, 255),
        2,
        "grown to 256 pages: only 2 frames get it"
    );
}

/// The memory fix must not charge *less* than growing for any size, and the surcharge must
/// not be a large fudge: compare declared-N against grow-to-N for several N.
#[test]
fn initial_memory_never_cheaper_than_grow_and_surcharge_is_small() {
    let (_, base) = run(&mut MemoryHost::new(), &single_frame(1), 30_000_000);
    for n in [1u32, 2, 3, 16, 100, 255, 256] {
        let (_, decl) = run(&mut MemoryHost::new(), &single_frame(n), 30_000_000);
        let src = format!(
            r#"(module (memory (export "memory") 1 256) (func (export "run") (drop (memory.grow (i32.const {})))))"#,
            n - 1
        );
        let (_, grown) = run(
            &mut MemoryHost::new(),
            &wat::parse_str(src).expect("wat"),
            30_000_000,
        );
        println!("N={n}: declared {decl}, grow-to-N {grown}, base(1 page) {base}");
        if n > 1 {
            assert!(
                decl >= grown,
                "declared {n} pages ({decl}) cheaper than growing ({grown})"
            );
            assert!(
                decl - grown < 64,
                "surcharge slack {} gas is large",
                decl - grown
            );
        }
    }
}

/// Measurement: peak RSS of the worst legal nesting under the per-tx budget.
#[test]
#[ignore = "measurement"]
fn nested_memory_pressure_probe_after_fix() {
    let before = rss_kib();
    for (init, label) in [
        (256u32, "2 x 16 MiB"),
        (128, "4 x 8 MiB"),
        (8, "64 x 512 KiB"),
    ] {
        let mut host = MemoryHost::new();
        let code = mem_module(init, true);
        host.deploy(ME, code.clone());
        let t = std::time::Instant::now();
        let (r, used) = run(&mut host, &code, 30_000_000);
        println!(
            "{label}: {:?}, gas {used}, {:.1} ms, peak RSS +{} MiB",
            r.map(|o| o.len()),
            t.elapsed().as_secs_f64() * 1e3,
            rss_kib().saturating_sub(before) / 1024
        );
    }
}

/// Measurement: nested frames of near-maximal code size (compiled module + value stack per
/// live frame), bounded by gas rather than the memory budget.
#[test]
#[ignore = "measurement"]
fn nested_big_code_probe() {
    let filler = format!(
        "(local $x i32) {}",
        "(local.set $x (i32.add (local.get $x) (i32.const 3)))".repeat(8_000)
    );
    let src = format!(
        r#"(module
  (import "bbc" "call" (func $call (param i32 i32 i32 i32 i32 i32 i64) (result i32)))
  (import "bbc" "self_address" (func $self (param i32)))
  (memory (export "memory") 1 1)
  (func $pad {filler})
  (func (export "run")
    (call $self (i32.const 0))
    (drop (call $call (i32.const 0) (i32.const 32) (i32.const 64) (i32.const 3) (i32.const 0) (i32.const 0) (i64.const 0))))
  (data (i32.const 64) "run"))"#
    );
    let code = with_custom(
        wat::parse_str(&src).expect("wat"),
        "bbc.reentrancy",
        b"allow",
    );
    let before = rss_kib();
    let mut host = MemoryHost::new();
    host.deploy(ME, code.clone());
    let t = std::time::Instant::now();
    let (r, used) = run(&mut host, &code, 30_000_000);
    println!(
        "code {} KiB nested: {:?}, gas {used}, {:.1} ms, peak RSS +{} MiB",
        code.len() / 1024,
        r.map(|o| o.len()),
        t.elapsed().as_secs_f64() * 1e3,
        rss_kib().saturating_sub(before) / 1024
    );
}
