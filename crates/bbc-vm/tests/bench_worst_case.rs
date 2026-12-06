//! Worst-case timing probes for the gas schedule. Ignored by default; run with
//! `cargo test -p bbc-vm --release --test bench_worst_case -- --ignored --nocapture`.
//! Each probe burns one full block (30 M gas) of a single workload and prints the wall
//! time. The acceptance target (SPEC 5.4) is < 1 s per block on a 5700G-class CPU.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use bbc_types::{Address, Amount};
use bbc_vm::memory_host::MemoryHost;
use bbc_vm::{CallContext, CallRequest, GasMeter, Vm, VmError, VmLimits, WasmiVm};
use std::time::Instant;

const BLOCK_GAS: u64 = 30_000_000;

fn probe(name: &str, body: &str) {
    let src = format!(
        r#"(module
  (import "bbc" "input_len" (func $ilen (result i32)))
  (import "bbc" "storage_read" (func $sr (param i32 i32 i32 i32) (result i32)))
  (import "bbc" "storage_write" (func $sw (param i32 i32 i32 i32)))
  (import "bbc" "hash" (func $hash (param i32 i32 i32)))
  (import "bbc" "emit" (func $emit (param i32 i32 i32)))
  (memory (export "memory") 2 2)
  (func (export "run") (local $i i32) {body}))"#
    );
    let code = wat::parse_str(&src).unwrap();
    let vm = WasmiVm::new(VmLimits::default()).unwrap();
    let ctx = CallContext {
        caller: Address([1; 32]),
        contract: Address([2; 32]),
        value: Amount(0),
        height: 1,
        timestamp: 1,
        depth: 0,
    };
    let mut host = MemoryHost::new();
    host.storage
        .insert((Address([2; 32]), b"k".to_vec()), vec![7; 16 * 1024]);
    let mut gas = GasMeter::new(BLOCK_GAS);
    let t = Instant::now();
    let r = vm.call(
        &CallRequest {
            code: &code,
            entry: "run",
            args: b"",
        },
        &ctx,
        &mut host,
        &mut gas,
        &VmLimits::default(),
    );
    let dt = t.elapsed();
    assert!(
        matches!(
            r,
            Err(VmError::OutOfGas) | Err(VmError::LimitExceeded(_)) | Ok(_)
        ),
        "{r:?}"
    );
    println!(
        "{name:<28} {:>8.1} ms for {} gas ({r:?})",
        dt.as_secs_f64() * 1e3,
        gas.used()
    );
}

#[test]
#[ignore]
fn worst_case_block_probes() {
    probe(
        "arith loop",
        "(loop $l (local.set $i (i32.add (local.get $i) (i32.const 1))) (br $l))",
    );
    probe(
        "memory load/store loop",
        "(loop $l (i32.store (i32.const 64) (i32.load (i32.const 64))) (br $l))",
    );
    probe(
        "cheapest host call loop",
        "(loop $l (drop (call $ilen)) (br $l))",
    );
    probe(
        "16 KiB storage read loop",
        "(loop $l (drop (call $sr (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))) (br $l))",
    );
    probe(
        "storage read (absent) loop",
        "(loop $l (drop (call $sr (i32.const 100) (i32.const 1) (i32.const 0) (i32.const 0))) (br $l))",
    );
    probe(
        "16 KiB storage write loop",
        "(loop $l (call $sw (i32.const 0) (i32.const 1) (i32.const 0) (i32.const 16384)) (br $l))",
    );
    probe(
        "64 KiB hash loop",
        "(loop $l (call $hash (i32.const 0) (i32.const 65536) (i32.const 0)) (br $l))",
    );
    probe(
        "memory.grow loop",
        "(loop $l (drop (memory.grow (i32.const 1))) (br $l))",
    );
}
