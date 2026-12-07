//! Wave 3: cross-contract call semantics (docs/DECISIONS.md W3-3/W3-4): the 63/64 gas
//! rule, value transfer atomicity and what the callee observes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use bbc_contract_sdk::abi::status;
use bbc_types::{Address, Amount};
use bbc_vm::memory_host::MemoryHost;
use bbc_vm::{CallContext, CallRequest, GasMeter, Vm, VmError, VmLimits, WasmiVm};

const ME: Address = Address([0xAA; 32]);
const OTHER: Address = Address([0xBB; 32]);
const USER: Address = Address([0x11; 32]);

fn hexesc(b: &[u8]) -> String {
    b.iter().map(|x| format!("\\{x:02x}")).collect()
}

fn run(host: &mut MemoryHost, code: &[u8], gas: u64) -> (Result<Vec<u8>, VmError>, GasMeter) {
    let mut g = GasMeter::new(gas);
    let ctx = CallContext {
        caller: USER,
        contract: ME,
        value: Amount(0),
        height: 1,
        timestamp: 1,
        depth: 0,
    };
    let r = WasmiVm::new(VmLimits::default())
        .unwrap()
        .call(
            &CallRequest {
                code,
                entry: "run",
                args: b"",
            },
            &ctx,
            host,
            &mut g,
            &VmLimits::default(),
        )
        .map(|o| o.output);
    (r, g)
}

/// Caller: `call(OTHER, value, "go", gas)`, then store the status at "st" and the
/// callee-observed return data length at "rl".
fn caller(value: u128, gas: i64) -> Vec<u8> {
    wat::parse_str(format!(
        r#"(module
  (import "bbc" "storage_write" (func $sw (param i32 i32 i32 i32)))
  (import "bbc" "call" (func $call (param i32 i32 i32 i32 i32 i32 i64) (result i32)))
  (memory (export "memory") 1 1)
  (data (i32.const 0) "go")
  (data (i32.const 8) "st")
  (data (i32.const 100) "{other}")
  (data (i32.const 200) "{value}")
  (func (export "run")
    (i32.store (i32.const 300)
      (call $call (i32.const 100) (i32.const 200) (i32.const 0) (i32.const 2)
                  (i32.const 0) (i32.const 0) (i64.const {gas})))
    (call $sw (i32.const 8) (i32.const 2) (i32.const 300) (i32.const 4))))"#,
        other = hexesc(&OTHER.0),
        value = hexesc(&value.to_le_bytes()),
    ))
    .unwrap()
}

fn status_at(host: &MemoryHost) -> u32 {
    let v = host.get(&ME, b"st").unwrap();
    u32::from_le_bytes([v[0], v[1], v[2], v[3]])
}

const LOOPER: &str =
    r#"(module (memory (export "memory") 1 1) (func (export "go") (loop $l (br $l))))"#;

/// Callee: record the `value` it was sent and the caller it saw, then revert if
/// `revert` is set.
fn recorder(revert: bool) -> Vec<u8> {
    let tail = if revert {
        "(call $revert (i32.const 0) (i32.const 0))"
    } else {
        ""
    };
    wat::parse_str(format!(
        r#"(module
  (import "bbc" "storage_write" (func $sw (param i32 i32 i32 i32)))
  (import "bbc" "value" (func $value (param i32)))
  (import "bbc" "caller" (func $caller (param i32)))
  (import "bbc" "revert" (func $revert (param i32 i32)))
  (memory (export "memory") 1 1)
  (data (i32.const 0) "v")
  (data (i32.const 4) "c")
  (func (export "go")
    (call $value (i32.const 100))
    (call $sw (i32.const 0) (i32.const 1) (i32.const 100) (i32.const 16))
    (call $caller (i32.const 200))
    (call $sw (i32.const 4) (i32.const 1) (i32.const 200) (i32.const 32))
    {tail}))"#
    ))
    .unwrap()
}

#[test]
fn max_forward_keeps_a_64th_for_the_caller() {
    for requested in [-1i64, 0, i64::MAX] {
        let mut host = MemoryHost::new();
        host.deploy(OTHER, wat::parse_str(LOOPER).unwrap());
        let total = 10_000_000u64;
        let (r, g) = run(&mut host, &caller(0, requested), total);
        // The callee burned everything it was given, yet the caller finished and stored
        // OUT_OF_GAS with the 1/64 it kept.
        assert_eq!(r, Ok(Vec::new()), "requested {requested}");
        assert_eq!(status_at(&host), status::OUT_OF_GAS);
        assert!(g.used() < total, "caller must keep gas");
        assert!(
            g.used() > total / 64 * 62,
            "callee got ~63/64: used {}",
            g.used()
        );
    }
}

#[test]
fn explicit_small_allowance_is_honoured() {
    let mut host = MemoryHost::new();
    host.deploy(OTHER, wat::parse_str(LOOPER).unwrap());
    let (r, g) = run(&mut host, &caller(0, 50_000), 10_000_000);
    assert_eq!(r, Ok(Vec::new()));
    assert_eq!(status_at(&host), status::OUT_OF_GAS);
    assert!(g.used() < 200_000, "used {}", g.used());
}

#[test]
fn value_moves_only_if_the_callee_succeeds() {
    // Revert: balances, callee storage and caller-visible state are untouched.
    let mut host = MemoryHost::new();
    host.deploy(OTHER, recorder(true));
    host.set_balance(ME, 100);
    let (r, _) = run(&mut host, &caller(40, -1), 10_000_000);
    assert_eq!(r, Ok(Vec::new()));
    assert_eq!(status_at(&host), status::REVERTED);
    assert_eq!(host.balance(&ME), 100);
    assert_eq!(host.balance(&OTHER), 0);
    assert!(host.get(&OTHER, b"v").is_none());

    // Success: exactly `value` moved; the callee saw that value and the calling
    // contract (not the original user) as its caller.
    let mut host = MemoryHost::new();
    host.deploy(OTHER, recorder(false));
    host.set_balance(ME, 100);
    let (r, _) = run(&mut host, &caller(40, -1), 10_000_000);
    assert_eq!(r, Ok(Vec::new()));
    assert_eq!(status_at(&host), status::OK);
    assert_eq!(host.balance(&ME), 60);
    assert_eq!(host.balance(&OTHER), 40);
    assert_eq!(
        host.get(&OTHER, b"v").unwrap(),
        &40u128.to_le_bytes().to_vec()
    );
    assert_eq!(host.get(&OTHER, b"c").unwrap(), &ME.0.to_vec());

    // More value than the caller holds: INSUFFICIENT_FUNDS, nothing moves.
    let mut host = MemoryHost::new();
    host.deploy(OTHER, recorder(false));
    host.set_balance(ME, 10);
    let (r, _) = run(&mut host, &caller(40, -1), 10_000_000);
    assert_eq!(r, Ok(Vec::new()));
    assert_eq!(status_at(&host), status::INSUFFICIENT_FUNDS);
    assert_eq!(host.balance(&ME), 10);
    assert!(host.get(&OTHER, b"v").is_none());
}
