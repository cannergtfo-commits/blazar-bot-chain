# BBC VM and contract ABI (track T5, v1)

Source of truth: `crates/bbc-contract-sdk/src/abi.rs` (imports, status codes, caps),
`crates/bbc-vm/src/gas.rs` (schedule), `crates/bbc-vm/src/validate.rs` (module rules),
`crates/bbc-vm/src/exec.rs` (semantics). This file summarises them; when they disagree,
the code wins and this file is a bug.

## Engine

* `wasmi` **=2.0.5** (interpreter, no JIT), exact pin: the fuel schedule is consensus-critical.
  `portable-dispatch` feature, so native stack use per wasm frame is bounded and
  independent of LLVM tail-call optimisation.
* Config: fuel metering on; floats, SIMD, threads, bulk memory, reference types,
  multi-memory, memory64, tail calls, exceptions, GC all **off**; start functions refused;
  eager compilation; `EnforcedLimits::strict`; wasm recursion depth 1024.
* Store limits: memory ≤ 256 pages (16 MiB), 1 memory, 1 table (≤ 8192 elements),
  1 instance; growth failure returns -1 (no trap).
* **Transaction memory budget:** all frames live at once in one top-level call share
  `max_tx_memory_pages` = **512 pages (32 MiB)**: two maximal frames, or many ordinary ones.
  A frame's bytes are counted from instantiation until it returns (parents stay counted
  while children run) and are released on return. A `memory.grow` past the budget returns
  -1; a sub-call whose initial memory does not fit fails with `INVALID`; a top-level frame
  that does not fit fails the call with `LimitExceeded("transaction memory")`. The counter
  is deterministic (pages, not RSS), so it is consensus-safe.
* Gas is the single source of truth. wasmi fuel is set from the remaining gas before
  every run and charged back at every host yield and at the end. Out of fuel ⇒ `OutOfGas`
  with all gas consumed.

## Module rules (checked at deploy and at every instantiation)

* ≤ 192 KiB code (`MAX_CODE_BYTES`); wasmparser validation with features
  `MUTABLE_GLOBAL | SIGN_EXTENSION | MULTI_VALUE` (+ GC_TYPES baseline types only).
* Imports: function imports from module `bbc` only, names and exact signatures from the
  allowlist below, no duplicates.
* ≤ 1 memory, not shared, not 64-bit, **declared max required** (a memory
  without a maximum is rejected) and ≤ 256 pages, exported as `memory`.
* ≤ 1 table with a declared max ≤ 8192. No start function.
* Caps: 8192 functions, 2048 locals per function, 256 globals, 1024 data / element
  segments, 256 exports (names ≤ 64 bytes; kinds func/memory/global).
* Entry points: exported functions of type `() -> ()`. Arguments come from `input_*`,
  results go out through `set_return`.
* Reentrancy: denied unless the module carries custom section `bbc.reentrancy` with
  content exactly `allow`. Because it lives in the code, the policy is immutable.
* Code hash: `H("BBC/v1/contract-code", code)`.

## Host imports (`bbc` module)

Pointers and lengths are `i32` into linear memory. Every import first charges
`HOST_CALL`; lengths are checked against their cap *before* any allocation, then
per-byte gas is charged, then bytes are copied. Out-of-bounds pointers trap.
Addresses are 32 bytes, amounts 16-byte little-endian `u128`, topics 32 bytes.

| import | signature | meaning |
|---|---|---|
| `input_len` | `() -> i32` | call argument length |
| `input_read` | `(ptr)` | copy arguments to `ptr` |
| `set_return` | `(ptr, len)` | set return data (≤ 64 KiB) |
| `revert` | `(ptr, len)` | abort, undo this frame's effects, return data to caller |
| `caller` / `self_address` | `(ptr)` | write 32-byte address |
| `value` | `(ptr)` | write 16-byte BBC value sent with the call |
| `block_height` / `block_timestamp` / `gas_left` | `() -> i64` | context |
| `storage_read` | `(kp, kl, out, cap) -> i32` | own storage only; returns value length or `-1` (absent); copies only if `len ≤ cap` |
| `storage_write` | `(kp, kl, vp, vl)` | key ≤ 128 B; value ≤ `max_value_bytes` |
| `storage_remove` | `(kp, kl)` | |
| `emit` | `(topic_ptr, dp, dl)` | event data ≤ 4 KiB; per-call event cap |
| `transfer` | `(to_ptr, amount_ptr) -> status` | BBC from this contract |
| `call` | `(to, value_ptr, ep, el, ap, al, gas: i64) -> status` | sub-call in its own revert scope; the callee gets at most `remaining − ⌊remaining/64⌋` (63/64 rule, charged after `CALL`); `gas ≤ 0` = that maximum; result/revert data via `return_data_*` |
| `return_data_len` / `return_data_read` | `() -> i32` / `(ptr)` | last call/native result |
| `native` | `(module, method, ap, al) -> status` | native tokens (1), NFTs/items (2), channels (3), agents registry (4) (`abi::native`, docs/NATIVE-MODULES.md); caller = this contract, storage deposits paid by the tx sender; failure ⇒ `NATIVE_FAILED` / `INSUFFICIENT_FUNDS` with its effects rolled back; result via `return_data_*`; unknown module ⇒ `INVALID` |
| `hash` | `(p, n, out)` | `H("BBC/v1/contract-hash", data)`, ≤ 64 KiB |
| `verify_sig` | `(scheme, pk, pkl, msg, ml, ctx, cl, sig, sl) -> i32` | 1 valid / 0 invalid |

Status codes: `OK 0, REVERTED 1, OUT_OF_GAS 2, TRAP 3, REENTRANCY_DENIED 4, CALL_DEPTH 5,
NO_CONTRACT 6, INSUFFICIENT_FUNDS 7, INVALID 8, NATIVE_FAILED 9`. A failed sub-call or
native call returns a status (its effects rolled back); only host faults abort the whole
transaction.

## Gas schedule (initial; to be tuned on the reference 5700G box)

`INSTANTIATE_BASE 20000 + 4/code byte`, `HOST_CALL 100`, `PER_BYTE_COPY 3`,
`STORAGE_READ 2500`, `STORAGE_WRITE 20000 + 40/byte`, `STORAGE_REMOVE 5000`,
`EMIT 1500 + 8/byte`, `TRANSFER 9000`, `CALL 5000`, `NATIVE 5000 + 8/byte`,
`HASH 300 + 6/byte`, `VERIFY_SIG 30000`. wasm instructions cost wasmi's default fuel.
Worst-case probes (release, this box, 30 M gas): arithmetic loop 28 ms, memory loop 32 ms,
host-call loop 10 ms, 64 KiB hashing 7.6 ms, `memory.grow` churn 122 ms
(`cargo test -p bbc-vm --release --test bench_worst_case -- --ignored --nocapture`).

### Memory gas

A frame's *initial* pages are charged at instantiation exactly like `memory.grow` — `MEMORY_PAGE`
= 1,024 gas per 64 KiB page (wasmi's grow price: 65,536 B / 64 B per fuel; a test pins the
equality, so a wasmi bump that moves it fails CI) — plus `MEMORY_GROW_CALL` = 32 once when more than one
page is declared (the instructions a contract would need to grow). The charge and the
transaction-budget check happen **before** the module is compiled or any memory is allocated.
A 256-page declaration therefore costs ≈ 262 k gas (~0.9 % of a 30 M block). Module parsing
happens twice (validator, then wasmi); this is covered by the per-code-byte price rather than
restructured, as parsing once would need `unsafe` unchecked module construction.

An event counter is rolled back with a reverted sub-call, like all other host state.

## Host interface for the node (T4)

`bbc_vm::HostApi`: `storage_get/storage_set(contract, key, ..)`, `transfer(from, to, amount)`,
`emit(contract, topic, data)`, `verify_signature`, `native_call(caller, module, method, args)`,
`contract_code(addr)`, `checkpoint/rollback/commit`. The VM charges the schedule before
calling the host; the host must make checkpoints nest. `bbc_vm::memory_host::MemoryHost` is
the journaled reference implementation used by tests.

The node host (`bbc_runtime::host::StateHost`, T4) runs on a journaled state:
`storage_write`/`storage_remove` charge **storage deposits** (SPEC §7.1) to the
transaction sender on top of gas, and refund them to each slot's **recorded payer** (not
the sender). A deposit the sender cannot pay aborts the whole call
(`VmError::InsufficientFunds`; the tx is included as failed and pays its fee). Charges
above the tx's signed `max_storage_deposit` fail with `VmError::LimitExceeded`; the
whole tx then fails with `StorageDepositLimit` (fee-paying) even if a calling contract
handled the failed sub-call. After someone else grows a slot you paid for, they become
the payer and your own later growth is charged the whole post-write slot deposit, not a
delta (SPEC §7.1, R2-L1): wallets should sign `max_storage_deposit` as that full amount.
Contracts should shard storage per user rather than grow one shared slot (R2-INFO).
`transfer` and sub-call `value` to or from a reserved protocol address
(miner pool, vault) return `INVALID` (`VmError::ReservedAddress`). Contracts cannot reach the
vault module (`native` with module 5 ⇒ `NATIVE_FAILED`).

## Contract SDK

* `crates/bbc-contract-sdk` (no_std, no unsafe): `Host` trait, codec, checked math
  (`mul_div` with 256-bit intermediate, fixed point), storage helpers, commit-reveal,
  `MockHost` for native unit tests.
* `contracts/` (separate wasm32 workspace): `bbc-contract-env` binds `Host` to the imports
  (the **only** guest `unsafe`, in `mod ffi` and the `export!` macro's `no_mangle`), and
  examples `token`, `nft`, `game`, `htlc` (cross-chain atomic swaps, docs/ATOMIC-SWAPS.md). `scripts/build-contracts.sh` builds them reproducibly
  for `wasm32v1-none`; `--check` verifies the committed fixtures in `crates/bbc-vm/tests/fixtures`. The build pins rustc `-C metadata` and remaps paths so the fixture bytes do not depend on checkout path, user, or `CARGO_HOME`.
