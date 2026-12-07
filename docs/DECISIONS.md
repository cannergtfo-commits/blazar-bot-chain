# Design decisions (where the spec is silent or ambiguous)

Each entry: what the spec says, what was chosen, why, and whether it is consensus-critical.
Default rule: when the spec is silent, take the **more conservative** option (refuse,
bound, charge, or authenticate) and record it here. The owner or head of security may
overturn any of these before launch.

## Wave 3 (`wave3-features`)

### W3-1 Receipt events are committed in the receipts root (consensus-critical)
* Spec: SPEC §6 says `bbc_simulate` returns events; nothing says how receipts commit them.
  Before wave 3 the receipt leaf committed only the event **count**.
* Chosen: the receipt leaf also commits `events_root = merkle_root(event_leaf…)` with
  `event_leaf = H("BBC/v1/event", contract ‖ topic ‖ len u32 LE ‖ data)` in emission
  order (`bbc_runtime::block::{event_leaf, events_root, receipt_leaf}`).
* Why: without it a node could serve arbitrary logs and nobody could prove otherwise;
  agents and indexers act on logs. With it, a node authenticates its own stored logs
  against `receipts_root`, and light clients can verify a single event by Merkle proof.
* Cost: nothing new for contracts; `emit` already charges `1500 + 8/byte` gas with data
  ≤ 4 KiB and ≤ 256 events per top-level call, before any work.

### W3-2 Node event storage: per-block files, authenticated on read
* Not consensus. One file per block that has events (`events/<id>.evt`); blocks with no
  events have no file, and the reader then checks "all empty" against `receipts_root`.
* A missing, corrupt or tampered file is reported, never papered over: `bbc_getReceipt`
  returns `events: []` with `events_available: false`, and `bbc_getLogs` fails with
  `UNAVAILABLE` rather than returning a partial range.
* Logs are served for the **active chain only**. Bounds: ≤ 1000 blocks per call, ≤ 256
  logs per page, opaque cursor `<height>-<tx>-<log>` that must lie inside the range.
  Residual (like HoS N11): the scan reads files while holding the chain lock; bounded by
  the 1000-block range and the RPC cost weight 10.

### W3-3 Sub-call gas: the 63/64 rule (consensus-critical)
* Spec: SPEC §5.3/§5.5 fix call depth (64), deny-by-default reentrancy and a revert scope
  per frame; nothing says how much gas a sub-call may take. Before wave 3 a callee could
  take **all** remaining gas, so a looping or hostile callee left the caller unable to
  even record the failure (it died OUT_OF_GAS after the call returned).
* Chosen: after charging `CALL`, the callee's allowance is
  `min(requested, remaining − ⌊remaining/64⌋)`; `gas ≤ 0` means that maximum
  (`bbc_vm::exec::sub_call`). The callee's unused gas returns to the caller; its
  out-of-gas reverts only its own frame (status `OUT_OF_GAS`).
* Why: the conservative, well-understood bound (EIP-150). It also bounds how much a
  64-deep chain can make the outermost frame lose. Tests: `bbc-vm/tests/cross_contract.rs`.
* Already in place and only re-tested in wave 3: depth limit 64 (`max_call_depth`),
  deny-by-default reentrancy (custom section `bbc.reentrancy = allow` to opt in), and a
  per-frame checkpoint covering storage, events, storage deposits and **value**. Value
  moves `caller contract → callee` inside the callee's checkpoint, so a reverting callee
  returns it; reserved (keyless) addresses can never send or receive it; the callee sees
  `value()` and `caller() = calling contract`.

### W3-4 `bbc_call` on the node: a rolled-back execution, caller = zero address
* Spec: SPEC §6 lists contract views among MCP read tools; the method table says
  "writes are discarded". The caller identity and storage-deposit handling are silent.
* Chosen: `bbc_runtime::view_call` runs the **same** `call_contract` path as a
  transaction (next block's env on the active tip) inside a journal that is always
  rolled back. Caller is the zero address, `value = 0`. Storage growth is charged to the
  caller as in a transaction, so a view that grows storage fails (the zero address holds
  nothing) instead of getting free scratch space; views should not write.
* Gas is capped at the block gas limit by the API and the call shares the
  `max_concurrent_simulations` limiter and cost weight with `bbc_simulate`.
  Residual (like `bbc_simulate`): execution holds the chain lock, so a max-gas view
  delays block processing by up to the worst-case block execution time (< 1 s target).
