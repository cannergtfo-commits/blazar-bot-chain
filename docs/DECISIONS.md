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
