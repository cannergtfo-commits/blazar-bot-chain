# bbc-node (tracks T3 + T8)

The full node: `crates/bbc-node`. It wires `bbc-p2p` (PQ-hybrid QUIC), `bbc-consensus`
(header rules, fork choice by cumulative work), `bbc-runtime` (block execution),
`bbc-mempool` and `bbc-rpc` (agent API, getwork v2). Every queue, cache, rate and
in-flight set is bounded by `[limits]` in the TOML config.

## Running

```
bbc-node --config node.toml          # or: bbc-node --network regtest
```

Mainnet is refused (there is none). Example `node.toml` (every key optional):

```toml
network = "regtest"          # regtest | testnet
data_dir = "/var/lib/bbc"    # omit = in-memory store
p2p_bind = "0.0.0.0:18645"
rpc_bind = "127.0.0.1:8645"  # mining methods answer only on a loopback listener
rpc_allow_writes = true      # needed for bbc_sendRawTransaction / bbc_submitWork
connect = ["203.0.113.7:18645"]   # manual peers (always dialled, not counted)
seeds = []                   # addrman seeds
checkpoint = [1000, "<block id hex>"]
min_chain_work = "0x..."     # release-pinned; below it the node is in IBD (presync)
genesis_timestamp = 1767225600
genesis_alloc = [["bbcr1...", "1000000000000000000000"]]

[limits]
max_outbound = 10
max_inbound = 115
max_inbound_per_netgroup = 8
max_reorg_depth = 1000
max_side_headers = 10000
offwindow_builds_per_peer_per_hour = 1
offwindow_builds_global_per_hour = 6
max_pending_handshakes = 64          # inbound connections still in the handshake
max_pending_handshakes_per_ip = 8
tx_request_secs = 30                 # an unanswered GetTxs frees the wtxid after this
# ... see crates/bbc-node/src/config.rs; NodeConfig::validate range-checks every value
# (NaN and out-of-range values are refused, so no limit can be disabled from the file)
```

Unknown keys are an error (`deny_unknown_fields`), so a typo cannot silently fall back
to a default.

## Network (T3)

* **Transport.** QUIC (quinn) over rustls TLS 1.3 with the `X25519MLKEM768` group only;
  classical-only peers fail the TLS handshake. TLS certificates are ephemeral and carry
  no identity.
* **Identity.** Each node has an ML-DSA-65 key (`node_key_seed` or random per start).
  Both sides sign `H(P2P_IDENTITY, exporter ‖ role ‖ H(own hello) ‖ H(peer hello))`
  under the FIPS 204 context `BBC/v1/p2p-handshake`. The TLS exporter binds the proof
  to this session, so a relayed proof from another session fails (MITM test).
* **Hello.** Version, network byte, chain_id and genesis hash must match, or the
  connection is refused before any other message (`handshake_mismatch_is_rejected`).
  Self-connections (same node id) and duplicate identities are refused.
* **Codec.** Canonical, length-prefixed, every vector capped (`bbc-p2p::codec`); frames
  over the cap are a violation and close the connection.
* **Sync.** Headers first (`GetHeaders` with a locator, 2,000 headers per message),
  bodies fetched along the best header chain with at most `blocks_in_flight_per_peer`
  outstanding per peer, stalled requests reassigned after 20 s.
* **Relay.** New tips are announced as a one-header `Headers` message; txs as
  `Inv{Tx, wtxid}` (M2: wtxid relay), fetched with `GetTxs`. Unrequested blocks/txs score.
* **Inbound limits.** A QUIC connection takes a pending-handshake slot at accept, before
  any TLS or ML-DSA work (`max_pending_handshakes`, `max_pending_handshakes_per_ip`),
  released when the handshake ends either way (10 s deadline). Established inbound peers
  are capped in total and per netgroup (below).
* **Requests.** Bodies are requested along the best header chain only, at most
  `blocks_in_flight_per_peer` per peer; a body that arrives after its request timed out
  and moved to another peer is still accepted without a score. Tx requests (`GetTxs`)
  expire after `tx_request_secs`, so a peer that announces txs and never serves them
  cannot block their relay.
* **Peer policy.** Token buckets per peer for messages, bytes and txs; scoring per
  `Violation` with ban at 100. Provable misbehaviour only: invalid PoW, an invalid block
  body, a consensus-invalid or checkpoint-violating header, malformed or oversize
  frames, non-connecting header runs. Gate refusals and a full verifier queue are not
  scored (an honest peer can trigger them). Bans are by IP + node id; loopback peers by
  node id only.
* **Eclipse basics.** addrman buckets keyed by a secret per-node seed and by source
  netgroup (/16 IPv4, /32 IPv6); outbound selection prefers new netgroups; inbound is
  capped per netgroup and evicts by a protected-set rule (longest connected, most
  recently useful, netgroup diversity). `bbc-p2p` test `eclipse_simulation_keeps_an_honest_outbound_peer`: with 90 %
  attacker addresses, ≥ 1 honest outbound peer in ≥ 99 % of runs.

## Header / PoW DoS (T8, R-FE-M1 and R-FE-M1b)

Order for every header (`ChainManager::precheck_header`), all under the chain lock and
before any PoW evaluation:

1. Known → done; known-invalid (or child of one) → refuse.
2. Unknown parent → ask for headers (not scored for the first header of a run).
3. Checkpoint: the header at the checkpoint height must be the checkpoint.
4. Fork depth: fork point more than `max_reorg_depth` (default 1,000) below the best
   header tip → refuse (storage/relay rule, not consensus; SPEC §4.6).
5. Checkpoint floor: once the best chain is past the checkpoint, no fork may start below it.
6. Consensus checks with PoW deferred: expected ASERT target, base fee vs parent, gas
   limit, timestamps (MTP, drift), version, chain id (`ChainIndex::check` with `DeferPow`).
7. PoW gate (`powgate::PowGate::decide`): epochs in `[tip_epoch-1, tip_epoch+1]` pass;
   off-window epochs pass only if already cached, or with a token from the per-peer
   (default 1/hour) **and** global (default 6/hour) budgets. Otherwise refuse.

PoW then runs off-lock on `HeaderVerifier`: a bounded queue (`header_queue`) and a
bounded worker pool (`header_workers`) on `spawn_blocking`; a full queue drops the header
(`Busy`). Waiters hold no locks (the chain lock is released before `verify().await`, and
re-taken to insert). `insert_verified` re-runs the cheap checks, inserts, and calls
`pin_tip_epoch` (through `EpochOracle::pin_tip`) whenever the best tip's epoch changes,
including when a reorg moves the tip back to an earlier epoch. The pinned window builds
on its own lane in `bbc-pow` (R-FE-M1b), so off-window builds never delay it. Every pin
(node start, recovery, each tip-epoch change) also starts one background prebuild of the
window (tip, tip+1, then tip-1; `powgate::prebuild_pinned`, HoS recommendation 3), so
tip+1 is normally cached before the first header of the next epoch arrives.

Side branches: once the header index exceeds `best height + 1 + max_side_headers` (plus
a slack of `max_side_headers / 4` so the scan is amortised), least-work side leaves are
evicted until the bound holds.

Tests: `powgate::tests::cycling_100_old_epochs_is_bounded`, `pin_follows_every_tip_epoch_change_including_reorg_back`,
`pin_prebuilds_the_tip_window`,
`tests/chain.rs` (`base_fee_must_follow_parent`, `bad_pow_is_detected`,
`reorg_deeper_than_limit_is_refused_before_pow`, `checkpoint_pins_height_and_floors_forks`,
`side_branches_are_bounded`, `heavier_branch_reorgs_and_pins_tip_epoch`).

## IBD presync (T8 side-branch low-work limits)

Early history is cheap to mine, so during initial sync a peer could serve a long chain of
valid-PoW, low-work headers: memory, and worse, once stored as the best header chain it
makes the honest fork point look deeper than `max_reorg_depth`. `crate::presync` closes
this (Bitcoin's headers-presync idea, simplified):

* **IBD** = best header work < `min_chain_work` (release-pinned; 0 on regtest = never).
* One **sync peer** at a time (outbound preferred; an inbound peer only while we have no
  eligible outbound peer). Other peers' headers are ignored during IBD (not scored).
* **Presync:** each header from the sync peer is fully validated (consensus checks with
  the expected target and base fee from its parent, MTP, checkpoint, PoW gate with the
  window following the presynced chain, then full PoW on the bounded verifier) against a
  constant-size rolling context. Nothing is stored except one header id every
  `COMMIT_EVERY` (500) headers plus the final one.
* When the presynced work reaches `min_chain_work`, the same peer's headers are
  **redownloaded** through the normal storing path (PoW verified again), and every header
  at a committed height must carry the committed id (else: ban). A peer whose chain ends
  below `min_chain_work` is disconnected and skipped for 10 minutes, not banned; so is one
  whose headers stop connecting to what it already showed (no endless restarts). A sync
  peer without progress for 60 s loses the slot.
* The max-reorg-depth rule is off while in IBD (only presync-proven headers are stored),
  on again afterwards.

Residual: a sync peer can make us verify PoW for a low-work chain until it ends; ASERT
and the future-time rule bound how many such headers exist, a release checkpoint caps the
fake chain below its height, and the peer is then skipped. Tests: `presync::tests`,
`tests/ibd.rs`.

## Execution and reorgs

The active chain follows the best header chain whose bodies are present and valid.
Blocks execute through a journaled write-through state; a block whose computed
commitments differ from its header is rolled back, marked invalid and its header subtree
removed. Reorgs restore the newest in-memory state snapshot at or below the fork point
(one every `snapshot_interval` blocks, kept within `max_reorg_depth`) and replay forward;
disconnected transactions are re-admitted to the mempool. A body whose `tx_root` does not
match its header blames the sender and keeps the header (`BlockReject::Mismatch`).

## Mempool

`bbc-mempool`: keyed by wtxid (M2), fee-per-byte ordering with an ordered index (L3, no
full scans: L4), atomic eviction across all indexes (M3) with a 10 % bump, RBF by
(sender, nonce), expiry by `valid_until`, per-sender cap, a bounded reject cache for
permanently invalid wtxids (never filled on witness failures). Admission dry-runs the tx in a sandbox on
top of the sender's lower-nonce pending txs. `bbc-adversarial` `million_tx_flood` keeps
memory bounded under 10^6 txs.

## Mining (getwork v2)

`bbc_getWork` / `bbc_submitWork` follow `docs/MINING-RPC.md` v2 (T6): mandatory
network, chain_id, genesis_hash, algo, epoch, header fields, coinbase outputs and the
coinbase Merkle branch so the miner can check that every output pays it and that the
branch folds to `tx_root`. They return METHOD_NOT_FOUND unless both the listener and the
peer address are loopback (plain HTTP is never exposed for mining). Templates are kept in
a bounded ring (`work_templates`) keyed by `H(WORK_TEMPLATE, pow_preimage ‖ payout)`;
`submitWork` for a template whose parent is no longer the tip is `stale`.

## Persistence

`store::ChainStore` (trait): blocks and the active-tip pointer. `MemStore` (in memory)
and `FileStore` (`<data_dir>/blocks/<id>.blk`, `<data_dir>/tip`; write-temp, fsync,
rename; reads capped at `MAX_BLOCK_BYTES` and re-verified against the id and `tx_root`,
so a torn or edited file is ignored). State is not persisted yet: on start the node
follows `tip` back to genesis, re-verifies PoW and replays every block. This is
O(chain length) at start-up and is replaced by the T4 JMT state store behind a state
trait; the chain manager only needs "state at block X" and "snapshot/restore".

## Devnet (T8 acceptance)

`tests/devnet.rs` runs four in-process nodes over real QUIC on loopback with file stores:
100 blocks mined round-robin, one node killed (`Node::shutdown`) and restarted from its
data directory (recovers its 100 blocks before any peer, then catches up), a partition
{A,B} | {C,D} with both sides mining, and the heal: all four converge on the heavier
side, nobody banned. It runs in `cargo test` (so in `scripts/ci.sh`).

## Deferred (not in this change)

* Prometheus metrics and structured logs (the node prints one JSON status line); a
  multi-process devnet script (the in-process test covers the acceptance run).
* ASN-based netgroups, anchors and feeler connections; compact blocks.
* Per-identity (rather than per-connection) build budgets; the global budget bounds
  reconnect churn.
* Side-branch *bodies* stay on disk after their headers are evicted (bounded by what
  passed the PoW gate; pruning comes with the JMT store).
* Contract calls in the node RPC backend (returns Unavailable) and holdings.
* The testnet `min_chain_work` and checkpoint values (set at release).
