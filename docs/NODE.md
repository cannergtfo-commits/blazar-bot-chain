# bbc-node (tracks T3 + T8)

The full node: `crates/bbc-node`. It wires `bbc-p2p` (PQ-hybrid QUIC), `bbc-consensus`
(header rules, fork choice by cumulative work), `bbc-runtime` (block execution),
`bbc-mempool` and `bbc-rpc` (agent API, getwork v2). Every queue, cache, rate and
in-flight set is bounded by `[limits]` in the TOML config.

## Running

```
bbc-node --config node.toml          # or: bbc-node --network regtest
bbc-node --print-genesis --network testnet   # genesis id as JSON; starts nothing
# --network overrides `network` from the file; the per-network defaults (e.g. max_reorg_depth
# 100 on testnet/mainnet) follow it, and a value you set in [limits] is never changed.
# --archive / --prune / --keep-blocks N override the storage keys below.
bbc-node --help | --version
bbc-node --export-snapshot DIR [--config node.toml]
bbc-node --import-snapshot DIR --snapshot-height H --snapshot-tip HEX --snapshot-sha256 HEX
```

The command line is strict: an unknown option (`--conifg`), a missing value, a repeated
option or a stray argument prints the error and the usage and exits with code 2. It
never starts a default node. `--help`, `--version` and `--print-genesis` start nothing.

Mainnet is refused (`MainnetNotPinned`) until the build pins both
`params::MAINNET_GENESIS_TIMESTAMP` (set on launch day by `scripts/pin-genesis.sh --timestamp`) and
`params::MAINNET_GENESIS_MESSAGE` (the launch headline, set on launch day with
`scripts/pin-genesis.sh`; DECISIONS P-1, docs/BETA-MAINNET-CHECKLIST.md).

**Data dir and regenesis (P-1, HoS F6 / W3R3-a).** The node writes `CHAIN` in its data
dir (`BBC chain v1`, network, genesis id) and refuses a dir whose `CHAIN` names another
chain, or a dir without one whose blocks do not connect to this genesis. After a
regenesis (the pre-beta testnet genesis is 2026-12-08T00:00:00Z) move the old dir aside
and start with an empty one; nothing is deleted or rewritten automatically.
The marker also records `rules=N` (`node::CHAIN_RULES`, PB2-03). On mainnet a dir with
blocks but no marker, or with an older `rules`, is refused. On testnet/regtest such a dir
is replayed from genesis under the current rules (stored state snapshots are discarded,
blocks are kept) and the marker is then rewritten. A dir marked by a newer release is
refused everywhere. Bump `CHAIN_RULES` in any release that changes validity rules.

Example `node.toml` (every key optional):

```toml
network = "regtest"          # regtest | testnet | mainnet (launch builds only)
data_dir = "/var/lib/bbc"    # omit = in-memory store
p2p_bind = "0.0.0.0:18645"
rpc_bind = "127.0.0.1:8645"  # loopback only: a non-loopback address is a config error
                             # (public RPC: proxied-listener mode only, see "Public RPC")
rpc_trust_loopback = true    # false: no caller on rpc_bind is ever local (behind a proxy)
# rpc_operator_bind = "127.0.0.1:8646"  # operator listener (needs rpc_trust_loopback = false)
# rpc_operator_methods = true  # admin_invalidateBlock / admin_reconsiderBlock on the operator
                             # listener only (needs rpc_operator_bind; docs/RUNBOOK-51.md)
# rpc_proxy_client_header = "x-forwarded-for"  # rate-limit key (right-most); set "x-real-ip" for X-Real-IP-only proxies
rpc_allow_writes = true      # needed for bbc_sendRawTransaction / bbc_submitWork
connect = ["203.0.113.7:18645"]   # manual peers (always dialled, not counted)
seeds = []                   # extra addrman seeds, added to the built-in ones
                             # example: seeds = ["203.0.113.8:18645", "198.51.100.9:18645"]
                             # DNS names are resolved at start if you list host:port after
                             # resolving them yourself; the node stores SocketAddr only.
default_seeds = true         # mainnet: built-in seeds 64.23.185.55:18645,
                             # 146.190.24.206:18645 and 192.241.250.20:18645
                             # (set false on the seed itself or a private network)
checkpoint = [1000, "<block id hex>"]   # overrides the release checkpoint (node::RELEASE_CHECKPOINTS)
min_chain_work = "0x..."     # release-pinned; below it the node is in IBD (presync)
                             # beta.3 ships mainnet checkpoint height 22338 and min_chain_work
genesis_timestamp = 0          # 0 = the network's pinned genesis; non-zero: private devnet (regtest/testnet only)
genesis_alloc = [["rbbc1...", "1000000000000000000000"]]   # regtest only (rbbc1 = regtest HRP)
recovery_full_pow = false   # true: re-verify the PoW of every stored header at start-up
prune = false               # default: full archive from block 0 (required for seed / backup nodes)
keep_blocks = 0             # 0 or "archive": keep every body. With prune = true, newest bodies
                            # kept (default 10000). Must be above the retention floor
                            # (max of max_reorg_depth, coinbase_maturity, snapshot coverage and
                            # recommended confirmations, plus one state_snapshot_interval).
rpc_peer_list = false       # true: serve read-only admin_peers to loopback callers (no token)
# mcp_bind = "127.0.0.1:8650" # MCP `POST /mcp` (off when absent; loopback only; read tools)
mcp_allow_writes = false    # true (also needs rpc_allow_writes): relay already-signed txs
rpc_call_gas_cap = 5000000  # bbc_call gas cap (100000..=30000000; runs under the chain lock)
rpc_simulate_gas_cap = 5000000  # max tx gas_limit bbc_simulate / bbc_simulatePlan dry-run (100000..=30000000)
rpc_simulate_plan_remote = false # true: allow bbc_simulatePlan for non-loopback callers
rpc_view_gas_per_sec = 20000000 # node-wide view gas/s under the chain lock (W3-C; >= both caps)

[limits]
max_outbound = 10
max_inbound = 115
max_inbound_per_netgroup = 8
max_reorg_depth = 100                # reorg guard N (absent: testnet 100, regtest 1000; W3-15)
max_fork_header_depth = 1000         # pre-PoW fork-depth bound for headers (effective: max with N)
max_side_headers = 10000
offwindow_builds_per_peer_per_hour = 1
offwindow_builds_global_per_hour = 6
max_pending_handshakes = 64          # inbound connections still in the handshake
max_pending_handshakes_per_ip = 8
tx_request_secs = 30                 # an unanswered GetTxs frees the wtxid after this
state_snapshot_interval = 500        # persistent state snapshot every N blocks (16..=1000000)
state_snapshots_kept = 2             # newest snapshots on the active chain kept (1..=16)
ibd_blocks_in_flight_per_peer = 64   # catch-up / IBD body window (16..=128); live stays at blocks_in_flight_per_peer
ibd_inflight_global = 96             # node-wide outstanding bodies during IBD (16..=256; bounds RAM)
peer_serve_bytes_per_sec = 1048576   # outbound gossip cap; requested blocks and header replies are exempt
getheaders_idle_secs = 60            # backup GetHeaders interval when the peer is not ahead (10..=600)
# ... see crates/bbc-node/src/config.rs; NodeConfig::validate range-checks every value
# (NaN and out-of-range values are refused, so no limit can be disabled from the file)

[rpc_limits]                # per client IP token buckets (bounds in config.rs)
burst = 100                 # 1..=10000
per_sec = 20                # 1..=10000, <= burst
max_clients = 65536         # 16..=1000000 tracked IPs
max_concurrency = 256       # in-flight requests, 1..=4096
mining_burst = 2000         # loopback getWork/submitWork budget (only with rpc_allow_writes)
mining_per_sec = 1000       # 1..=50000, <= mining_burst

[log]
filter = "info"             # or e.g. "info,bbc_node::net=debug"; env BBC_LOG overrides
format = "text"             # text | json; env BBC_LOG_FORMAT overrides
# file = "logs/node.log"    # log to this file instead of stderr (relative = inside data_dir)
max_file_mb = 10            # rotate when the file would pass this size (1..=1024)
keep_files = 5              # rotated files kept: node.log.1 .. node.log.5 (0..=100)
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
  outstanding per peer (live) or `ibd_blocks_in_flight_per_peer` while catching up,
  pipelined in `GetBlocks` batches of 16 (the wire cap). A node-wide
  `ibd_inflight_global` bound keeps IBD RAM in check on 1–3 GB seeds. During catch-up
  the store defers per-block fsync and flushes every 64 bodies (and when the gap
  closes). Stalled requests reassigned after 20 s. Full PoW, header and state
  verification are unchanged.
* **Relay.** New tips are announced as a one-header `Headers` message; txs as
  `Inv{Tx, wtxid}` (M2: wtxid relay), fetched with `GetTxs`. Unrequested blocks/txs are
  scored as `Unrequested`.
* **Inbound limits.** A QUIC connection takes a pending-handshake slot at accept, before
  any TLS or ML-DSA work (`max_pending_handshakes`, `max_pending_handshakes_per_ip`),
  released when the handshake ends either way (10 s deadline). Established inbound peers
  are capped in total and per netgroup (below).
* **Requests.** Bodies are requested along the best header chain only, at most
  `blocks_in_flight_per_peer` per peer; a body that arrives after its request timed out
  and moved to another peer is still accepted without a score. Tx requests (`GetTxs`)
  expire after `tx_request_secs`, so a peer that announces txs and never serves them
  cannot block their relay. A late reply to our own `GetTxs` is still accepted and is
  not scored `Unrequested`; a tx we never asked that peer for still is.
* **Rate limits are throttling, never bans (N1).** Data we asked for is credited against
  an outstanding-request ledger and costs no message tokens: a block in this peer's
  `blocks_in_flight` (or one we asked for that moved elsewhere), a tx in `txs_in_flight`
  (or one we asked this peer for that arrived after `tx_request_secs`),
  and one `Headers` reply per `GetHeaders` we sent (at most 8 outstanding, 60 s TTL).
  Each credit is single-use (a second copy of a requested block is `Unrequested`, R3).
  Such replies cost **no message tokens**; a requested *block* and, during IBD, a
  *headers* reply also cost no bytes (R1). Tx replies and headers outside IBD are charged
  their bytes (R1-a, R1-b), and outside IBD we send a peer a `GetHeaders` at most once per
  second (`GETHEADERS_MIN`; an early call is deferred to the next tick), so a cheap `Inv`
  cannot buy an unmetered `Headers` frame. Blocks are bounded by our own request window,
  so an honest peer serving a long sync faster than
  `peer_bytes_per_sec` is neither throttled nor timed out (test `tests/net.rs`
  `bandwidth_bound_sync_is_never_throttled`: 12,000 blocks with the byte budget at its
  minimum). Everything else (announcements, pings, requests from the peer) is charged to
  `peer_msgs_per_sec` and `peer_bytes_per_sec`; the byte bucket's burst is at least
  `blocks_in_flight_per_peer × MAX_BLOCK_BYTES`. A peer over budget is throttled: the
  node stops reading its stream (QUIC flow control pushes back on the sender) until
  tokens refill. If it stays over budget for more than `OVERRUN_LIMIT` (10 s) it is
  disconnected **without a ban** (`sustained rate overrun (no ban; cool-down)`) and its
  node id (and non-loopback IP: IPv4 exact, IPv6 by /64, R2) is refused for
  `OVERRUN_COOLDOWN` (60 s).
  `penalty(RateLimited) = 0`; an Addr flood is dropped, not scored. Regression tests
  (`tests/net.rs`): a 500-block burst at ~1000 blocks/s (which got the miner banned by
  both peers before this fix) and 40 blocks/s for 10 s, both with default limits,
  assert `bans_issued == 0`; `sustained_flood_disconnects_without_ban_and_cools_down`.
* **Manual peers (N9).** A `connect` peer is re-dialed with exponential backoff: 1 s
  doubling to 120 s, with jitter (a uniform delay in [d/2, d]). A connection that lasted
  at least 30 s resets the backoff; a handshake failure, a refusal after the handshake
  (e.g. that peer banned us, or is cooling down) and a short-lived connection all count
  as failures. A manual peer whose last node id we banned or are cooling down is not
  dialed until that expires. An address listed in `connect` is never picked from addrman
  as an ordinary outbound target, so it always goes through this backoff (R5).
* **Peer policy.** Token buckets per peer for messages, bytes and txs (throttling, above);
  scoring per `Violation` with ban at 100. Provable misbehaviour only: invalid PoW, an invalid block
  body, a consensus-invalid or checkpoint-violating header, malformed or oversize
  frames, non-connecting header runs. Gate refusals and a full verifier queue are not
  scored (an honest peer can trigger them). Bans are by IP + node id; loopback peers by
  node id only (`ip_banned` is never true for loopback, including `::1` even if another
  address in `::/64` is banned: R5N-b). An IPv6 IP ban uses the same /64 key as a
  cool-down, so it covers every address in that /64 for inbound and for auto-dial, for
  `ban_secs` (R5N-d). Hosts that share a provider /64 with an offender (some VPS/LXC
  setups; a typical residential or mobile customer has their own /64 or more) are refused
  at this node until the ban expires. IPv4 bans never spill to neighbours. A manual
  `connect` entry is still dialled: `auto_dial_ok` skips `connect` addresses, and the
  manual path only withholds a dial for a node-id ban or cool-down, not for an IP /64 ban.
  NAT64 (`64:ff9b::/96`) and IPv4-compatible forms map to IPv4 only when the embedded
  address is global; loopback and private stay IPv6 (R5N-a). The per-IP pending-handshake
  cap is keyed by the same `ip_key` (R5N-c).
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
4. Fork depth: fork point more than `max(max_fork_header_depth, max_reorg_depth)`
   (default 1,000) below the best header tip → refuse (`TooDeep`, counted in
   `deep_headers_refused`; storage/DoS rule, not consensus; SPEC §4.6). Headers of a
   parked branch (or children of one) → refuse (`Parked`, not scored).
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

## Reorg guard (DECISIONS W3-15, docs/RUNBOOK-51.md)

Policy, not consensus. When a PoW-verified header makes a branch with **more work** than
the active chain the best tip, and switching to it would disconnect more than
`max_reorg_depth` (N; 100 on testnet/mainnet, 1,000 on regtest) active blocks, the node
keeps its chain and **parks** the branch: the subtree from the first block after the
fork point is removed from the header index (`ChainIndex::remove_subtree`, one pass), its
stored bodies are deleted, its ids are refused before PoW (`HeaderReject::Parked`, not
provable: peers are not banned), the header that triggered it returns `ReorgRefused`, and
an alert is recorded. `activate()` re-checks before every switch (backstop). A reorg of
exactly N blocks is accepted. Bounds: 64 parked branches, 200,000 refused ids, 64 alerts
(oldest evicted).

* **Off** (`reorg_guard_enforced = false`, `reason` tells you why) while recovering at
  start-up, in IBD, while the active tip's work is below `min_chain_work`, while the
  configured or release `checkpoint` is not on the active chain, and when **neither**
  `min_chain_work` nor a checkpoint is set (`reason = unanchored`; the shipped testnet
  default). In those cases a fresh or wrong-side node can always move to the honest
  (most-work) chain. Once either anchor is set, the guard is on after the chain reaches
  it. Recovery skips a stored header that contradicts the checkpoint or a persisted
  operator invalidation.
* **Reporting:** ERROR `REORG REFUSED …` (3, then at most 1 per minute), and
  `bbc_getReorgAlerts` (REST `GET /v1/reorg-alerts`, MCP `bbc_get_reorg_alerts`):
  `{max_reorg_depth, recommended_confirmations, enforced, reason, refused_total,
  deep_headers_refused, last_refused_unix, parked_branches, operator_invalidated,
  alerts: [{seq, unix_time, kind, fork_height, depth, active_height, active_tip,
  branch_root, branch_tip, branch_height, headers}], anchor}` (newest first; kinds
  `deep_reorg_refused`, `operator_invalidate`, `operator_reconsider`). `anchor` (pre-beta)
  is `{height, id, chain_work}` of the active block `recommended_confirmations` below
  the tip (`null` while the chain is shorter): the values to pin as `checkpoint =
  [height, "id"]` and `min_chain_work = "chain_work"` on every node of a fresh network
  (or in `RELEASE_CHECKPOINTS` / `RELEASE_MIN_CHAIN_WORK` for a release), which turns
  the guard on for that network. See docs/BETA-MAINNET-CHECKLIST.md.
* **Economics monitor (R-FM-M1):** `bbc_getEconomicsMonitor {window?}` (REST
  `GET /v1/economics-monitor`, MCP `bbc_get_economics_monitor`, cost 50, window 1..=1000,
  default 144) scans the last `window` active blocks (one short chain lock per block)
  and the vault positions: per-miner blocks / above-target / full (≥ 95% of the gas
  limit) counts and bps shares (miner = payout of the largest coinbase output), mean
  target utilisation, first / last base fee, effective-stake top 1 / 5 / 10 shares, the
  top-10 miner ∩ top-10 staker overlap (a lower bound: one entity may use several
  addresses) and `alerts` (`stake_top1_over_25pct`, `miner_over_25pct`,
  `miner_over_50pct`, `full_blocks_one_miner`, `base_fee_pressure_one_miner`,
  `miner_staker_overlap`). Not consensus; meant to be polled by the operator. `bbc_chainInfo`
  carries `finality {max_reorg_depth, recommended_confirmations, reorg_guard_enforced,
  reorg_guard_reason, reorgs_refused}`; `recommended_confirmations = max_reorg_depth + 20`.
* **Operator control** (`rpc_operator_methods = true`, operator listener only, loopback
  caller only; method-not-found everywhere else, admin token or not; not on MCP):
  * `admin_invalidateBlock {id}`: marks the block and its descendants invalid on this
    node (in memory, ≤ 256; not provable, no bans). If it is on the active chain the node
    disconnects to its parent, re-admits the disconnected txs and re-checks senders, then
    activates the best remaining chain.
  * `admin_reconsiderBlock {id}`: lifts an invalidation or a parking (headers of an
    operator-invalidated branch are re-verified, PoW included; a parked branch's bodies
    were deleted, so they are fetched from peers again) and lets the node adopt that
    branch once even if it is deeper than N.
  * Both return `{block, height, disconnected, connected, headers, tip_height, tip}`;
    refusals are `-32011` with `data.reason` (`not found`, `genesis`, `checkpoint`,
    `too many`, …). Invalidations and an unused reconsider override are persisted in
    `data_dir/reorg-operator` (checksummed, mode 0600; reads are capped at 32 MiB,
    regular files only, no symlink follow; a missing file is fine, anything else
    refuses start-up). A
    reconsidered parked branch is exempt from the pre-PoW `TooDeep` bound until the
    override expires (8 hours) or the branch becomes active. Still ship a `checkpoint`
    so other nodes follow the same choice.

Tests: `bbc-node/tests/reorg_guard.rs`, `reorg_depth_restart.rs`
`guard_survives_a_snapshot_restart`, config tests, e2e `reorg_cap`.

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
* During IBD the sync slot drives `GetHeaders` (one outstanding ask at a time). Presync
  stores nothing, so a block `Inv` or a new-tip `Headers([tip])` announcement is ignored
  rather than treated as a failed locator reply. Duplicate or stale `Headers` batches
  (heights already presynced) are dropped and do not skip the peer.
* The fork-depth header bound and the reorg guard are off while in IBD (only
  presync-proven headers are stored), on again afterwards.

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
memory bounded under 10^6 txs. A tx whose `gas_limit` exceeds the block gas limit is
refused at admission (`TX_REJECTED`, reason `GasLimitAboveBlockLimit`): it could never be
mined and would block the sender's later nonces until `valid_until`.
Per sender, admission also caps the pending gas: the sum of `gas_limit` over the sender's
pending txs (a same-nonce replacement excluded) may not exceed
`MAX_PENDING_GAS_BLOCKS` (2) × the block gas limit (`SenderPendingGasLimit`). And the
cumulative max cost of the sender's lower-nonce pending txs plus the new one must fit the balance (`InsufficientFunds`) and the balance
minus coinbase outputs still locked at tip + 1 (`ImmatureCoinbase`). This is the same
arithmetic the reorg re-check uses (below), so the re-check never evicts what admission
accepted on an unchanged state. Max cost (`chain::max_cost`, HoS E2R-f) =
`gas_limit × max_fee_per_gas` + value + native-module BBC amounts (vault stake, channel
escrow on open / join, the BBC leg of an accepted swap offer) + the signed
`max_storage_deposit`; a session `EXECUTE` counts its inner action. Offer and channel
amounts are read from the state at admission (HoS E3-e): if a maker cancels and
re-creates the same offer id with a larger BBC `want` before inclusion, a pending chain
may under-count; the tx then fails at execution and pays gas. This is pool policy, not
consensus. The deposit term also makes the pool stricter than consensus for a tx that
signs a generous `max_storage_deposit` (valid in a block, refused by the pool if the
balance cannot cover the cap; HoS E3-f): wallets must size `max_storage_deposit` to
what the tx may really need, not a large default.
`bbc_sendRawTransaction` answers the txid (signature-independent; what
`bbc_getTransaction` / `bbc_getReceipt` take) and is idempotent: resubmitting a pending or
included tx answers the same txid and never includes it twice.

Refusals are `TX_REJECTED` (-32010) with a stable `data.reason` and an optional
`data.detail` that carries only public policy, never pool sizes, fee levels or other
senders:

| reason | meaning | detail |
|---|---|---|
| `ImmatureCoinbase` | max fee + value needs coinbase outputs that are not mature yet (SPEC §4.6) | `{locked, spendable_from_height}` (`null` = never with this balance) |
| `ReplacementUnderpriced` | a tx with this sender and nonce is pending; the replacement bumps the fee rate by less than 10 % | `{min_bump_percent: 10, hint}` |
| `SenderLimit` | the sender has too many pending txs (`limits.mempool_per_sender`) | `{hint}` |
| `SenderPendingGasLimit` | the sender's pending txs plus this one would exceed `MAX_PENDING_GAS_BLOCKS` × block gas limit | `{max_pending_gas, hint}` |
| `PoolFull` | the pool is full and the tx's fee rate does not out-bid enough cheaper entries | `{hint}` |
| `TooLargeForPool` | the tx alone exceeds the pool's byte budget | none |
| `RecentlyRejected` | the same wtxid failed a permanent check recently (reject cache) | none |
| others | the runtime's tx checks (`BadNonce`, `FeeTooLow`, `InsufficientFunds`, ...) | per reason |

Txs of disconnected blocks are re-admitted lowest nonce first per sender (so a chain
spanning several disconnected blocks survives, HoS E2R-e) with full admission (dry run),
but under a budget (E2R-d): about `READMIT_GAS_BLOCKS` (2) block gas limits of dry runs,
at most 100 ms, in the reorg's chain-lock hold; the rest waits in a backlog (at most
65,536 txs). When the cap is exceeded the backlog is truncated by `(sender, nonce)`
**address order** (highest addresses dropped), not by insertion time (HoS E3-d). Every
later admission, mining template and block connection drains one block gas limit at a
time. Tests: `tests/adversarial/tests/e2e_r2_review.rs`
`f1_reorg_readmission_stall_per_block_measured`, `f1_admission_and_reorg_worst_case_measured`.

After any reorg, every sender with pending txs is re-checked against the new tip (HoS
F1/F3). The re-check is arithmetic only: no re-execution and no signature checks. Per
sender, in nonce order, the nonce must continue from the account nonce, and the running
`balance − locked` (coinbase lock at tip + 1) must cover each tx's max cost. The first
tx that fails is evicted with its higher-nonce successors (log line `mempool: evicted txs
invalid after reorg`). Checking every pending sender, not a "touched" set, covers funds
credited by contract `transfer`s and vault payouts that vanish with the old branch. Cost:
O(pending txs), bounded by the pool size; the per-sender gas cap bounds what a block
builder can still have to execute. A tx that would now fail during execution for another
reason (contract state changed) stays pending and fails at block building like any other.
Tests: `bbc-node/tests/maturity.rs` (`reorg_evicts_txs_spending_a_coinbase_that_is_immature_again`,
`reorg_evicts_spends_of_funds_credited_by_a_contract`, `reorg_keeps_still_valid_pending_txs`,
`pending_gas_cap_and_balance_lock_fields`); `tests/adversarial/tests/e2e_maturity_review.rs`
`finding_reorg_revalidation_has_no_gas_budget` (flipped: cap enforced, no execution).

`bbc_getBalance` answers `locked_base_units` (coinbase outputs not spendable at tip + 1),
`spendable_base_units` and `spendable_bbc`; `bbc_getAccount` answers `locked` and
`spendable`. `bbc_simulate` answers the receipt `status` and, for a revert, `revert_data`
(hex; a failed native call reverts with the little-endian code `0x1000 + host error`).

## Mining (getwork v2)

`bbc_getWork` / `bbc_submitWork` follow `docs/MINING-RPC.md` v2 (T6): mandatory
network, chain_id, genesis_hash, algo, epoch, header fields, coinbase outputs and the
coinbase Merkle branch so the miner can check that every output pays it and that the
branch folds to `tx_root`. They return METHOD_NOT_FOUND unless both the listener and the
peer address are loopback (plain HTTP is never exposed for mining). Templates are kept in
a bounded ring (`work_templates`) keyed by `H(WORK_TEMPLATE, pow_preimage ‖ payout)`;
`submitWork` for a template whose parent is no longer the tip is `stale`. `getWork` answers
`unavailable` (miners retry with backoff) while the median-time rule forces a template
timestamp past `now + 3/4 · max_future_drift_secs`: such a solution would be rejected as
too new on submission (seen on regtest when a CPU miner is no longer rate limited and
blocks come several per second; before, the miner got three `invalid` answers and quit
with a misleading "chain parameters differ" error). Test:
`getwork_waits_while_chain_time_is_near_the_future_limit`.

## Persistence

`store::ChainStore` (trait) with `MemStore` (in memory) and `FileStore`:

* `<data_dir>/blocks/<id>.blk`: recent blocks (write-temp, fsync, rename; reads capped at
  `MAX_BLOCK_BYTES` and re-verified against the id and `tx_root`, so a torn or edited
  file is ignored). `get_header` reads only the header prefix and checks the id. A data
  dir written by an older release still opens: loose files are read as before.
* `<data_dir>/packs/pack-NNNNNN.dat` and `<data_dir>/packs/index`: sequential packfiles
  for **finalized** bodies and events (deeper than `recommended_confirmations`). Records
  are appended and fsynced, then the index is replaced atomically. On open a torn pack
  tail is truncated and a complete record missing from the index is adopted. Packing
  never requires a resync.
* `<data_dir>/tip`: the active-tip pointer.
* `<data_dir>/headers.log`: every connected header in connect order, one record
  `u16 len ‖ header ‖ first 8 bytes of H("BBC/node/header-log/v1", header)`. A cache on
  archive nodes (a torn tail is recovered from block files). Pruned nodes fsync it and
  keep it as the header source after bodies are dropped; it is rewritten (atomically)
  when it was incomplete or has grown past 2 × chain + 1024 records (side branches).
* `<data_dir>/headers.idx`: on-disk header index (`BBCHIDX1`, then
  `height ‖ id ‖ log offset` per record). Lookups seek `headers.log` instead of keeping
  every header in RAM. A missing, torn or short index (beta.3.1 datadir, crash between
  log and index append) is rebuilt from `headers.log` at open. Append-only; no rewrite
  on the common path.

### Snapshot export / import (fast-sync)

```
bbc-node --export-snapshot /var/lib/bbc-snap --config node.toml
# prints {"height":N,"tip":"…","sha256":"…"}
bbc-node --import-snapshot /var/lib/bbc-snap --config node.toml \
  --snapshot-height N --snapshot-tip HEX --snapshot-sha256 HEX
```

The bundle holds `CHAIN`, `tip`, `headers.log`, `headers.idx`, snapshots, packs, remaining
loose blocks and events, plus a `MANIFEST`. Import **requires** the operator pin
(height + tip hash + SHA-256 of the payload). A missing pin, a pin that disagrees with
the manifest, a checksum mismatch, another network/genesis, or a non-empty `data_dir`
is refused. Import writes a staging dir (`data_dir.importing`) and renames it into place
so a crash leaves the destination empty or complete. Works with packed bodies and pruned
retention. After import the node recovers with the usual snapshot / header / state-root
checks.

### Archive vs pruned storage

Seed and backup nodes **must** stay in archive mode (`prune = false`, the default) and
keep every block body from genesis so new nodes can sync. Downloadable desktop / miner
nodes may set `prune = true` and `keep_blocks = 10000` (or pass `--prune --keep-blocks
10000`). A pruned node keeps headers, state snapshots, and the newest `keep_blocks`
bodies and events. Older bodies are dropped only after a persisted snapshot covers them
and they sit outside the retention window. `bbc_getBlock` / `bbc_getTransaction` for a
pruned height return not-found; `bbc_getLogs` lists the height in `unavailable_blocks`;
P2P `GetBlocks` answers `NotFound` and never panics. `bbc_chainInfo.storage` reports
`prune`, `keep_blocks` and `bodies_from_height`. A pruned node cannot serve historical
bodies to a peer in initial sync; keep public seeds on archive mode.
* `<data_dir>/snapshots/<height:020>-<block id>.snap`: persistent state snapshots,
  written every `state_snapshot_interval` blocks through the same temp-fsync-rename-
  fsync(dir) path, streamed (never a second copy of the state in memory). Format v1
  (`src/snapshot.rs`): magic, version, chain id, genesis id, height, block id, state
  root, then accounts, storage slots, code and the tx index (strictly ordered, every
  length capped), then a SHA3-256 trailer over everything (`BBC/node/state-snapshot/v1`).
  The newest `state_snapshots_kept` on the active chain are kept; stale `.tmp` files are
  deleted at open.

### Start-up recovery (`ChainManager::recover`)

1. Take the newest snapshot that reads cleanly: integrity trailer, network / genesis,
   file name (height, block id) equal to its contents, the state root recomputed from
   the loaded state equal to the recorded root **and** to the `state_root` in the
   stored, self-authenticating header of that block. Anything else is rejected (logged
   with the reason) and the next older one is tried; none left = full replay.
2. Rebuild the header tree by streaming `headers.log` (block files for any gap). Every
   header goes through the cheap consensus checks again (linkage, height, timestamps,
   difficulty, checkpoint).
3. The snapshot block must be on the stored tip's chain; otherwise retry with an older
   snapshot (a snapshot from a reorged-out branch is never used).
4. Install the snapshot state and tx index and replay only the blocks above it, one
   block in memory at a time (never the whole chain: HoS L5). Then normal fork choice.
5. The older kept snapshots that lie on the recovered chain within
   `max_reorg_depth + snapshot_interval` of the tip pass the same checks and become
   in-memory reorg bases too (N2), so a reorg whose fork point is below the loaded
   snapshot replays from the nearest older base, not from genesis. Keep
   `state_snapshots_kept × state_snapshot_interval ≥ max_reorg_depth` (the defaults,
   2 × 500 vs 1,000, do) for full coverage.

**Trust model for skipping ProgPoW.** PoW is re-verified for every header above the
snapshot height and skipped at or below it. That is safe because nothing below the
snapshot is taken on faith: (a) every header and block was fully validated (PoW
included) before this node wrote it; (b) header ids are hashes, so the chain of
`prev_id`s from the snapshot block back to genesis cannot be altered without changing
the snapshot block's id; (c) the snapshot is accepted only if its recomputed state root
equals the root committed in that block's header, which itself was PoW-checked when it
was first accepted. An attacker who can write the data directory can already replace
the binary or the config, so local disk is in the same trust domain as the node; the
checks above defend against corruption and accidents, not against a local root user.
`recovery_full_pow = true` removes even that assumption (every header's PoW is
re-verified; restart is then O(chain) PoW again). The tx index inside the snapshot is
covered only by the integrity trailer (it is not part of the state root). It serves
`bbc_getTransaction` and receipts. `getTransaction` re-reads the transaction from its
block file by index and checks its txid; **the receipt (status, gas, fees) is served
from the index as stored and is not cross-checked against the block** (N6, open: it
would cost a block-file read under the chain lock per call, see N11). A tampered
snapshot file that still passes its integrity trailer can therefore report a wrong
receipt, which is the same local-disk trust as the PoW skip above.

**JMT.** The snapshot is a flat, ordered dump of the state that the T4 JMT store can
import or replace: the chain manager only uses "state at block X" + "install snapshot",
and a JMT backend would persist nodes itself and keep only the root pointer per
snapshot height, with the same header-root check.

Restart time, release build on the box, empty regtest blocks (`tests/restart_bench.rs`,
`BBC_BENCH_BLOCKS=… cargo test --release -p bbc-node --test restart_bench -- --ignored
--nocapture`):

| Blocks | Before (full replay + PoW) | After (snapshot + header log) |
|---|---|---|
| 5,000 | 1,445 ms | 37 ms |
| 50,000 | 13,362 ms | 419 ms |

What remains linear is reading and re-checking the headers (about 8 µs per header,
no PoW); the replayed tail is at most `state_snapshot_interval` blocks.

Tests: `tests/recovery.rs` (snapshot restart == full replay incl. tx / receipt RPC,
corrupt / renamed / truncated snapshots, reorged-out snapshot, torn and corrupt header
log, a snapshot writer killed with SIGKILL mid-write in a child process, a writer error
mid-stream), `snapshot::tests` (every truncation and bit flip rejected).

## RPC rate limits

**Loopback privileges** (admin with the token, `rpc_peer_list`, `bbc_getWork` /
`bbc_submitWork` and the mining budget, the per-client rate-limit key) are keyed on the
TCP peer address, so through a same-host proxy every remote client is `127.0.0.1` (N3). Two
layers, and only the second one makes a proxy safe:

* A request carrying a forwarding header (`Forwarded`, `X-Forwarded-For`, `X-Real-IP`,
  `Via`, `X-Forwarded-Host` / `-Proto` / `-Port` / `-Server`, `X-Original-Forwarded-For`,
  `CF-Connecting-IP`, `True-Client-IP`, `X-Client-IP`, `X-Cluster-Client-IP`,
  `Fastly-Client-IP`; any value) is never local (HoS F2, E2R-c). The first such request
  also **latches** the listener (pre-beta, fail-closed): a proxy is now known to be in
  front of it, so nothing on that listener is local again until the node restarts, and
  an ERROR is logged once. A safety net only: a proxy path that never adds any such header
  (a stream proxy, a tunnel agent, a proxy that honours hop-by-hop header removal) is
  still local, which is why the next layer exists.
* `rpc_trust_loopback = false` (**proxied-listener mode**, HoS E2R-a): no caller on
  `rpc_bind` is ever local, whatever its headers (fail-closed). The operator's own
  mining and peer-list calls go to `rpc_operator_bind`, a second loopback listener with
  loopback privileges, its own rate limiter and mining budget; never proxy it.

Relayed requests (a forwarding header, or any request on a proxied listener) use their
own rate limiter, never the operator's bucket (E2R-b). On a proxied listener they are
keyed by the **configured** `rpc_proxy_client_header` only (default `x-forwarded-for`,
the right-most entry; for `Forwarded`, the last `for=`). Other forwarding headers are
ignored for the key (HoS E3-b). Missing, empty-last-hop, or unparsable values
(including obs-text) share one bucket — the TCP peer, fail-closed (HoS E4-e): a
client can starve that shared bucket, not anyone else's. IPv6 keys are always grouped
by /64 (crowded-table /48 coarsening was dropped, HoS E4-c: it made honest users in
one /48 share a bucket, and a /64→/48 flip handed a drained client a fresh one).
The client table is capped at `rpc_limits.max_clients` (default 65,536; do not lower
it). Idle (fully refilled) buckets are pruned at most once per 100 ms. Live keys are
not evicted (HoS E4-a). A new key on a full, non-prunable table is charged to one
shared overflow bucket (O(1), fail-closed; HoS E4-b): all newcomers then share one
`burst + rate·T` budget, which an attacker who can hold the table full can drain
(HoS E5-b). Lowering `max_clients` voids the global-cap guarantee (at 16 slots a
200 r/s cap can hold the table full and monopolize overflow; at the default 65,536
the same cap keeps only about 1,000 live keys). That key is only as good as the
proxy: it **must append** the configured header itself (right-most `X-Forwarded-For`
by default). **Per-client and global request limits in the proxy are a MUST** (see
"Public RPC"). A `trust_loopback` listener that receives a forwarding header logs a
rate-limited WARN (first time, then at most once per 10 s): set
`rpc_trust_loopback = false` and use `rpc_operator_bind` (HoS E3-a). A proxied
listener that sees a missing, empty, or unparsable configured header logs a similar
WARN (HoS E4-f); those requests all share the peer bucket (E4-e).

Tests: `tests/adversarial/tests/e2e_r2_review.rs` (`proxied_listener_is_fail_closed_even_through_a_hop_by_hop_proxy`,
`proxied_callers_have_their_own_rate_buckets`, `other_proxy_headers_are_never_local`,
`f2_forwarding_header_variants_are_never_local`); `node_ops_review.rs`
`finding_loopback_proxy_inherits_loopback_privileges` (default listener, header-less: still
local); `bbc-rpc/tests/api.rs` `forwarded_requests_lose_loopback_privileges`;
`bbc-node/tests/rpc.rs` `proxied_listener_mode_and_operator_listener_config`; e2e A7.

`[rpc_limits]` configures the per-IP token bucket (bounded; `per_sec <= burst`). When
mining is enabled (`rpc_allow_writes`), requests made up **only** of `bbc_getWork` /
`bbc_submitWork` from a loopback peer on a loopback listener draw from a separate
`mining_*` budget, so a local miner polling hard does not starve or get starved by other
callers. Everything else, including any remote caller or a mixed batch, uses the strict
general budget. Refusals are logged at most once per 10 s with counts (`bbc_rpc` target).
Tests: `bbc-rpc/tests/api.rs` `loopback_mining_budget_is_separate_and_remote_stays_strict`,
`read_only_peer_list_flag`; `bbc-node/tests/rpc.rs` `server_config_maps_rpc_limits_and_flags`.

## Public RPC

Read-only, in proxied-listener mode, behind an HTTP reverse proxy on the node's host
(nginx or Caddy). `rpc_allow_writes` stays false; never proxy `/mcp` or `rpc_operator_bind`.
The proxy **must** append the right-most `X-Forwarded-For` (or set the header named by
`rpc_proxy_client_header`), **must** enforce per-client **and** global request limits
(about 200 r/s globally), and `rpc_limits.max_clients` must stay at the default 65,536
(do not lower it: lowering it voids the global-cap guarantee, HoS E5-b).

```toml
rpc_bind = "127.0.0.1:8645"           # the proxy's upstream
rpc_trust_loopback = false            # nothing on rpc_bind is local
rpc_operator_bind = "127.0.0.1:8646"  # operator: mining, peer list (never proxied)
rpc_allow_writes = false              # public RPC is read-only
rpc_proxy_client_header = "x-forwarded-for"  # right-most entry keys the bucket
```

* `rpc_bind` stays loopback only (BUG-7: a non-loopback address is a config error); the
  node does not expose `bbc-rpc`'s `allow_public_bind` / `allowed_hosts`.
* The proxy forwards to `rpc_bind` only and **must** append `X-Forwarded-For` itself
  (nginx `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`, Caddy's default)
  so each client gets its own rate bucket. **`X-Real-IP`-only setups are unsafe** with the
  default: a client-supplied `X-Forwarded-For` chooses the bucket (HoS E3-b). If the
  proxy sets only `X-Real-IP`, set `rpc_proxy_client_header = "x-real-ip"` (other
  forwarding headers are then ignored for the key). Prefer appending XFF.
* **Per-client and global request limits in the proxy are a MUST.** The node has no
  global proxied budget, so N clients get N × the per-client allowance; a global cap
  (about 200 r/s) is the real bound on aggregate load and keeps the table-full path
  (and overflow monopolization, HoS E5-b) out of reach at the default table size.
  Do not lower `rpc_limits.max_clients` (config minimum 16 is for tests; the default
  65,536 is the public-RPC setting). **Lowering `max_clients` voids the global-cap
  guarantee**: at 16 slots, 200 r/s can hold the table full of live keys and drain
  the shared overflow bucket so honest newcomers get nothing. The node's table is a
  backstop, not a substitute. Example (nginx). `$binary_remote_addr` keys IPv6 per
  /128, so a /64 owner would get 2^64 proxy buckets. Do not regex `$remote_addr`
  for /64 aggregation: nginx compresses the longest zero run with `::`, and a
  four-group map misses `2001:db8::1`, `2001:db8:1::2`, and similar (HoS E5-a).
  Use njs (or the same logic in `scripts/bbc-proxy-client-key.py`, which CI
  evaluates against those compressed addresses) to parse the address and mask a
  canonical /64. Return 429 rather than nginx's default 503, and (if this nginx
  is itself behind a CDN) set `real_ip_header` / `set_real_ip_from` first or the
  key is the CDN edge:

```nginx
# load_module is main-context (top of nginx.conf), not inside http {}.
# js_import / js_set belong in the http context.
load_module modules/ngx_http_js_module.so;

# /64 aggregation: njs parses IPv6 (including compressed and IPv4-compatible
# ::a.b.c.d forms) and masks a canonical /64; IPv4 is validated the same way
# (HoS E6-b). Unparsable values share the fallback key "unparsable" (never the
# raw string). That key is an ordinary per-client key: all unparsable clients
# share ONE bbc_per_client rate (not the node's overflow budget). Copy
# scripts/bbc-proxy-client-key.njs next to the config.
# (Reference implementation, tested in CI: scripts/bbc-proxy-client-key.py.)
js_import bbc from /etc/nginx/bbc-proxy-client-key.njs;
js_set $bbc_client bbc.key;
limit_req_zone $bbc_client zone=bbc_per_client:10m rate=10r/s;
limit_req_zone $server_name zone=bbc_global:1m rate=200r/s;
limit_req_status 429;
# Behind a CDN:
#   real_ip_header    X-Forwarded-For;   # or CF-Connecting-IP
#   set_real_ip_from  10.0.0.0/8;        # replace with the CDN prefixes

server {
    location /rpc {
        limit_req zone=bbc_per_client burst=20 nodelay;
        limit_req zone=bbc_global burst=50 nodelay;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header Host 127.0.0.1;
        proxy_pass http://127.0.0.1:8645/rpc;
    }
}
```

  Caddy appends XFF by default; it still needs equivalent per-client and global
  request limits.
* Proxied callers never get mining, admin or the peer list, header or not (e2e A7).
* Never proxy `rpc_operator_bind` or `/mcp` (see "MCP"). Without proxied-listener mode,
  do not put any proxy in front of the RPC listener (N3, BUG-6). A trust-loopback
  listener that sees forwarding headers logs a rate-limited WARN (HoS E3-a). A proxied
  listener that sees a missing, empty, or unparsable configured header logs a
  rate-limited WARN (HoS E4-f).
* The `Host` check (DNS-rebinding guard) still applies: the proxy must send `Host:
  127.0.0.1` / `localhost` upstream (nginx's default for `proxy_pass http://127.0.0.1:…`).

Operators can also keep reaching their node over loopback or an SSH tunnel (`ssh -L`).

## Logging

Structured logs via `tracing` with the node's own subscriber (`src/logging.rs`):
text or JSON lines on stderr (stdout keeps the one JSON status line). `[log] filter`
/ `format`, overridden by `BBC_LOG` / `BBC_LOG_FORMAT`.

**Log files and rotation.** With `[log] file` set, lines go to that file instead of
stderr (a relative path is inside `data_dir`). Before a line would take the file past
`max_file_mb` (default 10 MiB), the node renames `node.log` to `node.log.1` (older ones
shift up to `keep_files`, default 5, and the oldest is removed) and starts a new file, so
the logs use at most about 60 MB. This works on Windows too: the node closes its own
handle before renaming. If another program holds a rotated file open, the node keeps
writing to the current file and tries again a little later; if that keeps failing, the
current file is emptied once it reaches twice its limit, so the disk use stays bounded.
On Linux/macOS the files are created `0600` and new directories `0700` (the logs hold peer
addresses). For scale, the pre-beta
soak wrote about 1.75 MB in 2 hours at `info`, about 21 MB a day, so the defaults
keep roughly the last 2-3 days.

**systemd (the droplet seed).** Leave `file` unset: stderr goes to journald. Cap the
journal instead of rotating files, either globally in `/etc/systemd/journald.conf`:

```ini
[Journal]
SystemMaxUse=500M
SystemMaxFileSize=50M
MaxRetentionSec=14day
```

or for BBC only with a journal namespace (`LogNamespace=bbc` in the unit plus
`/etc/systemd/journald@bbc.conf` with the same keys). If the unit appends to a file
instead (`StandardOutput=append:/var/log/bbc/node.log`), use logrotate with
`copytruncate` (the node keeps its file descriptor open):

```
/var/log/bbc/*.log {
    size 20M
    rotate 5
    compress
    missingok
    notifempty
    copytruncate
}
```

These are operator steps; nothing in this repo changes a host's journald or logrotate
settings. Targets and events:

* `bbc_node::net`: peer connected / disconnected (direction, duration, reason), handshake
  failures (our own error enum only), refusals, bans (violation, score, duration, by id
  or IP), sync peer selection, IBD presync reached; misbehaviour below the threshold and
  dial failures at `debug`.
* `bbc_node::chain`: reorgs (depth, fork height, old / new tip), invalid blocks, tip and
  sync progress (at most one line per 10 s), mempool evictions; stale / expired drops at
  `debug`.
* `bbc_node::snapshot`: snapshot saved (height, bytes, ms), loaded (tail replayed, ms),
  rejected (reason), full replay.
* `bbc_rpc`: rate-limit refusals (rate limited).

Remote-triggerable lines (handshake failures, refused connections, evictions) go through
a token bucket and report how many were suppressed. Values are length-capped and
control characters, bidi controls / isolates, zero-width and invisible format
characters and U+2028 / U+2029 are escaped as `\u{..}` (N7). Beyond ASCII only
alphanumeric characters pass (the std Unicode tables), minus the Hangul and Khmer filler
letters; symbols, marks, format characters and everything else are escaped (R4); peer-supplied text is never
logged. A TOML parse error reports only line, column and the parser's message (no source
snippet); a `node_key_seed` line is reported as "value redacted" (N4). The node key seed and
admin token are never logged (`NodeConfig`'s `Debug` redacts the seed; tests
`debug_never_shows_the_node_key_seed`, `tests/logging.rs`).

## Devnet (T8 acceptance)

`tests/devnet.rs` runs four in-process nodes over real QUIC on loopback with file stores:
100 blocks mined round-robin, one node killed (`Node::shutdown`) and restarted from its
data directory (recovers its 100 blocks before any peer, then catches up), a partition
{A,B} | {C,D} with both sides mining, and the heal: all four converge on the heavier
side, nobody banned. It runs in `cargo test` (so in `scripts/ci.sh`).

## Contract events and logs (wave 3)

Receipts commit their events (`events_root` in the receipt leaf, docs/DECISIONS.md W3-1),
so the node keeps events out of memory: one file per recent block that emitted any
(`events/<block id>.evt`, `bbc_node::events`), written when the block connects, then
packed with the body once the block is finalized. Every
read re-derives all receipt leaves of the block from the tx index plus the file and
requires the header's `receipts_root`; a block without a file must have had no events.
`bbc_getReceipt` returns `events` (with `index`) and `events_available`; `bbc_getLogs`
(`GET /v1/logs`) scans at most 1000 active blocks per call with optional `contract` /
`topic` filters, ≤ 256 logs per page and a cursor. A block whose file is missing or
tampered serves no logs and is listed in `unavailable_blocks` (HoS W3-F); the rest of
the range is served. Never treat a listed block as "no events".

## MCP (wave 3)

`mcp_bind` serves the `bbc-mcp` tools over this node's state at `POST /mcp`. It is off by
default and the bind must be loopback (checked by config validation and again by the
transport). Read tools mirror the RPC read methods. The only write tool relays an
already-signed transaction, and it is offered only when both `mcp_allow_writes` and
`rpc_allow_writes` are set. There are no signing, key, wallet or admin tools.

**Never put a reverse proxy in front of `/mcp`** (review W3-H, same reason as N3 under "RPC rate limits"; MCP has no proxied-listener mode):
MCP trusts that its callers are local. A same-host proxy that rewrites `Host` to
`localhost` would expose every MCP tool to the proxy's clients.

`bbc_getLogs` scans at most 64 MiB of events files or 100 ms per call (plus one block)
and returns `next_cursor` to resume. The chain lock is held only while it copies block ids
and receipts (review W3-A).

## Deferred (not in this change)

* Prometheus metrics; a multi-process devnet script (the in-process test covers the
  acceptance run).
* In-memory reorg snapshots are still full state clones (HoS L6); the JMT store replaces
  them.
* HoS review of 583fb6f, still open: N5 (restart PoW skip is height-scoped, not
  ancestry-scoped; local-disk trust), N6 (snapshot tx-index receipt not cross-checked
  against the block), N10 (logger writes stderr synchronously), N11
  (`bbc_getTransaction` reads the block file under the chain lock). Fixed in
  node-ops-r2: N1 (RateLimited bans; soak run2), N2, N3 (documented), N4, N7, N8
  (docs/DEPENDENCIES.md corrected), N9 (manual-peer re-dial without backoff). Fixed in
  node-ops-r3 (HoS review of 8c1ab00): R1 (bandwidth-bound honest sync), R2, R3, R4, R5,
  R6 (docs; the receipt itself is still not cross-checked, N6). Fixed in node-ops-r4
  (HoS review of 5ea783a): R2-a / R5-a (an IPv4-mapped IPv6 address is canonicalized to
  IPv4 before keying cool-downs and bans and in the loopback checks), R1-a, R1-b. Fixed
  in node-ops-r5 (HoS review of 079c3a6): R4N-c (IPv6 bans use the same /64 key as
  cool-downs, `bbc_p2p::policy::ip_key`), R4N-a (NAT64 `64:ff9b::/96` and IPv4-compatible
  `::a.b.c.d` canonicalize to the IPv4 host, also for netgroups), R4N-b (`ip_cooling` is
  never true for loopback). Fixed in node-ops-r6 (HoS review of 52a6a0c): R5N-a (NAT64 and
  compat map to IPv4 only for global IPv4), R5N-b (loopback is never IP-banned), R5N-c
  (pending-handshake per-IP cap keyed by `ip_key`), R5N-d (this /64 collateral is
  documented above). Open (INFO): R4-a (the log escape also escapes valid marks,
  punctuation and emoji; safe, only unreadable), R4N-e (the IBD sync peer is not covered
  by the 1/s `GetHeaders` limit, by design), R4N-f (bbc-rpc / bbc-mcp loopback checks do
  not canonicalize; fail closed, loopback-only binds).
* ASN-based netgroups, anchors and feeler connections; compact blocks.
* Per-identity (rather than per-connection) build budgets; the global budget bounds
  reconnect churn.
* Side-branch *bodies* stay on disk after their headers are evicted (bounded by what
  passed the PoW gate; pruning comes with the JMT store).
* Native modules emit no events yet; channel WASM re-execution (DECISIONS W3-5, W3-7).
* The testnet `min_chain_work` and checkpoint values (set at release).
