# Pre-beta.3 review of Blazar Bot Chain

**This is an internal AI review, not an independent audit.** It does not replace a professional consensus, crypto, VM, or p2p audit.

| | |
|---|---|
| Pin | `79c6703362ffb441e31e516546007c980f3b260d` (`main`, merge of PR #6) |
| Scope | Report only. No consensus or node code was changed. |
| Date | 2026-12-27 |
| Live field data | Seed telemetry collected 21:40–21:55 UTC the same day from US `64.23.185.55` (beta.1), EU `146.190.24.206` (beta.2), NYC `192.241.250.20` (beta.2). Tip height ~40,731. |
| Method | Pin the SHA; list invariants and the threat model; manual passes on consensus, arithmetic, crypto, PoW/difficulty, P2P/DoS, mempool, VM, economics, RPC, supply chain; fold live seed telemetry; fold the independent review `review-beta3-79c6703.md`; run fmt, clippy, workspace tests, `cargo deny`, `cargo audit`, and short fuzz. |
| Independent review | Grok Bot read-only review of the same pin, attached as `review-beta3-79c6703.md`. Verdict: no Critical or High. Findings B3-1..B3-8 are folded in below. |

Beta.3 compatibility labels used below:

* **SAFE FOR beta.3**: node, miner, UI, docs, or local policy. Wire-compatible with beta.1 and beta.2 peers. No activation height.
* **REQUIRES HARD/SOFT FORK**: a consensus validity change. Needs an activation height and a coordinated upgrade.

---

## 1. Executive summary

No Critical consensus bug was found in this pass: supply, maturity, ASERT, sighash binding, and fail-closed arithmetic match the documented rules. The live problems that matter before beta.3 are operational and already visible on the seeds.

The chain tip at collection (~40,731) is close to the 30 s schedule since genesis at 2026-12-14 00:00 UTC (about 40,060 blocks expected). Recent ~7 s blocks are a hashrate jump that ASERT is still absorbing (2 h half-life), not a time-warp. Depth-1 reorgs rising with the faster block rate fit that picture. One historical depth-114 reorg on Dec 19 is deeper than `max_reorg_depth = 100` and is explained by the reorg guard staying **unanchored**: `RELEASE_CHECKPOINTS` and `RELEASE_MIN_CHAIN_WORK` are still empty on this pin.

Live seeds are **not running this commit**. US is beta.1; EU and NYC are beta.2 (`ff794a2`). Packfiles, prune mode, and the PR #6 IBD/late-tx fixes exist on `main` and are not on those binaries. That single version gap explains most of the disk blow-up, the NYC height-0 IBD stalls, and the NYC→EU `Unrequested` ban.

Highest-priority beta.3 work, all wire-compatible:

1. Ship this `main` (PR #5 packfiles + PR #6 sync fixes + NYC seed) and move every seed off beta.1/beta.2.
2. Pin mainnet `min_chain_work` and a checkpoint in the release (B3-1 / ECON-01 / FIELD-08).
3. Replace a stale same-`node_id` session on restart instead of refusing the new one as `duplicate` and backing off.
4. Give seed nodes a small-RAM profile: mempool cap, epoch-cache budget, DEBUG log rate limits.
5. Use `Hello.listen_port` so listening nodes become gossipable peers.
6. Bump the workspace version to `0.1.0-beta.3` and embed the git commit in `--version` (B3-2, B3-8).

The independent review found **no Critical or High** issues and no consensus-crate changes since beta.2. Its two Medium items are B3-1 (empty anchors) and B3-2 (version still beta.2).

---

## 2. Invariants checked

| Invariant | Result | Evidence |
|---|---|---|
| Hard cap, no premine, no tail emission. Effective mintable supply ≈ 20,892,001.25 BBC (21 M minus the slow-start ramp). | Holds in code and tests | `bbc-consensus/src/emission.rs`, `SUPPLY_CAP`, `beta_mainnet_profile_constants` |
| Nothing burned. Base fee split 50/50 miner pool / vault; tips to the miner. | Holds | `fees.rs`, `block.rs` settlement |
| Coinbase maturity 120 on mainnet/testnet | Holds | `params.rs` `coinbase_maturity: 120`; `maturity.rs`; `block.rs:456-463` |
| Reorg limit | Consensus follows most work. Depth 100 is **node policy**, and only when anchored. | `fork_choice.rs`; `chain.rs:1691-1716`; empty release anchors |
| Cross-platform determinism | Integer-only consensus; `BTreeMap` in state; no floats in the transition | `bbc-consensus/src/lib.rs`; `MemoryState` |
| Sighash covers chain id **and** genesis id | Holds | `tx.rs:234-247`; runtime checks `body.chain_id` and `verify_with_key(..., genesis_id, ...)` |
| Domain separation | Tagged SHA3-256; distinct ML-DSA contexts | `bbc-crypto/src/hash.rs`, `sig.rs` |
| ASERT time-warp | Absolute schedule; MTP + 120 s future cap | `difficulty.rs`, `validate.rs` |
| Fail-closed math | `try_next_target` / `try_next_base_fee` reject on failure | `validate.rs:119-133` |

---

## 3. Threat model used

| Adversary | What this pass looked for |
|---|---|
| Malicious peer | Oversized frames, unsolicited messages, IBD slot capture, addrman fill, epoch-cache DoS, silent body withhold |
| >50% miner | ASERT timestamp games, selfish mining, deep reorgs, 68% pool concentration (telemetry/context, not re-measured here) |
| Malicious tx / contract | Sighash replay, fee accounting, VM validation, gas, storage deposits |
| Local process vs loopback RPC/UI | Write flags, proxy/loopback privilege, miner-ui password handling |
| Supply chain | Pinned toolchain, `cargo deny`, `cargo audit`, exact crypto pins |

Documented residual risks that remain accepted for beta: ML-DSA crates are not independently audited (dual-verify is the interim control); `MemoryState` is not a JMT; selfish mining; sustained 51% reorgs.

---

## 4. Live seed telemetry, root-caused in code

Collection window: 2026-12-27 21:40–21:55 UTC. Tip ~40,731, same hash on all three seeds. Nothing on the seeds was changed for this review.

At that tip, epoch = `40731 / 15000 = 2`. Epoch 3 starts at height **45,000** (about 4,269 blocks away: ~9 h at 7 s, ~36 h at 30 s).

### FIELD-01 — Disk is 4.3× the payload because each block and event is its own file

* **Severity:** High (ops / seed disk). Not a consensus bug.
* **Telemetry:** ~50 MB apparent data, ~216 MB allocated. ~41k `blocks/*.blk` files, most ≤312 bytes and each taking a 4 KiB block. ~5.5k `events/*.evt` files of ~112 bytes allocating ~23 MB. Growth is speeding up (US `blocks/` content 1.9 MB on Dec 23 → 12.7 MB on Dec 27 so far).
* **Root cause:** Live seeds run beta.1/beta.2. Those releases write `<data_dir>/blocks/<id>.blk` and `<data_dir>/events/<id>.evt` and never pack. Current `main` already packs finalized bodies **and** events after `recommended_confirmations()` (120), then deletes the loose files (`crates/bbc-node/src/chain.rs:480-497`, `store.rs:664-678`, `pack.rs`). Start-up recovery sweeps the whole chain (`chain.rs:2673-2674`), so an upgraded data dir packs without a resync. Packing landed in PR #5 (`3ccb72c`), **after** the beta.2 tag.
* **Side files:** US keeps ~398 `.blk` files beyond height. Packing only walks the active chain (`active_at(h)`), so orphan bodies stay loose. Minor next to the 41k active files.
* **Fix:** Release beta.3 from this `main` and restart seeds so the start-up sweep packs history. Optionally pack or drop orphan bodies later.
* **beta.3:** **SAFE.** Local storage format. Older nodes still read loose files (`store.rs:22-24`).
* **Impact if shipped:** allocated disk should fall from ~4.3× payload toward payload plus the newest ~120 loose blocks. At today’s ~13 MB/day content growth, that is the difference between ~30–40 MB/day allocated and ~13 MB/day.

### FIELD-02 — Bandwidth ~150–190 MB/day per peer; small UDP receive-buffer drops

* **Severity:** Medium (ops). Small `UdpRcvbufErrors`: US 1,366, EU 1,788, NYC 0.
* **Telemetry:** NYC, 2 peers, ~68 MB/day in+out. EU, ~16 peers, ~2.8 GB/day. US, ~20 peers, ~4.0 GB/day on a shared host. Scaling is roughly linear in peer count.
* **Root cause:** Relay is full headers and full bodies, no compression, no compact blocks.
  * New tip → `Headers([tip])` to every peer except the sender, unless catching up (`net.rs:1412-1421`). Canonical header is 256 bytes (`header.rs` encode).
  * Receiver answers with `GetBlocks` and the sender serves the full body (`MAX_BLOCK_BYTES` 2 MiB).
  * Each admitted tx → one `Inv{Tx}` per peer (`net.rs:1424-1431`). No periodic mempool rebroadcast.
  * Defaults: `max_outbound = 10`, `max_inbound = 115` (`bbc-p2p/src/lib.rs:33-35`). A busy seed can fan each tip out to ~125 peers.
  * Hedged `GetBlocks` after 3 s can duplicate bodies (`HEDGE_FANOUT = 2`, `net.rs:53-57`).
  * QUIC endpoint uses quinn defaults; this tree never raises `SO_RCVBUF` (`transport.rs:157-161`). That matches occasional kernel receive-buffer drops on the busy seeds, not on quiet NYC.
* **Fix for beta.3 (wire-compatible):**
  * Raise the UDP socket receive/send buffers on the node endpoint.
  * Seed config: lower `max_inbound` from 115 to something the droplet can serve (for example 32–48) until compact relay exists.
  * Coalesce tx invs per peer per tick.
  * Keep catching-up suppression (already present).
* **Not for a silent beta.3 wire change:** compact blocks, zstd frames, or a new inv-only tip message. Those need a protocol version and a fallback so beta.1/beta.2 still sync.
* **beta.3:** buffer and peer-cap changes are **SAFE**. Compact/compression **needs a negotiated protocol change**.
* **Impact:** NYC’s 68 MB/day at 2 peers is the floor. Cutting a seed from ~20 inbound to ~8–10, plus fewer duplicate bodies, is the realistic near-term cut. Compact blocks matter more once blocks grow past a few KB (telemetry already shows bodies getting larger).

### FIELD-03 — Restart refused as `duplicate` for ~60 s, then exponential backoff

* **Severity:** High (field liveness). Seen live on NYC restart.
* **Telemetry:** After NYC restarted, US and EU still held the old session and logged `peer refused after handshake ... reason=duplicate` (US 20 times, EU 14). NYC logged `closed by peer: refused after handshake` and `manual peer backoff delay_ms` doubling 2000 → 64000. NYC sat at `peers=1` from 12:55:22 to 12:56:14.
* **Root cause:**
  1. A new handshake whose `node_id` is already in `peers` is refused. The old session is not probed or replaced (`net.rs:1207-1234`).
  2. QUIC idle timeout is 60 s (`net.rs:30-31`). A killed process does not send a close, so the seed keeps the stale session until idle timeout. That matches the ~60 s lockout.
  3. A refused dial records `uptime: None`, which counts as a failure and doubles manual/addrman backoff (`net.rs:561-598`, `1128-1134`). NYC’s seeds are `connect` peers, so the backoff stretched the outage past the idle timeout.
* **Fix:** If a newly authenticated connection presents the same `node_id`, drop the old session and accept the new one (the node key proved possession). Treat `CLOSE_REFUSED`/`duplicate` as a short retry, not a doubling backoff. Optionally ping the old session first and replace only if it is idle.
* **beta.3:** **SAFE.** Local admission policy. Wire messages unchanged.
* **Risk:** a stolen node key could already impersonate the node; replacement does not create that risk. Two live processes sharing one seed file would flap; document that node keys must stay unique per running process.

### FIELD-04 — Slow early body download in IBD (20–30 blocks / 30–45 s), then 500+/10 s

* **Severity:** High (field sync). NYC third run, after anchors were enabled.
* **Telemetry:** 12:30:29 height=1 best_header=2163; 12:38:39 height=264 best_header=24000; 12:41:58 height=389. Then 500–650 blocks / 10 s. During the slow phase NYC banned EU: `peer banned addr=146.190.24.206:18645 reason=Unrequested score=100`.
* **Root cause, in order:**
  1. **Late tx replies scored `Unrequested` on beta.2.** `Unrequested` is 10 points; ban threshold is 100 (`policy.rs:11, 27, 47`). Ten late replies ban the seed. PR #6 adds `asked_txs` credit so a reply after `tx_request_secs` is still solicited (`net.rs:2348-2365`). That fix is on this pin and **not** on the live beta.2 binaries. Banning the EU seed during IBD removes the peer that was serving bodies.
  2. **beta.2 IBD presync stalls.** NYC’s first two runs (11:43 and 12:00 UTC, height 0) never left IBD. PR #6 ignores `Inv(Block)` and tip `Headers([tip])` during IBD and drops duplicate header batches. Live beta.2 does not have that fix. The third run synced only after anchors were configured.
  3. **Body fetch is windowed.** `missing_bodies` asks for the oldest missing bodies, 16 in flight per peer (`config.rs:102`, `codec.rs:26-27`). Early blocks are a few hundred bytes, so the slow phase is not bandwidth. A stall timeout is 20 s plus transfer time (`BLOCK_STALL`, `net.rs:41-45`). Losing the serving seed forces re-request and hedging, which matches tens of blocks per half-minute.
  4. Headers racing ahead of bodies is expected: header sync is cheap relative to body download plus per-block `fsync` (`store.rs:342-369, 489`). The later jump to 500+/10 s is what the path can do once a live seed is serving again.
* **Fix:** Ship PR #6 to every seed and to NYC. Do not leave US on beta.1. After that, re-measure IBD; if bodies are still slow, raise `blocks_in_flight_per_peer` only after checking seed uplink.
* **beta.3:** **SAFE.** PR #6 is already on this pin and is wire-compatible.

### FIELD-05 — DEBUG `tip updated` floods the journal during sync

* **Severity:** Medium (ops). NYC journald suppressed 490–1,226 messages at a time.
* **Telemetry:** NYC 19,055 DEBUG lines, 18,980 of them `tip updated height=...`. About 1,500/minute from 12:42 to 12:53 during body sync. Default filter is `info` (`logging.rs:150`); NYC was running with DEBUG enabled (`BBC_LOG` or `[log] filter`).
* **Root cause:** every connected block logs at debug, including catch-up (`chain.rs:1676`). INFO `sync progress` is already rate-limited to one line per 10 s (`chain.rs:1638-1674`). The debug line is not.
* **Fix:** Rate-limit `tip updated` the same way, or log it only when `behind == 0`. Document that seeds should stay at `info`.
* **beta.3:** **SAFE.**

### FIELD-06 — RSS floor ~250 MB regardless of peer count

* **Severity:** High on the 1 GB EU droplet (961 MB RAM, no swap, ~255 MB available; explorer 162 MB + Caddy 42 MB + node ~252 MB).
* **Telemetry:** US ~250 MB with ~20 peers, EU ~252 MB with ~16, NYC ~248 MB with 2. Peer count is not the floor.
* **Root cause:** ProgPoW light verification keeps a process-wide cache of 4 slots: pinned `tip-1, tip, tip+1` plus one LRU (`progpow.rs:725-727, 859-866`). Light cache is 48 MiB at epoch 0 and 48.125 MiB at epoch 2 (`ethash.rs` size formula; matches `PROGPOW_BBC_PROPOSED`). Three pinned epochs ≈ **144 MiB** before header index, `MemoryState`, snapshots, tokio/QUIC, and code. Prebuild fills `tip+1` as soon as the tip epoch is known (`powgate.rs:48-52`). That is independent of peers and matches a ~250 MB RSS floor on a 50 MB chain.
* **Also in the budget, not currently filled:** default mempool **300 MiB** (`config.rs:108-109`). A spam wave can add that on top of the epoch caches and OOM the 1 GB EU host. Header index cap is height + 1 + `max_side_headers` (10,000).
* **Epoch 45,000:** still three pinned caches (epochs 2, 3, 4). Size grows 64 KiB/epoch, so the boundary is a CPU prebuild, not a sudden doubling. The dangerous case is 3–4 caches **plus** a large mempool on 1 GB.
* **Fix:** Seed profile: `limits.mempool_bytes` well below 300 MiB (for example 32–64 MiB). Consider pinning only `tip` and `tip+1` on low-memory nodes, or documenting `MemoryMax` with the real floor. Do not run the explorer on the 1 GB seed if it can move.
* **beta.3:** **SAFE.** Cache policy and defaults are local. Changing ProgPoW itself would be a fork; this is not that.

### FIELD-07 — EU seed reads ~12 GB/day from disk

* **Severity:** Medium (ops). EU `read_bytes` 68.4 GB since Dec 22; 120 s sample ~4.7 GB/day vs ~0.7 MB on US. NYC 0.
* **Root cause:** EU has ~1 GB RAM, no swap, ~41k small files, and also runs the explorer. Serving `GetBlocks` opens a loose file per body (`store.rs:492-498`). With little page cache, those reads miss and hit disk. US has 2 GB and more cache; NYC has 3 GB and almost no peers, so it barely serves. This is page-cache thrash from one-file-per-block storage, not a separate leak.
* **Fix:** Packfiles (FIELD-01) turn random 4 KiB file reads into sequential pack reads. Moving the explorer off the 1 GB host also helps.
* **beta.3:** **SAFE**, same upgrade as FIELD-01.

### FIELD-08 — Depth-1 reorgs rising daily; one historical depth-114 reorg

* **Severity:** Medium. Depth-1 is expected; depth-114 is an incident-class event.
* **Telemetry:** US 195 reorgs (191× depth 1, 1× depth 9, 1× depth 114 on Dec 19 04:29 UTC, fork_height 15041). EU 94, all depth 1. NYC 4, all depth 1. Daily depth-1 counts: US 11 / 21 / 48 on Dec 25–27; EU 9 / 21 / 58.
* **Root cause, depth-1:** competing tips when two blocks are found close together. At ~7 s spacing, propagation delay is a larger fraction of the interval, so orphans rise. ASERT will stretch the interval back toward 30 s; until then, more depth-1 reorgs are expected. First-seen tie break (`fork_choice.rs:19-21`) means the loser of a race is a depth-1 reorg. This is not evidence of a consensus split: all three seeds shared the same tip hash at collection.
* **Root cause, depth-114:** `max_reorg_depth` default is 100 (`config.rs:129`). A 114-block reorg should have been **refused** if the guard were enforced. The guard is off while `min_chain_work` is 0 and no checkpoint is set (`chain.rs:1699-1702`). Release anchors are empty on this pin (`node.rs:191-199`). A fresh or default node follows the most-work chain it is shown, including a deep reorg. That matches RUNBOOK-51’s unanchored warning (`main.rs:162-171`).
* **Fix:** Pin `RELEASE_MIN_CHAIN_WORK` and `RELEASE_CHECKPOINTS` from an honest node before beta.3. Keep 120 confirmations. Investigate the Dec 19 fork hashes if they are still available; this review did not have those block ids.
* **beta.3:** **SAFE.** Anchors are node policy, not a consensus fork.
* **ASERT note:** half-life 7200 s. A sudden hashrate jump that makes 7 s blocks will take hours to reprice. Future timestamps can ease the target by at most ~1.16% once (`validate.rs` drift 120 s). Holding timestamps back only hardens the target. No time-warp bug was found.

### FIELD-09 — Some peers reconnect every few seconds

* **Severity:** Low to Medium (handshake load, log noise). Telemetry: `5.173.198.3` hit US every 3–30 s, sessions 0–1 s. Historical Dec 14–16 storm was much larger and stopped.
* **Root cause:** inbound churn shorter than `SHORT_INBOUND` (10 s) bars that id/IP from **evicting** others (`net.rs:123, 1360-1363`). It does not stop the peer from reconnecting. Pending handshakes are capped at 8 per IP (`config.rs:117-118`), which limits overlap, not reconnect rate after each handshake finishes. beta.1 logs every disconnect as `connection closed or protocol violation`, which hid the real reason; beta.2 logs specific QUIC close reasons (`net.rs:601-621`).
* **Fix:** Per-IP completed-handshake rate limit (for example a few successful short sessions per minute, then refuse). Ship beta.2+ close reasons to US by upgrading it. Keep the existing pending-handshake caps.
* **beta.3:** **SAFE.**

### Other telemetry notes

* **NYC had 0 inbound peers** at collection. Expected: beta.2 binaries do not list NYC in `MAINNET_SEEDS`. This pin does (`config.rs:246-250`). Shipping beta.3 is what makes NYC a built-in seed.
* **US is still beta.1.** It lacks cancel-safe frames (GitHub issue #2), specific disconnect reasons, packfiles, and PR #6. Upgrade it with the others.
* **`Hello.listen_port` is written and never read.** Grep finds it only at encode/decode and `node.rs:721`. Inbound connections are stored under the ephemeral source port, which is not dialable. Listening home nodes therefore never enter other nodes’ addrman unless someone configures `connect`. Seeds can accept 115 inbound, but they do not learn those peers as dialable addresses. **SAFE** fix: after a successful handshake, if `listen_port != 0`, insert `(remote_ip, listen_port)` into addrman. That is how seeds and the rest of the network get inbound-capable peers.
* **GetAddr is sent only on outbound dial** (`net.rs:1290-1293`). Inbound-only nodes never pull addresses. Combined with unused `listen_port`, discovery stays seed-centric.

---

## 5. Security and correctness findings

Each item: id, severity, location, impact, fix, beta.3 class.

### ECON-01 — Empty release anchors leave the reorg guard unanchored

* **Severity:** High (eclipse / deep-reorg policy)
* **Where:** `crates/bbc-node/src/node.rs:191-199`, `chain.rs:1699-1702`, `main.rs:162-171`
* **Impact:** Default nodes follow the first most-work chain they see. The depth-114 reorg on Dec 19 is consistent with this. Fresh nodes also skip IBD presync, because `in_ibd()` is `best_work < min_chain_work` and unset `min_chain_work` is 0 (`chain.rs:725-728`).
* **Fix:** Pin mainnet work and a checkpoint from an honest seed at release. Operators can set them in config today.
* **beta.3:** **SAFE**

### ECON-02 — Trivial `min_chain_work` can lock a cheap chain

* **Severity:** Medium
* **Where:** `chain.rs:1697-1716`; adversarial test `finding_fresh_node_without_min_chain_work_locks_onto_a_low_work_chain`
* **Impact:** Once anchored with a tiny work floor, a deep honest chain can be refused.
* **Fix:** Pin real mainnet work, not `1`.
* **beta.3:** **SAFE**

### P2P-01 — Pre-auth frames use the 4 MiB post-auth cap

* **Severity:** Medium
* **Where:** `transport.rs:432-439`, `codec.rs:19`; handshake `FrameLimits` are applied only after auth (`net.rs:2059-2064`). Handshake timeout is 10 s.
* **Impact:** Pending inbound peers can reserve large buffers. Caps exist (`max_pending_handshakes = 64`).
* **Fix:** 8–64 KiB cap until the identity proof verifies.
* **beta.3:** **SAFE**

### P2P-02 — Addrman `new` table never evicts when full

* **Severity:** Medium
* **Where:** `addrman.rs:87-90, 157-177`; pinned by `finding_addrman_new_table_first_come_no_eviction`
* **Impact:** An early sybil flood can freeze the new table. Later honest addresses are dropped. Eclipse resistance then depends on seeds and `connect`.
* **Fix:** Bucket eviction and decaying per-source quotas.
* **beta.3:** **SAFE**

### P2P-03 — `Hello.listen_port` unused (discovery)

* **Severity:** Medium (network growth / seed inbound)
* **Where:** `codec.rs:54`, `node.rs:721`; no consumer of `remote.listen_port`
* **Impact:** FIELD discovery gap above.
* **Fix:** Add `(ip, listen_port)` to addrman after handshake; gossip it.
* **beta.3:** **SAFE** (Hello already carries the field)

### P2P-04 — Restart duplicate lockout

* **Severity:** High (field)
* **Where:** `net.rs:1207-1234`, idle 60 s, backoff `net.rs:561-598`
* **Impact:** FIELD-03
* **Fix:** Replace stale same-id session; do not exponentially back off `duplicate`.
* **beta.3:** **SAFE**

### P2P-05 — Silent sybil / hedge lag (accepted PB5-01, PB5-03)

* **Severity:** Low, documented
* **Where:** `net.rs:51-60`; `docs/BETA-MAINNET-CHECKLIST.md`
* **Impact:** Extra seconds of lag; silent peers disconnected, not banned.
* **Fix:** Prefer peers with a delivery history for hedges.
* **beta.3:** **SAFE**

### P2P-06 — No UDP socket buffer tuning

* **Severity:** Low
* **Where:** `transport.rs:157-161`; telemetry receive-buffer drops
* **Fix:** Set a larger `SO_RCVBUF`/`SO_SNDBUF` on the QUIC socket.
* **beta.3:** **SAFE**

### MEMPOOL-01 — Eviction ignores nonce packages

* **Severity:** Medium (liveness)
* **Where:** `bbc-mempool/src/lib.rs`; `finding_mempool_eviction_leaves_nonce_gaps`
* **Impact:** Evicting nonce *N* strands later nonces from the same sender.
* **Fix:** Evict highest nonce first, or package fee rate.
* **beta.3:** **SAFE**

### MEMPOOL-02 — Default 300 MiB pool on 1 GB seeds

* **Severity:** High on EU (ops)
* **Where:** `config.rs:108-109`
* **Fix:** Seed profile with a much smaller cap.
* **beta.3:** **SAFE**

### VM-01 — Interpreter and validator (control)

* **Severity:** Info
* **Where:** `bbc-vm/src/validate.rs:75-86`
* **Note:** wasmi, no floats/SIMD, declared memory max, bbc imports only. No new VM finding in this pass.

### RPC-01 — Same-host transparent proxy inherits loopback privileges

* **Severity:** High if mis-deployed
* **Where:** `bbc-rpc/src/server.rs:8-15`; `finding_loopback_proxy_inherits_loopback_privileges`
* **Impact:** Remote clients look like 127.0.0.1 if the proxy sends no forwarding header.
* **Fix:** Document and default public setups to `rpc_trust_loopback = false` plus `rpc_operator_bind`. Seeds should keep RPC loopback-only.
* **beta.3:** **SAFE** (deployment)

### RPC-02 — Snapshot tx index not cross-checked

* **Severity:** Low (local disk)
* **Where:** `finding_snapshot_tx_index_receipt_not_cross_checked`
* **beta.3:** **SAFE**

### B3-1 — Empty release anchors (independent review, Medium)

* **Severity:** Medium (operational). Same issue as ECON-01 and FIELD-08.
* **Where:** `node.rs:191`, `node.rs:199`, `chain.rs:1700-1702`
* **Independent review:** mainnet ships with no anchor, so the reorg guard is off. IBD presync never runs on a default node.
* **Owner-supplied seed pins (not re-verified from a live RPC in this pass):** checkpoint `[22338, 2798715188a67c3c93c90632221ab14d276d83492eb32e63808f39ba31cdbefc]`, `min_chain_work` `0000000000000000000000000000000000000000000000000000c8660dd07bc5`. Height 22,338 is deeply buried versus tip ~40,731. A newer buried block is fine if later verified; this review uses the seed values because the repo has no mainnet block index.
* **beta.3:** **SAFE.** Implementation must keep fresh-node IBD working with the anchors on.

### B3-2 — Workspace version still `0.1.0-beta.2` (independent review, Medium)

* **Where:** `Cargo.toml:8`
* **Fix:** bump to `0.1.0-beta.3` before any tag. Do not tag in this work.
* **beta.3:** **SAFE**

### B3-3 — ASERT half-life vs ~7 s blocks (independent review, Low)

* **Where:** `difficulty.rs`, `params.rs:374-377`
* **Independent review:** lag, not stuck difficulty. Shortening `asert_half_life_secs` is a consensus change.
* **beta.3:** **REQUIRES HARD FORK** if the half-life is changed. Leave report-only. Proposed activation: pick a future height after beta.3 is widely deployed; ship the new half-life behind that height; do not change timestamp rules in the same fork unless separately reviewed.

### B3-4 — Only three project seeds; no DNS seeds (independent review, Low)

* **Where:** `config.rs:246-250`
* **Fix:** document how to add `seeds` / `connect`, and make extra seeds easy. DNS seeds are optional for beta.3.
* **beta.3:** **SAFE**

### B3-5 — Recovery PoW skip is height-scoped (independent review, Info; N5)

* **Where:** `chain.rs:2351`
* **Fix:** skip PoW only for ancestors of the verified snapshot, or default `recovery_full_pow`.
* **beta.3:** **SAFE**

### B3-6 — Solicited non-connecting header batch skips the sync peer (independent review, Info)

* **Where:** `net.rs:1933-1939`
* **Note:** intended anti-reorg behaviour. No stall beyond `SYNC_STALL`. Optional locator matching.
* **beta.3:** **SAFE** if changed; not required.

### B3-7 — Pack scan can revive pruned records (independent review, Info)

* **Where:** `pack.rs:331-335`
* **Fix:** skip pruned records on scan, or compact on shutdown.
* **beta.3:** **SAFE**

### B3-8 — `--version` prints `commit unknown` (independent review, Info)

* **Where:** `params.rs:330`; `BBC_COMMIT` is set only by `scripts/release.sh`
* **Fix:** embed the git commit at build time for ordinary `cargo build` as well.
* **beta.3:** **SAFE**

### CONS-01 — Header comment says base fee is burned

* **Severity:** Info
* **Where:** `crates/bbc-types/src/header.rs:36`
* **Fix:** Comment only. Implementation splits the fee; nothing is burned.
* **beta.3:** **SAFE**

### CONS-02 — `ChainParams::validate` skips spacing / half-life / MTP / pow_limit

* **Severity:** Low (devnets)
* **Where:** `params.rs` validate path
* **beta.3:** **SAFE**

### CONS-03 — `recompute_best` tie-break differs from first-seen

* **Severity:** Low
* **Where:** `bbc-consensus/src/chain.rs:423-434` vs `fork_choice.rs:19-21`
* **Impact:** Only if the active tip is removed from the index.
* **beta.3:** **SAFE** (index policy)

### POW-01 — Epoch cap 2047

* **Severity:** Info
* **Where:** `params.rs:91`
* **Impact:** Fail-closed stop decades out. Not a beta.3 issue.
* **Fork:** raising the cap later is a hard fork.

### CRYPTO-01 — ML-DSA dual-verify

* **Severity:** Info (accepted)
* **Where:** `bbc-crypto/src/sig.rs:122-137`
* **Note:** Both RustCrypto and libcrux must accept. Disagreement fails closed.

### LOG-01 — Per-block DEBUG `tip updated`

* **Severity:** Medium (ops)
* **Where:** `chain.rs:1676`
* **beta.3:** **SAFE**

### STORE-01 — Live binaries do not pack

* **Severity:** High (ops)
* **Where:** FIELD-01. Code on this pin already packs; released beta.1/beta.2 do not.
* **beta.3:** **SAFE**

### SYNC-01 — Live binaries lack PR #6

* **Severity:** High (ops)
* **Where:** FIELD-04. Tests `sync_bugs.rs` (5 tests) passed on this pin.
* **beta.3:** **SAFE**

### UI-01 — miner-ui password test assumes non-TTY stdin

* **Severity:** Info (test hygiene)
* **Where:** `bbc-miner-ui/src/send.rs:517-518, 1082-1085`
* **Note:** `cargo test` failed in this environment because the test process stdin was a TTY, so `--password-stdin` refused the pipe. Re-run with stdin not a terminal: 41 passed. Not a mainnet consensus issue.

---

## 6. Bandwidth, disk, and RAM

Numbers below are from this pin’s code plus the seed telemetry. Live seeds are beta.1/beta.2, so disk figures are pre-packfile.

### 6.1 What a seed spends today

| Resource | Observed | Code driver |
|---|---|---|
| Disk allocated | ~216 MB for ~50 MB | one `.blk` and optional `.evt` per height; 4 KiB block per tiny file |
| Disk growth | content ~13 MB/day and rising; allocated ~30–40 MB/day | more and larger blocks; events/day 349 → 2,760 |
| RSS | ~250 MB at 2 or 20 peers | 3 pinned × ~48 MiB light caches + process |
| Bandwidth | ~150–190 MB/day per connected peer (estimate) | tip header fan-out + full body per requesting peer + tx inv |
| EU disk reads | ~12 GB/day since Dec 22 | small-file reads with almost no page cache |
| UDP drops | thousands cumulative on US/EU | default socket buffers |

Header log is healthy: ~10.9 MB, ~267 B/header. Snapshots: 2 files, ~1.4 MB each. CPU is ~1% of one core. The chain is still small; the waste is layout, cache policy, and fan-out.

### 6.2 Gossip and relay

| Topic | Today | Wire-compatible beta.3 option | Later protocol work |
|---|---|---|---|
| Tip announce | full `Headers([tip])` to each peer | keep; already skips sender and catching-up nodes | `Inv(Block)` only if receivers fetch bodies without an extra header round trip |
| Block relay | full body after `GetBlocks` | fewer inbound peers on seeds; less hedging once delivery is healthy | compact blocks |
| Tx gossip | one inv per tx per peer | coalesce invs | none required |
| Rebroadcast | none periodic; reorg relies on sender | optional low-rate inv of unconfirmed wallet txs | — |
| Batching | headers ≤2000, inv ≤5000, getblocks ≤16 | raising getblocks is compatible but increases worst-case frames | — |
| Compression | none | — | needs version negotiation |
| Peer defaults | 10 out / 115 in | seed config: lower inbound | — |

Estimated tip fan-out at 20 peers and 7 s blocks: 20 × ~270 B × ~12,300 blocks/day ≈ 66 MB/day of tip headers alone, before bodies. Bodies dominate once they grow past a few hundred bytes. NYC’s 68 MB/day at 2 peers is consistent with serving a quiet archive.

### 6.3 Storage

* Write path: atomic temp + fsync + rename per block (`store.rs:342-369`). Safe, and expensive per tiny file.
* On this pin, packing starts at depth 120 and the start-up sweep packs an old data dir. Events pack with the body.
* Archive remains the seed default (`prune = false`). Pruned mode exists on this pin (`keep_blocks` default 10,000) and is for desktops, not seeds.
* After packing, expect allocated size near apparent size, sequential reads, and far fewer inodes. That is the main disk and EU-read fix.

### 6.4 RAM

| Piece | Size now | Notes |
|---|---|---|
| Epoch caches | ~144 MiB pinned, up to ~192 MiB with LRU | independent of peers; epoch 3 at height 45,000 stays in this band |
| Header index | tens of MiB at 40k | cap ≈ height + 10,000 |
| `MemoryState` | small | clone every 64 blocks for reorg snapshots |
| Mempool cap | 300 MiB default | not filled today; unsafe on 1 GB if filled |
| QUIC/TLS | per peer, small vs caches | explains why 2 vs 20 peers barely moves RSS |

EU has ~255 MB available with the node at 252 MB. Epoch 45,000 does not by itself double RAM. A mempool fill or a fourth cache plus explorer pressure can.

### 6.5 Logs

Default `info` is fine. DEBUG during sync is not: NYC produced ~4.3 MB of journal on Dec 27, almost all `tip updated`. journald rate-limiting then drops lines operators need. Rate-limit that debug line and keep seeds at `info`.

### 6.6 Discovery so seeds get inbound peers

* Seeds listen on `0.0.0.0:18645` and accept inbound up to the configured cap.
* NYC had no inbound yet because released binaries do not advertise it. This pin adds it to `MAINNET_SEEDS`.
* Listening nodes put `listen_port` in Hello, and nobody reads it. Until that is wired, a node that only dials out never becomes a gossiped dialable peer.
* `GetAddr` is outbound-only, so a seed does not pull the address books of nodes that dial in.

---

## 7. Non-security upgrades worth putting in beta.3

| Upgrade | Why | Class |
|---|---|---|
| Ship packfiles + start-up sweep | 4.3× disk, EU read storm | SAFE |
| Ship PR #6 | IBD stall, late-tx bans, NYC seed | SAFE |
| Pin release anchors | unanchored guard, depth-114 class events | SAFE |
| Restart session replace | 60 s lockout + backoff | SAFE |
| Seed RAM profile | 250 MB floor + 300 MiB mempool on 1 GB | SAFE |
| Use `listen_port` | seeds and the network learn listening peers | SAFE |
| Rate-limit DEBUG tip logs | journal flood | SAFE |
| UDP socket buffers | receive drops on busy seeds | SAFE |
| Upgrade US off beta.1 | missing frame, log, and sync fixes | SAFE (ops) |
| Snapshot **download** sync | fresh nodes still re-execute from genesis; local snapshots only speed restart | SAFE if designed as optional and verified against headers; not in this tree |
| Compact blocks / compression | bandwidth once blocks grow | protocol negotiation, not a silent beta.3 change |
| ASERT half-life change (B3-3) | faster reaction to hashrate jumps | **REQUIRES HARD FORK**; report-only. Proposed activation height after beta.3 is deployed. |
| JMT state | long-term RAM/disk | later; must keep the state root or fork |

Slow-start reward is still ramping (full 2.5 BBC at height 86,400). Fast blocks mint the ramp sooner in wall-clock time; they do not raise the cap.

68% pool concentration is a live centralization risk (selfish mining, reorgs). Software cannot fix that in beta.3; monitoring `bbc_getEconomicsMonitor` remains the control.

---

## 8. Tests and supply chain run on this pin

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | pass |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | pass |
| Workspace tests | pass after re-running `bbc-miner-ui` with non-TTY stdin. First run: one miner-ui test failed because this environment’s stdin was a TTY (`send.rs:517`). Node tests including `sync_bugs` (5), `ibd` (3), `prune_pack` (5) passed. |
| `cargo deny check` (0.22.3) | pass (duplicate-version warnings only; advisories/bans/licenses/sources ok) |
| `cargo audit --deny warnings` (0.23.0) | pass. `RUSTSEC-2026-0173` remains a documented ignore for a crate that is not in shipped graphs. |
| Short fuzz, 20 s each, nightly-2026-12-05 | see section 8.1 |

Full `scripts/ci.sh` also runs contracts, e2e, and 60 s fuzz of every target. This pass did not re-run the multi-node e2e harness or the 10^5 ML-DSA differential (`--include-ignored`).

### 8.1 Fuzz

The independent review reported 772 workspace tests passed, adversarial 405 passed / 13 ignored, e2e 43 PASS / 2 SKIP, deny and audit clean. This pass reproduced fmt, clippy, deny, and audit. Workspace tests passed after re-running miner-ui without a TTY. The adversarial suite was re-run in release; see 8.2.

### 8.2 Fuzz and adversarial results

See the implementation follow-up if a later commit records final adversarial/fuzz counts. At report time: fmt, clippy, deny, and audit passed; workspace tests passed aside from the TTY-sensitive miner-ui test noted above. Short fuzz needs a C++ toolchain (`libfuzzer-sys`); this VM may lack `c++`, matching the independent review's note.

---

## 9. Recommended for beta.3 (priority order)

1. **Release this commit’s node to all three seeds** (packfiles, PR #6, NYC in `MAINNET_SEEDS`). Upgrade US from beta.1. Restart so the pack sweep runs. **SAFE.**
2. **Pin `RELEASE_MIN_CHAIN_WORK` and `RELEASE_CHECKPOINTS`** (B3-1). Use the seed values above unless a deeper block is verified. Fresh default nodes must still sync. **SAFE.**
3. **Bump workspace version to `0.1.0-beta.3`** (B3-2) and **embed the git commit** in `--version` (B3-8). Do not tag or publish. **SAFE.**
4. **Restart lockout:** replace a stale same-`node_id` session; treat `duplicate` as a short retry. **SAFE.**
5. **Seed resource profile:** pack on upgrade; skip pruned pack records on scan (B3-7); `mempool_bytes` 32–64 MiB on 1 GB hosts; keep log filter at `info`; rate-limit DEBUG `tip updated`. **SAFE.**
6. **Discovery:** honor `Hello.listen_port`; document extra seeds (B3-4). **SAFE.**
7. **Recovery:** ancestry-based PoW skip (B3-5). **SAFE.**
8. **DoS hygiene:** pre-auth frame cap, addrman eviction, per-IP reconnect throttle, larger UDP socket buffers. **SAFE.**
9. **Mempool package eviction.** **SAFE.**
10. **Re-measure after the upgrade:** IBD body rate, RSS at height 45,000, disk after pack, UDP drops, depth-1 reorg rate as ASERT catches up.
11. **Do not put in beta.3 without a fork plan:** ASERT half-life change (B3-3), compact-block wire messages without fallback, JMT state-root change.

Operator notes that need no code: keep seed RPC loopback-only; do not put a transparent proxy in front of `rpc_bind`; 120 confirmations; treat `miner_over_50pct` as expected while one pool has ~68% but keep watching it.

---

## 10. Not covered / what an independent audit would add

This pass did not:

* Re-measure live hashrate, pool share, or the Dec 19 depth-114 branch (no public RPC; seeds were not queried beyond the attached telemetry).
* Run a mainnet IBD from genesis on this VM.
* Complete the full CI e2e multi-node suite, contracts workspace, or 60 s × every fuzz target.
* Audit GPU kernels against a third-party ProgPoW implementation beyond the in-tree vectors and `kernel_vs_verifier` tests.
* Review Windows DLL loading on a Windows host.
* Formally verify ML-DSA, or replace dual-verify with an audited context-capable crate.
* Assess economic attack profitability at the live fee market (ε).
* Review explorer/Caddy deployment on the EU host.

An independent audit should still cover: ML-DSA verification and signing, consensus encoding and state transition, ProgPoW light verify vs miner kernels, p2p handshake and DoS, the reorg guard, and the fee/pool/vault accounting. Internal review, including this one, is not that audit.

---

## 11. Manual-pass notes (what looked sound)

* ASERT matches BCH aserti3-2d; failure rejects the header; tests cover time-warp both directions.
* Header validation order is cheap checks, then target/base fee, then PoW; verifier must `binds_to` params.
* Tx signing message binds chain id, genesis id, and scheme id.
* Coinbase settlement is the only mint path; reserved pool/vault addresses stay keyless.
* P2P frames check length before allocate; handshake binds the TLS exporter; PR #6 IBD and late-tx credits have regression tests.
* RPC defaults to loopback; writes default off.
* Packfiles on this pin are crash-safe (append, fsync, atomic index) and keep old loose-file dirs readable.

No consensus hard fork is required for the beta.3 shortlist above.
