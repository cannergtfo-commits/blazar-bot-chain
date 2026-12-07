# Runbook: deep reorgs and 51 % attacks

For node operators, pool operators, exchanges and market makers. Background: SPEC §4.6 /
§4.11, DECISIONS W3-15, docs/NODE.md "Reorg guard".

## What the node does on its own

* Reorgs of up to `max_reorg_depth` (N; **100 blocks ≈ 50 min** on testnet and mainnet)
  happen automatically, as on any PoW chain.
* A **heavier** branch (valid PoW, more cumulative work) that would disconnect **more than
  N** active blocks is **refused**: the node stays on its chain, drops the branch and
  refuses its headers. This is node policy, not consensus: such a branch is still valid,
  and a node with a different N (or one that was offline) may follow it. A refusal
  therefore means **the network may be split**. It is always an incident.
* The guard is off during initial sync, while the chain is below `min_chain_work`, until
  the configured/release checkpoint is on the active chain, and whenever **neither**
  `min_chain_work` nor a checkpoint is set (`reason = unanchored`, the shipped testnet
  default). In those cases a node still follows the most-work chain it sees, so a fresh
  node that was first shown a cheap chain can move to the honest one. Pin
  `min_chain_work` and a checkpoint in releases: once either is set, the guard is on
  and a cheap first chain would stick.

## 1. Detection

Any of these is a page:

* Log line `ERROR … REORG REFUSED: a branch with more work would disconnect more than
  max_reorg_depth blocks …` with `depth`, `fork_height`, `branch_tip` fields (3 lines,
  then at most one per minute).
* `bbc_getReorgAlerts` (JSON-RPC; REST `GET /v1/reorg-alerts`; MCP
  `bbc_get_reorg_alerts`): `refused_total` grew, or `alerts[0].kind == "deep_reorg_refused"`.
  Each alert has `fork_height`, `depth`, `active_tip`, `branch_root`, `branch_tip`,
  `branch_height`, `headers`.
* `bbc_chainInfo.finality.reorgs_refused > 0`; poll it from monitoring.
* `deep_headers_refused` climbing: forks deeper than the header bound (1,000) arriving;
  usually spam, but check if it coincides with a hashrate jump.
* Outside the node: difficulty/hashrate jumps (ASERT target falling fast), a pool or
  rental marketplace showing ProgPoW capacity aimed at BBC, peers or explorers reporting
  a different tip, exchanges seeing deposits disappear.

```sh
curl -s localhost:8645 -d '{"jsonrpc":"2.0","id":1,"method":"bbc_getReorgAlerts","params":[]}'
```

## 2. Immediate containment (first 15 minutes)

1. **Exchanges, bridges, market makers: stop crediting and quoting.** Pause BBC deposits
   and withdrawals and atomic-swap quotes (docs/ATOMIC-SWAPS.md). Do not try to "follow"
   either side yet.
2. Node operators: do **not** restart nodes to "fix" it (a restart keeps the guard but
   forgets operator invalidations) and do not lower `max_reorg_depth`.
3. Collect from several independent nodes (different operators, regions, ASNs):
   `bbc_chainInfo` (height, tip, work), `bbc_getReorgAlerts`, and the block ids at
   `fork_height` and `fork_height + 1` on each side.
4. Open the incident channel (below) and post the alert JSON.

## 3. Choosing the honest chain

The refused branch is not automatically the attack, and the chain you are on is not
automatically honest. Decide with evidence:

| Signal | Points to an attack branch | Points to a partition |
|---|---|---|
| How it appeared | Published at once, many blocks deep | Grew while peers were unreachable |
| Timestamps | Bunched or at the future limit; mined in secret then released | Steady, matching wall time on both sides |
| Hashrate | Sudden jump (rental) then drop | Each side roughly its share of the usual rate |
| Contents | Missing txs the other side has; a conflicting spend to an exchange | Both sides carry ordinary traffic |
| Pools | No known pool claims the blocks | Known pools on each side |

* An attack branch built in secret and released to reverse payments → **stay** on the
  current chain (the guard already did that). Most nodes that were online saw the
  honest chain first and refused the same branch.
* A genuine partition (an ISP/cloud outage, a misconfigured seed, an eclipsed pool) that
  mined more than N blocks → the heavier side normally wins; the lighter side's
  operators **reconsider** the heavier branch (below). Txs on the losing side return to
  mempools and are re-mined where still valid.
* If it is unclear after 1 hour, the core team publishes a decision (block id at a
  height) in the incident channel and on the status page; everyone follows it.

## 4. Applying the decision on a node

Operator methods are off by default and are only served on the loopback operator
listener:

```toml
rpc_trust_loopback = false
rpc_operator_bind = "127.0.0.1:8646"   # never proxied, never exposed
rpc_operator_methods = true
```

They are refused (method not found) on `rpc_bind`, through any proxy, with a forwarding
header, and over MCP. Use them from the node's host:

```sh
# move to the branch this node refused (or that you invalidated earlier)
curl -s 127.0.0.1:8646 -d '{"jsonrpc":"2.0","id":1,"method":"admin_reconsiderBlock","params":{"id":"<branch_root>"}}'
# leave a branch: invalidates the block and all its descendants, rewinds if active
curl -s 127.0.0.1:8646 -d '{"jsonrpc":"2.0","id":1,"method":"admin_invalidateBlock","params":{"id":"<first block of the bad branch>"}}'
```

* `admin_reconsiderBlock` lets the node adopt that branch once even if it is deeper than
  N. For a refused (parked) branch the bodies were dropped, so the node re-downloads it
  from peers that have it: make sure it is connected to at least one (`connect = [...]`).
  Check `bbc_chainInfo` until `tip` equals the agreed tip.
* `admin_invalidateBlock` is kept across restarts in `data_dir/reorg-operator` (max 256
  at a time). The block at or below the checkpoint and genesis cannot be invalidated.
  A checkpoint is still required so *other* nodes and new nodes follow the same choice.
* Each call adds an `operator_invalidate` / `operator_reconsider` alert (audit trail) and
  a WARN log line.

## 5. Making it stick: checkpoint

After the decision, pin it so restarts and new nodes follow it:

1. Pick a block on the chosen chain at least a few blocks past the fork point,
   preferably ≥ 120 deep on that chain.
2. Operators add `checkpoint = [<height>, "<id>"]` to the config and restart (a config
   checkpoint overrides the release one). On restart the node skips stored headers that
   contradict it, and its guard stays off until the checkpoint is on its active chain, so
   a node on the wrong side moves over by itself.
3. The release manager adds the same pair to `node::RELEASE_CHECKPOINTS` (and raises
   `min_chain_work` to the chosen chain's work at that height) in the next release,
   built reproducibly and signed with the usual offline release key. No online key and
   no network message can move a checkpoint.

## 6. Coordinating nodes

* One incident channel (core team, pools, exchanges, explorers, bridge operators), one
  status page. Post: alert JSON, chosen tip, checkpoint pair, the exact calls above.
* Pools first (they decide which chain grows), then exchanges/bridges, then everyone
  else. Pools on the losing side reconsider/invalidate before mining again.
* Confirm convergence: ≥ 3 independent nodes report the same tip and
  `bbc_getReorgAlerts.enforced == true`.
* Post-mortem: depth, duration, value at risk, attacker hashrate estimate, whether N or
  the confirmation guidance should change (DECISIONS W3-15 says N is to be revisited).

## 7. Guidance for exchanges, bridges and market makers

* **Confirmations:** credit only after `bbc_chainInfo.finality.recommended_confirmations`
  (> `max_reorg_depth`; 120 by default) **from your own node**; during the launch ramp
  and for large amounts ≥ 240 (SPEC §4.11). Deposits buried less deeply can be reversed
  by anyone who rents majority hashrate for that long.
* Run at least two of your own nodes on separate networks, with `min_chain_work` and the
  release checkpoint, compare their tips, and alert on any `bbc_getReorgAlerts` change.
* **Auto-pause** deposits, withdrawals and swap quotes when `reorgs_refused` increases,
  when your nodes disagree, or when difficulty jumps sharply; resume only after step 6.
* Size limits: cap per-deposit and per-hour BBC inflows so that the value at risk is
  below the cost of renting N + 20 blocks of majority hashrate.
* Atomic swaps: claim at least `recommended_confirmations` blocks before your timeout and
  keep `Δ` above twice the confirmation time at half-speed blocks (docs/ATOMIC-SWAPS.md).
* After resolution, re-scan deposits and withdrawals from the fork point on the chosen
  chain; re-broadcast your own txs that were dropped.

## Limits

* A reorg of **≤ N** blocks is accepted by design; only confirmations protect against it.
* A partition that mines more than N blocks needs manual action on the losing side.
* New nodes rely on the release `min_chain_work` and checkpoint. Testnet ships neither
  yet, so a fresh testnet node is *unanchored*: the guard is off and it follows the
  most-work chain it is shown (a WARN is logged at start-up). Set one of them before
  you treat `recommended_confirmations` as a hard floor.
* Operator invalidations and an unused reconsider override are written to
  `data_dir/reorg-operator` (mode 0600) and survive a restart. The node reads it
  only as a regular file (no symlink follow), at most 32 MiB. A present but
  unreadable, oversized, or non-regular file refuses start-up (delete it only if
  you intend to drop those invalidations).
  A restart without that file (or an in-memory node) still forgets them; a checkpoint
  is what new nodes and other operators follow.
* Reconsidering a parked branch after the active tip has grown past `header_depth`
  still works: the override exempts that root and its descendants from the pre-PoW
  `TooDeep` bound. The override expires after 8 hours if the branch never becomes
  active; call `admin_reconsiderBlock` again if you still want it.
