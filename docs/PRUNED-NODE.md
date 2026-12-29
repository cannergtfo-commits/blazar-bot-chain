# Pruned Node & Snapshot Fast-Sync Guide

> **Status:** Beta · AI security-reviewed, not independently audited.

Starting in **Blazar Bot Chain (BBC) v0.1.0-beta.3.2**, desktop and miner nodes can run in **pruned mode** and bootstrap from a **checksummed, operator-pinned chain snapshot** instead of replaying every block from genesis.

> **Important:** Public seed nodes, block explorers, and backup nodes **must** stay in archive mode (`prune = false`, the default) so new nodes can still perform full initial block download (IBD) from genesis.

---

## 1. Pruned-mode settings

Enable pruning in `node.toml`:

```toml
network = "mainnet"
data_dir = "data"
p2p_bind = "0.0.0.0:18645"
rpc_bind = "127.0.0.1:8645"
seeds = [
  "64.23.185.55:18645",
  "146.190.24.206:18645",
  "192.241.250.20:18645",
]

prune = true
keep_blocks = 10000
```

Or override from the command line:

```sh
bbc-node --config node.toml --prune --keep-blocks 10000
```

### What a pruned node keeps
- **All block headers** (`headers.log` + on-disk `headers.idx`) from genesis.
- **Recent persistent state snapshots** (written every `state_snapshot_interval = 500` blocks; `state_snapshots_kept = 2` by default).
- **The newest `keep_blocks` block bodies and event logs** (minimum enforced floor covers `max_reorg_depth`, coinbase maturity, snapshot coverage, and recommended confirmations).

### Behavior differences vs archive mode
- `bbc_getBlock` and `bbc_getTransaction` for pruned heights return not-found.
- `bbc_getLogs` reports pruned heights in `unavailable_blocks`.
- `bbc_chainInfo` reports `storage.prune`, `storage.keep_blocks`, and `storage.bodies_from_height`.
- Pruned nodes answer P2P `GetBlocks` for dropped heights with `NotFound` and cannot serve historical IBD to other peers.

---

## 2. Fast-sync from a checksummed snapshot

Snapshots are **checksummed and pinned** (not cryptographically signed). You must verify the tarball SHA-256 against the release's `SHA256SUMS` and pass all three pins (`--snapshot-height`, `--snapshot-tip`, `--snapshot-sha256`) from the release notes. `bbc-node` refuses to import if any pin is missing, mismatches the manifest or payload, targets another network/genesis, or if `data_dir` is non-empty.

### Step 1 — Download and verify the tarball

```sh
# Download bbc-mainnet-snapshot-h<HEIGHT>.tar.gz and SHA256SUMS from the GitHub release
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf bbc-mainnet-snapshot-h<HEIGHT>.tar.gz
```

### Step 2 — Import into an empty `data_dir`

```sh
bbc-node --import-snapshot ./snap-bundle \
  --config node.toml \
  --snapshot-height <HEIGHT> \
  --snapshot-tip <TIP_HASH> \
  --snapshot-sha256 <BUNDLE_SHA256>
```

Import stages files in `<data_dir>.importing` and atomically renames them into place, so an interrupted import leaves `data_dir` either empty or complete.

### Step 3 — Start the node

```sh
bbc-node --config node.toml --prune --keep-blocks 10000
```

On startup, the node verifies the snapshot state root against the header chain, prunes bodies older than `keep_blocks`, and syncs the remaining blocks to the live mainnet tip.

---

## 3. Exporting your own snapshot

Stop your synced node cleanly first, then run:

```sh
bbc-node --export-snapshot /path/to/snap-bundle --config node.toml
```

This writes a verifiable bundle and prints its JSON pin (`{"height": ..., "tip": "...", "sha256": "..."}`) to stdout.

---

## 4. Expected disk & RAM (measured at ~43,850 mainnet blocks)

| Mode | Disk usage | Typical RAM (RSS) | Sync time |
|---|---|---|---|
| Archive (`prune = false`) | ~70 MB | ~200–250 MB | ~20 min full IBD from genesis |
| Pruned (`keep_blocks = 10000`) | ~43 MB | ~195 MB | ~7 min snapshot import + seconds to tip |

Disk usage grows slowly over time as headers and state grow; pruned mode caps historical block-body storage to the `keep_blocks` window.
