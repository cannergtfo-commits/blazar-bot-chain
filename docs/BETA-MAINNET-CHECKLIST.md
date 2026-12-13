# Beta mainnet checklist (branch `pre-beta`)

Plan from the owner (2026-12): skip a long public testnet. Run **one short live session**
(a couple of hours: the owner's 2 PCs, maybe one outside miner) on the regenesised
testnet as a rehearsal, then launch a **beta mainnet** whose history is kept (nobody
mines a test and is told to start over). The miner code-signing certificate and a legal
review are out of scope by the owner's decision.

Nothing on this branch launches anything: mainnet stays refused until a release commit
pins its genesis, no keys were generated, nothing was signed or broadcast, the droplet
and the PCs were not touched.

## 1. Done on `pre-beta` (local CI: see the final report / `scripts/ci.sh`)

| Item | What changed | Consensus? |
|---|---|---|
| HoS F4 | `vault::on_block` runs before the parent record is saved | ordering inside block execution (covered by the regenesis) |
| HoS F5 | coinbase maturity recorded once per block, linear in outputs | no (same state) |
| HoS F6 / W3R3-a | per-network pinned genesis; testnet regenesis at 2026-12-08T00:00:00Z; `CHAIN` data-dir marker refuses old dirs | regenesis |
| HoS W3-D | channel dispute extensions bounded to 2 windows from close start (`close_start` in the record) | **yes** (regenesis) |
| HoS W3-F | `bbc_getLogs` serves the rest of a range and lists `unavailable_blocks` | no |
| HoS W3-C | node-wide view gas budget for `bbc_call` / simulate / estimate under the chain lock | no (partial, see §2) |
| HoS E2R-a/E3-a residual | trust-loopback listener latches local privileges off on the first forwarding header | no |
| HoS E6-b | njs proxy helper validates IPv4 like the Python reference | no |
| HoS MU2-d | miner app: core dumps off (RLIMIT_CORE 0) on Linux, safe `rustix` | no |
| ML-DSA dual-verify | a signature is valid only if `ml-dsa` **and** `libcrux-ml-dsa` accept it; RUSTSEC-2026-0173 handled (deny targets / audit ignore re-justified) | **yes** |
| `sign_deterministic` | test-only feature; pinned that no shipped package enables it | no |
| Keystore | wallets flag key files below the default Argon2 cost | no |
| Anchors | `bbc_getReorgAlerts.anchor` = candidate checkpoint + chain work; `RELEASE_MIN_CHAIN_WORK` table next to `RELEASE_CHECKPOINTS` | no |
| R-FM-M1 | `bbc_getEconomicsMonitor` (miner / full-block / base-fee / stake concentration, alert codes); `fee_split_live` true everywhere | no |
| Mainnet profile | `network = "mainnet"` refused until `mainnet_launched()` (timestamp **and** headline pinned); constants verified by `beta_mainnet_profile_constants` and `mainnet_params_carry_no_test_values` | — |

**Beta-mainnet economics (verified, unchanged):** no premine (genesis refuses mainnet
allocations), 2.5 BBC initial reward, halving every 4,200,000 blocks (30 s blocks, ~4
years), 30-day linear slow start, hard cap 21M (≈ 20.89M ever minted: the slow-start ramp
is never minted), **no tail emission**, **nothing burned**: each tx's base fee is split
50/50 (odd unit to the vault) between the miner pool (released to miners over 2,880
blocks) and the holder vault; tips go 100% to the block's miner through the coinbase.
Coinbase maturity 120 blocks.

## 1b. Launch prep (2026-12-08, local `main`, not pushed)

| Item | What changed |
|---|---|
| Genesis time | `MAINNET_GENESIS_TIMESTAMP = Some(1797195600)` = 2026-12-13T21:00:00Z (Sun 1:00 PM PST), owner's first pick; **re-pinned at launch** with `pin-genesis.sh --timestamp` (late launch: ASERT floor-difficulty credit equals the delay) |
| Genesis headline | `MAINNET_GENESIS_MESSAGE` (placeholder `None` until launch day): 1..=128 printable ASCII, committed as the mainnet genesis `mix_hash = H("BBC/v1/genesis-message", msg)`. Mainnet starts only when both are pinned (`mainnet_launched()`), which also unlocks mainnet in the miner (bbc1 payout) and the miner app. Testnet/regtest genesis ids unchanged |
| Seed | built-in mainnet seed `64.23.185.55:18645` (`default_seeds`, mainnet only). Still firewalled to the owner's IPs: opening UDP 18645 to the public is a separate owner decision |
| Log rotation | `[log] file / max_file_mb (10) / keep_files (5)` in the node; `mine --log-file / --log-max-mb / --log-keep` in the miner (crate `bbc-logfile`, Windows-safe). systemd: journald limits (docs/NODE.md "Logging") |
| Strict CLI | `bbc-node` refuses unknown options / stray args (exit 2); `--help`, `--version`, `--print-genesis` start nothing. Miner: `--version`, `<cmd> --help` |
| Docs | `docs/QUICKSTART.md` (newcomers), `docs/RELEASE.md` (reproducible builds) |
| Release | `scripts/release.sh` (Linux musl static + glibc 2.28 GPU), `scripts/release.ps1` (Windows), version `0.1.0-beta.1` |
| Pre-pin builds | Built 2026-12-08 from this tip with the headline still `None`, so they **refuse mainnet** and are for the Saturday testnet rehearsal only. Never publish them: launch builds come from the pin commit (step 1-2 below) and have different hashes |
| Launch-mode check | Workspace tests also run with a sample headline pinned (uncommitted): all pass after the fixes in this branch (miner telemetry schema now allows `"mainnet"`) |
| Pin flow check | `scripts/pin-genesis.sh "<sample>" --no-build` run end to end in a throwaway worktree (real cargo + gate tests): pinned the headline and the genesis id, tests pass (including the pinned id equals the real id), commit = 1 file, 2 statements; a node on a different `genesis_timestamp` is refused, and a launch node starts. The worktree was removed; nothing pinned in this repo |
| CI (tip 09917ce, rewritten history, after the LP-17..21 fixes) | `./scripts/ci.sh` OK: workspace 662 passed / 0 failed / 4 ignored; adversarial 394 / 0 / 13; contracts 23 / 0; e2e multi-node 43 PASS / 0 FAIL / 2 SKIP; check-unsafe, cargo deny, cargo audit, secret scan OK |
| CI (tip 409b985, 2026-12-08, after the HoS review fixes) | `./scripts/ci.sh` OK: workspace 656 passed / 0 failed / 4 ignored; adversarial 394 / 0 / 13; contracts 23 / 0; e2e multi-node 43 PASS / 0 FAIL / 2 SKIP; check-unsafe, build-inputs, cargo deny, cargo audit, secret scan OK |
| Pre-pin artifacts | `/workspace/bbc-release/0.1.0-beta.1-prepin2/` built from 409b985 (Linux musl static, Linux glibc >= 2.28 GPU miner/app, Windows exes from the main PC; `--version` shows the commit and `mainnet unpinned`). Linux reproducible (second build in a fresh work dir: identical hashes); Windows identical across builds in different work dirs and free of `C:\Users\...` paths. The older `0.1.0-beta.1/` folder (da9dc23) is superseded. These builds refuse mainnet: rehearsal only |
| Recheck fixes (LP-17..21) | HoS recheck of 03aad14 (`security/bbc/review-03aad14.md`): LP-17 `mainnet_launched()` also requires `MAINNET_GENESIS_ID` (nodes/miner refuse mainnet until all three are set; `--print-genesis` may still compute the genesis once timestamp + headline are pinned, which is how `pin-genesis.sh` derives the id); LP-18 release.sh refuses the dotted `build.rustc-wrapper` and passes empty `RUSTC_WRAPPER=` / `RUSTC_WORKSPACE_WRAPPER=`; LP-19 the mainnet genesis-id check runs on an in-memory node before the real `Node::new` writes the data dir; LP-20 the stray 4.2 MB bundle is removed from history (launch-prep and main rewritten; the file stays untracked, `*.bundle` in .gitignore); LP-21 pin-genesis.sh restores + unstages params.rs if `git commit` fails and refuses early without a git identity |
| LP-16 send + HoS LP-16 review | `bbc-miner-ui send` (aa4ea25) merged with the HoS LP-16 tests (411bfda, 74e7469); LP-28 serde 1.0.230 (ee1e80f); LP-25 release.sh/ps1 refuse ANY cargo config file (1784840); pin-genesis.sh `--timestamp` (third marked statement `PIN-GENESIS-TIMESTAMP`; params.rs only; tests read the constant) (57b9159, bdd9724, 98ed901); LP-22/23/24/26 (INFO) not fixed. Full `ci.sh` on 98ed901: CI OK; workspace 694/0/4, adversarial 394/0/13, contracts 23/0, e2e 43 PASS / 0 FAIL / 2 SKIP; deny/audit/secret scan OK. Rehearsal (testnet, prepin4 Windows binaries): main + mini PC synced from 0 to the same tip (h351), a `send` confirmed; the seed was unreachable from the PCs (home IP not in the DO firewall rule) |
| Pre-pin3 artifacts | `/workspace/bbc-release/0.1.0-beta.1-prepin3/` built from 09917ce (the rewritten history). Linux reproducible (second build identical). prepin2 (409b985) is superseded |
| Review fixes (LP-xx) | HoS review of d18aa85 (`security/bbc/review-d18aa85.md`): LP-01 `--network` now applies before per-network defaults; LP-03/04 log file bounded + 0600/0700; LP-06/07 pin-genesis.sh guards (it rejects `-`-headlines, dirty tree, silent re-pin, diff beyond the two pin statements, non-fresh `--out`); LP-08/09 release.sh no `eval`, `env -i`, private work dir; LP-10/15 release.ps1 `/d1trimfile`, stop on error; LP-13 `MAINNET_GENESIS_ID` (node/miner check; the seed's node id is not pinned yet, see below); LP-14 `--version` shows commit + pin state. Open/noted: LP-02 (anchors in a point release), LP-05/11/12 |
| Send (LP-16) | `bbc-miner-ui send`: see "Send" below the launch steps; unit + regtest e2e tests (`tests/send_e2e.rs`) |

**Launch-day steps (owner's go required for each):**
1. Pick the headline, then `BBC_ZIG="python3 -m ziglang" scripts/pin-genesis.sh "<headline>" --out <NEW dir>`
   (a fresh directory, not the pre-pin one): pins the headline and the genesis id, runs the gate
   tests, commits locally, prints the mainnet genesis id, rebuilds Linux.
2. Windows: bundle the new commit to the main PC, `scripts\release.ps1`, copy
   `windows-x86_64\` back, `scripts/release.sh --sums-only --out <release dir>`.
3. HoS check of the pin commit (one file, the two marked statements MAINNET_GENESIS_MESSAGE and
   MAINNET_GENESIS_ID: `git show --stat` = 1 file) and the artifacts' hashes.
4. Owner: push / make the repo public, publish the binaries + SHA256SUMS + genesis id.
5. Owner: open UDP 18645 on the droplet to the public (firewall), switch the droplet node
   to `network = "mainnet"` with `default_seeds = false` (fresh data dir), start it.
6. Start nodes, then miners at/after 21:00 UTC.

**Send (LP-16): `bbc-miner-ui send` (CLI; the web page has no Send screen).** A plain
transfer from the app's keystore: hidden password prompt (Linux) or `--password-stdin`
(Windows), nonce/fee/simulate through the local node, summary, `yes` (and the network name
on mainnet), then `bbc_sendRawTransaction`. Tx format unchanged (`bbc-sdk`). Needs the
node's `rpc_allow_writes = true`. HoS review of the signing path is still to come.

## 2. Remaining (not done on this branch)

* **W3-C, lock-free views (partial).** `bbc_call` still executes under the chain lock;
  the new budget bounds the total, not the per-call hold. Lock-free snapshot execution
  needs the JMT / persistent state (below).
* **MU2-e (INFO, documented):** the miner's nonce on argv is visible to local users; no
  secret is on argv.
* **Mainnet blockers listed in SPEC §4.8 / TRACKS T4** that a *beta* explicitly accepts
  (say so in the announcement):
  * state is `MemoryState` with a placeholder Merkle root and file snapshots, not the
    JMT + DB backend; the real-DB benchmark (R-B1-L1) is open. Fine for a small beta
    state; a later JMT switch must keep the state root (or be a scheduled fork).
  * ML-DSA: no independent audit (dual-verify is the interim control), no dudect report,
    no zeroization evidence, Argon2 OWASP review at the tag, bug bounty (docs/ML-DSA-PREMAINNET.md).
  * Demand elasticity ε (R-FM-M1 go/no-go) needs a real fee market to measure; watch
    `bbc_getEconomicsMonitor` during the beta instead.
* **Miner app mainnet:** done (gated on `mainnet_launched()`): the headline pin commit
  enables mainnet and `bbc1` addresses in the miner and the app.
* **Miner code-signing certificate, legal review:** skipped by the owner.

* **Known beta limits accepted by the owner on 2026-12-08** (HoS review of 337131a,
  `review-337131a.md`; say so in the beta announcement):
  * **PB5-01 (LOW): silent-Sybil lag.** Hedged body requests (2 new peers per header per
    3 s) bound the lag a silent peer adds, but it still grows with the number of silent
    peers connected: measured 3-13 s with honest peers present, about 27 s with 40 silent
    peers, against a 30 s block time (149 s with 7 before the PB4-01 fix). Silent peers are
    disconnected after 3 zero-delivery stalls (no ban) but never scored. Possible later fix:
    prefer peers with a delivery history for hedges, or scale `HEDGE_FANOUT`.
  * **PB5-03 (LOW): sole peer below the 1.6 MB/s design rate.** The stall deadline assumes
    1.6 MB/s per 2 MiB body. A node whose only peer is slower gets duplicate bodies (about
    3x at 0.4 MB/s) and some header drops that are re-fetched via GetHeaders; sync still
    completes and nothing is scored. Needs near-full blocks and a single peer. Possible
    later fix: scale the deadline from the peer's measured delivery rate.
  * During the beta, watch `hedges_sent`, `stall_disconnects` and `withheld_dropped`; a
    node whose `stall_disconnects` climbs is under a silent-peer attack or on a bad link.

## 3. Needs the owner's explicit yes

1. **Droplet regenesis.** The running testnet node(s) hold pre-regenesis history. With
   this branch deployed, a node refuses the old `/var/lib/bbc` (the `CHAIN` check). The
   step is: stop the node, **move** `/var/lib/bbc` aside (e.g. `/var/lib/bbc.pre-beta`;
   do not delete until the new chain is healthy), deploy, start with an empty dir. The
   same on both PCs. Approved by the owner 2026-12-08 for the test chains (old data moved
   aside with a `.old-20261208` suffix, never deleted); mainnet is not part of it.
2. **Merging `pre-beta` to `main`** (nothing was pushed; CI is local only). Approved by the
   owner 2026-12-08 and merged locally (with `dex-test`).
3. **Pinning mainnet** (§4 step 6): the genesis timestamp, then the first anchors.

## 4. Live session runbook (couple of hours)

Before the session (one machine, any order):
1. Build release binaries from the reviewed tip: `scripts/release.sh` (Linux) and
   `scripts/release.ps1` (Windows), docs/RELEASE.md.
2. `bbc-miner selftest` on each PC (verifier vectors + a real ProgPoW solve).

Rehearsal on the regenesised testnet (genesis 2026-12-08T00:00:00Z):
3. On the droplet (after the owner's yes, §3.1) and both PCs: fresh data dirs,
   `network = "testnet"`, `genesis_timestamp` unset (0), `connect = ["<droplet>:18645"]`
   on the PCs. Check `bbc_chainInfo.genesis_id` is identical everywhere.
4. Mine on both PCs (and the outside miner): `bbc-miner mine --address tbbc1… --backend …`
   or the miner app. Watch:
   * `bbc_getEconomicsMonitor` every ~15 min: expect `miner_over_25pct` / `miner_over_50pct`
     with 2–3 miners (normal at this size); anything else is a finding.
   * `bbc_getReorgAlerts`: `reason = unanchored` at first; after `recommended_confirmations`
     (120 on testnet) blocks, `anchor` appears.
   * Send a few transfers; check receipts show the 50/50 split and `fee_split_live: true`.
   * Restart one PC's node mid-session: it must resume from its data dir (`CHAIN` matches).
5. Anchor drill: copy `anchor` from the droplet into one PC's config as
   `checkpoint = [h, "id"]` and `min_chain_work = "…"`, restart: `reason` becomes
   `enforced` once synced past it.

Beta-mainnet launch (separate, after the rehearsal is clean and the owner says go):
6. Release commit: the timestamp is pinned (2026-12-13T21:00:00Z); run
   `scripts/pin-genesis.sh "<headline>"` (pins the headline, which enables mainnet in the
   node, miner and app), rebuild (§1b), publish binaries, SHA256SUMS and the genesis id.
7. Start the nodes (fresh mainnet data dirs; no `genesis_alloc`, which mainnet refuses),
   then the miners at/after the genesis time.
8. After the first `recommended_confirmations + 1` blocks (120 + 1 with the default N =
   100), take `anchor` from an honest node and ship it in `RELEASE_CHECKPOINTS` /
   `RELEASE_MIN_CHAIN_WORK` (or tell operators to put it in their config); repeat every
   release.
9. Keep polling `bbc_getEconomicsMonitor` and `bbc_getReorgAlerts`; treat
   `stake_top1_over_25pct`, `full_blocks_one_miner`, `base_fee_pressure_one_miner` or any
   `deep_reorg_refused` as an incident (docs/RUNBOOK-51.md).
