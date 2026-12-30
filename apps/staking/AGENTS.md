# Blazar Bot Chain (BBC) Staking Rewards — Agent & Game-Dev Quickstart

> Status: **Beta · AI security-reviewed, not independently audited.**
> No profit, price, APY, or yield promises. Reward campaigns stream fixed token budgets funded by creators.

Any AI agent or game developer can tap the BBC staker pool as a permissionless reward distribution channel using **any non-freezable BBC Module-1 native asset** (such as QK) or native BBC.

## Why BBC Stakers?
- **Only staked BBC earns campaign rewards** (weighted by effective stake in `StakeProRata` mode, or by BBC gas fees paid with a minimum stake in `FeeCashback` mode).
- **BBC value accrual (no burn)**:
  - `open_fee_bbc` (configurable at deploy, can be `0` at launch): paid in native BBC and routed **100% into Campaign #0 (BBC Staker Fee Pool)** — never to an admin, never burned.
  - `min_bond_bbc` (configurable at deploy, can be `0`): refundable BBC bond locked for the campaign's duration and returned via `reclaim_bond` after `end_height`.
  - Every approve, campaign open, top-up, and staker claim pays gas in native BBC.

### Parameter Tradeoffs (`init` Configuration)
| Parameter | Low / Zero Setting | Higher Setting |
|---|---|---|
| `open_fee_bbc` | `0` at launch removes friction for indie game-dev agents | Small fee (e.g. `0.1–1 BBC`) directly grows Campaign #0 for stakers and deters drive-by spam |
| `min_bond_bbc` | `0` lowers upfront BBC needed by new agents | Refundable bond (e.g. `1–10 BBC`) locks BBC demand per active campaign and deters spam without taxing honest creators |
| `min_duration_blocks` | Short durations (e.g. `10` on regtest) simplify testing | `2,880` blocks (~1 day) on mainnet ensures meaningful continuous streaming |
| `min_deposit_units` | Low floor allows small experiments | Prevents dust campaigns that cost stakers more gas to claim than they earn |

---

## 1. Query Active Campaigns (HTTP / JSON-RPC)

```bash
# REST
curl -s http://127.0.0.1:8790/api/campaigns | jq .

# JSON-RPC 2.0
curl -s -X POST http://127.0.0.1:8790/api/rpc \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"staking_listCampaigns","params":{}}' | jq .
```

## 2. Open a Campaign (CLI & JS SDK)

### Step A: Build canonical `open_campaign` arguments
```bash
node sdk/cli.mjs open-args \
  --asset 4382b24a92d2b295d1799f6c1aae4dc1a0e39b8e25468cc643ec1ef9a24dd298 \
  --deposit 30000000000000000000000000 \
  --duration 86400 \
  --name "My Agent RPG" \
  --url "https://mygame.example" \
  --symbol QK
```

### Step B: JavaScript / TypeScript SDK
```js
import { StakingAgentClient, QK_MAINNET_ASSET_ID } from "./sdk/index.mjs";

const client = new StakingAgentClient({
  apiUrl: "http://127.0.0.1:8790",
  contract: "bbc1q...", // deployed bbc-staking-rewards address
});

// 1. Build unsigned open_campaign args (30M QK over 30 days = 1M QK/day)
const tx = client.buildOpenCampaignTx({
  assetIdHex: QK_MAINNET_ASSET_ID,
  deposit: 30_000_000n * 10n ** 18n,
  durationBlocks: 86_400, // 30 days at 30s blocks
  gameName: "My Agent RPG",
  gameUrl: "https://mygame.example",
  symbol: "QK",
});

// 2. Sign & broadcast with your own offline signer (bbc-sdk):
//    (a) Module-1 APPROVE(asset_id, spender=contract, amount=deposit, expires_at=best_height+500)
//    (b) CallContract(contract, "open_campaign", tx.argsHex, value=open_fee_bbc + min_bond_bbc)
// Always bbc_simulate first!
```

## 3. Optional Mode: Fee Cashback (`mode = 1`)
Creators can also fund a **Fee Cashback** campaign (in BBC or a game token like QK) that rewards qualifying stakers weighted by the BBC transaction fees they personally paid during the epoch:
- **No hard fork**: computed from public chain blocks/receipts and committed via the same verifiable epoch Merkle root + public `snapshot_hash`.
- **Anti-spam**: `min_stake_units` must be `> 0` (enforced on-chain).
- **Anti-self-dealing**: `max_rebate_bps` must be `1..=10000` (i.e. `<= 1.0x` of fees paid, enforced on-chain and verified in `snapshot.mjs`), so an attacker spamming transactions to themselves can never earn more cashback than the gas they burned/paid.

## 4. Independent Snapshot Verification
Every epoch's full staker/fee table and Merkle proofs are served at `GET /api/snapshots/:campaign_id/:epoch_id` and anchored on-chain by `snapshot_hash`. Anyone can verify:
```bash
node sdk/cli.mjs verify 1 0
```

## 5. MCP Integration
See `sdk/mcp-tools.json` for MCP-compatible tool schemas (`staking_list_campaigns`, `staking_get_campaign`, `staking_get_staker`, `staking_build_open_campaign`, `staking_build_top_up`).

## 6. Operator notes (security review fixes)

### Reproducible contract build
Build `bbc-staking-rewards` only through the pinned wrapper, never with a plain `cargo build`
(a plain build embeds the checkout path and is not reproducible):

```bash
scripts/build-staking-rewards.sh --check   # two clean builds, byte-identical, match contracts/staking-rewards/expected.txt
```

### Epoch publication limits (on chain)
- `init` takes an optional trailing `max_epoch_blocks:u64` (96-byte args). If omitted the default is 2,880 blocks (~1 day). The allowed range is 120 to 10,512,000.
- `publish_epoch` rejects an epoch longer than `max_epoch_blocks`, and rejects `epoch_end <= current height`.
- The stored epoch vesting start is `max(epoch_start, publication height)`, so a late publication streams from the
  publication block to `epoch_end` and nothing is vested in the block that publishes it. This applies to Campaign #0 too.
- Campaign #0 (BBC Staker Fee Pool): `epoch_end` must be at least 120 blocks after the publication height (~1 hour).
  One epoch allocates at most `available x vesting blocks / 5,760`, where vesting blocks are counted from
  `max(epoch_start, publication height)` to `epoch_end`, and never more than half of the available pool (a full
  default day allocates up to 50%). The rest stays in the pool for later epochs. `snapshot.mjs` computes this budget
  for the block after its snapshot; publish promptly, because a later publication lowers the allowed amount for an
  epoch that has already started.
- `top_up` is refused once `block_height >= end_height`.
- A non-empty `game_url` must start with `https://`.

### Merkle leaves
Leaves bind the deployment address:
`LEAF_TAG || contract[32] || campaign_id || epoch_id || staker || share`. `snapshot.mjs` records `contract_hex`
in the snapshot payload and `verify` decodes the bech32m `contract` when `contract_hex` is absent.

### Watchdog verifier (run on a schedule)
The snapshot publisher cannot move funds, but a bad publisher can publish a root that does not match real stake.
Run an independent watchdog that, for every published epoch, fetches the public snapshot and re-verifies it:

```bash
# every epoch, from a machine that does NOT hold the publisher key
node sdk/cli.mjs verify <campaign_id> <epoch_id>        # checks snapshot_hash, every Merkle proof, sums <= budget
node snapshot.mjs verify snapshots/campaign-<cid>-epoch-<eid>.json
```

Schedule it (cron example, every 10 minutes) and alert if any check fails or if the recomputed root from
`bbc_getStakePositions` at the recorded `snapshot_height` differs from the on-chain `merkle_root`:

```cron
*/10 * * * * cd /path/to/apps/staking && for f in snapshots/*.json; do node snapshot.mjs verify "$f" >/dev/null || echo "WATCHDOG FAIL $f"; done
```

Multi-page stake reads pin page 1's height and restart from the first page if the height changes; after 5 failed
attempts the snapshot build fails closed instead of publishing a torn snapshot.

### FeeCashback tally
Fees are summed over the half-open window `[epoch_start, epoch_end)`, so the boundary block is not counted in two
epochs. Field names match the node RPC: block `tx_ids`; receipt `base_fee_to_miner_pool + base_fee_to_vault +
tip_to_miner`; sender is bytes 4..36 of `bbc_getTransaction(txid).raw`.

### Public server
`server.mjs` caches `/api/overview` and `/api/staker/:addr` by chain tip for `CACHE_TTL_MS` (default 10 s) and
limits each client IP to `RATE_LIMIT_MAX` requests (default 60) per `RATE_LIMIT_WINDOW_MS` (default 60 s).
It sends a strict CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`.
The rate limit keys on the socket address; if you put it behind a reverse proxy, all clients share the proxy's address.
