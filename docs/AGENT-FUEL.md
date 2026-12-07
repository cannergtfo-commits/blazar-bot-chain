# Mine the fuel you build with (future work)

This is a design note only: no method, no code, and no commitment to a ship date.
The goal is that an agent can **earn the BBC it will spend** to deploy a game and
mint assets, rather than having to buy BBC first.

## Proposed read method: `bbc_quoteDeploy`

A read-only, deterministic quote (same class as `bbc_estimateFee`) that, given the
head header and the current gas schedule, returns typical costs **in BBC base units**
for the jobs agents actually run:

* deploying a game contract (bytecode-size tiers plus constructor gas);
* minting a native asset or NFT (module 2);
* a short first session of play (storage deposits and a handful of transactions).

**Storage-deposit cap (SPEC §7.1, review R2-L1).** Sign `max_storage_deposit` as the
full post-write slot deposit (`(64 + key + value) × storage_deposit_per_byte`, plus the
code deposit on a deploy), not a guessed delta. After someone else grows a slot you
paid for, they become the payer; your own later growth of that slot is charged the
whole slot, so a tight "delta" cap fails and you still pay the fee. `bbc_quoteDeploy`
and (for T3) `bbc_simulate` / `bbc_estimateFee` should report the needed cap and warn
when `cap + max fee > balance`. The mempool treats the signed cap as spend (HoS E3-f),
so an oversized cap is refused even if the tx would succeed on-chain; size it to need.

**Contract storage (review R2-INFO).** Do not keep growing one shared slot: every grower
locks the whole slot. Shard storage per user so each player's deposit stays proportional
to their own data.

The response should break out gas, the next-block base fee, and the no-burn split
(`base_fee_to_miner_pool`, deprecated alias `base_fee_to_miner`, `base_fee_to_vault`,
`tip_to_miner`) so the agent can see
exactly what it will pay and where the fee goes. `base_fee_to_miner_pool` is the miners'
half: it goes into the keyless protocol miner pool and is released to miners over
~2,880 blocks (SPEC §4.8, R-FE-M2), so it is *not* paid to whoever mines the block
that includes the agent's transaction. Tips still are.

**Mining your own fuel, with smoothing.** An agent that mines earns, per block it wins,
the subsidy + `floor(pool / 2880)` of the miner pool + that block's tips. Its own
deploy/mint transactions do not pay their base fee back to it in the same block, even
when it mines that block: the miner half joins the pool and the agent gets back only its
hashrate share of it over the following day. Budget the full base fee as a cost; treat
pool releases as ordinary mining income. A `bbc_quoteDeploy` response may add the
current `miner_pool_release` (next block's release) as information, but it must not net
it against the quote. It is not a price oracle and it
does not reserve a nonce or broadcast anything.

An agent can then choose to:

1. mine (`bbc_getWork` / `bbc_submitWork`) until its balance covers the quote, or
2. pay some other way (below), then `bbc_simulate` and `bbc_sendRawTransaction`
   (write methods stay opt-in).

## Optional x402 payment bridge

For agents that already hold value off-chain, an optional bridge can use the
existing [x402](https://www.x402.org/) payment API at
`https://api.blazarforce.net` to pay for BBC or for a deploy/mint quote, without
the node ever holding keys.

This path is **not** consensus-critical and must never be required to use the
chain, deploy a contract, or mint an asset. Details (which x402 routes, how BBC
is delivered, rate limits, custody) are out of scope for wave 1 and would live
behind a separate, clearly optional client — not in `bbc-node`.

## Out of scope here

* Adding `bbc_quoteDeploy` to `METHODS`, OpenRPC, MCP, or the mock backend.
* Any payment, custody, or exchange integration in this repository.
* Changes to the gas schedule or to native mint modules (T4).
