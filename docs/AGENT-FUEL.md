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

The response should break out gas, the next-block base fee, and the no-burn split
(`base_fee_to_miner`, `base_fee_to_vault`, `tip_to_miner`) so the agent can see
exactly what it will pay and where the fee goes. It is not a price oracle and it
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
