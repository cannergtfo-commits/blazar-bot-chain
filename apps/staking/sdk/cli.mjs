#!/usr/bin/env node
// Agent CLI for Blazar Bot Chain (BBC) Staking & Creator Rewards.
// Usage:
//   STAKING_API=http://127.0.0.1:8790 node sdk/cli.mjs list
//   STAKING_API=http://127.0.0.1:8790 node sdk/cli.mjs status <campaign_id>
//   STAKING_API=http://127.0.0.1:8790 node sdk/cli.mjs staker <address>
//   node sdk/cli.mjs open-args --asset <64-hex> --deposit <base> --duration <blocks> --name "My Game" --url "https://..." --symbol QK [--mode 0|1 --rebate-bps 0 --min-stake 0]
//   node sdk/cli.mjs topup-args --campaign <id> --amount <base>
//   STAKING_API=http://127.0.0.1:8790 node sdk/cli.mjs verify <campaign_id> <epoch_id>

import { StakingAgentClient, ZERO_HEX32 } from "./index.mjs";

function parseFlags(argv) {
  const flags = {};
  const pos = [];
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith("--")) {
      flags[argv[i].slice(2)] = argv[++i];
    } else {
      pos.push(argv[i]);
    }
  }
  return { flags, pos };
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const { flags, pos } = parseFlags(rest);
  const client = new StakingAgentClient({
    apiUrl: process.env.STAKING_API || "http://127.0.0.1:8790",
    contract: process.env.REWARDS || flags.contract || "",
  });

  if (cmd === "list") {
    console.log(JSON.stringify(await client.listCampaigns(), null, 2));
  } else if (cmd === "status") {
    console.log(JSON.stringify(await client.getCampaign(Number(pos[0])), null, 2));
  } else if (cmd === "staker") {
    console.log(JSON.stringify(await client.getStaker(pos[0]), null, 2));
  } else if (cmd === "open-args") {
    const out = client.buildOpenCampaignTx({
      assetIdHex: flags.asset || ZERO_HEX32,
      deposit: BigInt(flags.deposit),
      startHeight: BigInt(flags.start || 0),
      durationBlocks: Number(flags.duration),
      mode: Number(flags.mode || 0),
      maxRebateBps: Number(flags["rebate-bps"] || 0),
      minStakeUnits: BigInt(flags["min-stake"] || 0),
      gameName: flags.name,
      gameUrl: flags.url || "",
      symbol: flags.symbol,
    });
    console.log(JSON.stringify(out, null, 2));
  } else if (cmd === "topup-args") {
    console.log(
      JSON.stringify(client.buildTopUpTx(Number(flags.campaign), BigInt(flags.amount)), null, 2)
    );
  } else if (cmd === "verify") {
    console.log(JSON.stringify(await client.verifyEpochSnapshot(Number(pos[0]), Number(pos[1])), null, 2));
  } else {
    console.error("Usage: cli.mjs <list|status|staker|open-args|topup-args|verify> ...");
    process.exit(1);
  }
}

main().catch((e) => {
  console.error(e.message || e);
  process.exit(1);
});
