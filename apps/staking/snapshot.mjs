#!/usr/bin/env node
// Verifiable epoch snapshotter & independent auditor for bbc-staking-rewards.
// Supports both StakeProRata (mode 0) and FeeCashback (mode 1: min_stake + <= 1.0x rebate cap).
//
// Usage:
//   BBC_RPC=http://127.0.0.1:8645/rpc REWARDS=bbc1q... node snapshot.mjs build <campaign_id> <epoch_start> <epoch_end> [out_file]
//   node snapshot.mjs verify <snapshot.json>

import fs from "node:fs";
import path from "node:path";
import { BbcRpc } from "./rpc.mjs";
import {
  MODE_FEE_CASHBACK,
  buildMerkleTree,
  decodeCampaign,
  decodeConfig,
  encodePublishEpoch,
  encodeU64Arg,
  addressToHex,
  sha3_256,
  verifyMerkleProof,
} from "./codec.mjs";

// D-1: must match contracts/staking-rewards/src/lib.rs.
export const MIN_VEST_BLOCKS = 120;
export const FEE_POOL_REFERENCE_BLOCKS = 5760;

// publishHeight: estimated height at which the epoch will be published (Campaign 0 only).
export function computeEpochBudget(campaign, epochStart, epochEnd, publishHeight = epochStart, maxEpochBlocks = 2880) {
  const totalFunded = BigInt(campaign.total_funded);
  const accounted = BigInt(campaign.accounted_budget);
  const remBudget = totalFunded - accounted;
  if (BigInt(campaign.end_height) === 18446744073709551615n) {
    // Campaign 0 (BBC Fee Pool): time-proportional share, at most half of the available pool.
    const start = BigInt(epochStart) > BigInt(publishHeight) ? BigInt(epochStart) : BigInt(publishHeight);
    let vest = BigInt(epochEnd) - start;
    if (vest <= 0n) return 0n;
    if (vest > BigInt(maxEpochBlocks)) vest = BigInt(maxEpochBlocks);
    const half = BigInt(FEE_POOL_REFERENCE_BLOCKS / 2);
    if (vest > half) vest = half;
    return (remBudget * vest) / BigInt(FEE_POOL_REFERENCE_BLOCKS);
  }
  const remBlocks = BigInt(campaign.end_height) - BigInt(campaign.published_until);
  const epBlocks = BigInt(epochEnd) - BigInt(epochStart);
  if (remBlocks <= 0n || epBlocks <= 0n) return 0n;
  return (remBudget * epBlocks) / remBlocks;
}

export function allocateProRata(positions, budget, minStakeUnits = 0n) {
  const eligible = positions
    .map((p) => ({ ...p, eff: BigInt(p.effective) }))
    .filter((p) => p.eff > 0n && p.eff >= minStakeUnits);
  const totalWeight = eligible.reduce((acc, p) => acc + p.eff, 0n);
  if (totalWeight === 0n || budget === 0n) {
    return { entries: [], totalAllocated: 0n, totalWeight: 0n };
  }
  let totalAllocated = 0n;
  const entries = [];
  for (const p of eligible) {
    const share = (budget * p.eff) / totalWeight;
    if (share > 0n) {
      totalAllocated += share;
      entries.push({
        address: p.address,
        address_hex: p.address_hex,
        weight: p.eff,
        share,
      });
    }
  }
  return { entries, totalAllocated, totalWeight };
}

// FeeCashback: weight qualifying stakers (effective >= minStakeUnits) by BBC fees paid in
// [epochStart, epochEnd], capping each address at fees_paid * maxRebateBps / 10_000 (<= 1.0x)
// so self-dealing can never come out ahead.
export function allocateFeeCashback(positions, feeByAddrHex, budget, minStakeUnits, maxRebateBps) {
  const eligible = positions
    .map((p) => ({
      ...p,
      eff: BigInt(p.effective),
      fees: BigInt(feeByAddrHex.get(p.address_hex) || 0n),
    }))
    .filter((p) => p.eff >= minStakeUnits && p.fees > 0n);

  const totalFees = eligible.reduce((acc, p) => acc + p.fees, 0n);
  if (totalFees === 0n || budget === 0n) {
    return { entries: [], totalAllocated: 0n, totalFees: 0n };
  }
  let totalAllocated = 0n;
  const entries = [];
  for (const p of eligible) {
    const proRata = (budget * p.fees) / totalFees;
    const cap = (p.fees * BigInt(maxRebateBps)) / 10000n;
    const share = proRata < cap ? proRata : cap;
    if (share > 0n) {
      totalAllocated += share;
      entries.push({
        address: p.address,
        address_hex: p.address_hex,
        weight: p.fees,
        fees_paid: p.fees.toString(),
        rebate_cap: cap.toString(),
        share,
      });
    }
  }
  return { entries, totalAllocated, totalFees };
}


// FeeCashback fee tally over the half-open window [epochStart, epochEnd) (L-3: the
// boundary block epochEnd belongs to the next epoch, so it is never counted twice).
// Only blocks that already exist (height <= snapshotHeight) are read.
//
// Real node RPC schema (verified against crates/bbc-node/src/rpc.rs):
//   bbc_getBlock(h)      -> { tx_ids: [txid...], ... }   (NOT "txs")
//   bbc_getReceipt(txid) -> { status, gas_used,
//                             base_fee_to_miner_pool, base_fee_to_vault, tip_to_miner, ... }
//                          fee paid = base_fee_to_miner_pool + base_fee_to_vault + tip_to_miner
//                          (there is no "fee_paid" and no "sender_hex")
//   bbc_getTransaction(txid) -> { raw: hex }; sender = raw bytes [4..36]
//                          (TxBody layout: chain_id u32 || sender[32] || ...)
export function feePaidFromReceipt(rcpt) {
  if (!rcpt) return 0n;
  const miner = BigInt(rcpt.base_fee_to_miner_pool ?? rcpt.base_fee_to_miner ?? 0);
  const vault = BigInt(rcpt.base_fee_to_vault ?? 0);
  const tip = BigInt(rcpt.tip_to_miner ?? 0);
  return miner + vault + tip;
}

export function senderHexFromRawTx(rawHex) {
  const clean = String(rawHex ?? "").replace(/^0x/i, "");
  if (clean.length < 72 || !/^[0-9a-fA-F]+$/.test(clean)) throw new Error("Malformed raw transaction");
  return clean.slice(8, 72).toLowerCase();
}

export function blockTxIds(blk) {
  if (Array.isArray(blk?.tx_ids)) return blk.tx_ids;
  if (Array.isArray(blk?.txs)) return blk.txs.map((t) => (typeof t === "string" ? t : t.txid));
  return [];
}

export async function tallyFeesPaid(rpc, epochStart, epochEnd, snapshotHeight) {
  const feeMap = new Map();
  const lastExclusive = Math.min(epochEnd, snapshotHeight + 1);
  for (let h = epochStart; h < lastExclusive; h++) {
    const blk = await rpc.getBlock(h);
    for (const txid of blockTxIds(blk)) {
      const rcpt = await rpc.getReceipt(txid);
      const fee = feePaidFromReceipt(rcpt);
      if (fee === 0n) continue;
      const tx = await rpc.getTransaction(txid);
      const sender = senderHexFromRawTx(tx?.raw);
      feeMap.set(sender, (feeMap.get(sender) || 0n) + fee);
    }
  }
  return feeMap;
}

export function verifySnapshotDocument(doc) {
  const canonical = JSON.stringify(doc.payload);
  const recomputedHash = sha3_256(Buffer.from(canonical, "utf8")).toString("hex");
  if (recomputedHash !== doc.snapshot_hash) {
    throw new Error(`snapshot_hash mismatch: expected ${doc.snapshot_hash}, got ${recomputedHash}`);
  }
  const { campaign_id, epoch_id, leaves, merkle_root, total_allocated, epoch_budget } = doc.payload;
  // L-1: leaves are bound to the deployment address.
  const contractHex = doc.payload.contract_hex || addressToHex(doc.payload.contract);
  let sum = 0n;
  for (const l of leaves) {
    sum += BigInt(l.share);
    const ok = verifyMerkleProof(
      contractHex,
      campaign_id,
      epoch_id,
      l.address_hex,
      l.share,
      l.proof,
      merkle_root
    );
    if (!ok) throw new Error(`Invalid Merkle proof for ${l.address_hex}`);
  }
  if (sum.toString() !== total_allocated) {
    throw new Error(`Sum mismatch: leaves sum ${sum}, declared ${total_allocated}`);
  }
  if (sum > BigInt(epoch_budget)) {
    throw new Error(`Over-allocation: ${sum} > budget ${epoch_budget}`);
  }
  return { ok: true, leaves: leaves.length, total_allocated: sum.toString(), merkle_root };
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  if (cmd === "verify") {
    const file = rest[0];
    if (!file) throw new Error("Usage: snapshot.mjs verify <snapshot.json>");
    const doc = JSON.parse(fs.readFileSync(file, "utf8"));
    const res = verifySnapshotDocument(doc);
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === "build") {
    const [cidStr, startStr, endStr, outFile] = rest;
    if (!cidStr || !startStr || !endStr) {
      throw new Error("Usage: snapshot.mjs build <campaign_id> <epoch_start> <epoch_end> [out_file]");
    }
    const rpcUrl = process.env.BBC_RPC || "http://127.0.0.1:8645/rpc";
    const contract = process.env.REWARDS;
    if (!contract) throw new Error("REWARDS contract address env var is required");

    const rpc = new BbcRpc(rpcUrl, { throttleMs: Number(process.env.RPC_THROTTLE_MS || 0) });
    const cid = Number(cidStr);
    const epochStart = Number(startStr);
    const epochEnd = Number(endStr);

    const campHex = await rpc.contractCall(contract, "get_campaign", encodeU64Arg(cid));
    const camp = decodeCampaign(campHex);
    const epochId = camp.epoch_count;
    const snap = await rpc.getAllStakePositions();
    let budget;
    if (cid === 0) {
      // The earliest inclusion is the next block after the snapshot.
      const publishHeight = snap.height + 1;
      if (epochEnd < publishHeight + MIN_VEST_BLOCKS) {
        throw new Error("Campaign 0 epoch_end must be at least " + MIN_VEST_BLOCKS + " blocks after publication");
      }
      const cfg = decodeConfig(await rpc.contractCall(contract, "get_config"));
      budget = computeEpochBudget(camp, epochStart, epochEnd, publishHeight, cfg.max_epoch_blocks);
    } else {
      budget = computeEpochBudget(camp, epochStart, epochEnd);
    }

    let alloc;
    if (camp.mode === MODE_FEE_CASHBACK) {
      const feeMap = await tallyFeesPaid(rpc, epochStart, epochEnd, snap.height);
      alloc = allocateFeeCashback(
        snap.items,
        feeMap,
        budget,
        BigInt(camp.min_stake_units),
        camp.max_rebate_bps
      );
    } else {
      alloc = allocateProRata(snap.items, budget, BigInt(camp.min_stake_units));
    }

    const contractHex = addressToHex(contract);
    const tree = buildMerkleTree(contractHex, cid, epochId, alloc.entries);
    const payload = {
      version: 1,
      contract,
      contract_hex: contractHex,
      campaign_id: cid,
      epoch_id: epochId,
      mode: camp.mode_name,
      epoch_start: epochStart,
      epoch_end: epochEnd,
      snapshot_height: snap.height,
      total_effective_stake: snap.total_effective,
      epoch_budget: budget.toString(),
      total_allocated: alloc.totalAllocated.toString(),
      merkle_root: tree.root,
      leaves: tree.leaves,
    };
    const snapshot_hash = sha3_256(Buffer.from(JSON.stringify(payload), "utf8")).toString("hex");
    const doc = { snapshot_hash, payload };
    verifySnapshotDocument(doc);

    const publishArgsHex = encodePublishEpoch({
      campaignId: cid,
      epochStart,
      epochEnd,
      snapshotHeight: snap.height,
      totalAllocated: alloc.totalAllocated,
      merkleRootHex: tree.root,
      snapshotHashHex: snapshot_hash,
    });

    const target =
      outFile ||
      path.join(path.dirname(new URL(import.meta.url).pathname), "snapshots", `campaign-${cid}-epoch-${epochId}.json`);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, JSON.stringify(doc, null, 2));

    console.log(
      JSON.stringify(
        {
          saved: target,
          campaign_id: cid,
          epoch_id: epochId,
          snapshot_height: snap.height,
          epoch_budget: budget.toString(),
          total_allocated: alloc.totalAllocated.toString(),
          merkle_root: tree.root,
          snapshot_hash,
          publish_epoch_args_hex: publishArgsHex,
        },
        null,
        2
      )
    );
    return;
  }

  console.error("Usage: snapshot.mjs <build|verify> ...");
  process.exit(1);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((e) => {
    console.error(e.message || e);
    process.exit(1);
  });
}
