import assert from "node:assert/strict";
import {
  QK_MAINNET_ASSET_ID,
  buildMerkleTree,
  encodeOpenCampaign,
  encodeTopUp,
  verifyMerkleProof,
} from "./codec.mjs";
import {
  allocateFeeCashback,
  allocateProRata,
  verifySnapshotDocument,
} from "./snapshot.mjs";
import { sha3_256 } from "./codec.mjs";

const ONE = 10n ** 18n;
const a1 = "11".repeat(32);
const a2 = "22".repeat(32);
const a3 = "33".repeat(32);

// 1. Pro-rata allocation & Merkle proof verification
const positions = [
  { address: "rbbc1q1", address_hex: a1, effective: (300n * ONE).toString() },
  { address: "rbbc1q2", address_hex: a2, effective: (200n * ONE).toString() },
  { address: "rbbc1q3", address_hex: a3, effective: (5n * ONE).toString() }, // below min_stake in cashback test
];
const pr = allocateProRata(positions.slice(0, 2), 10_000_000n * ONE, 0n);
assert.equal(pr.totalAllocated, 10_000_000n * ONE);
const tree = buildMerkleTree(1, 0, pr.entries);
for (const l of tree.leaves) {
  assert.equal(verifyMerkleProof(1, 0, l.address_hex, l.share, l.proof, tree.root), true);
}
// Tampered share fails proof
assert.equal(
  verifyMerkleProof(1, 0, a1, (BigInt(tree.leaves[0].share) + 1n).toString(), tree.leaves[0].proof, tree.root),
  false
);

// 2. FeeCashback anti-self-dealing cap (<= 1.0x) and min_stake enforcement
const feeMap = new Map([
  [a1, 2n * ONE], // paid 2 BBC fees, qualifies (300 >= 100)
  [a2, 1n * ONE], // paid 1 BBC fees, qualifies (200 >= 100)
  [a3, 50n * ONE], // spammer with 5 BBC stake (< 100 BBC min_stake) -> excluded!
]);
// Huge budget (100 BBC) with 50% cap (5000 bps): a1 capped at 1 BBC, a2 capped at 0.5 BBC, a3 excluded!
const cb = allocateFeeCashback(positions, feeMap, 100n * ONE, 100n * ONE, 5000);
assert.equal(cb.entries.length, 2);
assert.equal(cb.entries.find((e) => e.address_hex === a1).share, 1n * ONE);
assert.equal(cb.entries.find((e) => e.address_hex === a2).share, ONE / 2n);
assert.equal(cb.totalAllocated, (3n * ONE) / 2n);

// 3. Snapshot document hash & independent verification
const payload = {
  version: 1,
  contract: "rbbc1qtest",
  campaign_id: 1,
  epoch_id: 0,
  mode: "StakeProRata",
  epoch_start: 10,
  epoch_end: 30,
  snapshot_height: 10,
  total_effective_stake: (500n * ONE).toString(),
  epoch_budget: (10_000_000n * ONE).toString(),
  total_allocated: pr.totalAllocated.toString(),
  merkle_root: tree.root,
  leaves: tree.leaves,
};
const doc = {
  snapshot_hash: sha3_256(Buffer.from(JSON.stringify(payload), "utf8")).toString("hex"),
  payload,
};
const ver = verifySnapshotDocument(doc);
assert.equal(ver.ok, true);
assert.equal(ver.leaves, 2);

// 4. Encoders smoke check
const openHex = encodeOpenCampaign({
  assetIdHex: QK_MAINNET_ASSET_ID,
  deposit: 30_000_000n * ONE,
  durationBlocks: 86_400,
  gameName: "Kitty Bastion",
  gameUrl: "https://kitty.blazarforce.net",
  symbol: "QK",
});
assert.ok(openHex.length > 100);
assert.equal(encodeTopUp({ campaignId: 1, extraAmount: 1000n }).length, 48);

console.log("JS_APP_TESTS_OK", { merkle_root: tree.root, cashback_total: cb.totalAllocated.toString() });
