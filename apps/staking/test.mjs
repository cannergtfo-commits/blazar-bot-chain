
import assert from "node:assert/strict";
import http from "node:http";
import {
  QK_MAINNET_ASSET_ID,
  addressToHex,
  buildMerkleTree,
  decodeConfig,
  encodeInit,
  encodeOpenCampaign,
  encodeTopUp,
  isSafeGameUrl,
  leafHash,
  verifyMerkleProof,
  sha3_256,
} from "./codec.mjs";
import {
  allocateFeeCashback,
  allocateProRata,
  blockTxIds,
  computeEpochBudget,
  feePaidFromReceipt,
  senderHexFromRawTx,
  tallyFeesPaid,
  verifySnapshotDocument,
} from "./snapshot.mjs";
import { BbcRpc } from "./rpc.mjs";

const ONE = 10n ** 18n;
const a1 = "11".repeat(32);
const a2 = "22".repeat(32);
const a3 = "33".repeat(32);
const CONTRACT = "aa".repeat(32);
const OTHER = "ab".repeat(32);

// 1. Pro-rata allocation & Merkle proof verification (leaves bound to contract, L-1)
const positions = [
  { address: "rbbc1q1", address_hex: a1, effective: (300n * ONE).toString() },
  { address: "rbbc1q2", address_hex: a2, effective: (200n * ONE).toString() },
  { address: "rbbc1q3", address_hex: a3, effective: (5n * ONE).toString() },
];
const pr = allocateProRata(positions.slice(0, 2), 10_000_000n * ONE, 0n);
assert.equal(pr.totalAllocated, 10_000_000n * ONE);
const tree = buildMerkleTree(CONTRACT, 1, 0, pr.entries);
for (const l of tree.leaves) {
  assert.equal(verifyMerkleProof(CONTRACT, 1, 0, l.address_hex, l.share, l.proof, tree.root), true);
}
assert.equal(
  verifyMerkleProof(CONTRACT, 1, 0, a1, (BigInt(tree.leaves[0].share) + 1n).toString(), tree.leaves[0].proof, tree.root),
  false
);
// L-1: a proof from one deployment does not verify against another deployment's address.
assert.notEqual(leafHash(CONTRACT, 1, 0, a1, 5n).toString("hex"), leafHash(OTHER, 1, 0, a1, 5n).toString("hex"));
assert.equal(verifyMerkleProof(OTHER, 1, 0, tree.leaves[0].address_hex, tree.leaves[0].share, tree.leaves[0].proof, tree.root), false);

// L-3: strict ASCII ordering (uppercase hex sorts before lowercase by code point, unlike localeCompare)
const mixed = buildMerkleTree(CONTRACT, 1, 0, [
  { address_hex: "bb".repeat(32), share: "1" },
  { address_hex: "AA".repeat(32), share: "1" },
]);
assert.equal(mixed.leaves[0].address_hex, "AA".repeat(32));

// bech32m decode round trip against a known mainnet address
assert.equal(addressToHex("bbc1qpzuh85r7n8td9zxdq8apgvtpwsna8nhufyu8dqd6z0rctdgq0uz6kn2zsh"), "45cb9e83f4ceb69446680fd0a18b0ba13e9e77e249c3b40dd09e3c2da803f82d");
assert.equal(addressToHex(CONTRACT), CONTRACT);
assert.throws(() => addressToHex("bbc1qpzuh85r7n8td9zxdq8apgvtpwsna8nhufyu8dqd6z0rctdgq0uz6kn2zsx"));

// 2. FeeCashback anti-self-dealing cap (<= 1.0x) and min_stake enforcement
const feeMap = new Map([
  [a1, 2n * ONE],
  [a2, 1n * ONE],
  [a3, 50n * ONE],
]);
const cb = allocateFeeCashback(positions, feeMap, 100n * ONE, 100n * ONE, 5000);
assert.equal(cb.entries.length, 2);
assert.equal(cb.entries.find((e) => e.address_hex === a1).share, 1n * ONE);
assert.equal(cb.entries.find((e) => e.address_hex === a2).share, ONE / 2n);
assert.equal(cb.totalAllocated, (3n * ONE) / 2n);

// 3. Snapshot document hash & independent verification
const payload = {
  version: 1,
  contract: CONTRACT,
  contract_hex: CONTRACT,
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
assert.throws(() => verifySnapshotDocument({ ...doc, payload: { ...payload, contract_hex: OTHER, contract: OTHER } }));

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
// H-2: encoder refuses non-https game URLs
for (const bad of ["javascript:alert(1)", "data:text/html,x", "http://x.example"]) {
  assert.equal(isSafeGameUrl(bad), false);
  assert.throws(() => encodeOpenCampaign({ deposit: 1n, durationBlocks: 1, gameName: "x", gameUrl: bad, symbol: "X" }));
}
assert.equal(isSafeGameUrl(""), true);
// M-2: optional max_epoch_blocks
const initBase = { snapshotPublisherHex: a1, openFeeBbc: 0n, minBondBbc: 0n, minDurationBlocks: 10, minDepositUnits: 1n };
assert.equal(encodeInit(initBase).length, 176);
assert.equal(encodeInit({ ...initBase, maxEpochBlocks: 2880 }).length, 192);
const cfgBuf = Buffer.alloc(120);
cfgBuf.writeBigUInt64LE(2880n, 112);
assert.equal(decodeConfig(cfgBuf.toString("hex")).max_epoch_blocks, 2880);

// ---- Mock JSON-RPC node ----
function startMock(handler) {
  const srv = http.createServer(async (req, res) => {
    let raw = "";
    for await (const c of req) raw += c;
    const { id, method, params } = JSON.parse(raw);
    try {
      const result = await handler(method, params);
      res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
    } catch (e) {
      res.end(JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32000, message: String(e.message) } }));
    }
  });
  return new Promise((resolve) => srv.listen(0, "127.0.0.1", () => resolve(srv)));
}

// H-1: torn pagination restarts and pins one height; persistent changes fail closed.
{
  let height = 10;
  let calls = 0;
  const srv = await startMock((method, params) => {
    if (method === "bbc_chainInfo") return { best_height: height };
    assert.equal(method, "bbc_getStakePositions");
    calls++;
    const p = Array.isArray(params) ? params[0] : params;
    if (!p.cursor) {
      // First page at current height; chain advances right after page 1 on the first attempt only.
      const h = height;
      if (calls === 1) height = 11;
      return { height: h, total_effective: "3", items: [{ address_hex: a1 }], next_cursor: "cc".repeat(32) };
    }
    return { height, total_effective: "3", items: [{ address_hex: a2 }], next_cursor: null };
  });
  const rpc = new BbcRpc("http://127.0.0.1:" + srv.address().port + "/rpc");
  const res = await rpc.getAllStakePositions({ pageSize: 1 });
  assert.equal(res.height, 11);
  assert.equal(res.attempts, 2);
  assert.deepEqual(res.items.map((i) => i.address_hex), [a1, a2]);
  srv.close();
}
{
  let height = 100;
  const srv = await startMock((method, params) => {
    if (method === "bbc_chainInfo") return { best_height: height };
    const p = Array.isArray(params) ? params[0] : params;
    const h = height;
    height += 1; // every page is at a new height
    return p.cursor
      ? { height: h, total_effective: "1", items: [{ address_hex: a2 }], next_cursor: null }
      : { height: h, total_effective: "1", items: [{ address_hex: a1 }], next_cursor: "cc".repeat(32) };
  });
  const rpc = new BbcRpc("http://127.0.0.1:" + srv.address().port + "/rpc");
  await assert.rejects(() => rpc.getAllStakePositions({ pageSize: 1, maxAttempts: 3 }), /torn snapshot/);
  srv.close();
}
{
  // Stable multi-page read succeeds on the first attempt.
  const srv = await startMock((method, params) => {
    if (method === "bbc_chainInfo") return { best_height: 50 };
    const p = Array.isArray(params) ? params[0] : params;
    return p.cursor
      ? { height: 50, total_effective: "1", items: [{ address_hex: a2 }], next_cursor: null }
      : { height: 50, total_effective: "1", items: [{ address_hex: a1 }], next_cursor: "cc".repeat(32) };
  });
  const rpc = new BbcRpc("http://127.0.0.1:" + srv.address().port + "/rpc");
  const res = await rpc.getAllStakePositions({ pageSize: 1 });
  assert.equal(res.attempts, 1);
  assert.equal(res.items.length, 2);
  srv.close();
}

// L-3: FeeCashback tally uses real node field names and half-open [start, end).
{
  const sender = "77".repeat(32);
  const raw = "0100c0bb" + sender + "00".repeat(40);
  assert.equal(senderHexFromRawTx(raw), sender);
  assert.deepEqual(blockTxIds({ tx_ids: ["ab"] }), ["ab"]);
  assert.equal(
    feePaidFromReceipt({ base_fee_to_miner_pool: "5", base_fee_to_vault: "5", tip_to_miner: "2" }),
    12n
  );
  const read = [];
  const fakeRpc = {
    async getBlock(h) {
      read.push(h);
      return { height: h, tx_ids: ["tx" + h] };
    },
    async getReceipt() {
      return { base_fee_to_miner_pool: "5", base_fee_to_vault: "5", tip_to_miner: "0" };
    },
    async getTransaction() {
      return { raw };
    },
  };
  const fees = await tallyFeesPaid(fakeRpc, 10, 13, 100);
  assert.deepEqual(read, [10, 11, 12]); // block 13 (epoch end) excluded
  assert.equal(fees.get(sender), 30n);
  read.length = 0;
  await tallyFeesPaid(fakeRpc, 13, 16, 14); // snapshot height 14 limits to blocks <= 14
  assert.deepEqual(read, [13, 14]);
}

// D-1: Campaign 0 budget mirrors the contract's time-proportional cap.
{
  const pool = { total_funded: (100n * ONE).toString(), accounted_budget: "0", published_until: 100, end_height: 18446744073709551615n };
  assert.equal(computeEpochBudget(pool, 100, 2980, 100), 50n * ONE);
  assert.equal(computeEpochBudget(pool, 100, 1540, 100), 25n * ONE);
  assert.equal(computeEpochBudget(pool, 100, 2980, 2860), (100n * ONE * 120n) / 5760n);
  assert.equal(computeEpochBudget(pool, 100, 50100, 100, 50000), 50n * ONE);
  assert.equal(computeEpochBudget(pool, 100, 220, 220), 0n);
  const regular = { total_funded: "1000", accounted_budget: "0", published_until: 100, end_height: 200 };
  assert.equal(computeEpochBudget(regular, 100, 150), 500n);
}

// D-3: a missing or non-integer final best_height fails closed.
{
  let info = { best_height: 50 };
  const srv = await startMock((method) => {
    if (method === "bbc_chainInfo") return info;
    return { height: 50, total_effective: "1", items: [{ address_hex: a1 }], next_cursor: null };
  });
  try {
    const rpc = new BbcRpc("http://127.0.0.1:" + srv.address().port + "/rpc");
    assert.equal((await rpc.getAllStakePositions()).height, 50);
    for (info of [{}, null, { best_height: null }, { best_height: "50" }, { best_height: 50.5 }, { best_height: -1 }, { best_height: Number.MAX_SAFE_INTEGER + 1 }]) {
      await assert.rejects(() => rpc.getAllStakePositions(), /missing or invalid best_height/);
    }
  } finally {
    srv.close();
  }
}

console.log("JS_APP_TESTS_OK", { merkle_root: tree.root, cashback_total: cb.totalAllocated.toString() });
