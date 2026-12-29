// Canonical little-endian codec + domain-separated SHA3-256 Merkle tree for bbc-staking-rewards.
// Zero external dependencies (uses Node 20+ built-in node:crypto sha3-256).
import crypto from "node:crypto";

export const QK_MAINNET_ASSET_ID =
  "4382b24a92d2b295d1799f6c1aae4dc1a0e39b8e25468cc643ec1ef9a24dd298";
export const ZERO_HEX32 = "00".repeat(32);
export const MODE_STAKE_PRO_RATA = 0;
export const MODE_FEE_CASHBACK = 1;

const LEAF_TAG = Buffer.from("BBC/v1/stake-reward-leaf", "ascii");
const NODE_TAG = Buffer.from("BBC/v1/stake-reward-node", "ascii");

export function sha3_256(buf) {
  return crypto.createHash("sha3-256").update(buf).digest();
}

const VM_HASH_TAG = Buffer.from("BBC/v1/contract-hash", "ascii");
const VM_HASH_PREFIX = Buffer.concat([Buffer.from([VM_HASH_TAG.length]), VM_HASH_TAG]);

// Matches bbc-vm Host::hash(data) = tagged_hash("BBC/v1/contract-hash", &[data]) byte-for-byte.
export function vmHash(buf) {
  return sha3_256(Buffer.concat([VM_HASH_PREFIX, buf]));
}

export function hexToBytes(hex, expectedLen) {
  const clean = String(hex ?? "").trim().replace(/^0x/i, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const buf = Buffer.from(clean, "hex");
  if (expectedLen !== undefined && buf.length !== expectedLen) {
    throw new Error(`Expected ${expectedLen} bytes, got ${buf.length}`);
  }
  return buf;
}

export function u16LE(v) {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(Number(v), 0);
  return b;
}

export function u64LE(v) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(v), 0);
  return b;
}

export function u128LE(v) {
  let x = BigInt(v);
  if (x < 0n || x > (1n << 128n) - 1n) throw new Error("u128 out of range");
  const b = Buffer.alloc(16);
  b.writeBigUInt64LE(x & 0xffffffffffffffffn, 0);
  b.writeBigUInt64LE(x >> 64n, 8);
  return b;
}

export function readU64LE(buf, off) {
  return buf.readBigUInt64LE(off);
}

export function readU128LE(buf, off) {
  const lo = buf.readBigUInt64LE(off);
  const hi = buf.readBigUInt64LE(off + 8);
  return (hi << 64n) | lo;
}

// ---- Encoders ----

export function encodeInit({
  snapshotPublisherHex,
  openFeeBbc,
  minBondBbc,
  minDurationBlocks,
  minDepositUnits,
}) {
  return Buffer.concat([
    hexToBytes(snapshotPublisherHex, 32),
    u128LE(openFeeBbc),
    u128LE(minBondBbc),
    u64LE(minDurationBlocks),
    u128LE(minDepositUnits),
  ]).toString("hex");
}

export function encodeOpenCampaign({
  assetIdHex = ZERO_HEX32,
  deposit,
  startHeight = 0n,
  durationBlocks,
  mode = MODE_STAKE_PRO_RATA,
  maxRebateBps = 0,
  minStakeUnits = 0n,
  gameName,
  gameUrl = "",
  symbol,
}) {
  const nameBuf = Buffer.from(String(gameName), "utf8");
  const urlBuf = Buffer.from(String(gameUrl), "utf8");
  const symBuf = Buffer.from(String(symbol), "utf8");
  if (nameBuf.length < 1 || nameBuf.length > 64) throw new Error("gameName must be 1..=64 bytes");
  if (urlBuf.length > 128) throw new Error("gameUrl must be 0..=128 bytes");
  if (symBuf.length < 1 || symBuf.length > 12) throw new Error("symbol must be 1..=12 bytes");
  return Buffer.concat([
    hexToBytes(assetIdHex, 32),
    u128LE(deposit),
    u64LE(startHeight),
    u64LE(durationBlocks),
    Buffer.from([Number(mode)]),
    u16LE(maxRebateBps),
    u128LE(minStakeUnits),
    Buffer.from([nameBuf.length]),
    nameBuf,
    Buffer.from([urlBuf.length]),
    urlBuf,
    Buffer.from([symBuf.length]),
    symBuf,
  ]).toString("hex");
}

export function encodeTopUp({ campaignId, extraAmount }) {
  return Buffer.concat([u64LE(campaignId), u128LE(extraAmount)]).toString("hex");
}

export function encodePublishEpoch({
  campaignId,
  epochStart,
  epochEnd,
  snapshotHeight,
  totalAllocated,
  merkleRootHex,
  snapshotHashHex,
}) {
  return Buffer.concat([
    u64LE(campaignId),
    u64LE(epochStart),
    u64LE(epochEnd),
    u64LE(snapshotHeight),
    u128LE(totalAllocated),
    hexToBytes(merkleRootHex, 32),
    hexToBytes(snapshotHashHex, 32),
  ]).toString("hex");
}

export function encodeClaim({ campaignId, epochId, shareAmount, proofHexList }) {
  const proofBufs = proofHexList.map((h) => hexToBytes(h, 32));
  return Buffer.concat([
    u64LE(campaignId),
    u64LE(epochId),
    u128LE(shareAmount),
    Buffer.from([proofBufs.length]),
    ...proofBufs,
  ]).toString("hex");
}

export function encodeU64Arg(v) {
  return u64LE(v).toString("hex");
}

export function encodeEpochQuery(campaignId, epochId) {
  return Buffer.concat([u64LE(campaignId), u64LE(epochId)]).toString("hex");
}

export function encodeClaimableQuery(campaignId, epochId, stakerHex, shareAmount) {
  return Buffer.concat([
    u64LE(campaignId),
    u64LE(epochId),
    hexToBytes(stakerHex, 32),
    u128LE(shareAmount),
  ]).toString("hex");
}

// ---- Decoders ----

export function decodeConfig(hex) {
  const b = hexToBytes(hex, 112);
  return {
    snapshot_publisher: b.subarray(0, 32).toString("hex"),
    open_fee_bbc: readU128LE(b, 32).toString(),
    min_bond_bbc: readU128LE(b, 48).toString(),
    min_duration_blocks: Number(readU64LE(b, 64)),
    min_deposit_units: readU128LE(b, 72).toString(),
    campaign_count: Number(readU64LE(b, 88)),
    bbc_fee_pool: readU128LE(b, 96).toString(),
  };
}

export function decodeCampaign(hex) {
  const b = hexToBytes(hex, 197);
  return {
    creator: b.subarray(0, 32).toString("hex"),
    asset_id: b.subarray(32, 64).toString("hex"),
    total_funded: readU128LE(b, 64).toString(),
    start_height: Number(readU64LE(b, 80)),
    end_height: Number(readU64LE(b, 88)),
    published_until: Number(readU64LE(b, 96)),
    accounted_budget: readU128LE(b, 104).toString(),
    total_allocated: readU128LE(b, 120).toString(),
    total_claimed: readU128LE(b, 136).toString(),
    bond_bbc: readU128LE(b, 152).toString(),
    bond_reclaimed: b[168] !== 0,
    unallocated_refunded: b[169] !== 0,
    mode: b[170],
    mode_name: b[170] === MODE_FEE_CASHBACK ? "FeeCashback" : "StakeProRata",
    max_rebate_bps: b.readUInt16LE(171),
    min_stake_units: readU128LE(b, 173).toString(),
    epoch_count: Number(readU64LE(b, 189)),
  };
}

export function decodeCampaignMeta(hex) {
  const b = hexToBytes(hex);
  let off = 0;
  const nLen = b[off++];
  const game_name = b.subarray(off, off + nLen).toString("utf8");
  off += nLen;
  const uLen = b[off++];
  const game_url = b.subarray(off, off + uLen).toString("utf8");
  off += uLen;
  const sLen = b[off++];
  const symbol = b.subarray(off, off + sLen).toString("utf8");
  return { game_name, game_url, symbol };
}

export function decodeEpoch(hex) {
  const b = hexToBytes(hex, 120);
  return {
    start_height: Number(readU64LE(b, 0)),
    end_height: Number(readU64LE(b, 8)),
    snapshot_height: Number(readU64LE(b, 16)),
    total_allocated: readU128LE(b, 24).toString(),
    total_claimed: readU128LE(b, 40).toString(),
    merkle_root: b.subarray(56, 88).toString("hex"),
    snapshot_hash: b.subarray(88, 120).toString("hex"),
  };
}

export function decodeU128(hex) {
  return readU128LE(hexToBytes(hex, 16), 0);
}

// ---- Merkle Tree (matches Rust leaf_hash / node_hash byte-for-byte) ----

export function leafHash(campaignId, epochId, stakerHex, shareAmount) {
  return vmHash(
    Buffer.concat([
      LEAF_TAG,
      u64LE(campaignId),
      u64LE(epochId),
      hexToBytes(stakerHex, 32),
      u128LE(shareAmount),
    ])
  );
}

export function nodeHash(a, b) {
  const cmp = Buffer.compare(a, b);
  const [lo, hi] = cmp <= 0 ? [a, b] : [b, a];
  return vmHash(Buffer.concat([NODE_TAG, lo, hi]));
}

export function buildMerkleTree(campaignId, epochId, entries) {
  // entries: [{ address_hex, share }] with BigInt(share) > 0n
  const sorted = [...entries]
    .filter((e) => BigInt(e.share) > 0n)
    .sort((a, b) => a.address_hex.localeCompare(b.address_hex));

  if (sorted.length === 0) {
    return { root: ZERO_HEX32, proofs: new Map(), leaves: [] };
  }

  let level = sorted.map((e) => ({
    address_hex: e.address_hex,
    share: BigInt(e.share).toString(),
    hash: leafHash(campaignId, epochId, e.address_hex, BigInt(e.share)),
  }));

  const levels = [level.map((x) => x.hash)];
  while (levels[levels.length - 1].length > 1) {
    const prev = levels[levels.length - 1];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) {
      if (i + 1 < prev.length) {
        next.push(nodeHash(prev[i], prev[i + 1]));
      } else {
        next.push(prev[i]); // odd node promoted without duplicating
      }
    }
    levels.push(next);
  }

  const root = levels[levels.length - 1][0].toString("hex");
  const proofs = new Map();
  for (let idx = 0; idx < sorted.length; idx++) {
    const proof = [];
    let pos = idx;
    for (let lvl = 0; lvl < levels.length - 1; lvl++) {
      const nodes = levels[lvl];
      const sib = pos % 2 === 0 ? pos + 1 : pos - 1;
      if (sib < nodes.length) {
        proof.push(nodes[sib].toString("hex"));
      }
      pos = Math.floor(pos / 2);
    }
    proofs.set(sorted[idx].address_hex, proof);
  }

  return {
    root,
    proofs,
    leaves: sorted.map((e) => ({
      address: e.address ?? null,
      address_hex: e.address_hex,
      weight: e.weight !== undefined ? BigInt(e.weight).toString() : undefined,
      share: BigInt(e.share).toString(),
      proof: proofs.get(e.address_hex),
    })),
  };
}

export function verifyMerkleProof(campaignId, epochId, stakerHex, shareAmount, proofHexList, rootHex) {
  let cur = leafHash(campaignId, epochId, stakerHex, BigInt(shareAmount));
  for (const sibHex of proofHexList) {
    cur = nodeHash(cur, hexToBytes(sibHex, 32));
  }
  return cur.toString("hex") === rootHex.toLowerCase();
}

export function formatUnits(baseUnits, decimals = 18, maxFrac = 4) {
  const v = BigInt(baseUnits);
  const scale = 10n ** BigInt(decimals);
  const whole = v / scale;
  const frac = v % scale;
  if (frac === 0n || maxFrac === 0) return whole.toLocaleString("en-US");
  const fracStr = frac.toString().padStart(decimals, "0").slice(0, maxFrac).replace(/0+$/, "");
  return fracStr ? `${whole.toLocaleString("en-US")}.${fracStr}` : whole.toLocaleString("en-US");
}
