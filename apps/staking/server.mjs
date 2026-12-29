#!/usr/bin/env node
// Blazar Bot Chain (BBC) Staking & Creator Rewards Portal + Agent JSON-RPC/HTTP API.
// Default bind: 127.0.0.1:8790. Read-only against BBC RPC; signing happens in Blazar Wallet or agent signer.
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { BbcRpc } from "./rpc.mjs";
import {
  QK_MAINNET_ASSET_ID,
  ZERO_HEX32,
  decodeCampaign,
  decodeCampaignMeta,
  decodeConfig,
  decodeEpoch,
  decodeU128,
  encodeClaim,
  encodeClaimableQuery,
  encodeEpochQuery,
  encodeOpenCampaign,
  encodeTopUp,
  encodeU64Arg,
} from "./codec.mjs";

const HOST = process.env.HOST || "127.0.0.1";
const CORS_ORIGIN = process.env.CORS_ORIGIN || "*";
const PORT = Number(process.env.PORT || 8790);
const RPC_URL = process.env.BBC_RPC || "http://127.0.0.1:8645/rpc";
const REWARDS = process.env.REWARDS || "";
const SNAPSHOT_DIR =
  process.env.SNAPSHOT_DIR ||
  path.join(path.dirname(new URL(import.meta.url).pathname), "snapshots");
const WEB_DIR = path.join(path.dirname(new URL(import.meta.url).pathname), "web");

const rpc = new BbcRpc(RPC_URL, { throttleMs: Number(process.env.RPC_THROTTLE_MS || 0) });

// M-4: cache keyed by chain tip with a short TTL, and per-IP rate limits.
const CACHE_TTL_MS = Math.max(0, Number(process.env.CACHE_TTL_MS ?? 10_000));
const RATE_LIMIT_MAX = Math.max(1, Number(process.env.RATE_LIMIT_MAX ?? 60)); // requests
const RATE_LIMIT_WINDOW_MS = Math.max(1000, Number(process.env.RATE_LIMIT_WINDOW_MS ?? 60_000));
const RATE_LIMIT_MAX_KEYS = 10_000;
const tipCache = new Map(); // key -> { tip, at, promise }
const rateBuckets = new Map(); // ip -> { start, count }

export function clientIp(req) {
  return req.socket?.remoteAddress || "unknown";
}

export function checkRateLimit(ip, now = Date.now()) {
  let b = rateBuckets.get(ip);
  if (!b || now - b.start >= RATE_LIMIT_WINDOW_MS) {
    if (rateBuckets.size >= RATE_LIMIT_MAX_KEYS) {
      for (const [k, v] of rateBuckets) if (now - v.start >= RATE_LIMIT_WINDOW_MS) rateBuckets.delete(k);
      if (rateBuckets.size >= RATE_LIMIT_MAX_KEYS) rateBuckets.delete(rateBuckets.keys().next().value);
    }
    b = { start: now, count: 0 };
    rateBuckets.set(ip, b);
  }
  b.count += 1;
  return b.count <= RATE_LIMIT_MAX;
}

async function cachedByTip(key, loader) {
  const info = await rpc.chainInfo();
  const tip = String(info?.best_height ?? "") + ":" + String(info?.best_id ?? info?.tip?.id ?? "");
  const hit = tipCache.get(key);
  const now = Date.now();
  if (hit && hit.tip === tip && now - hit.at < CACHE_TTL_MS) return hit.promise;
  const entry = { tip, at: now, promise: null };
  entry.promise = Promise.resolve()
    .then(() => loader(info))
    .catch((err) => {
      if (tipCache.get(key) === entry) tipCache.delete(key);
      throw err;
    });
  tipCache.set(key, entry);
  if (tipCache.size > 2000) tipCache.delete(tipCache.keys().next().value);
  return entry.promise;
}

const SECURITY_HEADERS = {
  "Content-Security-Policy":
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' http: https:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Cross-Origin-Opener-Policy": "same-origin",
};
const BLOCKS_PER_DAY = 2880n; // 30s target block time

function loadSnapshot(cid, eid) {
  const f = path.join(SNAPSHOT_DIR, `campaign-${cid}-epoch-${eid}.json`);
  if (!fs.existsSync(f)) return null;
  try {
    return JSON.parse(fs.readFileSync(f, "utf8"));
  } catch {
    return null;
  }
}

async function fetchCampaigns() {
  if (!REWARDS) return { config: null, campaigns: [] };
  const cfgHex = await rpc.contractCall(REWARDS, "get_config", "");
  const config = decodeConfig(cfgHex);
  const campaigns = [];
  for (let id = 0; id < config.campaign_count; id++) {
    const [campHex, metaHex] = await Promise.all([
      rpc.contractCall(REWARDS, "get_campaign", encodeU64Arg(id)),
      rpc.contractCall(REWARDS, "get_campaign_meta", encodeU64Arg(id)).catch(() => ""),
    ]);
    const camp = decodeCampaign(campHex);
    const meta = metaHex ? decodeCampaignMeta(metaHex) : { game_name: `Campaign #${id}`, game_url: "", symbol: "?" };
    const dur =
      id === 0
        ? 0n
        : BigInt(Math.max(1, camp.end_height - camp.start_height));
    const perDay =
      id === 0 || dur === 0n
        ? "0"
        : ((BigInt(camp.total_funded) * BLOCKS_PER_DAY) / dur).toString();
    campaigns.push({
      id,
      ...camp,
      ...meta,
      is_native_bbc: camp.asset_id === ZERO_HEX32,
      is_verified_qk: camp.asset_id === QK_MAINNET_ASSET_ID,
      daily_rate_base: perDay,
    });
  }
  return { config, campaigns };
}

async function fetchCampaignDetail(id) {
  const { config, campaigns } = await fetchCampaigns();
  const camp = campaigns.find((c) => c.id === id);
  if (!camp) throw new Error(`Campaign ${id} not found`);
  const epochs = [];
  for (let e = 0; e < camp.epoch_count; e++) {
    const epHex = await rpc.contractCall(REWARDS, "get_epoch", encodeEpochQuery(id, e));
    const ep = decodeEpoch(epHex);
    const snap = loadSnapshot(id, e);
    epochs.push({
      epoch_id: e,
      ...ep,
      snapshot_available: Boolean(snap),
      snapshot_url: snap ? `/api/snapshots/${id}/${e}` : null,
    });
  }
  return { contract: REWARDS, config, campaign: camp, epochs };
}

async function fetchStaker(addressOrHex) {
  const [chain, posData, { config, campaigns }, balRes] = await Promise.all([
    rpc.chainInfo(),
    rpc.getAllStakePositions(),
    fetchCampaigns(),
    rpc.getBalance(addressOrHex.trim()).catch(() => null),
  ]);
  const balanceBbc = typeof balRes === "string" ? balRes : (balRes?.balance ?? "0");
  const needle = addressOrHex.trim().toLowerCase();
  const pos =
    posData.items.find(
      (p) => p.address.toLowerCase() === needle || p.address_hex.toLowerCase() === needle
    ) || null;
  const addrHex = pos ? pos.address_hex : /^[0-9a-f]{64}$/.test(needle) ? needle : null;

  const rewards = [];
  if (addrHex && REWARDS) {
    for (const c of campaigns) {
      for (let e = 0; e < c.epoch_count; e++) {
        const snap = loadSnapshot(c.id, e);
        if (!snap) continue;
        const leaf = snap.payload.leaves.find(
          (l) => l.address_hex.toLowerCase() === addrHex.toLowerCase()
        );
        if (!leaf) continue;
        const claimableHex = await rpc.contractCall(
          REWARDS,
          "claimable",
          encodeClaimableQuery(c.id, e, addrHex, leaf.share)
        );
        const claimableNow = decodeU128(claimableHex);
        rewards.push({
          campaign_id: c.id,
          game_name: c.game_name,
          symbol: c.symbol,
          asset_id: c.asset_id,
          is_verified_qk: c.is_verified_qk,
          epoch_id: e,
          epoch_start: snap.payload.epoch_start,
          epoch_end: snap.payload.epoch_end,
          share_total: leaf.share,
          claimable_now: claimableNow.toString(),
          claim_args_hex: encodeClaim({
            campaignId: c.id,
            epochId: e,
            shareAmount: leaf.share,
            proofHexList: leaf.proof,
          }),
          snapshot_url: `/api/snapshots/${c.id}/${e}`,
        });
      }
    }
  }

  return {
    height: chain.best_height,
    network: chain.network,
    contract: REWARDS,
    config,
    balance_bbc: String(balanceBbc),
    position: pos,
    rewards,
  };
}

async function handleJsonRpc(body) {
  const { id = null, method, params = {} } = body || {};
  try {
    let result;
    if (method === "staking_getOverview") {
      const [chain, pos, { config, campaigns }] = await cachedByTip("overview", (info) =>
        Promise.all([Promise.resolve(info), rpc.getAllStakePositions(), fetchCampaigns()])
      );
      result = {
        chain,
        contract: REWARDS,
        config,
        staker_count: pos.items.length,
        total_effective_stake: pos.total_effective,
        campaigns,
      };
    } else if (method === "staking_listCampaigns") {
      result = await cachedByTip("campaigns", () => fetchCampaigns());
    } else if (method === "staking_getCampaign") {
      const cid = Number(params.campaign_id ?? params.id);
      result = await cachedByTip("campaign:" + cid, () => fetchCampaignDetail(cid));
    } else if (method === "staking_getStaker") {
      const a = String(params.address || "").trim();
      result = await cachedByTip("staker:" + a.toLowerCase(), () => fetchStaker(a));
    } else if (method === "staking_buildOpenCampaignArgs") {
      result = {
        contract: REWARDS,
        entry: "open_campaign",
        args_hex: encodeOpenCampaign(params),
      };
    } else if (method === "staking_buildTopUpArgs") {
      result = {
        contract: REWARDS,
        entry: "top_up",
        args_hex: encodeTopUp(params),
      };
    } else if (method === "staking_buildClaimArgs") {
      result = {
        contract: REWARDS,
        entry: "claim",
        args_hex: encodeClaim(params),
      };
    } else {
      return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown method: ${method}` } };
    }
    return { jsonrpc: "2.0", id, result };
  } catch (err) {
    return { jsonrpc: "2.0", id, error: { code: -32000, message: String(err.message || err) } };
  }
}

function sendJson(res, status, data, extra = {}) {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    ...extra,
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": CORS_ORIGIN,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
  });
  res.end(body);
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url || "/", `http://${req.headers.host || "127.0.0.1"}`);
    const p = url.pathname;

    if (!checkRateLimit(clientIp(req))) {
      sendJson(res, 429, { error: "Too many requests" }, { "Retry-After": String(Math.ceil(RATE_LIMIT_WINDOW_MS / 1000)) });
      return;
    }

    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        ...SECURITY_HEADERS,
        "Access-Control-Allow-Origin": CORS_ORIGIN,
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
      });
      res.end();
      return;
    }

    if (req.method === "GET" && (p === "/" || p === "/index.html")) {
      const html = fs.readFileSync(path.join(WEB_DIR, "index.html"), "utf8");
      res.writeHead(200, { ...SECURITY_HEADERS, "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-cache" });
      res.end(html);
      return;
    }

    const staticFiles = { "/app.js": ["app.js", "text/javascript; charset=utf-8"], "/app.css": ["app.css", "text/css; charset=utf-8"] };
    if (req.method === "GET" && staticFiles[p]) {
      const [file, type] = staticFiles[p];
      const body = fs.readFileSync(path.join(WEB_DIR, file));
      res.writeHead(200, { ...SECURITY_HEADERS, "Content-Type": type, "Cache-Control": "no-cache" });
      res.end(body);
      return;
    }

    if (req.method === "GET" && p === "/api/overview") {
      const [chain, pos, { config, campaigns }] = await cachedByTip("overview", (info) =>
        Promise.all([Promise.resolve(info), rpc.getAllStakePositions(), fetchCampaigns()])
      );
      sendJson(res, 200, {
        chain,
        contract: REWARDS,
        config,
        staker_count: pos.items.length,
        total_effective_stake: pos.total_effective,
        campaigns,
      });
      return;
    }

    if (req.method === "GET" && p === "/api/campaigns") {
      // M-4: campaign scans are cached by chain tip too.
      sendJson(res, 200, await cachedByTip("campaigns", () => fetchCampaigns()));
      return;
    }

    const campMatch = p.match(/^\/api\/campaigns\/(\d+)$/);
    if (req.method === "GET" && campMatch) {
      const cid = Number(campMatch[1]);
      sendJson(res, 200, await cachedByTip("campaign:" + cid, () => fetchCampaignDetail(cid)));
      return;
    }

    if (req.method === "GET" && p === "/api/positions") {
      const cursor = url.searchParams.get("cursor") || undefined;
      const limit = Number(url.searchParams.get("limit") || 50);
      const page = await rpc.call(
        "bbc_getStakePositions",
        cursor ? { cursor, limit } : { limit }
      );
      sendJson(res, 200, page);
      return;
    }

    const stakerMatch = p.match(/^\/api\/staker\/([^/]+)$/);
    if (req.method === "GET" && stakerMatch) {
      const a = decodeURIComponent(stakerMatch[1]).trim();
      if (a.length > 128) return sendJson(res, 400, { error: "Address too long" });
      sendJson(res, 200, await cachedByTip("staker:" + a.toLowerCase(), () => fetchStaker(a)));
      return;
    }

    const snapMatch = p.match(/^\/api\/snapshots\/(\d+)\/(\d+)$/);
    if (req.method === "GET" && snapMatch) {
      const snap = loadSnapshot(Number(snapMatch[1]), Number(snapMatch[2]));
      if (!snap) return sendJson(res, 404, { error: "Snapshot not found" });
      sendJson(res, 200, snap);
      return;
    }

    if (req.method === "POST" && p === "/api/rpc") {
      let raw = "";
      for await (const chunk of req) {
        raw += chunk;
        if (raw.length > 1_000_000) throw new Error("Body too large");
      }
      const parsed = JSON.parse(raw || "{}");
      sendJson(res, 200, await handleJsonRpc(parsed));
      return;
    }

    sendJson(res, 404, { error: "Not found" });
  } catch (err) {
    sendJson(res, 500, { error: String(err.message || err) });
  }
});

export { server };

if (process.argv[1] && import.meta.url === "file://" + path.resolve(process.argv[1])) {
  server.listen(PORT, HOST, () => {
    console.log("BBC Staking Portal listening on http://" + HOST + ":" + PORT + " (rpc=" + RPC_URL + ", rewards=" + (REWARDS || "unset") + ")");
  });
}
