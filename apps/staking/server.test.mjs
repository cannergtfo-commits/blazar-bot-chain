
// Server tests: security headers (H-2), static assets, tip-keyed cache and per-IP rate limit (M-4).
import assert from "node:assert/strict";
import http from "node:http";

const counts = {};
let tip = 500;
const mock = http.createServer(async (req, res) => {
  let raw = "";
  for await (const c of req) raw += c;
  const { id, method } = JSON.parse(raw);
  counts[method] = (counts[method] || 0) + 1;
  let result;
  if (method === "bbc_chainInfo") result = { best_height: tip, best_id: "id" + tip, network: "regtest" };
  else if (method === "bbc_getStakePositions") result = { height: tip, total_effective: "0", items: [], next_cursor: null };
  else if (method === "bbc_call") result = { output: "" };
  else if (method === "bbc_getBalance") result = { balance: "0" };
  else return res.end(JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32601, message: "no " + method } }));
  res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
});
await new Promise((r) => mock.listen(0, "127.0.0.1", r));
process.env.BBC_RPC = "http://127.0.0.1:" + mock.address().port + "/rpc";
process.env.RATE_LIMIT_MAX = "14";
process.env.RATE_LIMIT_WINDOW_MS = "60000";
process.env.CACHE_TTL_MS = "60000";

const { server } = await import("./server.mjs");
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const base = "http://127.0.0.1:" + server.address().port;

function get(path, headers = {}) {
  return fetch(base + path, { headers });
}

// H-2: headers on HTML, JS, CSS and JSON.
for (const p of ["/", "/app.js", "/app.css", "/api/overview"]) {
  const r = await get(p);
  assert.equal(r.status, 200, p);
  const csp = r.headers.get("content-security-policy") || "";
  assert.ok(csp.includes("script-src 'self'"), p + " csp: " + csp);
  assert.ok(!csp.includes("unsafe-inline"), p + " csp allows inline");
  assert.ok(csp.includes("frame-ancestors 'none'"), p);
  assert.equal(r.headers.get("x-frame-options"), "DENY", p);
  assert.equal(r.headers.get("x-content-type-options"), "nosniff", p);
  assert.equal(r.headers.get("referrer-policy"), "no-referrer", p);
}
const html = await (await get("/")).text();
assert.ok(!/<script>(?!<\/script>)/.test(html.replace(/<script src=/g, "")), "no inline script");
assert.ok(!html.includes("<style"), "no inline style block");
assert.ok(!/\sstyle=/.test(html), "no style attributes");
const js = await (await get("/app.js")).text();
assert.ok(js.includes("safeHttpUrl"), "client URL allowlist present");
assert.ok(!/\sstyle=['"]/.test(js), "no generated style attributes");

// M-4: repeated overview requests at the same tip hit the cache.
await get("/api/overview");
await get("/api/overview");
const posCached = counts.bbc_getStakePositions || 0;
await get("/api/overview");
assert.equal(counts.bbc_getStakePositions || 0, posCached, "overview served from cache");
tip = 501; // new tip invalidates
await get("/api/overview");
assert.equal((counts.bbc_getStakePositions || 0), posCached + 1, "new tip refetches once");

// Rate limit: RATE_LIMIT_MAX=8 per window; we have used 5 + 4 = 9 already -> 429.
let limited = false;
for (let i = 0; i < 5; i++) {
  const r = await get("/api/overview");
  if (r.status === 429) {
    limited = true;
    assert.ok(r.headers.get("retry-after"));
    break;
  }
}
assert.ok(limited, "rate limit returns 429");

server.close();
mock.close();
console.log("SERVER_TESTS_OK");
