// Minimal throttled BBC JSON-RPC client (respects 120ms throttle when configured).
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export class BbcRpc {
  constructor(url, { throttleMs = 0 } = {}) {
    this.url = url;
    this.throttleMs = throttleMs;
    this._id = 1;
    this._last = 0;
  }

  async call(method, params = []) {
    if (this.throttleMs > 0) {
      const wait = this.throttleMs - (Date.now() - this._last);
      if (wait > 0) await sleep(wait);
      this._last = Date.now();
    }
    const res = await fetch(this.url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: this._id++, method, params }),
    });
    if (!res.ok) throw new Error(`RPC HTTP ${res.status}`);
    const json = await res.json();
    if (json.error) {
      throw new Error(`RPC ${method} error ${json.error.code}: ${json.error.message}`);
    }
    return json.result;
  }

  chainInfo() {
    return this.call("bbc_chainInfo", []);
  }

  /**
   * Read every stake position at ONE pinned height (H-1).
   * Page 1's height is pinned; if any later page reports a different height, the scan is
   * discarded and restarted from cursor=null. After maxAttempts failed scans this throws
   * (fails closed) rather than returning a torn snapshot.
   */
  async getAllStakePositions({ pageSize = 100, maxAttempts = 5, maxPages = 10_000 } = {}) {
    let lastHeights = [];
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const items = [];
      let cursor = null;
      let pinnedHeight = null;
      let pinnedTip = null;
      let totalEffective = "0";
      let torn = false;
      for (let pages = 0; ; pages++) {
        if (pages >= maxPages) throw new Error("bbc_getStakePositions: too many pages");
        const params = cursor ? { cursor, limit: pageSize } : { limit: pageSize };
        const page = await this.call("bbc_getStakePositions", params);
        if (!page || !Number.isSafeInteger(page.height) || !Array.isArray(page.items)) {
          throw new Error("bbc_getStakePositions: malformed page");
        }
        if (pinnedHeight === null) {
          pinnedHeight = page.height;
          pinnedTip = page.tip ?? null;
        } else if (page.height !== pinnedHeight || (pinnedTip !== null && page.tip !== undefined && page.tip !== pinnedTip)) {
          torn = true;
          lastHeights.push([pinnedHeight, page.height]);
          break;
        }
        totalEffective = page.total_effective;
        items.push(...page.items);
        if (!page.next_cursor) break;
        if (page.next_cursor === cursor) throw new Error("bbc_getStakePositions: cursor did not advance");
        cursor = page.next_cursor;
      }
      if (!torn) {
        // Final check: the chain must still be at the pinned height after the last page.
        const info = await this.chainInfo();
        const tipNow = info?.best_height;
        // D-3: without a valid final height the scan cannot be proven stable.
        if (!Number.isSafeInteger(tipNow) || tipNow < 0) {
          throw new Error("bbc_chainInfo: missing or invalid best_height; refusing to build a snapshot");
        }
        if (tipNow === pinnedHeight) {
          return { height: pinnedHeight, total_effective: totalEffective, items, attempts: attempt };
        }
        lastHeights.push([pinnedHeight, tipNow]);
      }
    }
    throw new Error(
      "bbc_getStakePositions: chain height kept changing across pages after " +
        maxAttempts + " attempts; refusing to build a torn snapshot " + JSON.stringify(lastHeights)
    );
  }

  async contractCall(address, entry, argsHex = "") {
    const res = await this.call("bbc_call", { address, entry, args: argsHex });
    if (res.error) throw new Error(`bbc_call ${entry} failed: ${res.error}`);
    return res.output || "";
  }

  getBlock(idOrHeight) {
    return this.call("bbc_getBlock", [idOrHeight]);
  }

  getReceipt(txid) {
    return this.call("bbc_getReceipt", [txid]);
  }

  getTransaction(txid) {
    return this.call("bbc_getTransaction", [txid]);
  }

  getBalance(address) {
    return this.call("bbc_getBalance", [address]);
  }

  getAccount(address) {
    return this.call("bbc_getAccount", [address]);
  }

  getTokenBalances(address) {
    return this.call("bbc_getTokenBalances", [address]);
  }
}
