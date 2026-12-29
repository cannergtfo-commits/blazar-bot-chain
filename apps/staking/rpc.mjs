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

  async getAllStakePositions({ pageSize = 100 } = {}) {
    const items = [];
    let cursor = null;
    let height = 0;
    let totalEffective = "0";
    while (true) {
      const params = cursor ? { cursor, limit: pageSize } : { limit: pageSize };
      const page = await this.call("bbc_getStakePositions", params);
      height = page.height;
      totalEffective = page.total_effective;
      items.push(...page.items);
      if (!page.next_cursor) break;
      cursor = page.next_cursor;
    }
    return { height, total_effective: totalEffective, items };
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
