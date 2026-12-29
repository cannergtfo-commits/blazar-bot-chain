// Zero-dependency JS/ESM SDK for game-dev agents tapping the BBC Staking Rewards pool.
import {
  MODE_FEE_CASHBACK,
  MODE_STAKE_PRO_RATA,
  QK_MAINNET_ASSET_ID,
  ZERO_HEX32,
  encodeClaim,
  encodeOpenCampaign,
  encodeTopUp,
  encodeU64Arg,
} from "../codec.mjs";
import { verifySnapshotDocument } from "../snapshot.mjs";

export {
  MODE_FEE_CASHBACK,
  MODE_STAKE_PRO_RATA,
  QK_MAINNET_ASSET_ID,
  ZERO_HEX32,
};

export class StakingAgentClient {
  constructor({ apiUrl = "http://127.0.0.1:8790", contract = "" } = {}) {
    this.apiUrl = apiUrl.replace(/\/+$/, "");
    this.contract = contract;
  }

  async _rpc(method, params = {}) {
    const res = await fetch(`${this.apiUrl}/api/rpc`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    if (!res.ok) throw new Error(`Staking API HTTP ${res.status}`);
    const json = await res.json();
    if (json.error) throw new Error(json.error.message);
    return json.result;
  }

  getOverview() {
    return this._rpc("staking_getOverview");
  }

  listCampaigns() {
    return this._rpc("staking_listCampaigns");
  }

  getCampaign(campaignId) {
    return this._rpc("staking_getCampaign", { campaign_id: campaignId });
  }

  getStaker(address) {
    return this._rpc("staking_getStaker", { address });
  }

  buildOpenCampaignTx(opts) {
    const argsHex = encodeOpenCampaign(opts);
    return {
      contract: this.contract,
      entry: "open_campaign",
      argsHex,
      note:
        opts.assetIdHex && opts.assetIdHex !== ZERO_HEX32
          ? "First submit Module-1 APPROVE(assetId, spender=contract, amount=deposit), then CallContract(open_campaign) with value = open_fee_bbc + min_bond_bbc."
          : "Submit CallContract(open_campaign) with value = deposit + open_fee_bbc + min_bond_bbc.",
    };
  }

  buildTopUpTx(campaignId, extraAmount) {
    return {
      contract: this.contract,
      entry: "top_up",
      argsHex: encodeTopUp({ campaignId, extraAmount }),
    };
  }

  buildClaimTx({ campaignId, epochId, shareAmount, proofHexList }) {
    return {
      contract: this.contract,
      entry: "claim",
      argsHex: encodeClaim({ campaignId, epochId, shareAmount, proofHexList }),
    };
  }

  buildReclaimBondTx(campaignId) {
    return {
      contract: this.contract,
      entry: "reclaim_bond",
      argsHex: encodeU64Arg(campaignId),
    };
  }

  buildRefundUnallocatedTx(campaignId) {
    return {
      contract: this.contract,
      entry: "refund_unallocated",
      argsHex: encodeU64Arg(campaignId),
    };
  }

  async verifyEpochSnapshot(campaignId, epochId) {
    const res = await fetch(`${this.apiUrl}/api/snapshots/${campaignId}/${epochId}`);
    if (!res.ok) throw new Error(`Snapshot HTTP ${res.status}`);
    const doc = await res.json();
    return verifySnapshotDocument(doc);
  }
}
