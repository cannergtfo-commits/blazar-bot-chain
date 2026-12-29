
    // H-2: render a campaign link only for http(s) URLs parsed with new URL(); anything
    // else (javascript:, data:, malformed) is shown as plain escaped text.
    function safeHttpUrl(raw) {
      const s = String(raw ?? "").trim();
      if (!/^https?:\/\//i.test(s)) return null;
      try {
        const u = new URL(s);
        if (u.protocol !== "https:" && u.protocol !== "http:") return null;
        return u.href;
      } catch {
        return null;
      }
    }

    function gameUrlHtml(raw) {
      if (!raw) return "";
      const href = safeHttpUrl(raw);
      if (!href) return "<br><span class='mono muted-text'>" + esc(raw) + "</span>";
      return "<br><a href='" + esc(href) + "' target='_blank' rel='noopener noreferrer' class='mono'>" + esc(raw) + "</a>";
    }

    function safeSnapshotHref(raw) {
      const s = String(raw ?? "");
      if (s.startsWith("/") && !s.startsWith("//")) return s;
      return safeHttpUrl(s) || "#";
    }

    function checkedGameUrl(raw) {
      if (raw && !/^https:\/\//i.test(raw)) throw new Error("Game URL must start with https:// (or be empty).");
      return raw;
    }

    function applyProgressWidths(root) {
      (root || document).querySelectorAll(".progress-fill[data-pct]").forEach((el) => {
        const pct = Math.max(0, Math.min(100, Number(el.dataset.pct) || 0));
        el.style.width = pct + "%";
      });
    }
    const ONE = 10n ** 18n;
    const BLOCKS_PER_DAY = 2880n;
    const BLOCK_TIME_MS = 30_000;
    const ZERO_ASSET = "00".repeat(32);
    const FEE_BUFFER_BASE = 5n * (10n ** 16n); // 0.05 BBC fee buffer for Max Stake

    // Standalone static hosting support: point to external API via window.BBC_STAKING_API_BASE or ?api=...
    const urlParams = new URLSearchParams(window.location.search);
    const API_BASE = (window.BBC_STAKING_API_BASE || urlParams.get("api") || "").replace(/\/$/, "");

    const state = {
      overview: null,
      overviewLoadedAt: Date.now(),
      stakerData: null,
      stakerLoadedAt: Date.now(),
      address: null,
      walletConnected: false,
      walletNetwork: null,
      walletDismissed: false,
    };

    function esc(s) {
      return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
    }

    function fmtUnits(baseStr, maxFrac = 4) {
      try {
        const v = BigInt(baseStr || "0");
        const neg = v < 0n;
        const abs = neg ? -v : v;
        const whole = abs / ONE;
        const frac = abs % ONE;
        const wholeStr = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
        if (frac === 0n || maxFrac === 0) return (neg ? "-" : "") + wholeStr;
        const fracStr = frac.toString().padStart(18, "0").slice(0, maxFrac).replace(/0+$/, "");
        return (neg ? "-" : "") + (fracStr ? wholeStr + "." + fracStr : wholeStr);
      } catch {
        return String(baseStr || "0");
      }
    }

    function fmtUnitsPlain(baseStr, maxFrac = 6) {
      try {
        const v = BigInt(baseStr || "0");
        if (v <= 0n) return "0";
        const whole = v / ONE;
        const frac = v % ONE;
        if (frac === 0n) return whole.toString();
        const fracStr = frac.toString().padStart(18, "0").slice(0, maxFrac).replace(/0+$/, "");
        return fracStr ? whole.toString() + "." + fracStr : whole.toString();
      } catch {
        return "0";
      }
    }

    function parseWholeToBase(val) {
      const s = String(val ?? "0").trim().replace(/,/g, "");
      if (!/^\d+$/.test(s)) throw new Error("Must be a whole number.");
      return (BigInt(s) * ONE).toString();
    }

    function setStatus(id, msg, kind = "") {
      const el = document.getElementById(id);
      if (!el) return;
      el.textContent = msg;
      el.className = "status-bar" + (kind ? " status-" + kind : "");
    }

    function shortAddr(addr) {
      if (!addr || addr.length < 22) return addr || "";
      return addr.slice(0, 12) + "…" + addr.slice(-6);
    }

    async function apiGet(path) {
      const r = await fetch(API_BASE + path);
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(data.error || "HTTP " + r.status);
      return data;
    }

    async function apiRpc(method, params = {}) {
      const r = await fetch(API_BASE + "/api/rpc", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      const json = await r.json();
      if (json.error) throw new Error(json.error.message || "RPC error");
      return json.result;
    }

    // ---- Tabs ----
    document.querySelectorAll(".tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        const target = btn.dataset.tab;
        ["staker", "campaigns", "creator"].forEach((t) => {
          document.getElementById("tab-" + t).classList.toggle("hidden", t !== target);
        });
      });
    });

    // ---- Overview ----
    async function loadOverview() {
      const errBanner = document.getElementById("apiErrorBanner");
      try {
        const data = await apiGet("/api/overview");
        errBanner.classList.add("hidden");
        state.overview = data;
        state.overviewLoadedAt = Date.now();

        const net = data.chain?.network || "unknown";
        const netBadge = document.getElementById("netBadge");
        netBadge.textContent = "BBC " + net;
        netBadge.className = "badge " + (net === "mainnet" ? "ok" : "warn");

        document.getElementById("tipHeight").textContent = Number(data.chain?.best_height || 0).toLocaleString();
        document.getElementById("totalStaked").textContent = fmtUnits(data.total_effective_stake, 2) + " BBC";
        document.getElementById("stakerCount").textContent = Number(data.staker_count || 0).toLocaleString();
        document.getElementById("feePool").textContent = fmtUnits(data.config?.bbc_fee_pool || "0", 4) + " BBC";

        renderCampaigns(data.campaigns || [], Number(data.chain?.best_height || 0));
        updateCreatorPreview();
        checkNetworkMismatch();
      } catch (err) {
        document.getElementById("apiErrorText").textContent =
          "Could not reach staking API: " + (err.message || err);
        errBanner.classList.remove("hidden");
      }
    }

    function renderCampaigns(campaigns, tipHeight) {
      const tbody = document.getElementById("campaignsBody");
      document.getElementById("campaignCountBadge").textContent =
        campaigns.length + (campaigns.length === 1 ? " campaign" : " campaigns");
      if (!campaigns.length) {
        tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No reward campaigns deployed yet. Open the first one in the Creator tab!</td></tr>';
        return;
      }
      tbody.innerHTML = campaigns.map((c) => {
        const assetBadge = c.is_native_bbc
          ? '<span class="badge ok">Native BBC</span>'
          : c.is_verified_qk
          ? '<span class="badge qk">Verified QK</span>'
          : '<span class="badge">Module-1 Asset</span>';
        const modeBadge = c.mode === 1
          ? '<span class="badge warn">FeeCashback</span><div class="stat-sub">Cap ' + (c.max_rebate_bps / 100).toFixed(0) + '% · min ' + fmtUnits(c.min_stake_units, 2) + ' BBC</div>'
          : '<span class="badge">StakeProRata</span>';
        const daily = c.id === 0 ? "Fee-funded" : fmtUnits(c.daily_rate_base, 2) + " " + esc(c.symbol) + " / day";
        let windowHtml = "Ongoing";
        if (c.id !== 0) {
          const span = Math.max(1, c.end_height - c.start_height);
          const pct = Math.max(0, Math.min(100, Math.round(((tipHeight - c.start_height) / span) * 100)));
          windowHtml =
            '<div class="mono">' + c.start_height.toLocaleString() + " &rarr; " + c.end_height.toLocaleString() + "</div>" +
            '<div class="progress-bar"><div class="progress-fill" data-pct="' + pct + '"></div></div>' +
            '<div class="stat-sub">' + pct + "% elapsed</div>";
        }
        return "<tr>" +
          "<td class='mono'>#" + c.id + "</td>" +
          "<td><strong>" + esc(c.game_name) + "</strong>" +
            gameUrlHtml(c.game_url) +
          "</td>" +
          "<td><strong>" + esc(c.symbol) + "</strong> " + assetBadge + "<br><span class='mono' class='muted-text'>" + esc(c.asset_id.slice(0, 12)) + "…</span></td>" +
          "<td>" + modeBadge + "</td>" +
          "<td><strong>" + fmtUnits(c.total_funded, 2) + "</strong> " + esc(c.symbol) + "</td>" +
          "<td>" + daily + "</td>" +
          "<td>" + windowHtml + "</td>" +
        "</tr>";
      }).join("");
      applyProgressWidths(tbody);
    }

    // ---- Staker Position & Live Streaming Counter ----
    async function loadStaker(addr) {
      const clean = String(addr || "").trim();
      if (!clean) {
        setStatus("vaultStatus", "Enter a Blazar Bot Chain (BBC) address or connect Blazar Wallet.", "warn");
        return;
      }
      document.getElementById("lookupAddr").value = clean;
      const loadBadge = document.getElementById("stakerLoadingBadge");
      const errBox = document.getElementById("stakerErrorBox");
      loadBadge.classList.remove("hidden");
      errBox.classList.add("hidden");
      try {
        const data = await apiGet("/api/staker/" + encodeURIComponent(clean));
        state.stakerData = data;
        state.stakerLoadedAt = Date.now();
        document.getElementById("refreshStakerBtn").classList.remove("hidden");

        const p = data.position;
        const eff = BigInt(p?.effective || "0");
        const totalEff = BigInt(state.overview?.total_effective_stake || "0");
        const sharePct = totalEff > 0n ? Number((eff * 10000n) / totalEff) / 100 : 0;

        document.getElementById("myBalance").textContent = fmtUnits(data.balance_bbc || "0", 4) + " BBC";
        document.getElementById("myEff").textContent = fmtUnits(p?.effective || "0", 4) + " BBC";
        document.getElementById("mySharePct").textContent = sharePct.toFixed(2) + "% of effective pool";
        document.getElementById("myWarm").textContent = fmtUnits(p?.warming || "0", 4) + " BBC";
        document.getElementById("myWarmAt").textContent =
          BigInt(p?.warming || "0") > 0n && p?.warm_at
            ? "Matures at block #" + Number(p.warm_at).toLocaleString()
            : "2,880-block warm-up";
        document.getElementById("myUnbond").textContent = fmtUnits(p?.unbonding || "0", 4) + " BBC";
        document.getElementById("myUnbondAt").textContent =
          BigInt(p?.unbonding || "0") > 0n && p?.unbond_at
            ? "Withdrawable at block #" + Number(p.unbond_at).toLocaleString()
            : "20,160-block delay";
        document.getElementById("myFees").textContent = fmtUnits(p?.claimable || "0", 4) + " BBC";

        renderRewardsTable(data.rewards || [], Number(data.height || 0));
      } catch (err) {
        document.getElementById("stakerErrorText").textContent = "Failed to load position: " + (err.message || err);
        errBox.classList.remove("hidden");
      } finally {
        loadBadge.classList.add("hidden");
      }
    }

    function renderRewardsTable(rows, baseHeight) {
      const tbody = document.getElementById("rewardsBody");
      const liveBadge = document.getElementById("liveStreamBadge");
      if (!rows.length) {
        liveBadge.classList.add("hidden");
        tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No published epoch rewards found for this address yet.</td></tr>';
        return;
      }
      const hasStreaming = rows.some((r) => baseHeight >= r.epoch_start && baseHeight < r.epoch_end);
      liveBadge.classList.toggle("hidden", !hasStreaming);

      tbody.innerHTML = rows.map((r, idx) => {
        const canClaim = BigInt(r.claimable_now) > 0n;
        const streaming = baseHeight >= r.epoch_start && baseHeight < r.epoch_end;
        return "<tr>" +
          "<td><strong>" + esc(r.game_name) + "</strong> <span class='mono' class='muted-text'>#" + r.campaign_id + "</span>" +
            (r.is_verified_qk ? ' <span class="badge qk">QK</span>' : "") +
          "</td>" +
          "<td class='mono'>Epoch #" + r.epoch_id + "<br><span class='muted-text'>" + r.epoch_start.toLocaleString() + " &rarr; " + r.epoch_end.toLocaleString() + "</span></td>" +
          "<td>" + fmtUnits(r.share_total, 2) + " " + esc(r.symbol) + "</td>" +
          "<td><strong id='live-claim-" + idx + "'>" + fmtUnits(r.claimable_now, 4) + " " + esc(r.symbol) + "</strong>" +
            (streaming ? "<div class='stat-sub' class='streaming-text'>Streaming per block</div>" : "<div class='stat-sub'>Fully vested</div>") +
          "</td>" +
          "<td><div class='action-row'>" +
            "<button " + (canClaim ? "" : "disabled") + " data-claim-args=\"" + esc(r.claim_args_hex) + "\" data-cid=\"" + r.campaign_id + "\" data-eid=\"" + r.epoch_id + "\">Claim</button>" +
            "<a href='" + esc(safeSnapshotHref(API_BASE + r.snapshot_url)) + "' target='_blank' rel='noopener noreferrer' class='mono'>Verify JSON</a>" +
          "</div></td>" +
        "</tr>";
      }).join("");
    }

    // Smooth live per-block claimable ticker (updates every 1s based on 30s block time)
    function tickLiveRewards() {
      if (!state.stakerData || !state.stakerData.rewards?.length) return;
      const elapsedMs = Math.max(0, Date.now() - state.stakerLoadedAt);
      const fracBlocks = elapsedMs / BLOCK_TIME_MS;
      const baseH = Number(state.stakerData.height || 0);

      state.stakerData.rewards.forEach((r, idx) => {
        const el = document.getElementById("live-claim-" + idx);
        if (!el) return;
        if (baseH < r.epoch_start || baseH >= r.epoch_end) return;
        const dur = Math.max(1, r.epoch_end - r.epoch_start);
        const share = BigInt(r.share_total || "0");
        const baseClaimable = BigInt(r.claimable_now || "0");
        // Rate per millisecond = (share / dur) / BLOCK_TIME_MS
        const maxRemainingBlocks = Math.max(0, r.epoch_end - baseH);
        const addedBlocksScaled = BigInt(Math.floor(Math.min(fracBlocks, maxRemainingBlocks) * 1000));
        const delta = (share * addedBlocksScaled) / (BigInt(dur) * 1000n);
        const est = baseClaimable + delta > share ? share : baseClaimable + delta;
        el.textContent = fmtUnits(est.toString(), 4) + " " + r.symbol;
      });
    }
    setInterval(tickLiveRewards, 1000);
    setInterval(() => {
      loadOverview();
      if (state.stakerData && document.getElementById("lookupAddr").value.trim()) {
        loadStaker(document.getElementById("lookupAddr").value.trim());
      }
    }, 30_000);

    // ---- Max buttons ----
    document.getElementById("maxStakeBtn").addEventListener("click", () => {
      const bal = BigInt(state.stakerData?.balance_bbc || "0");
      if (bal <= FEE_BUFFER_BASE) {
        setStatus("vaultStatus", "Load a funded address first (needs > 0.05 BBC for gas buffer).", "warn");
        return;
      }
      document.getElementById("stakeAmountBbc").value = fmtUnitsPlain((bal - FEE_BUFFER_BASE).toString(), 4);
      setStatus("vaultStatus", "Filled max stakeable balance (leaving 0.05 BBC for gas).", "");
    });

    document.getElementById("maxUnstakeBtn").addEventListener("click", () => {
      const eff = BigInt(state.stakerData?.position?.effective || "0");
      if (eff <= 0n) {
        setStatus("vaultStatus", "No effective stake to unstake.", "warn");
        return;
      }
      document.getElementById("stakeAmountBbc").value = fmtUnitsPlain(eff.toString(), 4);
      setStatus("vaultStatus", "Filled full effective stake.", "");
    });

    // ---- Blazar Wallet Provider Integration (Standalone dApp) ----
    function updateWalletUI() {
      const connectBtn = document.getElementById("connectBtn");
      const box = document.getElementById("walletConnectedBox");
      const missing = document.getElementById("walletMissingBanner");

      if (!window.blazar?.isBlazar) {
        connectBtn.textContent = "Connect Blazar Wallet";
        box.classList.add("hidden");
        if (!state.walletDismissed) missing.classList.remove("hidden");
        return;
      }
      missing.classList.add("hidden");
      if (state.walletConnected && state.address) {
        connectBtn.classList.add("hidden");
        box.classList.remove("hidden");
        document.getElementById("walletAddr").textContent = shortAddr(state.address);
        const wNet = document.getElementById("walletNetBadge");
        wNet.textContent = state.walletNetwork || "BBC";
        wNet.className = "badge " + (state.walletNetwork === "mainnet" ? "ok" : "warn");
      } else {
        connectBtn.classList.remove("hidden");
        box.classList.add("hidden");
      }
      checkNetworkMismatch();
    }

    function checkNetworkMismatch() {
      const banner = document.getElementById("netMismatchBanner");
      const siteNet = state.overview?.chain?.network;
      if (state.walletConnected && state.walletNetwork && siteNet && state.walletNetwork !== siteNet) {
        document.getElementById("netMismatchText").textContent =
          "Network mismatch: Blazar Wallet is on '" + state.walletNetwork + "', while this portal is reading BBC '" + siteNet + "'. Switch networks in Blazar Wallet before signing.";
        banner.classList.remove("hidden");
      } else {
        banner.classList.add("hidden");
      }
    }

    async function connectWallet() {
      if (!window.blazar?.isBlazar) {
        state.walletDismissed = false;
        updateWalletUI();
        setStatus("vaultStatus", "Blazar Wallet extension (odmedleojamhcpddlkibobjdjcfpgagc) not detected.", "warn");
        return;
      }
      try {
        const res = await window.blazar.connect();
        const addr = typeof res === "string" ? res : (res?.address || (await window.blazar.getAccount())?.address);
        const chainInfo = await window.blazar.getChainInfo().catch(() => null);
        state.address = addr || null;
        state.walletConnected = Boolean(addr);
        state.walletNetwork = chainInfo?.network || res?.network || null;
        updateWalletUI();
        if (addr) await loadStaker(addr);
      } catch (err) {
        setStatus("vaultStatus", "Wallet connection cancelled: " + (err.message || err), "warn");
      }
    }

    async function disconnectWallet() {
      try {
        if (window.blazar?.disconnect) await window.blazar.disconnect();
      } catch {}
      state.walletConnected = false;
      state.address = null;
      state.walletNetwork = null;
      updateWalletUI();
    }

    function wireProviderEvents() {
      if (!window.blazar?.isBlazar) {
        updateWalletUI();
        return;
      }
      window.blazar.on?.("accountsChanged", (acc) => {
        const addr = typeof acc === "string" ? acc : acc?.address || (Array.isArray(acc) ? acc[0] : null);
        state.address = addr || null;
        state.walletConnected = Boolean(addr);
        updateWalletUI();
        if (addr) loadStaker(addr);
      });
      window.blazar.on?.("networkChanged", (info) => {
        state.walletNetwork = typeof info === "string" ? info : info?.network || null;
        updateWalletUI();
      });
      window.blazar.on?.("disconnect", () => {
        state.walletConnected = false;
        state.address = null;
        updateWalletUI();
      });
      window.blazar.isConnected?.().then(async (connected) => {
        if (!connected) return updateWalletUI();
        const acc = await window.blazar.getAccount().catch(() => null);
        const info = await window.blazar.getChainInfo().catch(() => null);
        state.address = acc?.address || null;
        state.walletConnected = Boolean(state.address);
        state.walletNetwork = info?.network || null;
        updateWalletUI();
        if (state.address) loadStaker(state.address);
      }).catch(() => updateWalletUI());
    }

    // ---- Native Module-5 Vault Actions ----
    async function nativeVaultAction(action) {
      if (!window.blazar?.isBlazar) {
        state.walletDismissed = false;
        updateWalletUI();
        setStatus("vaultStatus", "Install & connect Blazar Wallet to execute native Module-5 " + action + ".", "warn");
        return;
      }
      if (!window.blazar.features?.includes("nativeCall")) {
        setStatus(
          "vaultStatus",
          "Your Blazar Wallet extension does not yet expose 'nativeCall' for Module-5 " + action + ". Update Blazar Wallet to the latest build.",
          "warn"
        );
        return;
      }
      if (!state.walletConnected) await connectWallet();
      if (!state.walletConnected) return;

      const amtStr = document.getElementById("stakeAmountBbc").value.trim().replace(/,/g, "");
      const methodMap = { stake: 0, unstake: 1, withdraw: 2, claim: 3 };
      const tx = {
        type: "nativeCall",
        module: 5,
        method: methodMap[action],
        gasLimit: 250000,
        maxStorageDeposit: "100000000000000000", // 0.1 BBC ceiling
      };
      if (action === "stake" || action === "unstake") {
        if (!/^\d+(?:\.\d{1,18})?$/.test(amtStr) || Number(amtStr) <= 0) {
          setStatus("vaultStatus", "Enter a valid BBC amount (minimum 0.01 BBC to stake).", "err");
          return;
        }
        tx.amountBbc = amtStr;
      }
      try {
        setStatus("vaultStatus", "Confirm " + action + " in Blazar Wallet popup…", "");
        const res = await window.blazar.signAndSendTransaction(tx);
        setStatus("vaultStatus", "Submitted " + action + " tx: " + (res?.txid || JSON.stringify(res)), "ok");
        setTimeout(() => {
          loadOverview();
          if (state.address) loadStaker(state.address);
        }, 2500);
      } catch (err) {
        setStatus("vaultStatus", "Vault " + action + " failed: " + (err.message || err), "err");
      }
    }

    // ---- Claim Streaming Campaign Epoch ----
    async function claimEpoch(argsHex, cid, eid) {
      if (!window.blazar?.isBlazar) {
        setStatus("claimStatus", "Blazar Wallet not detected. CLI: node sdk/cli.mjs claim-args --campaign " + cid + " --epoch " + eid, "warn");
        return;
      }
      if (!state.walletConnected) await connectWallet();
      if (!state.walletConnected) return;
      try {
        setStatus("claimStatus", "Confirm claim in Blazar Wallet popup…", "");
        const txRes = await window.blazar.signAndSendTransaction({
          type: "contractCall",
          contract: state.overview.contract,
          entry: "claim",
          argsHex,
          valueBase: "0",
          gasLimit: 400000,
          maxStorageDeposit: "100000000000000000",
        });
        setStatus("claimStatus", "Claim submitted! TxID: " + (txRes?.txid || JSON.stringify(txRes)), "ok");
        setTimeout(() => state.address && loadStaker(state.address), 2500);
      } catch (err) {
        setStatus("claimStatus", "Claim failed: " + (err.message || err), "err");
      }
    }

    // ---- Creator Campaign Form ----
    function getCreatorParams() {
      const assetIdHex = document.getElementById("cAssetId").value.trim().toLowerCase().replace(/^0x/, "");
      const depositBase = parseWholeToBase(document.getElementById("cDeposit").value);
      const durationBlocks = Number(document.getElementById("cDuration").value.trim());
      const mode = Number(document.getElementById("cMode").value);
      const maxRebateBps = Number(document.getElementById("cRebateBps").value.trim() || "0");
      const minStakeUnits = parseWholeToBase(document.getElementById("cMinStake").value || "0");
      return {
        assetIdHex,
        depositBase,
        durationBlocks,
        mode,
        maxRebateBps,
        minStakeUnits,
        gameName: document.getElementById("cGameName").value.trim(),
        gameUrl: checkedGameUrl(document.getElementById("cGameUrl").value.trim()),
        symbol: document.getElementById("cSymbol").value.trim(),
      };
    }

    function updateCreatorPreview() {
      try {
        const p = getCreatorParams();
        const isNative = p.assetIdHex === ZERO_ASSET;
        const dur = BigInt(Math.max(1, p.durationBlocks || 1));
        const dailyBase = (BigInt(p.depositBase) * BLOCKS_PER_DAY) / dur;
        const days = (p.durationBlocks / 2880).toFixed(1);
        const cfg = state.overview?.config;
        document.getElementById("prevDaily").textContent = fmtUnits(dailyBase.toString(), 2) + " " + (p.symbol || "?") + " / day";
        document.getElementById("prevDays").textContent = days + " days (" + p.durationBlocks.toLocaleString() + " blocks)";
        document.getElementById("prevFee").textContent = cfg ? fmtUnits(cfg.open_fee_bbc, 4) + " BBC" : "—";
        document.getElementById("prevBond").textContent = cfg ? fmtUnits(cfg.min_bond_bbc, 4) + " BBC" : "—";
        document.getElementById("approveAssetBtn").classList.toggle("hidden", isNative);
        document.getElementById("openCampaignBtn").textContent = isNative
          ? "Sign & Open Campaign with Blazar Wallet"
          : "2. Sign & Open with Blazar Wallet";
      } catch {
        document.getElementById("prevDaily").textContent = "Check inputs";
      }
    }

    ["cAssetId", "cDeposit", "cDuration", "cSymbol", "cMode", "cRebateBps", "cMinStake"].forEach((id) => {
      document.getElementById(id).addEventListener("input", updateCreatorPreview);
    });

    async function approveCreatorAsset() {
      if (!window.blazar?.isBlazar) {
        setStatus("creatorStatus", "Install & connect Blazar Wallet to approve Module-1 asset allowance.", "warn");
        return;
      }
      if (!window.blazar.features?.includes("nativeCall")) {
        setStatus("creatorStatus", "Update Blazar Wallet to a version supporting 'nativeCall' for Module-1 APPROVE.", "warn");
        return;
      }
      if (!state.walletConnected) await connectWallet();
      if (!state.walletConnected) return;
      try {
        const p = getCreatorParams();
        if (p.assetIdHex === ZERO_ASSET) {
          setStatus("creatorStatus", "Native BBC campaigns do not need Module-1 APPROVE.", "");
          return;
        }
        if (!state.overview?.chain?.best_height) await loadOverview();
        const tip = Number(state.overview?.chain?.best_height || 0);
        if (!tip) {
          setStatus("creatorStatus", "Could not read the current block height; not requesting an approval without an expiry.", "warn");
          return;
        }
        // M-3: bounded approval for exactly this campaign deposit (never unlimited).
        if (BigInt(p.depositBase) <= 0n || BigInt(p.depositBase) >= (1n << 120n)) {
          setStatus("creatorStatus", "Enter a reward deposit before approving.", "warn");
          return;
        }
        setStatus("creatorStatus", "Confirm Module-1 APPROVE in Blazar Wallet popup…", "");
        const txRes = await window.blazar.signAndSendTransaction({
          type: "nativeCall",
          module: 1,
          method: 5,
          assetId: p.assetIdHex,
          spender: state.overview.contract,
          amountBase: p.depositBase,
          expiresAt: String(tip + 500),
          gasLimit: 250000,
          maxStorageDeposit: "100000000000000000",
        });
        setStatus("creatorStatus", "Approval submitted! TxID: " + (txRes?.txid || JSON.stringify(txRes)) + ". Now click Step 2 to open the campaign.", "ok");
      } catch (err) {
        setStatus("creatorStatus", "Approve failed: " + (err.message || err), "err");
      }
    }

    async function handleOpenCampaign(signNow) {
      const outEl = document.getElementById("creatorOutput");
      try {
        const p = getCreatorParams();
        const built = await apiRpc("staking_buildOpenCampaignArgs", p);
        const cfg = state.overview?.config;
        const fee = BigInt(cfg?.open_fee_bbc || "0");
        const bond = BigInt(cfg?.min_bond_bbc || "0");
        const isNative = p.assetIdHex === ZERO_ASSET;
        const valueBase = (fee + bond + (isNative ? BigInt(p.depositBase) : 0n)).toString();

        outEl.classList.remove("hidden");
        outEl.textContent = JSON.stringify({
          contract: built.contract,
          entry: built.entry,
          valueBase,
          argsHex: built.args_hex,
          note: isNative
            ? "Attach valueBase in native BBC (deposit + open_fee + bond)."
            : "Approve Module-1 assetId for depositBase to contract first, then attach valueBase (open_fee + bond) in BBC.",
        }, null, 2);

        if (!signNow) {
          setStatus("creatorStatus", "Encoded open_campaign args ready below.", "ok");
          return;
        }
        if (!window.blazar?.isBlazar) {
          setStatus("creatorStatus", "Blazar Wallet not detected. Copy the encoded args above for CLI signing.", "warn");
          return;
        }
        if (!state.walletConnected) await connectWallet();
        if (!state.walletConnected) return;
        setStatus("creatorStatus", "Confirm open_campaign in Blazar Wallet popup…", "");
        const txRes = await window.blazar.signAndSendTransaction({
          type: "contractCall",
          contract: built.contract,
          entry: "open_campaign",
          argsHex: built.args_hex,
          valueBase,
          gasLimit: 500000,
          maxStorageDeposit: "200000000000000000",
        });
        setStatus("creatorStatus", "Campaign opened! TxID: " + (txRes?.txid || JSON.stringify(txRes)), "ok");
        setTimeout(loadOverview, 2500);
      } catch (err) {
        setStatus("creatorStatus", "Error: " + (err.message || err), "err");
      }
    }

    // Wire buttons
    document.getElementById("connectBtn").addEventListener("click", connectWallet);
    document.getElementById("disconnectBtn").addEventListener("click", disconnectWallet);
    document.getElementById("dismissWalletBanner").addEventListener("click", () => {
      state.walletDismissed = true;
      document.getElementById("walletMissingBanner").classList.add("hidden");
    });
    document.getElementById("retryOverviewBtn").addEventListener("click", loadOverview);
    document.getElementById("lookupBtn").addEventListener("click", () => loadStaker(document.getElementById("lookupAddr").value));
    document.getElementById("refreshStakerBtn").addEventListener("click", () => loadStaker(document.getElementById("lookupAddr").value));
    document.getElementById("lookupAddr").addEventListener("keydown", (e) => {
      if (e.key === "Enter") loadStaker(e.target.value);
    });
    document.getElementById("btnStake").addEventListener("click", () => nativeVaultAction("stake"));
    document.getElementById("btnUnstake").addEventListener("click", () => nativeVaultAction("unstake"));
    document.getElementById("btnWithdraw").addEventListener("click", () => nativeVaultAction("withdraw"));
    document.getElementById("btnClaimVault").addEventListener("click", () => nativeVaultAction("claim"));
    document.getElementById("approveAssetBtn").addEventListener("click", approveCreatorAsset);
    document.getElementById("openCampaignBtn").addEventListener("click", () => handleOpenCampaign(true));
    document.getElementById("buildArgsBtn").addEventListener("click", () => handleOpenCampaign(false));

    document.getElementById("rewardsBody").addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-claim-args]");
      if (!btn || btn.disabled) return;
      claimEpoch(btn.dataset.claimArgs, Number(btn.dataset.cid), Number(btn.dataset.eid));
    });
    window.addEventListener("blazar#initialized", wireProviderEvents);
    wireProviderEvents();
    loadOverview();
