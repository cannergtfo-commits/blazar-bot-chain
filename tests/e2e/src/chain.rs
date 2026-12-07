//! Shared test context: the network, wallets, harness mining through getWork/submitWork,
//! transaction helpers, and per-block accounting checks (coinbase, miner pool, vault,
//! total supply) that run on every block the harness mines.

use crate::client::{Client, codes, u128_of};
use crate::net::Network;
use crate::wallet::{self, TxOpts, Wallet};
use bbc_consensus::emission::{block_reward, total_issued};
use bbc_pow::{DevSha3, PowAlgorithm};
use bbc_types::params::ChainParams;
use bbc_types::{Action, Address, Hash32, Network as Net, SignedTx, U256};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const GWEI: u128 = 1_000_000_000;
pub const BBC: u128 = bbc_types::BASE_UNITS_PER_BBC;

pub fn pool_addr() -> String {
    bbc_consensus::miner_pool::miner_pool_address().encode(Net::Regtest)
}
pub fn vault_addr() -> String {
    bbc_consensus::vault::vault_address().encode(Net::Regtest)
}
/// Keyless accounts of the native modules (tokens, items, channels, agents, auth): they
/// hold the storage deposits of module records and channel escrow.
pub fn module_addrs() -> Vec<String> {
    [1u32, 2, 3, 4, 6]
        .iter()
        .map(|m| bbc_consensus::miner_pool::native_module_address(*m).encode(Net::Regtest))
        .collect()
}

pub fn hash_of(s: &str) -> Result<Hash32, String> {
    let b = hex::decode(s.trim_start_matches("0x")).map_err(|e| format!("hex: {e}"))?;
    let a: [u8; 32] = b.try_into().map_err(|_| "expected 32 bytes".to_string())?;
    Ok(Hash32(a))
}

pub struct Mined {
    pub height: u64,
    pub block_id: String,
    pub coinbase: u128,
    pub work: Value,
}

/// Solve a getWork template with the regtest dev PoW (the same check the node runs).
pub fn solve(work: &Value) -> Result<(u64, String), String> {
    let pre = hash_of(work["pow_preimage"].as_str().ok_or("no pow_preimage")?)?;
    let height = work["height"].as_u64().ok_or("no height")?;
    let t = hex::decode(work["target"].as_str().ok_or("no target")?).map_err(|e| e.to_string())?;
    let t: [u8; 32] = t.try_into().map_err(|_| "target len")?;
    let target = U256::from_be_bytes(t);
    for nonce in 0u64..50_000_000 {
        let out = DevSha3
            .evaluate(&pre, height, nonce)
            .map_err(|e| format!("{e:?}"))?;
        if out.value <= target {
            return Ok((nonce, out.mix_hash.to_hex()));
        }
    }
    Err("no solution in 5e7 nonces".into())
}

/// One block via getWork/submitWork (retries "unavailable" while chain time is ahead).
pub fn mine_block(c: &Client, payout: &str) -> Result<Mined, String> {
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        if Instant::now() > deadline {
            return Err("mining: no accepted block in 180 s".into());
        }
        let work = match c.try_call("bbc_getWork", json!([payout])) {
            Ok(w) => w,
            Err(Ok(e)) if e.code == codes::UNAVAILABLE => {
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
            Err(e) => return Err(format!("getWork: {e:?}")),
        };
        let (nonce, mix) = solve(&work)?;
        let tpl = work["template"].as_str().ok_or("no template")?;
        let r = c.call("bbc_submitWork", json!([tpl, nonce, mix]))?;
        match r["status"].as_str() {
            Some("accepted") => {
                let coinbase: u128 = work["coinbase"]["outputs"]
                    .as_array()
                    .map(|a| a.iter().map(|o| u128_of(&o["amount"])).sum())
                    .unwrap_or(0);
                let height = work["height"].as_u64().unwrap_or(0);
                let block_id = c.block(height)?["id"].as_str().unwrap_or("").to_string();
                return Ok(Mined {
                    height,
                    block_id,
                    coinbase,
                    work,
                });
            }
            Some("stale") => continue,
            other => return Err(format!("submitWork: {other:?}")),
        }
    }
}

pub struct Ctx {
    pub net: Network,
    pub params: ChainParams,
    pub genesis: Hash32,
    pub genesis_hex: String,
    pub chain_id: u32,
    pub keydir: PathBuf,
    pub bindir: PathBuf,
    pub long: bool,
    /// Nodes currently expected to agree on the tip.
    pub active: Vec<usize>,
    /// Every address that can hold funds (wallets, payouts, contracts); pool, vault and the
    /// native module accounts are added.
    pub tracked: BTreeSet<String>,
    pub wallets: Vec<Wallet>,
    /// Blocks the harness mined and fully checked.
    pub checked_blocks: u64,
    pub supply_checks: u64,
    /// Values tests hand to later tests (wallet names, contract addresses, heights).
    pub kv: std::collections::HashMap<String, String>,
}

impl Ctx {
    pub fn rpc(&self, i: usize) -> Client {
        self.net.rpc(i)
    }

    pub fn wallet(&mut self, name: &str) -> Result<usize, String> {
        if let Some(i) = self.wallets.iter().position(|w| w.name == name) {
            return Ok(i);
        }
        let w = Wallet::generate(name, &self.keydir)?;
        self.tracked.insert(w.address());
        self.wallets.push(w);
        Ok(self.wallets.len() - 1)
    }

    pub fn addr(&self, w: usize) -> String {
        self.wallets[w].address()
    }

    pub fn sync(&self) -> Result<(u64, String), String> {
        self.net.wait_sync(&self.active, 90)
    }

    /// Sum of balance + storage deposit over every tracked address on node `i`, and the
    /// height it was read at (re-read if the tip moved meanwhile).
    pub fn supply_on(&self, i: usize) -> Result<(u64, u128), String> {
        let c = self.rpc(i);
        for _ in 0..5 {
            let (h0, id0) = c.tip()?;
            let mut sum: u128 = 0;
            let fixed: Vec<String> = [pool_addr(), vault_addr()]
                .into_iter()
                .chain(module_addrs())
                .collect();
            for a in self.tracked.iter().chain(fixed.iter()) {
                sum = sum
                    .checked_add(c.holdings_total(a)?)
                    .ok_or("supply overflow")?;
            }
            if c.tip()? == (h0, id0) {
                return Ok((h0, sum));
            }
        }
        Err("tip kept moving while reading balances".into())
    }

    /// Total supply invariant: Σ holdings == Σ subsidy(1..=h) (nothing burned, no premine).
    pub fn check_supply(&mut self, i: usize) -> Result<(), String> {
        let (h, sum) = self.supply_on(i)?;
        let want = total_issued(&self.params, h).ok_or("total_issued overflow")?;
        self.supply_checks += 1;
        if sum != want {
            return Err(format!(
                "supply invariant broken at height {h} on {}: Σ balances {sum} != issued {want} (diff {})",
                self.net.nodes[i].name,
                sum as i128 - want as i128
            ));
        }
        Ok(())
    }

    /// Mine one block on node `i` paying `payout` and check every accounting rule.
    /// `vault_free`: no vault ops in the block (then the vault balance equation is exact).
    pub fn mine_checked(&mut self, i: usize, payout: &str) -> Result<Mined, String> {
        let c = self.rpc(i);
        let (h0, _) = c.tip()?;
        let pool0 = c.balance(&pool_addr())?;
        let vault0 = c.balance(&vault_addr())?;
        let pay0 = c.holdings_total(payout)?;
        let m = mine_block(&c, payout)?;
        if m.height != h0 + 1 {
            return Err(format!("mined height {} on top of {h0}", m.height));
        }
        let blk = c.block(m.height)?;
        let txids: Vec<String> = blk["tx_ids"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let base_fee: u128 = u128_of(&blk["base_fee"]);
        let (mut pool_in, mut vault_in, mut tips) = (0u128, 0u128, 0u128);
        let mut vault_ops = false;
        let mut payout_spent = 0u128;
        for t in &txids {
            let r = c.receipt(t)?;
            let gas = r["gas_used"].as_u64().ok_or("receipt gas_used")? as u128;
            let p = u128_of(&r["base_fee_to_miner_pool"]);
            let v = u128_of(&r["base_fee_to_vault"]);
            let tip = u128_of(&r["tip_to_miner"]);
            if r["fee_split_live"] != json!(true) {
                return Err(format!("fee_split_live must be true on regtest: {r}"));
            }
            if u128_of(&r["base_fee_to_miner"]) != p {
                return Err("deprecated alias base_fee_to_miner != base_fee_to_miner_pool".into());
            }
            if p + v != gas * base_fee {
                return Err(format!(
                    "tx {t}: pool {p} + vault {v} != gas {gas} × base fee {base_fee} (something burned or minted)"
                ));
            }
            if p != (gas * base_fee) / 2 {
                return Err(format!(
                    "tx {t}: miner half {p} != floor(base fee total / 2)"
                ));
            }
            let raw = c.call("bbc_getTransaction", json!([t]))?;
            let bytes =
                hex::decode(raw["raw"].as_str().unwrap_or("")).map_err(|e| e.to_string())?;
            let tx = SignedTx::decode_untrusted(&bytes).map_err(|e| format!("decode tx: {e:?}"))?;
            let eff_tip = tx
                .body
                .max_priority_fee_per_gas
                .min(tx.body.max_fee_per_gas.saturating_sub(base_fee));
            if tip != gas * eff_tip {
                return Err(format!(
                    "tx {t}: tip {tip} != gas {gas} × effective tip {eff_tip}"
                ));
            }
            if matches!(tx.body.action, Action::Native { module: 5, .. }) {
                vault_ops = true;
            }
            if tx.body.sender.encode(Net::Regtest) == payout {
                payout_spent = u128::MAX; // payout also sent: skip its exact delta check
            }
            pool_in += p;
            vault_in += v;
            tips += tip;
        }
        let release = if pool0 < u128::from(self.params.pool_release_blocks) {
            pool0
        } else {
            pool0 / u128::from(self.params.pool_release_blocks)
        };
        let reward = block_reward(&self.params, m.height);
        if m.coinbase != reward + release + tips {
            return Err(format!(
                "block {}: coinbase {} != subsidy {reward} + pool release {release} + tips {tips}",
                m.height, m.coinbase
            ));
        }
        let pool1 = c.balance(&pool_addr())?;
        if pool1 != pool0 - release + pool_in {
            return Err(format!(
                "block {}: pool {pool0} -> {pool1}, expected -{release} +{pool_in}",
                m.height
            ));
        }
        if !vault_ops {
            let vault1 = c.balance(&vault_addr())?;
            if vault1 != vault0 + vault_in {
                return Err(format!(
                    "block {}: vault {vault0} -> {vault1}, expected +{vault_in}",
                    m.height
                ));
            }
        }
        if payout_spent == 0 {
            let pay1 = c.holdings_total(payout)?;
            if pay1 != pay0 + m.coinbase {
                return Err(format!(
                    "block {}: payout {pay0} -> {pay1}, coinbase {}",
                    m.height, m.coinbase
                ));
            }
        }
        self.tracked.insert(payout.to_string());
        self.sync()?;
        self.check_supply(i)?;
        self.checked_blocks += 1;
        Ok(m)
    }

    pub fn mine_n(&mut self, i: usize, payout: &str, n: u64) -> Result<(), String> {
        for _ in 0..n {
            self.mine_checked(i, payout)?;
        }
        Ok(())
    }

    pub fn next_base_fee(&self, i: usize) -> Result<u128, String> {
        let f = self.rpc(i).call("bbc_estimateFee", json!([]))?;
        Ok(u128_of(&f["next_base_fee"]))
    }

    /// Default options for `w`'s next tx as seen by node `i`.
    pub fn opts(&self, i: usize, w: usize) -> Result<TxOpts, String> {
        let c = self.rpc(i);
        let (_, next) = c.nonce(&self.addr(w))?;
        let h = c.height()?;
        let bf = self.next_base_fee(i)?;
        Ok(TxOpts {
            chain_id: self.chain_id,
            nonce: next,
            valid_until: h + 1000,
            gas_limit: 300_000,
            max_fee: bf * 4 + GWEI,
            tip: GWEI,
            max_storage_deposit: 0,
        })
    }

    pub fn sign(&self, w: usize, o: &TxOpts, action: Action) -> Result<SignedTx, String> {
        let wl = &self.wallets[w];
        wl.sign_body(wallet::body(wl, o, action), &self.genesis, o.nonce == 0)
    }

    /// Build, sign and submit; returns the txid.
    pub fn send(&self, i: usize, w: usize, o: &TxOpts, action: Action) -> Result<String, String> {
        let tx = self.sign(w, o, action)?;
        let id = self.rpc(i).send_raw(&wallet::hex_tx(&tx))?;
        if id != tx.body.txid().to_hex() {
            return Err(format!(
                "node returned txid {id}, expected {}",
                tx.body.txid().to_hex()
            ));
        }
        Ok(id)
    }

    pub fn transfer(&self, i: usize, w: usize, to: &str, amount: u128) -> Result<String, String> {
        let o = self.opts(i, w)?;
        let to = Address::decode(to, Net::Regtest).map_err(|e| format!("{e:?}"))?;
        self.send(
            i,
            w,
            &o,
            Action::Transfer {
                to,
                amount: bbc_types::Amount(amount),
            },
        )
    }

    /// Wait until node `i`'s mempool shows `n` pending txs from `addr` (via next_nonce).
    pub fn wait_pending(&self, i: usize, addr: &str, want_next: u64) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let (_, next) = self.rpc(i).nonce(addr)?;
            if next >= want_next {
                return Ok(());
            }
            if Instant::now() > deadline {
                return Err(format!(
                    "tx not relayed to {} (next_nonce {next} < {want_next})",
                    self.net.nodes[i].name
                ));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn receipt_status(&self, i: usize, txid: &str) -> Result<String, String> {
        Ok(self.rpc(i).receipt(txid)?["status"]
            .as_str()
            .unwrap_or("")
            .to_string())
    }
}
