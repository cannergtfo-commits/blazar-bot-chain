//! Wallets, genesis / no premine, mining, emission, ASERT, coinbase maturity, CPU miner.

use crate::chain::{BBC, Ctx};
use crate::net::unix_now;
use crate::report::{Fail, Outcome, Pass};
use crate::wallet::Wallet;
use crate::{ensure, tri};
use bbc_consensus::difficulty::{AsertAnchor, next_target};
use bbc_consensus::emission::{block_reward, total_issued};
use bbc_types::U256;
use bbc_types::params::{ChainParams, EMISSION_POLICY, EmissionPolicy, INITIAL_REWARD, SUPPLY_CAP};
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

pub fn wallets(c: &mut Ctx) -> Outcome {
    let mut names = Vec::new();
    for n in [
        "w1", "w2", "w3", "w4", "w5", "miner-a", "miner-b", "miner-c", "miner-d",
    ] {
        let i = tri!(c.wallet(n));
        names.push(i);
    }
    let dir_mode = tri!(std::fs::metadata(&c.keydir).map_err(|e| e.to_string()))
        .permissions()
        .mode()
        & 0o777;
    ensure!(dir_mode == 0o700, "key dir mode {dir_mode:o}, want 700");
    let mut addrs = std::collections::BTreeSet::new();
    for &i in &names {
        let w = &c.wallets[i];
        tri!(crate::wallet::self_test(w, &c.genesis));
        let path = w.keystore.clone().unwrap_or_default();
        let mode = tri!(std::fs::metadata(&path).map_err(|e| e.to_string()))
            .permissions()
            .mode()
            & 0o777;
        ensure!(mode == 0o600, "keystore {} mode {mode:o}", w.name);
        let back = tri!(Wallet::open(&w.name, &path));
        ensure!(
            back.addr == w.addr,
            "keystore round trip changed the address of {}",
            w.name
        );
        ensure!(addrs.insert(w.addr), "duplicate address generated");
    }
    // wrong password must fail
    let p = c.wallets[0].keystore.clone().unwrap_or_default();
    let blob = tri!(std::fs::read(&p).map_err(|e| e.to_string()));
    ensure!(
        bbc_crypto::keystore::decrypt_seed(&blob, b"wrong").is_err(),
        "wrong keystore password accepted"
    );
    let mut tampered = blob.clone();
    let k = tampered.len() - 1;
    tampered[k] ^= 1;
    ensure!(
        bbc_crypto::keystore::decrypt_seed(&tampered, b"bbc-e2e-test-only-w1").is_err(),
        "tampered keystore accepted"
    );
    Pass(format!(
        "{} ML-DSA-65 wallets: rbbc1 bech32m round trip, checksum, bbc1 mainnet HRP, sign/verify, context+genesis+chain binding, encrypted keystore 0600 in 0700 dir",
        names.len()
    ))
}

pub fn network_up(c: &mut Ctx) -> Outcome {
    // A-B, A-C, A-D, B-C, B-D, C-D (manual connects one way; every pair connected once)
    let plan: [(usize, &[usize]); 4] = [(0, &[]), (1, &[0]), (2, &[0, 1]), (3, &[0, 1, 2])];
    for (i, conn) in plan {
        tri!(c.net.start(i, conn));
    }
    for i in 0..4 {
        tri!(c.net.wait_peers(i, 3, 30));
    }
    c.active = vec![0, 1, 2, 3];
    let ids: Vec<String> = c
        .net
        .nodes
        .iter()
        .take(4)
        .map(|n| n.node_id.clone())
        .collect();
    let uniq: std::collections::BTreeSet<_> = ids.iter().collect();
    ensure!(uniq.len() == 4, "node ids not unique");
    let (h, _) = tri!(c.sync());
    ensure!(h == 0, "fresh network at height {h}");
    Pass("4 bbc-node processes (regtest, file stores, PQ-hybrid QUIC on loopback), full mesh: every node has 3 peers".into())
}

pub fn genesis_no_premine(c: &mut Ctx) -> Outcome {
    let r = c.rpc(0);
    let info = tri!(r.chain_info());
    ensure!(info["network"] == "regtest", "network {}", info["network"]);
    ensure!(
        info["chain_id"].as_u64() == Some(u64::from(bbc_types::params::REGTEST_CHAIN_ID)),
        "chain id {}",
        info["chain_id"]
    );
    ensure!(
        info["ticker"] == "BBC" && info["decimals"] == 18,
        "ticker/decimals {info}"
    );
    let g = tri!(r.block(0));
    ensure!(
        g["tx_ids"].as_array().is_some_and(|a| a.is_empty()),
        "genesis carries transactions: {g}"
    );
    ensure!(
        g["id"].as_str() == Some(c.genesis_hex.as_str()),
        "genesis id differs from chainInfo"
    );
    // nothing held anywhere we know of, protocol accounts empty
    let (_, sum) = tri!(c.supply_on(0));
    ensure!(sum == 0, "value exists at genesis: {sum}");
    ensure!(block_reward(&c.params, 0) == 0, "genesis subsidy non-zero");
    // a premine config is refused off regtest, and mainnet is refused
    let dir = c.net.root.join("premine-probe");
    let _ = crate::wallet::private_dir(&dir);
    let cfg = dir.join("node.toml");
    let addr = c.addr(0).replacen("rbbc1", "tbbc1", 1);
    tri!(
        std::fs::write(
            &cfg,
            format!(
                "network = \"testnet\"\ngenesis_alloc = [[\"{addr}\", \"1000\"]]\nrpc = false\n"
            )
        )
        .map_err(|e| e.to_string())
    );
    let out = tri!(run_with_timeout(
        std::process::Command::new(&c.net.bin)
            .arg("--config")
            .arg(&cfg),
        20
    ));
    ensure!(
        out.0 == Some(2) && out.1.contains("genesis_alloc is regtest-only"),
        "testnet genesis_alloc not refused: {:?}",
        out
    );
    if bbc_types::params::mainnet_launched() {
        // Launch build: mainnet exists; check its genesis without starting a node.
        let out = tri!(run_with_timeout(
            std::process::Command::new(&c.net.bin).args([
                "--print-genesis",
                "--network",
                "mainnet"
            ]),
            20
        ));
        ensure!(
            out.0 == Some(0),
            "mainnet genesis not printed in a launch build: {:?}",
            out
        );
    } else {
        let out = tri!(run_with_timeout(
            std::process::Command::new(&c.net.bin).args(["--network", "mainnet"]),
            20
        ));
        ensure!(
            out.0 == Some(2) && out.1.contains("mainnet"),
            "mainnet not refused: {:?}",
            out
        );
    }
    Pass(format!(
        "genesis {}…: no txs, Σ tracked holdings = 0, subsidy(0) = 0; testnet genesis_alloc and mainnet refused at start-up",
        &c.genesis_hex[..12]
    ))
}

/// (exit code, stderr) of a command that must exit quickly.
pub fn run_with_timeout(
    cmd: &mut std::process::Command,
    secs: u64,
) -> Result<(Option<i32>, String), String> {
    let mut child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    loop {
        if let Ok(Some(st)) = child.try_wait() {
            let mut s = String::new();
            if let Some(mut e) = child.stderr.take() {
                use std::io::Read;
                let _ = e.read_to_string(&mut s);
            }
            return Ok((st.code(), s));
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("process did not exit (it started?)".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub fn mining(c: &mut Ctx) -> Outcome {
    let ma = c.kv_wallet("miner-a");
    let mb = c.kv_wallet("miner-b");
    let w1 = c.kv_wallet("w1");
    let w2 = c.kv_wallet("w2");
    // first block: plain subsidy, no fees, empty pool
    let m = tri!(c.mine_checked(0, &ma));
    ensure!(
        m.height == 1 && m.coinbase == INITIAL_REWARD,
        "block 1 coinbase {} (want 2.5 BBC = {INITIAL_REWARD})",
        m.coinbase
    );
    let outs = m.work["coinbase"]["outputs"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    ensure!(
        outs.len() == 1 && outs[0]["address"] == ma.as_str(),
        "coinbase outputs {outs:?}"
    );
    // alternate miners across nodes; every node sees every block
    for k in 0..7 {
        let node = k % 4;
        let pay = if k % 2 == 0 { &mb } else { &ma };
        tri!(c.mine_checked(node, pay));
    }
    // fund test wallets by mining to them (no premine: mining is the only source)
    tri!(c.mine_n(1, &w1, 48));
    tri!(c.mine_n(2, &w2, 8));
    let (h, _) = tri!(c.sync());
    let bal = tri!(c.rpc(3).balance(&w1));
    ensure!(
        bal == 48 * INITIAL_REWARD,
        "w1 balance {bal} after 48 blocks"
    );
    Pass(format!(
        "{h} blocks mined via getWork/submitWork on all 4 nodes, all synced; block 1 coinbase exactly 2.5 BBC to the payout; w1 = 120 BBC, w2 = 20 BBC from mining"
    ))
}

pub fn emission_spec(c: &mut Ctx) -> Outcome {
    // regtest: no slow start; testnet/mainnet: 86,400-block slow start
    let p = &c.params;
    ensure!(
        EMISSION_POLICY == EmissionPolicy::HardCap && p.tail_emission == 0,
        "tail emission enabled"
    );
    ensure!(block_reward(p, 1) == INITIAL_REWARD, "regtest h1 reward");
    ensure!(
        block_reward(p, 4_200_000) == INITIAL_REWARD
            && block_reward(p, 4_200_001) == INITIAL_REWARD / 2,
        "halving boundary"
    );
    ensure!(
        block_reward(p, 4_200_000 * 128 + 1) == 0,
        "subsidy after 128 eras"
    );
    let main = ChainParams::mainnet();
    let mut run: u128 = 0;
    for h in 1..=200_000u64 {
        run += block_reward(&main, h);
    }
    ensure!(
        total_issued(&main, 200_000) == Some(run),
        "closed-form total_issued != running sum (mainnet, 200k blocks)"
    );
    let cap_main = tri!(total_issued(&main, u64::MAX / 2).ok_or("overflow"));
    let cap_reg = tri!(total_issued(p, u64::MAX / 2).ok_or("overflow"));
    ensure!(
        cap_main <= SUPPLY_CAP && cap_reg <= SUPPLY_CAP,
        "issuance exceeds 21M cap: main {cap_main} regtest {cap_reg}"
    );
    let main_bbc = cap_main / BBC;
    ensure!(
        (20_800_000..=20_950_000).contains(&main_bbc),
        "mainnet asymptotic issuance {main_bbc} BBC (spec ≈ 20.89M)"
    );
    // live chain: Σ subsidies so far == total_issued(h) is checked on every mined block
    Pass(format!(
        "hard cap, no tail; halving at 4.2M; closed form == running sum (200k blocks); asymptote mainnet {main_bbc} BBC ≤ 21M, regtest {} BBC ≤ 21M; supply invariant held on all {} harness-mined blocks so far",
        cap_reg / BBC,
        c.checked_blocks
    ))
}

pub fn asert(c: &mut Ctx) -> Outcome {
    let r = c.rpc(0);
    let g = tri!(r.block(0));
    let gts = g["timestamp"].as_u64().unwrap_or(0);
    let anchor = AsertAnchor {
        height: 0,
        parent_time: gts - c.params.target_block_time_secs,
        target: c.params.pow_limit,
    };
    let pay = c.kv_wallet("miner-c");
    let mut checked = 0;
    let mut first_target = None;
    let mut last_target = U256::ZERO;
    for _ in 0..40 {
        let (h, _) = tri!(r.tip());
        let tip = tri!(r.block(h));
        let work = tri!(r.call("bbc_getWork", serde_json::json!([pay])));
        let t = U256::from_be_bytes::<32>(
            tri!(hex::decode(work["target"].as_str().unwrap_or("")).map_err(|e| e.to_string()))
                .try_into()
                .unwrap_or([0; 32]),
        );
        let want = next_target(
            &anchor,
            h,
            tip["timestamp"].as_u64().unwrap_or(0),
            30,
            c.params.asert_half_life_secs,
            c.params.pow_limit,
        );
        ensure!(
            t == want,
            "height {}: template target != ASERT(anchor=genesis) target",
            h + 1
        );
        first_target.get_or_insert(t);
        last_target = t;
        checked += 1;
        tri!(c.mine_checked(0, &pay));
    }
    let first = first_target.unwrap_or(U256::ZERO);
    ensure!(
        last_target < first,
        "difficulty did not rise although blocks come far faster than 30 s"
    );
    let milli = (first / (last_target / U256::from(1000u32)).max(U256::from(1u8))).to::<u128>();
    let ratio = format!("{:.2}", milli as f64 / 1000.0);
    Pass(format!(
        "{checked} templates: target == aserti3-2d(anchor genesis, 30 s, 2 h half-life) exactly; blocks faster than schedule raised difficulty ×{ratio} so far"
    ))
}

pub fn coinbase_maturity(c: &mut Ctx) -> Outcome {
    // SPEC §4.6: a coinbase from block h is spendable from block h + coinbase_maturity
    // (120; regtest 10). A fresh wallet mines one block, tries to spend it at once (must be
    // refused with reason ImmatureCoinbase), is still refused one block early, and the
    // same tx is admitted and mined exactly at maturity.
    let maturity = c.params.coinbase_maturity;
    ensure!(
        maturity == 10,
        "regtest coinbase_maturity is {maturity}, SPEC says 10"
    );
    let fresh = tri!(c.wallet("fresh-miner"));
    let fa = c.addr(fresh);
    let sink = tri!(c.wallet("sink"));
    let sa = c.addr(sink);
    let ma = c.kv_wallet("miner-a");
    let m = tri!(c.mine_checked(0, &fa));
    let unlock = m.height + maturity;
    let o = tri!(c.opts(0, fresh));
    let to = tri!(
        bbc_types::Address::decode(&sa, bbc_types::Network::Regtest).map_err(|e| format!("{e:?}"))
    );
    let tx = tri!(c.sign(
        fresh,
        &o,
        bbc_types::Action::Transfer {
            to,
            amount: bbc_types::Amount(BBC),
        }
    ));
    let raw = crate::wallet::hex_tx(&tx);
    let refused = |c: &Ctx, when: &str| -> Result<String, String> {
        match c.rpc(0).try_send_raw(&raw) {
            Ok(id) => Err(format!(
                "BUG-1: immature coinbase spend accepted {when} (txid {id})"
            )),
            Err(Err(t)) => Err(format!("transport: {t}")),
            Err(Ok(e)) => {
                let d = e.data.clone().unwrap_or_default();
                if e.code == -32010
                    && d["reason"] == "ImmatureCoinbase"
                    && d["detail"]["spendable_from_height"] == unlock
                {
                    Ok(e.to_string())
                } else {
                    Err(format!("wrong refusal {when}: {e}"))
                }
            }
        }
    };
    let first = tri!(refused(c, "in the next block"));
    // The balance RPC shows the lock: the whole balance is the immature coinbase.
    let bal = tri!(
        c.rpc(0)
            .call("bbc_getBalance", serde_json::json!([fa.clone()]))
    );
    ensure!(
        bal["locked_base_units"] == bal["base_units"]
            && bal["spendable_base_units"] == "0"
            && bal["base_units"] != "0",
        "bbc_getBalance does not show the lock: {bal}"
    );
    // Advance to tip = unlock - 2: the next block (unlock - 1) is still one block early.
    loop {
        let (tip, _) = tri!(c.rpc(0).tip());
        if tip + 2 >= unlock {
            break;
        }
        tri!(c.mine_checked(0, &ma));
    }
    tri!(refused(c, "one block before maturity"));
    tri!(c.mine_checked(0, &ma)); // tip = unlock - 1: the next block is `unlock`
    let bal2 = tri!(
        c.rpc(0)
            .call("bbc_getBalance", serde_json::json!([fa.clone()]))
    );
    ensure!(
        bal2["locked_base_units"] == "0" && bal2["spendable_base_units"] == bal2["base_units"],
        "at maturity the balance RPC still shows a lock: {bal2}"
    );
    let txid = match c.rpc(0).try_send_raw(&raw) {
        Ok(id) => id,
        Err(e) => {
            return Fail(format!(
                "mature coinbase spend refused at height {unlock}: {:?}",
                e
            ));
        }
    };
    let m2 = tri!(c.mine_checked(0, &ma));
    let included = tri!(c.rpc(0).block(m2.height))["tx_ids"]
        .as_array()
        .is_some_and(|a| a.iter().any(|x| x == txid.as_str()));
    ensure!(
        included && m2.height == unlock,
        "spend not mined in block {unlock} (block {} included={included})",
        m2.height
    );
    Pass(format!(
        "coinbase of block {} refused until block {unlock} ({}), then mined in block {unlock}; bbc_getBalance showed locked {} / spendable 0 before, 0 locked at maturity",
        m.height,
        crate::http::trunc(&first),
        bal["locked_base_units"]
    ))
}

pub fn cpu_miner(c: &mut Ctx) -> Outcome {
    let pay = c.kv_wallet("miner-d");
    let r = c.rpc(3);
    let (h0, _) = tri!(r.tip());
    let b0 = tri!(r.balance(&pay));
    let bin = c.bindir.join("bbc-miner");
    let mut cmd = std::process::Command::new(&bin);
    cmd.args([
        "mine",
        "--address",
        &pay,
        "--rpc",
        &format!("http://{}/rpc", c.net.nodes[3].rpc_addr),
    ])
    .args([
        "--threads",
        "2",
        "--max-blocks",
        "3",
        "--poll-ms",
        "200",
        "--genesis-hash",
        &c.genesis_hex,
        "--json",
    ]);
    let out = tri!(cmd.output().map_err(|e| e.to_string()));
    let code = out.status.code();
    ensure!(
        code == Some(0),
        "bbc-miner exit {code:?}: {}",
        crate::http::trunc(&String::from_utf8_lossy(&out.stderr))
    );
    let (h1, _) = tri!(c.sync());
    ensure!(h1 >= h0 + 3, "height {h0} -> {h1} after 3 mined blocks");
    let b1 = tri!(r.balance(&pay));
    c.tracked.insert(pay.clone());
    ensure!(b1 >= b0 + 3 * INITIAL_REWARD, "miner payout {b0} -> {b1}");
    tri!(c.check_supply(0));
    Pass(format!(
        "bbc-miner (CPU, dev-sha3, template checks on) mined 3 blocks on node D; payout +{} BBC; supply invariant holds",
        (b1 - b0) / BBC
    ))
}

pub fn timestamps(c: &mut Ctx) -> Outcome {
    let r = c.rpc(1);
    let (h, _) = tri!(r.tip());
    let now = unix_now();
    let mut ts = Vec::new();
    for k in 0..=h {
        ts.push(tri!(r.block(k))["timestamp"].as_u64().unwrap_or(0));
    }
    for k in 1..=h as usize {
        let lo = k.saturating_sub(11);
        let mut w: Vec<u64> = ts[lo..k].to_vec();
        w.sort_unstable();
        let mtp = w[w.len() / 2];
        ensure!(
            ts[k] > mtp || k < 2,
            "block {k} timestamp {} not > MTP {mtp}",
            ts[k]
        );
        ensure!(
            ts[k] <= now + c.params.max_future_drift_secs,
            "block {k} timestamp {} beyond now+120 ({now})",
            ts[k]
        );
    }
    let ahead = ts[h as usize].saturating_sub(now);
    Pass(format!(
        "{h} blocks: every timestamp > median-time-past(11) and ≤ wall clock + 120 s (tip {ahead} s ahead of the clock)"
    ))
}

impl Ctx {
    /// Address of a named wallet (created on first use).
    pub fn kv_wallet(&mut self, name: &str) -> String {
        match self.wallet(name) {
            Ok(i) => self.addr(i),
            Err(_) => String::new(),
        }
    }
}
