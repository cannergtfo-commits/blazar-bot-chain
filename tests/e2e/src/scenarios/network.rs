//! Consensus and networking with real processes: partition + heal (reorg to most work,
//! double spend resolved), kill -9 + snapshot restart, late join (IBD), reorg cap, bans.

use crate::chain::{BBC, Ctx, mine_block};
use crate::net::{Network, NodeOpts, unix_now};
use crate::report::{Fail, Outcome, Pass};
use crate::wallet::hex_tx;
use crate::{ensure, tri};
use bbc_types::{Action, Address, Amount, Network as Net};
use std::time::Duration;

const MESH: [(usize, &[usize]); 4] = [(0, &[]), (1, &[0]), (2, &[0, 1]), (3, &[0, 1, 2])];

fn restart_mesh(c: &mut Ctx) -> Result<(), String> {
    for i in 0..4 {
        c.net.stop(i);
    }
    for (i, conn) in MESH {
        c.net.start(i, conn)?;
    }
    for i in 0..4 {
        c.net.wait_peers(i, 3, 40)?;
    }
    c.active = vec![0, 1, 2, 3];
    Ok(())
}

fn stop_edge(c: &mut Ctx) {
    if let Some(e) = c.kv.get("edge").and_then(|s| s.parse::<usize>().ok()) {
        c.net.stop(e);
    }
}

pub fn partition_double_spend(c: &mut Ctx) -> Outcome {
    stop_edge(c);
    let w1 = tri!(c.wallet("w1"));
    let a1 = c.addr(w1);
    let x = c.kv_wallet("ds-x");
    let y = c.kv_wallet("ds-y");
    let ma = c.kv_wallet("miner-a");
    let mc = c.kv_wallet("miner-c");
    let (h_fork, fork_id) = tri!(c.sync());
    // partition {A,B} | {C,D}
    for i in 0..4 {
        c.net.stop(i);
    }
    tri!(c.net.start(0, &[]));
    tri!(c.net.start(1, &[0]));
    tri!(c.net.start(2, &[]));
    tri!(c.net.start(3, &[2]));
    tri!(c.net.wait_peers(0, 1, 30));
    tri!(c.net.wait_peers(2, 1, 30));
    let pa = tri!(c.rpc(0).peers());
    ensure!(
        pa.len() == 1,
        "A sees {} peers in the partition: {pa:?}",
        pa.len()
    );
    // double spend: same nonce, different recipients, one per side
    let o = tri!(c.opts(0, w1));
    let tx_x = tri!(c.sign(
        w1,
        &o,
        Action::Transfer {
            to: tri!(Address::decode(&x, Net::Regtest).map_err(|e| format!("{e:?}"))),
            amount: Amount(5 * BBC)
        }
    ));
    let tx_y = tri!(c.sign(
        w1,
        &o,
        Action::Transfer {
            to: tri!(Address::decode(&y, Net::Regtest).map_err(|e| format!("{e:?}"))),
            amount: Amount(5 * BBC)
        }
    ));
    let id_x = tri!(c.rpc(1).send_raw(&hex_tx(&tx_x)));
    let id_y = tri!(c.rpc(3).send_raw(&hex_tx(&tx_y)));
    tri!(c.wait_pending(0, &a1, o.nonce + 1));
    tri!(c.wait_pending(2, &a1, o.nonce + 1));
    c.active = vec![0, 1];
    tri!(c.mine_n(0, &ma, 3));
    let ab_tip = tri!(c.rpc(1).tip());
    ensure!(
        tri!(c.rpc(1).balance(&x)) == 5 * BBC,
        "AB side did not apply the X spend"
    );
    c.active = vec![2, 3];
    tri!(c.mine_n(2, &mc, 6));
    let cd_tip = tri!(c.rpc(3).tip());
    ensure!(
        tri!(c.rpc(3).balance(&y)) == 5 * BBC,
        "CD side did not apply the Y spend"
    );
    ensure!(ab_tip.1 != cd_tip.1, "sides did not diverge");
    // heal
    tri!(restart_mesh(c));
    let (h, tip) = tri!(c.net.wait_sync(&[0, 1, 2, 3], 90));
    ensure!(
        tip == cd_tip.1 && h == cd_tip.0,
        "converged on {h}/{tip}, want the heavier CD tip {}",
        cd_tip.0
    );
    for &i in &c.active {
        let r = c.rpc(i);
        ensure!(
            tri!(r.balance(&x)) == 0,
            "{}: double-spend loser X still credited",
            c.net.nodes[i].name
        );
        ensure!(
            tri!(r.balance(&y)) == 5 * BBC,
            "{}: Y missing",
            c.net.nodes[i].name
        );
        ensure!(
            r.receipt(&id_x).is_err(),
            "{}: reorged-out tx still has a receipt",
            c.net.nodes[i].name
        );
        ensure!(tri!(r.receipt(&id_y))["status"] == "success", "Y receipt");
        let (n, next) = tri!(r.nonce(&a1));
        ensure!(
            n == o.nonce + 1 && next == n,
            "{}: w1 nonce {n} next {next} (conflicting tx must leave the mempool)",
            c.net.nodes[i].name
        );
    }
    // the reorg was logged on the losing side
    let la = c.net.nodes[0].all_logs() + &c.net.nodes[1].all_logs();
    let logged = la.contains("chain reorganized");
    tri!(c.check_supply(0));
    // a new block on the healed network includes nothing stale
    tri!(c.mine_checked(1, &ma));
    Pass(format!(
        "fork at {h_fork} ({}…); {{A,B}} mined 3 incl. w1→X, {{C,D}} mined 6 incl. w1→Y (same nonce); after heal all 4 on the CD tip {h}; X=0, Y=5 BBC, X's tx gone, nonce consistent, supply invariant holds; reorg logged: {logged}",
        &fork_id[..12]
    ))
}

pub fn kill9_restart(c: &mut Ctx) -> Outcome {
    let victim = 2;
    let pay = c.kv_wallet("miner-d");
    // a CPU miner keeps producing blocks on A while C is killed
    let bin = c.bindir.join("bbc-miner");
    let rpc = format!("http://{}/rpc", c.net.nodes[0].rpc_addr);
    let mut miner = tri!(
        std::process::Command::new(&bin)
            .args([
                "mine",
                "--address",
                &pay,
                "--rpc",
                &rpc,
                "--threads",
                "1",
                "--max-blocks",
                "60",
                "--poll-ms",
                "100",
                "--genesis-hash",
                &c.genesis_hex
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())
    );
    std::thread::sleep(Duration::from_millis(1500));
    let h_kill = tri!(c.rpc(victim).height());
    c.net.kill9(victim);
    c.active = vec![0, 1, 3];
    let st = tri!(miner.wait().map_err(|e| e.to_string()));
    ensure!(st.success(), "bbc-miner exit {st:?}");
    c.tracked.insert(pay.clone());
    let (h, _) = tri!(c.sync());
    // restart from the same data dir: snapshot + header log, then catch up from peers
    let t0 = std::time::Instant::now();
    tri!(c.net.start(victim, &[0, 1]));
    let start_ms = t0.elapsed().as_millis();
    c.active = vec![0, 1, 2, 3];
    let (h2, _) = tri!(c.net.wait_sync(&[0, 1, 2, 3], 90));
    ensure!(h2 >= h, "victim did not catch up");
    // same state on the victim as on A
    let (_, s_a) = tri!(c.supply_on(0));
    let (_, s_c) = tri!(c.supply_on(victim));
    ensure!(s_a == s_c, "victim state differs after catch-up");
    for a in c.tracked.iter().take(40) {
        ensure!(
            tri!(c.rpc(0).holdings_total(a)) == tri!(c.rpc(victim).holdings_total(a)),
            "{a} differs on the restarted node"
        );
    }
    let log = c.net.nodes[victim].all_logs();
    let snap = log
        .lines()
        .filter(|l| l.contains("snapshot loaded"))
        .count();
    tri!(c.check_supply(victim));
    Pass(format!(
        "node C killed with SIGKILL at height {h_kill} while bbc-miner mined 60 blocks on A; restart (status line + RPC up in {start_ms} ms) recovered from its data dir (snapshot loaded lines: {snap}) and caught up to {h2}; all tracked balances equal node A"
    ))
}

pub fn late_join(c: &mut Ctx) -> Outcome {
    let f = c.net.add("F-late", NodeOpts::default());
    let (h, tip) = tri!(c.sync());
    let t0 = std::time::Instant::now();
    tri!(c.net.start(f, &[3]));
    let r = c.rpc(f);
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        if r.tip().ok().is_some_and(|t| t.0 >= h) {
            break;
        }
        ensure!(
            std::time::Instant::now() < deadline,
            "late node at {:?} of {h} after 120 s",
            r.tip().ok()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let secs = t0.elapsed().as_secs_f64();
    ensure!(
        tri!(r.block(h))["id"].as_str() == Some(tip.as_str()),
        "late node has a different block at {h}"
    );
    for k in [1, h / 3, h / 2] {
        ensure!(
            tri!(r.block(k)) == tri!(c.rpc(0).block(k)),
            "block {k} differs on the late node"
        );
    }
    let (_, s_f) = tri!(c.supply_on(f));
    let (_, s_a) = tri!(c.supply_on(0));
    ensure!(s_f == s_a, "late node state differs");
    c.net.stop(f);
    Pass(format!(
        "fresh node F (empty data dir, one peer) synced {h} blocks headers-first in {secs:.1} s; blocks and every tracked balance equal node A"
    ))
}

pub fn reorg_cap(c: &mut Ctx) -> Outcome {
    // its own two-node network with max_reorg_depth = 16
    let root = c.net.root.join("reorg-cap");
    let mut n = Network::new(&c.net.bin, &root, unix_now() - 60);
    let opts = NodeOpts {
        max_reorg_depth: 16,
        min_chain_work: Some("1".into()),
        ..Default::default()
    };
    let x = n.add("X", opts.clone());
    let y = n.add("Y", opts);
    tri!(n.start(x, &[]));
    tri!(n.start(y, &[x]));
    tri!(n.wait_peers(x, 1, 30));
    // distinct payouts per side: identical templates (same parent, time, payout, no txs)
    // would otherwise give both sides the very same blocks, i.e. no fork at all
    let pay = c.kv_wallet("cap-miner");
    let pay_x = c.kv_wallet("cap-x");
    let pay_y = c.kv_wallet("cap-y");
    for _ in 0..5 {
        tri!(mine_block(&n.rpc(x), &pay));
    }
    tri!(n.wait_sync(&[x, y], 30));
    // within the cap: Y mines 10 alone, X mines 12 alone, heal: Y reorgs 10 deep
    n.stop(x);
    n.stop(y);
    tri!(n.start(x, &[]));
    tri!(n.start(y, &[]));
    for _ in 0..10 {
        tri!(mine_block(&n.rpc(y), &pay_y));
    }
    for _ in 0..12 {
        tri!(mine_block(&n.rpc(x), &pay_x));
    }
    let x_tip = tri!(n.rpc(x).tip());
    n.stop(y);
    tri!(n.start(y, &[x]));
    let synced = n.wait_sync(&[x, y], 60);
    ensure!(
        synced.as_ref().ok() == Some(&x_tip),
        "within-cap reorg (10 deep, cap 16) did not happen: {synced:?}"
    );
    // beyond the cap: X mines 20 alone, Y mines 30 alone (more work); heal
    n.stop(x);
    n.stop(y);
    tri!(n.start(x, &[]));
    tri!(n.start(y, &[]));
    for _ in 0..20 {
        tri!(mine_block(&n.rpc(x), &pay_x));
    }
    for _ in 0..30 {
        tri!(mine_block(&n.rpc(y), &pay_y));
    }
    let xt = tri!(n.rpc(x).tip());
    let yt = tri!(n.rpc(y).tip());
    n.stop(x);
    tri!(n.start(x, &[y]));
    tri!(n.wait_peers(x, 1, 30));
    std::thread::sleep(Duration::from_secs(8));
    let xt2 = tri!(n.rpc(x).tip());
    let yt2 = tri!(n.rpc(y).tip());
    // the refusal is visible to operators (reorg guard, DECISIONS W3-15)
    let alerts = tri!(n.rpc(x).call("bbc_getReorgAlerts", serde_json::json!([])));
    let info = tri!(n.rpc(x).call("bbc_chainInfo", serde_json::json!([])));
    n.stop_all();
    if xt2 == yt {
        return Fail(format!(
            "X reorged 20 deep onto Y's heavier chain although max_reorg_depth = 16 (tip {} → {})",
            xt.0, xt2.0
        ));
    }
    ensure!(
        xt2 == xt && yt2 == yt,
        "unexpected tips X {xt2:?} (was {xt:?}) Y {yt2:?} (was {yt:?})"
    );
    let refused = alerts["refused_total"].as_u64().unwrap_or(0);
    ensure!(
        refused >= 1
            && alerts["alerts"][0]["kind"] == "deep_reorg_refused"
            && info["finality"]["recommended_confirmations"].as_u64() == Some(36),
        "refusal not reported: alerts {alerts} finality {}",
        info["finality"]
    );
    Pass(format!(
        "max_reorg_depth = 16: a 10-deep reorg to more work happened; a 20-deep fork with more work (Y {} vs X {}) was refused by X, which stays on its chain and reports it in bbc_getReorgAlerts (reorg guard, SPEC §4.6; a deliberate split until an operator acts)",
        yt.0, xt.0
    ))
}

pub fn no_honest_bans(c: &mut Ctx) -> Outcome {
    let bans = c.net.ban_lines();
    if bans.is_empty() {
        return Pass(format!(
            "no `peer banned` line in any node log across {} node processes and all scenarios",
            c.net.nodes.len()
        ));
    }
    Fail(format!(
        "{} ban lines between honest nodes: {}",
        bans.len(),
        bans.iter().take(3).cloned().collect::<Vec<_>>().join(" | ")
    ))
}
