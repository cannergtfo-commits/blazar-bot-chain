//! `bbc-e2e`: pre-launch end-to-end suite for Blazar Bot Chain.
//!
//!   bbc-e2e local  --bindir DIR --workdir DIR [--long] [--only AREA,..] [--ext-ip IP]
//!                  [--report FILE] [--keep]
//!   bbc-e2e remote --rpc URL [--rpc URL ...] [--report FILE]
//!
//! `local` starts a real 4-node regtest network (bbc-node processes on loopback) and drives
//! it only through JSON-RPC, REST/SSE, the bbc-miner binary, bbc-mcp-dev and bbc-sdk-signed
//! transactions. `remote` runs read-only checks against nodes you point it at (it never
//! sends a transaction or mining work). Exit code: 0 when nothing failed except known bugs
//! (`--strict` also fails on those), 1 otherwise, 2 on usage errors.

mod chain;
mod client;
mod http;
mod net;
mod report;
mod scenarios;
mod wallet;

use chain::Ctx;
use report::{Fail, Outcome, Pass, Report, Skip, St};
use scenarios::{adversarial, api, basic, contracts, network, tx};
use serde_json::json;
use std::path::PathBuf;

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}
fn flags(args: &[String], name: &str) -> Vec<String> {
    args.windows(2)
        .filter(|w| w[0] == name)
        .map(|w| w[1].clone())
        .collect()
}
fn has(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn usage() -> ! {
    eprintln!(
        "usage: bbc-e2e local --bindir DIR --workdir DIR [--long] [--only AREA,..] [--ext-ip IP] [--report FILE] [--keep] [--strict]\n       bbc-e2e remote --rpc URL [--rpc URL ...] [--report FILE]"
    );
    std::process::exit(2)
}

fn ext_ip() -> String {
    let out = std::process::Command::new("hostname")
        .arg("-I")
        .output()
        .ok();
    let s = out
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let ips: Vec<&str> = s
        .split_whitespace()
        .filter(|ip| !ip.starts_with("127.") && !ip.contains(':'))
        .collect();
    ips.iter()
        .find(|ip| ip.starts_with("172.17."))
        .or(ips.first())
        .map(|s| s.to_string())
        .unwrap_or_default()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().cloned().unwrap_or_default();
    let mut rep = Report {
        only: flag(&args, "--only").map(|s| s.split(',').map(str::to_string).collect()),
        ..Default::default()
    };
    let started = std::time::Instant::now();
    let title = match mode.as_str() {
        "local" => run_local(&args, &mut rep),
        "remote" => run_remote(&args, &mut rep),
        _ => usage(),
    };
    rep.print_plain();
    if let Some(p) = flag(&args, "--report") {
        let md = format!(
            "# {title}\n\nRun: {} (America/Los_Angeles), {:.0} s, {} JSON-RPC calls.\n\n{}",
            local_time(),
            started.elapsed().as_secs_f64(),
            client::calls_made(),
            rep.table()
        );
        if let Err(e) = std::fs::write(&p, md) {
            eprintln!("cannot write report {p}: {e}");
        }
    }
    let bad = if has(&args, "--strict") {
        rep.count(St::Fail)
    } else {
        rep.unexpected_failures()
    };
    std::process::exit(if bad == 0 { 0 } else { 1 });
}

fn local_time() -> String {
    std::process::Command::new("date")
        .arg("+%Y-%m-%d %H:%M:%S %Z")
        .env("TZ", "America/Los_Angeles")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn run_local(args: &[String], rep: &mut Report) -> String {
    let bindir = PathBuf::from(flag(args, "--bindir").unwrap_or_else(|| usage()));
    let workdir = PathBuf::from(flag(args, "--workdir").unwrap_or_else(|| usage()));
    let long = has(args, "--long");
    let ip = flag(args, "--ext-ip").unwrap_or_else(ext_ip);
    let _ = std::fs::remove_dir_all(&workdir);
    if let Err(e) = wallet::private_dir(&workdir) {
        eprintln!("{e}");
        std::process::exit(2);
    }
    let keydir = workdir.join("keys");
    let _ = wallet::private_dir(&keydir);
    let genesis_ts = net::unix_now() - 60;
    let mut network =
        net::Network::new(&bindir.join("bbc-node"), &workdir.join("nodes"), genesis_ts);
    for n in ["A", "B", "C", "D"] {
        network.add(n, net::NodeOpts::default());
    }
    let mut c = Ctx {
        net: network,
        params: bbc_types::params::ChainParams::regtest(),
        genesis: bbc_types::Hash32::ZERO,
        genesis_hex: String::new(),
        chain_id: bbc_types::params::REGTEST_CHAIN_ID,
        keydir,
        bindir,
        long,
        active: Vec::new(),
        tracked: Default::default(),
        wallets: Vec::new(),
        checked_blocks: 0,
        supply_checks: 0,
        kv: Default::default(),
    };

    // Network first (the wallet self-test binds signatures to the real genesis id).
    let mut up = false;
    let only = rep.only.take();
    rep.run(
        "N1",
        "network",
        "4-node regtest network starts and meshes",
        || {
            let o = basic::network_up(&mut c);
            if let Outcome::Pass(_) = &o {
                up = true;
            }
            o
        },
    );
    rep.only = only;
    if !up {
        c.net.stop_all();
        return "BBC e2e (local): network failed to start".into();
    }
    match c.rpc(0).chain_info() {
        Ok(i) => {
            c.genesis_hex = i["genesis_id"].as_str().unwrap_or("").to_string();
            c.genesis = chain::hash_of(&c.genesis_hex).unwrap_or(bbc_types::Hash32::ZERO);
        }
        Err(e) => eprintln!("chain info: {e}"),
    }
    // Areas depend on funded wallets, so the core sequence always runs in this order.
    rep.run(
        "W1",
        "wallets",
        "ML-DSA-65 wallets: keygen, bbc1/rbbc1 bech32m, sign/verify, keystore",
        || basic::wallets(&mut c),
    );
    rep.run(
        "M1",
        "mining",
        "genesis has no premine; premine config refused off regtest",
        || basic::genesis_no_premine(&mut c),
    );
    rep.run(
        "M2",
        "mining",
        "blocks mined via getWork/submitWork on every node, coinbase = 2.5 BBC",
        || basic::mining(&mut c),
    );
    rep.run(
        "M3",
        "mining",
        "emission schedule, halving, 21M hard cap, no tail (spec + live)",
        || basic::emission_spec(&mut c),
    );
    rep.run(
        "M4",
        "mining",
        "ASERT: template targets equal aserti3-2d; difficulty rises",
        || basic::asert(&mut c),
    );
    rep.run(
        "M5",
        "mining",
        "bbc-miner CPU binary mines on a node",
        || basic::cpu_miner(&mut c),
    );
    rep.run(
        "M7",
        "mining",
        "block timestamps: MTP rule and future-drift limit on templates",
        || basic::timestamps(&mut c),
    );
    rep.run(
        "M6",
        "mining",
        "coinbase maturity (SPEC §4.6: 120 blocks; regtest 10)",
        || basic::coinbase_maturity(&mut c),
    );
    rep.run(
        "T1",
        "transfers",
        "single transfer relayed; balances/nonces equal on all nodes",
        || tx::single_transfer(&mut c),
    );
    rep.run(
        "T2",
        "transfers",
        "25 batched transfers in one block",
        || tx::batch_transfers(&mut c),
    );
    rep.run(
        "T3",
        "transfers",
        "mempool RBF: under-bump refused, replacement mined",
        || tx::rbf(&mut c),
    );
    rep.run("T4", "transfers", "fee-per-byte ordering in blocks", || {
        tx::fee_ordering(&mut c)
    });
    rep.run(
        "T5",
        "transfers",
        "nonce gap and nonce replay refused",
        || tx::nonce_rules(&mut c),
    );
    rep.run(
        "V1",
        "vault",
        "vault stake / claim / unstake / withdraw rules (module 5)",
        || tx::vault_ops(&mut c),
    );
    rep.run(
        "V2",
        "vault",
        "transfers to the miner pool / vault refused",
        || tx::reserved_addresses(&mut c),
    );
    rep.run(
        "C1",
        "contracts",
        "token example: deploy, transfer, approve, mint cap",
        || contracts::token(&mut c),
    );
    rep.run(
        "C2",
        "contracts",
        "NFT example: mint, lock, transfer, burn + deposit refund",
        || contracts::nft(&mut c),
    );
    rep.run(
        "C3",
        "contracts",
        "game example: join, step, attack, defeat → native NFT mint",
        || contracts::game(&mut c),
    );
    rep.run(
        "C4",
        "contracts",
        "gas limits, out-of-gas, infinite loop, bad modules, reentrancy",
        || contracts::gas_and_malicious(&mut c),
    );
    rep.run(
        "C5",
        "contracts",
        "contract read call (bbc_call) on the node",
        || contracts::contract_reads(&mut c),
    );
    rep.run("C6", "contracts", "contract events in receipts", || {
        contracts::receipt_events(&mut c)
    });
    rep.run(
        "C7",
        "contracts",
        "native modules 1-4 and session keys",
        || scenarios::native::native_and_sessions(&mut c),
    );
    rep.run(
        "A1",
        "adversarial",
        "forged txs: bad sig, chain id, genesis, key swap, expired, overspend, replay",
        || adversarial::forged_txs(&mut c),
    );
    rep.run(
        "A2",
        "adversarial",
        "oversized tx / body; block gas and byte caps under a flood",
        || adversarial::oversized(&mut c),
    );
    rep.run(
        "A3",
        "adversarial",
        "malformed JSON-RPC / REST input",
        || adversarial::malformed_rpc(&mut c),
    );
    rep.run(
        "A4",
        "adversarial",
        "bad PoW, forged mix, stale work, wrong-chain getWork",
        || adversarial::bad_pow(&mut c),
    );
    rep.run(
        "A5",
        "adversarial",
        "writes-off relay node: writes refused, reads served, rate limits",
        || adversarial::edge_node(&mut c, &ip),
    );
    rep.run(
        "A6",
        "adversarial",
        "non-loopback rpc_bind refused at start-up",
        || adversarial::public_bind_refused(&mut c, &ip),
    );
    rep.run(
        "A7",
        "adversarial",
        "mining/admin methods not reachable from a remote caller via a proxy",
        || adversarial::behind_proxy(&mut c, &ip),
    );
    rep.run("I1", "api", "JSON-RPC == REST on every node", || {
        api::rpc_vs_rest(&mut c)
    });
    rep.run(
        "I2",
        "api",
        "simulate / estimateFee match execution",
        || api::simulate_matches(&mut c),
    );
    rep.run("I3", "api", "SSE /v1/events streams new heads", || {
        api::sse(&mut c)
    });
    rep.run(
        "I4",
        "api",
        "MCP dev server: tools, untrusted fencing, writes off",
        || api::mcp(&mut c),
    );
    rep.run("I5", "api", "MCP answers from a live node", || {
        api::mcp_node(&mut c)
    });
    rep.run("I6", "api", "token holdings (bbc_getTokenBalances)", || {
        api::token_balances(&mut c)
    });
    rep.run(
        "F1",
        "fees",
        "fee split, pool smoothing, tips, no burn, supply every block",
        || tx::fee_summary(&mut c),
    );
    rep.run(
        "P1",
        "consensus",
        "partition + heal: reorg to most work; double spend resolved",
        || network::partition_double_spend(&mut c),
    );
    rep.run(
        "P2",
        "consensus",
        "kill -9 mid-mining, snapshot restart, catch up",
        || network::kill9_restart(&mut c),
    );
    rep.run(
        "P3",
        "consensus",
        "late-joining node syncs from scratch (IBD)",
        || network::late_join(&mut c),
    );
    rep.run(
        "P4",
        "consensus",
        "reorgs beyond max_reorg_depth refused",
        || network::reorg_cap(&mut c),
    );
    rep.run(
        "V3",
        "vault",
        "vault rewards after the 2,880-block warm-up",
        || tx::vault_rewards(&mut c),
    );
    rep.run(
        "V4",
        "vault",
        "withdraw after the 20,160-block unbonding",
        || tx::vault_unbonding(&mut c),
    );
    rep.run("F2", "fees", "total supply invariant at the end, on every node", || {
        let mut d = Vec::new();
        for i in c.active.clone() {
            if let Err(e) = c.check_supply(i) {
                return Fail(e);
            }
            d.push(c.net.nodes[i].name.clone());
        }
        Pass(format!("Σ holdings == total_issued(h) on {} ({} supply checks, {} fully checked blocks this run)", d.join(", "), c.supply_checks, c.checked_blocks))
    });
    rep.run("P5", "consensus", "no honest peer was banned", || {
        network::no_honest_bans(&mut c)
    });
    let final_h = c.rpc(0).height().unwrap_or(0);
    if !has(args, "--keep") {
        c.net.stop_all();
    } else {
        c.net.stop_all();
        eprintln!("[e2e] node data kept under {}", c.net.root.display());
    }
    format!("BBC pre-launch e2e (local regtest, 4+3 node processes, final height {final_h})")
}

fn run_remote(args: &[String], rep: &mut Report) -> String {
    let urls = flags(args, "--rpc");
    if urls.is_empty() {
        usage();
    }
    let clients: Vec<client::Client> = urls.iter().map(|u| client::Client::new(u)).collect();
    for (k, c) in clients.iter().enumerate() {
        let id = format!("R{}", k + 1);
        rep.run(
            &id,
            "remote",
            &format!("{} reachable, network/genesis sane", c.base),
            || {
                let i = match c.chain_info() {
                    Ok(i) => i,
                    Err(e) => return Fail(e),
                };
                if i["network"] == "mainnet" {
                    return Fail("node reports mainnet".into());
                }
                let ok = c.health();
                Pass(format!(
                    "{} chain_id {} height {} genesis {}… health {ok}",
                    i["network"],
                    i["chain_id"],
                    i["best_height"],
                    i["genesis_id"]
                        .as_str()
                        .unwrap_or("")
                        .chars()
                        .take(12)
                        .collect::<String>()
                ))
            },
        );
        rep.run(
            &format!("{id}a"),
            "remote",
            "JSON-RPC == REST, timestamps and linkage (last 50 blocks)",
            || remote_chain(c),
        );
        rep.run(
            &format!("{id}b"),
            "remote",
            "write / mining / admin exposure (probe only, nothing sent)",
            || remote_exposure(c),
        );
    }
    if clients.len() > 1 {
        rep.run(
            "RX",
            "remote",
            "all nodes agree (same genesis, common block ids)",
            || {
                let infos: Vec<_> = clients.iter().map(|c| c.chain_info()).collect();
                let mut g = None;
                let mut minh = u64::MAX;
                for i in &infos {
                    let i = match i {
                        Ok(i) => i,
                        Err(e) => return Fail(e.clone()),
                    };
                    let gi = i["genesis_id"].as_str().unwrap_or("").to_string();
                    if g.get_or_insert(gi.clone()) != &gi {
                        return Fail("different genesis ids".into());
                    }
                    minh = minh.min(i["best_height"].as_u64().unwrap_or(0));
                }
                let h = minh.saturating_sub(6);
                let ids: Vec<_> = clients
                    .iter()
                    .map(|c| c.block(h).map(|b| b["id"].clone()))
                    .collect();
                if ids
                    .windows(2)
                    .any(|w| w[0].as_ref().ok() != w[1].as_ref().ok())
                {
                    return Fail(format!("block {h} differs between nodes: {ids:?}"));
                }
                Pass(format!(
                    "{} nodes share genesis and block {h}",
                    clients.len()
                ))
            },
        );
    }
    format!("BBC e2e (remote, read-only) against {}", urls.join(", "))
}

fn remote_chain(c: &client::Client) -> Outcome {
    let (h, _) = match c.tip() {
        Ok(t) => t,
        Err(e) => return Fail(e),
    };
    let now = net::unix_now();
    let mut prev: Option<serde_json::Value> = None;
    for k in h.saturating_sub(50)..=h {
        let b = match c.block(k) {
            Ok(b) => b,
            Err(e) => return Fail(e),
        };
        match c.rest_json(&format!("/v1/blocks/{k}")) {
            Ok(r) if r == b => {}
            Ok(r) => return Fail(format!("block {k}: REST {r} != RPC {b}")),
            Err(e) => return Fail(e),
        }
        if let Some(p) = &prev
            && b["prev_id"] != p["id"]
        {
            return Fail(format!("block {k} prev_id does not link"));
        }
        if b["timestamp"].as_u64().unwrap_or(0) > now + 120 {
            return Fail(format!("block {k} timestamp more than 120 s in the future"));
        }
        prev = Some(b);
    }
    match (c.chain_info(), c.rest_json("/v1/chain")) {
        (Ok(a), Ok(b)) if a["genesis_id"] == b["genesis_id"] => Pass(format!(
            "blocks {}..={h} identical over REST and JSON-RPC, linked, timestamps ≤ now+120",
            h.saturating_sub(50)
        )),
        (a, b) => Fail(format!("chain info mismatch {a:?} {b:?}")),
    }
}

fn remote_exposure(c: &client::Client) -> Outcome {
    // A syntactically invalid tx: never a real transaction.
    let w = c.try_call("bbc_sendRawTransaction", json!(["00"]));
    let writes = match &w {
        Err(Ok(e)) if e.code == client::codes::WRITES_DISABLED => "writes disabled",
        Err(Ok(e)) if e.code == client::codes::INVALID_PARAMS => {
            "writes ENABLED (relay accepts signed txs)"
        }
        _ => "unknown",
    };
    let m = c.try_call(
        "bbc_getWork",
        json!(["rbbc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq5sw0nm"]),
    );
    let mining = match &m {
        Err(Ok(e)) if e.code == client::codes::METHOD_NOT_FOUND => "hidden (non-loopback caller)",
        Err(Ok(e)) if e.code == client::codes::INVALID_PARAMS => {
            "served (loopback / tunnel caller)"
        }
        Ok(_) => "served",
        _ => "unknown",
    };
    let a = c.try_call("admin_peers", json!([]));
    let admin = if a.is_ok() {
        "admin_peers served (loopback + rpc_peer_list)"
    } else {
        "admin hidden"
    };
    if mining.starts_with("served")
        && !c.base.contains("127.0.0.1")
        && !c.base.contains("localhost")
    {
        return Fail(format!(
            "mining RPC answered a non-loopback caller ({})",
            c.base
        ));
    }
    if writes == "unknown" && mining == "unknown" {
        return Skip(format!("could not classify: {w:?} {m:?}"));
    }
    Pass(format!("{writes}; mining {mining}; {admin}"))
}
