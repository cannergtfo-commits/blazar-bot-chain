//! `bbc-dex-driver`: drive the example token + DEX contracts on a private test network
//! through a node's public JSON-RPC (loopback only), and read pool state from any node.
//!
//! Test networks only (testnet / regtest addresses): refuses mainnet. Wallet files are an
//! encrypted keystore (`<name>.key`) and a random password file (`<name>.pass`) in the
//! wallet directory; neither is ever printed. Only addresses, txids and public state are.
//!
//! ```text
//! bbc-dex-driver wallet <dir> <name>                         create or open; print address
//! bbc-dex-driver demo   --rpc URL --wallet DIR --name N --fixtures DIR --plan OUT.json [--report R.json]
//! bbc-dex-driver fund   --rpc URL --wallet DIR --name N --plan P.json --to ADDR --bbc X --tokens Y
//! bbc-dex-driver swap   --rpc URL --wallet DIR --name N --plan P.json --dir a2b|b2a --amount X
//! bbc-dex-driver state  --rpc URL --plan P.json [--who ADDR]...
//! ```

#[allow(dead_code)]
mod http;

use bbc_crypto::hash::tagged_hash;
use bbc_crypto::keystore::{KdfParams, decrypt_seed, encrypt_seed};
use bbc_crypto::sig::signing::MlDsa65Keypair;
use bbc_example_dex_math as m;
use bbc_types::encode::Canonical;
use bbc_types::{Action, Address, Amount, Hash32, Network};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const E18: u128 = 1_000_000_000_000_000_000;
const GWEI: u128 = 1_000_000_000;
const DEPLOY_GAS: u64 = 4_000_000;
const CALL_GAS: u64 = 3_000_000;

type R<T> = Result<T, String>;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("wallet") => cmd_wallet(&args[1..]),
        Some("demo") => opts(&args[1..]).and_then(|o| cmd_demo(&o)),
        Some("fund") => opts(&args[1..]).and_then(|o| cmd_fund(&o)),
        Some("swap") => opts(&args[1..]).and_then(|o| cmd_swap(&o)),
        Some("state") => opts(&args[1..]).and_then(|o| cmd_state(&o)),
        _ => {
            Err("usage: bbc-dex-driver wallet|demo|fund|swap|state ... (see source header)".into())
        }
    };
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(2);
    }
}

// ---------- args ----------

struct Opts(BTreeMap<String, Vec<String>>);
fn opts(a: &[String]) -> R<Opts> {
    let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut i = 0;
    while i < a.len() {
        let k = a[i]
            .strip_prefix("--")
            .ok_or(format!("unexpected argument {}", a[i]))?;
        let v = a.get(i + 1).ok_or(format!("--{k} needs a value"))?;
        m.entry(k.to_string()).or_default().push(v.clone());
        i += 2;
    }
    Ok(Opts(m))
}
impl Opts {
    fn get(&self, k: &str) -> R<&str> {
        self.0
            .get(k)
            .and_then(|v| v.last())
            .map(String::as_str)
            .ok_or(format!("missing --{k}"))
    }
    fn all(&self, k: &str) -> Vec<String> {
        self.0.get(k).cloned().unwrap_or_default()
    }
}

/// "1.5" -> 1.5e18 base units.
fn parse_units(s: &str) -> R<u128> {
    let (w, f) = s.split_once('.').unwrap_or((s, ""));
    if f.len() > 18 {
        return Err(format!("too many decimals in {s}"));
    }
    let w: u128 = if w.is_empty() {
        0
    } else {
        w.parse().map_err(|_| format!("bad amount {s}"))?
    };
    let mut frac = f.to_string();
    while frac.len() < 18 {
        frac.push('0');
    }
    let f: u128 = frac.parse().map_err(|_| format!("bad amount {s}"))?;
    w.checked_mul(E18)
        .and_then(|x| x.checked_add(f))
        .ok_or(format!("amount overflow {s}"))
}
fn fmt_units(v: u128) -> String {
    let w = v / E18;
    let f = v % E18;
    if f == 0 {
        return format!("{w}");
    }
    let s = format!("{f:018}");
    format!("{w}.{}", s.trim_end_matches('0'))
}

// ---------- wallet ----------

struct Wallet {
    kp: MlDsa65Keypair,
    addr: Address,
}

fn hex_lower(b: &[u8]) -> String {
    hex::encode(b)
}

fn write_new(path: &Path, bytes: &[u8]) -> R<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    f.write_all(bytes)
        .map_err(|e| format!("write {}: {e}", path.display()))
}

fn open_wallet(dir: &Path, name: &str, create: bool) -> R<Wallet> {
    let key = dir.join(format!("{name}.key"));
    let pass = dir.join(format!("{name}.pass"));
    let kp = if key.exists() {
        let blob = std::fs::read(&key).map_err(|e| format!("read keystore: {e}"))?;
        let pw = std::fs::read(&pass).map_err(|e| format!("read password file: {e}"))?;
        let seed = decrypt_seed(&blob, &pw).map_err(|_| "keystore decrypt failed".to_string())?;
        MlDsa65Keypair::from_secret_seed(&seed)
    } else if create {
        std::fs::create_dir_all(dir).map_err(|e| format!("mkdir: {e}"))?;
        let kp = MlDsa65Keypair::generate().map_err(|e| format!("keygen: {e:?}"))?;
        let mut pw = [0u8; 32];
        getrandom::fill(&mut pw).map_err(|_| "rng failed".to_string())?;
        let pw = hex_lower(&pw);
        let blob = encrypt_seed(&kp.secret_seed(), pw.as_bytes(), KdfParams::DEFAULT)
            .map_err(|e| format!("keystore: {e:?}"))?;
        write_new(&pass, pw.as_bytes())?;
        write_new(&key, &blob)?;
        kp
    } else {
        return Err(format!("no wallet {} (run `wallet` first)", key.display()));
    };
    let addr = bbc_sdk::sign::address(&kp);
    Ok(Wallet { kp, addr })
}

fn cmd_wallet(a: &[String]) -> R<()> {
    let dir = PathBuf::from(a.first().ok_or("usage: wallet <dir> <name>")?);
    let name = a.get(1).ok_or("usage: wallet <dir> <name>")?;
    let w = open_wallet(&dir, name, true)?;
    let t = w.addr.encode(Network::Testnet);
    let r = w.addr.encode(Network::Regtest);
    for (net, s) in [("testnet", &t), ("regtest", &r)] {
        std::fs::write(dir.join(format!("{name}.{net}.addr")), format!("{s}\n"))
            .map_err(|e| format!("write addr: {e}"))?;
    }
    println!("{}", json!({"name": name, "testnet": t, "regtest": r}));
    Ok(())
}

// ---------- rpc ----------

struct Node {
    base: String,
    chain_id: u32,
    genesis: Hash32,
    genesis_hex: String,
    net: Network,
}

fn rpc(base: &str, method: &str, params: Value) -> R<Value> {
    let req = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let mut tries = 0u32;
    loop {
        let r = http::post_json(&format!("{base}/rpc"), &req)?;
        let v = r.json()?;
        if let Some(e) = v.get("error") {
            // rate limited: honour retry_after_ms and try again (bounded)
            if e["code"] == -32005 && tries < 60 {
                tries += 1;
                let ms = e["data"]["retry_after_ms"]
                    .as_u64()
                    .unwrap_or(500)
                    .clamp(50, 5_000);
                std::thread::sleep(Duration::from_millis(ms));
                continue;
            }
            return Err(format!("{method}: {e}"));
        }
        return v
            .get("result")
            .cloned()
            .ok_or(format!("{method}: no result"));
    }
}

fn u128_of(v: &Value) -> u128 {
    match v {
        Value::String(s) => s.parse().unwrap_or(0),
        Value::Number(n) => n.as_u64().map(u128::from).unwrap_or(0),
        _ => 0,
    }
}

/// Parse `http://host:port[/path]`, resolve `host`, and return the same URL with the host
/// replaced by the resolved IP literal. Refuses unless EVERY resolved address is a loopback
/// IP (`127.0.0.0/8` or `::1`, incl. IPv4-mapped): a string prefix such as `127.evil.example`
/// or `localhost.evil.example` is not loopback, only the resolved address is.
fn loopback_base(base: &str) -> R<String> {
    let rest = base
        .trim_end_matches('/')
        .strip_prefix("http://")
        .ok_or("RPC URL must start with http://")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if hostport.contains('@') {
        return Err("RPC URL must not contain userinfo".into());
    }
    let hostport = if hostport.starts_with('[') && hostport.contains("]:")
        || (!hostport.starts_with('[') && hostport.contains(':'))
    {
        hostport.to_string()
    } else {
        return Err("RPC URL needs an explicit port (http://127.0.0.1:PORT)".into());
    };
    let addrs: Vec<std::net::SocketAddr> = std::net::ToSocketAddrs::to_socket_addrs(&hostport)
        .map_err(|e| format!("resolve {hostport}: {e}"))?
        .collect();
    let first = addrs.first().ok_or("RPC host resolved to no address")?;
    if !addrs.iter().all(|a| is_loopback_ip(&a.ip())) {
        return Err("RPC must be loopback (use an SSH tunnel for a remote node)".into());
    }
    Ok(format!("http://{first}{path}"))
}

fn is_loopback_ip(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback(),
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v| v.is_loopback())
        }
    }
}

impl Node {
    fn connect(base: &str) -> R<Node> {
        // Resolve once, require every address to be loopback, and pin the verified IP
        // literal as the base for every later request (no second DNS lookup, DX-10).
        let base = loopback_base(base)?;
        let ci = rpc(&base, "bbc_chainInfo", json!([]))?;
        let net = match ci["network"].as_str() {
            Some("testnet") => Network::Testnet,
            Some("regtest") => Network::Regtest,
            other => return Err(format!("refusing network {other:?}: test networks only")),
        };
        let genesis_hex = ci["genesis_id"]
            .as_str()
            .ok_or("no genesis_id")?
            .to_string();
        let g = hex::decode(&genesis_hex).map_err(|e| e.to_string())?;
        let genesis = Hash32(g.try_into().map_err(|_| "genesis not 32 bytes")?);
        Ok(Node {
            base,
            chain_id: ci["chain_id"].as_u64().ok_or("no chain_id")? as u32,
            genesis,
            genesis_hex,
            net,
        })
    }
    fn call(&self, method: &str, params: Value) -> R<Value> {
        rpc(&self.base, method, params)
    }
    fn tip(&self) -> R<(u64, String)> {
        let ci = self.call("bbc_chainInfo", json!([]))?;
        Ok((
            ci["best_height"].as_u64().unwrap_or(0),
            ci["best_id"].as_str().unwrap_or("").into(),
        ))
    }
    fn account(&self, a: &Address) -> R<Value> {
        self.call("bbc_getAccount", json!([a.encode(self.net)]))
    }
    fn view(&self, contract: &Address, entry: &str, args: &[u8]) -> R<Vec<u8>> {
        let v = self.call(
            "bbc_call",
            json!({"address": contract.encode(self.net), "entry": entry, "args": hex::encode(args)}),
        )?;
        if v["ok"] != true {
            return Err(format!("view {entry} failed: {v}"));
        }
        hex::decode(v["output"].as_str().unwrap_or("")).map_err(|e| e.to_string())
    }
    fn view_u128(&self, c: &Address, entry: &str, args: &[u8]) -> R<u128> {
        let b = self.view(c, entry, args)?;
        Ok(u128::from_le_bytes(
            b.get(..16)
                .ok_or("short output")?
                .try_into()
                .map_err(|_| "len")?,
        ))
    }
    fn addr(&self, s: &str) -> R<Address> {
        Address::decode(s, self.net).map_err(|e| format!("address {s}: {e:?}"))
    }

    /// Build, sign, submit and wait for the receipt.
    fn send(&self, w: &Wallet, action: Action, gas: u64, deposit: u128, label: &str) -> R<Value> {
        let acct = self.account(&w.addr)?;
        let nonce = acct["next_nonce"].as_u64().unwrap_or(0);
        let (h, _) = self.tip()?;
        let fee = self.call("bbc_estimateFee", json!([]))?;
        let base = u128_of(&fee["next_base_fee"]).max(GWEI);
        let mut body = bbc_sdk::transfer(
            self.chain_id,
            w.addr,
            nonce,
            h + 300,
            Address([0; 32]),
            Amount(0),
            bbc_sdk::FeeParams {
                max_fee_per_gas: base * 4 + GWEI,
                max_priority_fee_per_gas: GWEI,
                gas_limit: gas,
            },
        );
        body.action = action;
        body.max_storage_deposit = deposit;
        let tx = bbc_sdk::sign::sign(&w.kp, body, &self.genesis, nonce == 0)
            .map_err(|e| format!("sign: {e:?}"))?;
        let txid = tx.body.txid().to_hex();
        let raw = hex::encode(tx.to_canonical_bytes());
        let sent = Instant::now();
        // A young test wallet may still be waiting for coinbase maturity: retry for a while.
        let r = loop {
            match self.call("bbc_sendRawTransaction", json!([raw.clone()])) {
                Err(e)
                    if e.contains("ImmatureCoinbase")
                        && sent.elapsed() < Duration::from_secs(900) =>
                {
                    eprintln!("{label}: waiting for coinbase maturity ...");
                    std::thread::sleep(Duration::from_secs(5));
                }
                other => break other?,
            }
        };
        if r["txid"].as_str() != Some(txid.as_str()) {
            return Err(format!("{label}: node returned txid {r}, expected {txid}"));
        }
        loop {
            if let Ok(rc) = self.call("bbc_getReceipt", json!([txid])) {
                let tx = self
                    .call("bbc_getTransaction", json!([txid]))
                    .unwrap_or(Value::Null);
                let mut out = json!({
                    "label": label,
                    "txid": txid,
                    "nonce": nonce,
                    "confirm_secs": sent.elapsed().as_secs_f64(),
                    "receipt": rc,
                });
                if let Some(bh) = tx.get("block_height").or_else(|| tx.get("height")) {
                    out["block_height"] = bh.clone();
                }
                eprintln!(
                    "{label}: {} gas {} in {:.1}s",
                    rc["status"],
                    rc["gas_used"],
                    sent.elapsed().as_secs_f64()
                );
                return Ok(out);
            }
            if sent.elapsed() > Duration::from_secs(600) {
                return Err(format!("{label}: tx {txid} not mined after 600 s"));
            }
            std::thread::sleep(Duration::from_millis(700));
        }
    }
}

fn ok_receipt(r: &Value) -> R<()> {
    if r["receipt"]["status"] == "success" {
        Ok(())
    } else {
        Err(format!("{} failed: {}", r["label"], r["receipt"]))
    }
}

fn contract_addr(deployer: &Address, salt: &[u8; 32], code: &[u8]) -> Address {
    let ch = tagged_hash("BBC/v1/contract-code", &[code]);
    Address(tagged_hash("BBC/v1/contract-address", &[&deployer.0, salt, &ch.0]).0)
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}
fn le(v: u128) -> [u8; 16] {
    v.to_le_bytes()
}
fn path2(a: &Address, b: &Address) -> Vec<u8> {
    cat(&[&[2u8], &a.0, &b.0])
}

fn call_action(c: &Address, entry: &str, args: Vec<u8>) -> Action {
    Action::CallContract {
        contract: *c,
        value: Amount(0),
        entry: entry.as_bytes().to_vec(),
        args,
    }
}

// ---------- plan ----------

struct Plan {
    token_a: Address,
    token_b: Address,
    factory: Address,
    router: Address,
}

fn load_plan(n: &Node, path: &str) -> R<Plan> {
    let v: Value =
        serde_json::from_slice(&std::fs::read(path).map_err(|e| format!("read plan: {e}"))?)
            .map_err(|e| e.to_string())?;
    if v["genesis"].as_str() != Some(n.genesis_hex.as_str()) {
        return Err(format!(
            "plan is for genesis {}, node is on {}",
            v["genesis"], n.genesis_hex
        ));
    }
    let g = |k: &str| n.addr(v[k].as_str().unwrap_or(""));
    Ok(Plan {
        token_a: g("token_a")?,
        token_b: g("token_b")?,
        factory: g("factory")?,
        router: g("router")?,
    })
}

struct Pool {
    ra: u128,
    rb: u128,
    total: u128,
}
fn pool(n: &Node, p: &Plan) -> R<Pool> {
    let o = n.view(&p.factory, "reserves", &cat(&[&p.token_a.0, &p.token_b.0]))?;
    if o.len() != 49 || o[0] != 1 {
        return Err("pair does not exist".into());
    }
    let u = |r: std::ops::Range<usize>| u128::from_le_bytes(o[r].try_into().unwrap_or([0; 16]));
    Ok(Pool {
        ra: u(1..17),
        rb: u(17..33),
        total: u(33..49),
    })
}

// ---------- commands ----------

fn cmd_demo(o: &Opts) -> R<()> {
    let n = Node::connect(o.get("rpc")?)?;
    let w = open_wallet(Path::new(o.get("wallet")?), o.get("name")?, false)?;
    let fx = PathBuf::from(o.get("fixtures")?);
    let read = |f: &str| std::fs::read(fx.join(f)).map_err(|e| format!("read {f}: {e}"));
    let (token, factory, router) = (
        read("token.wasm")?,
        read("dex_factory.wasm")?,
        read("dex_router.wasm")?,
    );
    let me = w.addr;
    let bal0 = u128_of(&n.account(&me)?["balance"]);
    eprintln!(
        "trader {} balance {} BBC",
        me.encode(n.net),
        fmt_units(bal0)
    );
    let mut txs: Vec<Value> = Vec::new();
    let mut checks: Vec<Value> = Vec::new();
    let mut salt = [0u8; 32];
    salt[..8].copy_from_slice(
        &std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs()
            .to_le_bytes(),
    );

    let supply = 1_000_000 * E18;
    let resumed = o
        .get("resume")
        .ok()
        .map(|f| -> R<(Plan, Value)> {
            let p = load_plan(&n, f)?;
            let v: Value = serde_json::from_slice(&std::fs::read(f).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            Ok((p, v))
        })
        .transpose()?;
    let (plan, p) = if let Some((p, v)) = resumed {
        eprintln!("resuming with existing contracts {v}");
        (v, p)
    } else {
        // 1. two tokens, factory, router
        let deploy = |code: &Vec<u8>,
                      init: Vec<u8>,
                      tag: u8,
                      label: &str,
                      txs: &mut Vec<Value>|
         -> R<Address> {
            let mut s = salt;
            s[31] = tag;
            let addr = contract_addr(&me, &s, code);
            // deposit cap: code + account record + 2 KiB of init storage (SPEC 7.1, 1e13 per byte)
            let cap = (code.len() as u128 + 128 + 2048) * 10_000_000_000_000;
            let r = n.send(
                &w,
                Action::DeployContract {
                    code: code.clone(),
                    init_args: init,
                    salt: s,
                },
                DEPLOY_GAS,
                cap,
                label,
            )?;
            ok_receipt(&r)?;
            if let Some(ca) = r["receipt"]["contract_address"].as_str() {
                if ca != addr.encode(n.net) {
                    return Err(format!(
                        "{label}: receipt contract {ca} != computed {}",
                        addr.encode(n.net)
                    ));
                }
            }
            txs.push(r);
            Ok(addr)
        };
        let ta = deploy(
            &token,
            cat(&[&le(supply), &le(supply)]),
            1,
            "deploy token A",
            &mut txs,
        )?;
        let tb = deploy(
            &token,
            cat(&[&le(supply), &le(supply)]),
            2,
            "deploy token B",
            &mut txs,
        )?;
        let f = deploy(&factory, vec![], 3, "deploy factory", &mut txs)?;
        let rt = deploy(&router, f.0.to_vec(), 4, "deploy router", &mut txs)?;
        let plan = json!({
            "network": format!("{:?}", n.net), "genesis": n.genesis_hex,
            "token_a": ta.encode(n.net), "token_b": tb.encode(n.net),
            "factory": f.encode(n.net), "router": rt.encode(n.net), "trader": me.encode(n.net),
        });
        std::fs::write(
            o.get("plan")?,
            serde_json::to_vec_pretty(&plan).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let p = Plan {
            token_a: ta,
            token_b: tb,
            factory: f,
            router: rt,
        };
        eprintln!("plan {plan}");

        // 2. approvals
        for (t, l) in [(ta, "approve A"), (tb, "approve B")] {
            let r = n.send(
                &w,
                call_action(&t, "approve", cat(&[&rt.0, &le(u128::MAX)])),
                CALL_GAS,
                E18 / 20,
                l,
            )?;
            ok_receipt(&r)?;
            txs.push(r);
        }
        (plan, p)
    };
    let (ta, tb, f, rt) = (p.token_a, p.token_b, p.factory, p.router);

    // 3. liquidity 100k A : 50k B
    let (h, _) = n.tip()?;
    let (la, lb) = (100_000 * E18, 50_000 * E18);
    let r = n.send(
        &w,
        call_action(
            &rt,
            "add_liquidity",
            cat(&[
                &ta.0,
                &tb.0,
                &le(la),
                &le(lb),
                &le(0),
                &le(0),
                &me.0,
                &(h + 300).to_le_bytes(),
            ]),
        ),
        CALL_GAS,
        E18 / 10,
        "add liquidity 100000 A + 50000 B",
    )?;
    ok_receipt(&r)?;
    txs.push(r);
    let pl = pool(&n, &p)?;
    let want_total = m::sqrt_mul(la, lb);
    let my_shares = n.view_u128(&f, "shares_of", &cat(&[&ta.0, &tb.0, &me.0]))?;
    checks.push(json!({"check": "first deposit reserves and shares",
        "ok": pl.ra == la && pl.rb == lb && pl.total == want_total && my_shares == want_total - m::MIN_LIQUIDITY,
        "reserves": [pl.ra.to_string(), pl.rb.to_string()], "total_shares": pl.total.to_string(), "trader_shares": my_shares.to_string()}));

    // 4. swaps both directions
    let trades: [(bool, &str); 8] = [
        (true, "1000"),
        (false, "500"),
        (true, "2500"),
        (false, "1200.5"),
        (true, "10"),
        (false, "7000"),
        (true, "0.001"),
        (false, "42"),
    ];
    for (a2b, amt) in trades {
        let amount = parse_units(amt)?;
        let (tin, tout) = if a2b { (ta, tb) } else { (tb, ta) };
        let before = pool(&n, &p)?;
        let (rin, rout) = if a2b {
            (before.ra, before.rb)
        } else {
            (before.rb, before.ra)
        };
        let q = n.view(
            &rt,
            "amounts_out",
            &cat(&[&le(amount), &path2(&tin, &tout)]),
        )?;
        let quote = u128::from_le_bytes(q.get(16..32).ok_or("quote")?.try_into().map_err(|_| "q")?);
        let expect = m::amount_out(amount, rin, rout).map_err(|e| format!("{e:?}"))?;
        let min_out = quote - quote / 200; // 0.5 % slippage limit
        let bal_out0 = n.view_u128(&tout, "balance_of", &me.0)?;
        let bal_in0 = n.view_u128(&tin, "balance_of", &me.0)?;
        let (h, _) = n.tip()?;
        let label = format!(
            "swap {amt} {} -> {}",
            if a2b { "A" } else { "B" },
            if a2b { "B" } else { "A" }
        );
        let r = n.send(
            &w,
            call_action(
                &rt,
                "swap_exact_in",
                cat(&[
                    &le(amount),
                    &le(min_out),
                    &me.0,
                    &(h + 300).to_le_bytes(),
                    &path2(&tin, &tout),
                ]),
            ),
            CALL_GAS,
            E18 / 20,
            &label,
        )?;
        ok_receipt(&r)?;
        txs.push(r);
        let after = pool(&n, &p)?;
        let (nin, nout) = if a2b {
            (after.ra, after.rb)
        } else {
            (after.rb, after.ra)
        };
        let got = n.view_u128(&tout, "balance_of", &me.0)? - bal_out0;
        let paid = bal_in0 - n.view_u128(&tin, "balance_of", &me.0)?;
        let k_grew = m::mul_wide(nin, nout) > m::mul_wide(rin, rout);
        // fee check: the pool kept exactly 0.3 % of the input as extra k, i.e. the
        // output equals the v2 formula; and without a fee the output would be larger.
        let no_fee = bbc_contract_sdk::math::mul_div(amount, rout, rin + amount).unwrap_or(0);
        checks.push(json!({"check": label,
            "ok": got == expect && quote == expect && paid == amount && nin == rin + amount && nout == rout - got && k_grew && no_fee > got,
            "amount_in": amount.to_string(), "amount_out": got.to_string(), "expected": expect.to_string(), "quote": quote.to_string(),
            "fee_cost": (no_fee - got).to_string(),
            "price_before_b_per_a": format!("{:.6}", before.rb as f64 / before.ra as f64),
            "price_after_b_per_a": format!("{:.6}", after.rb as f64 / after.ra as f64)}));
    }

    // 5. remove a quarter of the trader's shares
    let shares = n.view_u128(&f, "shares_of", &cat(&[&ta.0, &tb.0, &me.0]))?;
    let burn = shares / 4;
    let before = pool(&n, &p)?;
    let ea = bbc_contract_sdk::math::mul_div(burn, before.ra, before.total)
        .map_err(|e| format!("{e:?}"))?;
    let eb = bbc_contract_sdk::math::mul_div(burn, before.rb, before.total)
        .map_err(|e| format!("{e:?}"))?;
    let a0 = n.view_u128(&ta, "balance_of", &me.0)?;
    let b0 = n.view_u128(&tb, "balance_of", &me.0)?;
    let r = n.send(
        &w,
        call_action(
            &f,
            "remove_liquidity",
            cat(&[
                &ta.0,
                &tb.0,
                &le(burn),
                &le(ea - ea / 100),
                &le(eb - eb / 100),
                &me.0,
            ]),
        ),
        CALL_GAS,
        E18 / 20,
        "remove 25% of liquidity",
    )?;
    ok_receipt(&r)?;
    txs.push(r);
    let ga = n.view_u128(&ta, "balance_of", &me.0)? - a0;
    let gb = n.view_u128(&tb, "balance_of", &me.0)? - b0;
    let after = pool(&n, &p)?;
    checks.push(json!({"check": "remove 25% of shares pro rata",
        "ok": ga == ea && gb == eb && after.total == before.total - burn && after.ra == before.ra - ea && after.rb == before.rb - eb,
        "shares_burned": burn.to_string(), "got_a": ga.to_string(), "got_b": gb.to_string()}));

    // 6. books: the factory's token balances equal its accounted reserves
    for (t, l) in [(ta, "A"), (tb, "B")] {
        let held = n.view_u128(&f, "held", &t.0)?;
        let bal = n.view_u128(&t, "balance_of", &f.0)?;
        let (pl, mine) = (pool(&n, &p)?, l == "A");
        checks.push(json!({"check": format!("factory books token {l}"), "ok": held == bal && held == if mine { pl.ra } else { pl.rb },
            "held": held.to_string(), "balance": bal.to_string()}));
    }
    let bal1 = u128_of(&n.account(&me)?["balance"]);
    let all_ok = checks.iter().all(|c| c["ok"] == true);
    let gas: Vec<Value> = txs.iter().map(|t| json!({"tx": t["label"], "gas_used": t["receipt"]["gas_used"], "fees": t["receipt"]["fees"], "txid": t["txid"]})).collect();
    let report = json!({"plan": plan, "all_checks_ok": all_ok, "checks": checks, "gas": gas,
        "trader_bbc_before": fmt_units(bal0), "trader_bbc_after": fmt_units(bal1), "txs": txs, "final_tip": n.tip()?.0});
    let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    if let Ok(rp) = o.get("report") {
        std::fs::write(rp, &out).map_err(|e| e.to_string())?;
    }
    println!(
        "{}",
        json!({"all_checks_ok": all_ok, "plan": plan, "checks": report["checks"], "gas": report["gas"]})
    );
    if all_ok {
        Ok(())
    } else {
        Err("some checks failed".into())
    }
}

fn cmd_fund(o: &Opts) -> R<()> {
    let n = Node::connect(o.get("rpc")?)?;
    let w = open_wallet(Path::new(o.get("wallet")?), o.get("name")?, false)?;
    let p = load_plan(&n, o.get("plan")?)?;
    let to = n.addr(o.get("to")?)?;
    let bbc = parse_units(o.get("bbc")?)?;
    let tokens = parse_units(o.get("tokens")?)?;
    let mut out = vec![n.send(
        &w,
        Action::Transfer {
            to,
            amount: Amount(bbc),
        },
        300_000,
        0,
        "fund BBC",
    )?];
    for (t, l) in [(p.token_a, "fund token A"), (p.token_b, "fund token B")] {
        out.push(n.send(
            &w,
            call_action(&t, "transfer", cat(&[&to.0, &le(tokens)])),
            CALL_GAS,
            E18 / 20,
            l,
        )?);
    }
    for r in &out {
        ok_receipt(r)?;
    }
    println!("{}", json!(out.iter().map(|t| json!({"tx": t["label"], "txid": t["txid"], "status": t["receipt"]["status"], "gas_used": t["receipt"]["gas_used"]})).collect::<Vec<_>>()));
    Ok(())
}

fn cmd_swap(o: &Opts) -> R<()> {
    let n = Node::connect(o.get("rpc")?)?;
    let w = open_wallet(Path::new(o.get("wallet")?), o.get("name")?, false)?;
    let p = load_plan(&n, o.get("plan")?)?;
    let me = w.addr;
    let a2b = match o.get("dir")? {
        "a2b" => true,
        "b2a" => false,
        d => return Err(format!("--dir {d}")),
    };
    let amount = parse_units(o.get("amount")?)?;
    let (tin, tout) = if a2b {
        (p.token_a, p.token_b)
    } else {
        (p.token_b, p.token_a)
    };
    let mut txs = Vec::new();
    let allow = n.view_u128(&tin, "allowance", &cat(&[&me.0, &p.router.0]))?;
    if allow < amount {
        if allow != 0 {
            txs.push(n.send(
                &w,
                call_action(&tin, "approve", cat(&[&p.router.0, &le(0)])),
                CALL_GAS,
                E18 / 20,
                "approve reset",
            )?);
        }
        let r = n.send(
            &w,
            call_action(&tin, "approve", cat(&[&p.router.0, &le(u128::MAX)])),
            CALL_GAS,
            E18 / 20,
            "approve router",
        )?;
        ok_receipt(&r)?;
        txs.push(r);
    }
    let before = pool(&n, &p)?;
    let (rin, rout) = if a2b {
        (before.ra, before.rb)
    } else {
        (before.rb, before.ra)
    };
    let expect = m::amount_out(amount, rin, rout).map_err(|e| format!("{e:?}"))?;
    let b0 = n.view_u128(&tout, "balance_of", &me.0)?;
    let (h, _) = n.tip()?;
    let r = n.send(
        &w,
        call_action(
            &p.router,
            "swap_exact_in",
            cat(&[
                &le(amount),
                &le(expect - expect / 200),
                &me.0,
                &(h + 300).to_le_bytes(),
                &path2(&tin, &tout),
            ]),
        ),
        CALL_GAS,
        E18 / 20,
        &format!(
            "swap {} {}",
            o.get("amount")?,
            if a2b { "A -> B" } else { "B -> A" }
        ),
    )?;
    ok_receipt(&r)?;
    let got = n.view_u128(&tout, "balance_of", &me.0)? - b0;
    txs.push(r);
    println!(
        "{}",
        json!({"trader": me.encode(n.net), "amount_in": amount.to_string(), "amount_out": got.to_string(),
        "expected_at_submit": expect.to_string(), "ok": got >= expect - expect / 200,
        "txs": txs.iter().map(|t| json!({"tx": t["label"], "txid": t["txid"], "status": t["receipt"]["status"], "gas_used": t["receipt"]["gas_used"]})).collect::<Vec<_>>()})
    );
    Ok(())
}

fn cmd_state(o: &Opts) -> R<()> {
    let n = Node::connect(o.get("rpc")?)?;
    let p = load_plan(&n, o.get("plan")?)?;
    let (h, id) = n.tip()?;
    let pl = pool(&n, &p)?;
    let mut who = BTreeMap::new();
    for s in o.all("who") {
        let a = n.addr(&s)?;
        who.insert(s.clone(), json!({
            "bbc": u128_of(&n.account(&a)?["balance"]).to_string(),
            "token_a": n.view_u128(&p.token_a, "balance_of", &a.0)?.to_string(),
            "token_b": n.view_u128(&p.token_b, "balance_of", &a.0)?.to_string(),
            "shares": n.view_u128(&p.factory, "shares_of", &cat(&[&p.token_a.0, &p.token_b.0, &a.0]))?.to_string(),
        }));
    }
    let v = json!({
        "tip_height": h, "tip_id": id,
        "reserves_a": pl.ra.to_string(), "reserves_b": pl.rb.to_string(), "total_shares": pl.total.to_string(),
        "k_hi_lo": format!("{:?}", m::mul_wide(pl.ra, pl.rb)),
        "held_a": n.view_u128(&p.factory, "held", &p.token_a.0)?.to_string(),
        "held_b": n.view_u128(&p.factory, "held", &p.token_b.0)?.to_string(),
        "factory_bal_a": n.view_u128(&p.token_a, "balance_of", &p.factory.0)?.to_string(),
        "factory_bal_b": n.view_u128(&p.token_b, "balance_of", &p.factory.0)?.to_string(),
        "supply_a": n.view_u128(&p.token_a, "total_supply", &[])?.to_string(),
        "accounts": who,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_accepts_only_resolved_loopback_ips() {
        assert_eq!(
            loopback_base("http://127.0.0.1:18443").unwrap(),
            "http://127.0.0.1:18443"
        );
        assert_eq!(
            loopback_base("http://127.0.0.1:18443/").unwrap(),
            "http://127.0.0.1:18443"
        );
        assert_eq!(
            loopback_base("http://127.9.8.7:1/rpc").unwrap(),
            "http://127.9.8.7:1/rpc"
        );
        assert_eq!(
            loopback_base("http://[::1]:18443").unwrap(),
            "http://[::1]:18443"
        );
        // localhost resolves to loopback only; the result is pinned to the IP literal
        let l = loopback_base("http://localhost:18443").unwrap();
        assert!(
            l == "http://127.0.0.1:18443" || l == "http://[::1]:18443",
            "{l}"
        );
    }

    #[test]
    fn loopback_refuses_look_alike_hosts_and_remote_ips() {
        for bad in [
            // the old string-prefix check let these through
            "http://127.0.0.1.nip.invalid:18443",
            "http://localhost.invalid:18443",
            "http://127.evil.invalid:18443",
            // numeric non-loopback and loopback-looking userinfo tricks
            "http://8.8.8.8:18443",
            "http://10.0.0.1:18443",
            "http://0.0.0.0:18443",
            "http://[::]:18443",
            "http://[2001:4860:4860::8888]:18443",
            "http://127.0.0.1@8.8.8.8:18443",
            "http://localhost@8.8.8.8:18443",
            "https://127.0.0.1:18443",
            "http://127.0.0.1",
        ] {
            assert!(loopback_base(bad).is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn loopback_ip_classes() {
        for ok in ["127.0.0.1", "127.255.255.254", "::1", "::ffff:127.0.0.1"] {
            assert!(is_loopback_ip(&ok.parse().unwrap()), "{ok}");
        }
        for no in [
            "0.0.0.0",
            "128.0.0.1",
            "192.168.1.5",
            "::",
            "::2",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_loopback_ip(&no.parse().unwrap()), "{no}");
        }
    }
}
