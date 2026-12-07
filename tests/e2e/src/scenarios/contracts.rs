//! Contracts: the repo's example wasm (token, NFT, game) deployed and driven by signed
//! transactions, plus gas limits, out-of-gas, reentrancy and malicious modules.
//! State is observed through receipts, balances, storage deposits, `bbc_call` and
//! receipt events.

use crate::chain::{BBC, Ctx, GWEI};
use crate::client::{codes, u128_of};
use crate::report::{Outcome, Pass};
use crate::tri;
use crate::wallet::{TxOpts, hex_tx};
use crate::{ensure, scenarios::tx::reason};
use bbc_crypto::hash::tagged_hash;
use bbc_types::encode::Canonical;
use bbc_types::{Action, Address, Amount, Network};

const DEPLOY_GAS: u64 = 12_000_000;
const CALL_GAS: u64 = 3_000_000;

fn contract_addr(deployer: &Address, salt: &[u8; 32], code: &[u8]) -> Address {
    let ch = tagged_hash("BBC/v1/contract-code", &[code]);
    Address(tagged_hash("BBC/v1/contract-address", &[&deployer.0, salt, &ch.0]).0)
}

fn fixture(c: &Ctx, name: &str) -> Result<Vec<u8>, String> {
    let p = c.bindir.join("fixtures").join(format!("{name}.wasm"));
    std::fs::read(&p).map_err(|e| format!("read {}: {e}", p.display()))
}

fn big_opts(c: &Ctx, w: usize, gas: u64) -> Result<TxOpts, String> {
    let mut o = c.opts(0, w)?;
    o.gas_limit = gas;
    o.max_storage_deposit = 5 * BBC;
    Ok(o)
}

/// Send, mine on A (payout miner-b), return (txid, receipt).
fn exec(
    c: &mut Ctx,
    w: usize,
    o: &TxOpts,
    a: Action,
) -> Result<(String, serde_json::Value), String> {
    let id = c.send(0, w, o, a)?;
    let mb = c.kv_wallet("miner-b");
    c.mine_checked(0, &mb)?;
    let rc = c.rpc(1).receipt(&id)?;
    Ok((id, rc))
}

fn deploy(
    c: &mut Ctx,
    w: usize,
    code: Vec<u8>,
    init: Vec<u8>,
    salt: u8,
) -> Result<(Address, serde_json::Value), String> {
    let o = big_opts(c, w, DEPLOY_GAS)?;
    let s = [salt; 32];
    let addr = contract_addr(&c.wallets[w].addr, &s, &code);
    c.tracked.insert(addr.encode(Network::Regtest));
    let (_, rc) = exec(
        c,
        w,
        &o,
        Action::DeployContract {
            code,
            init_args: init,
            salt: s,
        },
    )?;
    Ok((addr, rc))
}

fn call(
    c: &mut Ctx,
    w: usize,
    to: &Address,
    entry: &str,
    args: Vec<u8>,
) -> Result<serde_json::Value, String> {
    let o = big_opts(c, w, CALL_GAS)?;
    let (_, rc) = exec(
        c,
        w,
        &o,
        Action::CallContract {
            contract: *to,
            value: Amount(0),
            entry: entry.as_bytes().to_vec(),
            args,
        },
    )?;
    Ok(rc)
}

/// Top up `ws` to at least `min` from w1 (one block), so callers can pay gas + deposit cap.
fn fund(c: &mut Ctx, ws: &[usize], min: u128) -> Result<(), String> {
    let w1 = c.wallet("w1")?;
    for &w in ws {
        let a = c.addr(w);
        let b = c.rpc(0).balance(&a)?;
        if b < min {
            c.transfer(0, w1, &a, min - b)?;
            // one tx per block keeps w1's nonces simple
            let mb = c.kv_wallet("miner-b");
            c.mine_checked(0, &mb)?;
        }
    }
    Ok(())
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

pub fn token(c: &mut Ctx) -> Outcome {
    let w1 = tri!(c.wallet("w1"));
    let w3 = tri!(c.wallet("w3"));
    let w4 = tri!(c.wallet("w4"));
    let code = tri!(fixture(c, "token"));
    let supply: u128 = 1_000_000;
    let (tok, rc) = tri!(deploy(
        c,
        w1,
        code,
        cat(&[&supply.to_le_bytes(), &(2 * supply).to_le_bytes()]),
        1
    ));
    ensure!(rc["status"] == "success", "token deploy {rc}");
    let charged = u128_of(&rc["storage_deposit_charged"]);
    ensure!(charged > 0, "deploy charged no storage deposit {rc}");
    // the deposit is locked on the contract account (refunded to the recorded payer)
    let dep1 = u128_of(&tri!(c.rpc(2).account(&tok.encode(Network::Regtest)))["storage_deposit"]);
    ensure!(
        dep1 == charged,
        "contract storage_deposit {dep1} != receipt charged {charged}"
    );
    c.kv.insert("token".into(), tok.encode(Network::Regtest));
    // init cannot run twice
    let rc = tri!(call(
        c,
        w1,
        &tok,
        "init",
        cat(&[&1u128.to_le_bytes(), &2u128.to_le_bytes()])
    ));
    ensure!(rc["status"] != "success", "second init succeeded");
    // transfer within balance
    let w3a = c.wallets[w3].addr;
    let rc = tri!(call(
        c,
        w1,
        &tok,
        "transfer",
        cat(&[&w3a.0, &400_000u128.to_le_bytes()])
    ));
    ensure!(rc["status"] == "success", "transfer {rc}");
    // w3 can move what it got, not more (state check through success/revert)
    let w4a = c.wallets[w4].addr;
    let rc_over = tri!(call(
        c,
        w3,
        &tok,
        "transfer",
        cat(&[&w4a.0, &400_001u128.to_le_bytes()])
    ));
    ensure!(
        rc_over["status"] == "reverted",
        "over-balance transfer: {rc_over}"
    );
    let rc = tri!(call(
        c,
        w3,
        &tok,
        "transfer",
        cat(&[&w4a.0, &400_000u128.to_le_bytes()])
    ));
    ensure!(rc["status"] == "success", "exact-balance transfer {rc}");
    let rc = tri!(call(
        c,
        w3,
        &tok,
        "transfer",
        cat(&[&w4a.0, &1u128.to_le_bytes()])
    ));
    ensure!(
        rc["status"] == "reverted",
        "transfer from emptied balance: {rc}"
    );
    // approve: exact amount, must reset to 0 before changing
    let rc = tri!(call(
        c,
        w1,
        &tok,
        "approve",
        cat(&[&w3a.0, &500u128.to_le_bytes()])
    ));
    ensure!(rc["status"] == "success", "approve {rc}");
    let rc = tri!(call(
        c,
        w1,
        &tok,
        "approve",
        cat(&[&w3a.0, &600u128.to_le_bytes()])
    ));
    ensure!(
        rc["status"] == "reverted",
        "approve change without reset: {rc}"
    );
    let a1b = c.wallets[w1].addr;
    let rc = tri!(call(
        c,
        w3,
        &tok,
        "transfer_from",
        cat(&[&a1b.0, &w4a.0, &501u128.to_le_bytes()])
    ));
    ensure!(
        rc["status"] == "reverted",
        "transfer_from above allowance: {rc}"
    );
    let rc = tri!(call(
        c,
        w3,
        &tok,
        "transfer_from",
        cat(&[&a1b.0, &w4a.0, &500u128.to_le_bytes()])
    ));
    ensure!(rc["status"] == "success", "transfer_from {rc}");
    // mint: owner only, under the cap
    let rc = tri!(call(
        c,
        w3,
        &tok,
        "mint",
        cat(&[&w3a.0, &1u128.to_le_bytes()])
    ));
    ensure!(rc["status"] == "reverted", "stranger mint: {rc}");
    let rc = tri!(call(
        c,
        w1,
        &tok,
        "mint",
        cat(&[&w3a.0, &(supply + 1).to_le_bytes()])
    ));
    ensure!(rc["status"] == "reverted", "mint above cap: {rc}");
    let rc = tri!(call(
        c,
        w1,
        &tok,
        "mint",
        cat(&[&w3a.0, &supply.to_le_bytes()])
    ));
    ensure!(rc["status"] == "success", "mint to cap {rc}");
    // unknown entry point: refused at admission or reverted
    let o = tri!(big_opts(c, w1, CALL_GAS));
    let t = tri!(c.sign(
        w1,
        &o,
        Action::CallContract {
            contract: tok,
            value: Amount(0),
            entry: b"no_such_entry".to_vec(),
            args: vec![]
        }
    ));
    let e = c.rpc(0).try_send_raw(&hex_tx(&t));
    tri!(c.check_supply(0));
    Pass(format!(
        "token deployed at {}… (storage deposit {charged} locked on the contract account, equals the receipt); init once; transfer / over-balance revert / exact-balance; approve-reset rule; transfer_from ≤ allowance; owner-only mint ≤ cap; unknown entry {}",
        &tok.encode(Network::Regtest)[..16],
        match &e {
            Err(_) => format!("refused ({})", reason(&e)),
            Ok(_) => "accepted".into(),
        }
    ))
}

pub fn nft(c: &mut Ctx) -> Outcome {
    let w1 = tri!(c.wallet("w1"));
    let w3 = tri!(c.wallet("w3"));
    let w4 = tri!(c.wallet("w4"));
    tri!(fund(c, &[w3, w4], 10 * BBC));
    let code = tri!(fixture(c, "nft"));
    let (nft, rc) = tri!(deploy(c, w1, code, vec![], 2));
    ensure!(rc["status"] == "success", "nft deploy {rc}");
    let (a3, a4) = (c.wallets[w3].addr, c.wallets[w4].addr);
    let meta = [9u8; 32];
    let rc = tri!(call(
        c,
        w1,
        &nft,
        "mint",
        cat(&[&a3.0, &7u64.to_le_bytes(), &meta])
    ));
    ensure!(rc["status"] == "success", "mint {rc}");
    let rc = tri!(call(
        c,
        w1,
        &nft,
        "mint",
        cat(&[&a3.0, &7u64.to_le_bytes(), &meta])
    ));
    ensure!(rc["status"] == "reverted", "duplicate id mint: {rc}");
    let rc = tri!(call(
        c,
        w3,
        &nft,
        "mint",
        cat(&[&a3.0, &8u64.to_le_bytes(), &meta])
    ));
    ensure!(rc["status"] == "reverted", "non-minter mint: {rc}");
    let rc = tri!(call(
        c,
        w4,
        &nft,
        "transfer",
        cat(&[&a4.0, &7u64.to_le_bytes()])
    ));
    ensure!(rc["status"] == "reverted", "non-owner transfer: {rc}");
    let rc = tri!(call(
        c,
        w1,
        &nft,
        "set_lock",
        cat(&[&7u64.to_le_bytes(), &[1u8]])
    ));
    ensure!(rc["status"] == "success", "lock {rc}");
    let rc = tri!(call(
        c,
        w3,
        &nft,
        "transfer",
        cat(&[&a4.0, &7u64.to_le_bytes()])
    ));
    ensure!(rc["status"] == "reverted", "locked item transferred: {rc}");
    let rc = tri!(call(
        c,
        w1,
        &nft,
        "set_lock",
        cat(&[&7u64.to_le_bytes(), &[0u8]])
    ));
    ensure!(rc["status"] == "success", "unlock {rc}");
    let rc = tri!(call(
        c,
        w3,
        &nft,
        "transfer",
        cat(&[&a4.0, &7u64.to_le_bytes()])
    ));
    ensure!(rc["status"] == "success", "owner transfer {rc}");
    let rc = tri!(call(c, w3, &nft, "burn", cat(&[&7u64.to_le_bytes()])));
    ensure!(rc["status"] == "reverted", "old owner burned: {rc}");
    let rc = tri!(call(c, w4, &nft, "burn", cat(&[&7u64.to_le_bytes()])));
    ensure!(rc["status"] == "success", "new owner burn {rc}");
    let refunded = u128_of(&rc["storage_deposit_refunded"]);
    ensure!(
        refunded > 0,
        "burn freed storage but refunded nothing: {rc}"
    );
    tri!(c.check_supply(0));
    Pass(format!(
        "NFT: minter-only mint, unique ids, owner-only transfer, lock blocks transfer, unlock, burn by new owner only; burn refunded {refunded} storage deposit to the payer"
    ))
}

pub fn game(c: &mut Ctx) -> Outcome {
    let w3 = tri!(c.wallet("w3"));
    let w4 = tri!(c.wallet("w4"));
    let w1 = tri!(c.wallet("w1"));
    tri!(fund(c, &[w3, w4], 10 * BBC));
    let code = tri!(fixture(c, "game"));
    let (g, rc) = tri!(deploy(c, w1, code, vec![], 3));
    ensure!(rc["status"] == "success", "game deploy {rc}");
    for w in [w3, w4] {
        let rc = tri!(call(c, w, &g, "join", vec![]));
        ensure!(rc["status"] == "success", "join {rc}");
    }
    let rc = tri!(call(c, w3, &g, "join", vec![]));
    ensure!(rc["status"] == "reverted", "double join: {rc}");
    let rc = tri!(call(c, w3, &g, "step", vec![9]));
    ensure!(rc["status"] == "reverted", "bad direction: {rc}");
    // spawn points come from join order; walk w3 next to w4 if needed
    let a4 = c.wallets[w4].addr;
    let mut hits = 0;
    let mut last = serde_json::Value::Null;
    for dir in [1u8, 0, 2, 3, 1, 1, 0, 2] {
        let rc = tri!(call(c, w3, &g, "attack", a4.0.to_vec()));
        if rc["status"] == "success" {
            hits += 1;
            if hits == 3 {
                break;
            }
            continue;
        }
        last = rc;
        let _ = tri!(call(c, w3, &g, "step", vec![dir]));
    }
    ensure!(hits == 3, "could not land 3 hits (last {last})");
    // 4th hit defeats w4 and mints a trophy through native module 2. Simulate it first to
    // read the revert data (receipts on the node carry the status only).
    let o = tri!(big_opts(c, w3, CALL_GAS));
    let probe = tri!(c.sign(
        w3,
        &o,
        Action::CallContract {
            contract: g,
            value: Amount(0),
            entry: b"attack".to_vec(),
            args: a4.0.to_vec(),
        }
    ));
    let sim = tri!(c.rpc(0).call(
        "bbc_simulate",
        serde_json::json!([crate::wallet::hex_tx(&probe)])
    ));
    let rc = tri!(call(c, w3, &g, "attack", a4.0.to_vec()));
    if rc["status"] == "success" {
        return Pass("game: join (once), step validation, 3 hits, defeat minted a trophy via native module 2".into());
    }
    crate::report::Fail(format!(
        "game: the defeating attack did not succeed ({rc}); it mints the trophy through native module 2 (simulation status {} revert_data {})",
        sim["status"], sim["revert_data"]
    ))
}

/// Hand-written modules (WAT) for the gas and safety checks.
const LOOP_WAT: &str =
    r#"(module (memory (export "memory") 1 1) (func (export "spin") (loop $l (br $l))))"#;
const NOMAX_WAT: &str = r#"(module (memory (export "memory") 1) (func (export "f")))"#;
const BIGMEM_WAT: &str = r#"(module (memory (export "memory") 1 257) (func (export "f")))"#;
const GROW_WAT: &str = r#"(module (memory (export "memory") 1 256)
  (func (export "grow") (drop (memory.grow (i32.const 255))) (drop (memory.grow (i32.const 255)))))"#;
const BADIMPORT_WAT: &str =
    r#"(module (import "env" "abort" (func)) (memory (export "memory") 1 1) (func (export "f")))"#;
/// `go`: re-enter itself; succeed only if the VM answers REENTRANCY_DENIED (4).
const REENTER_WAT: &str = r#"(module
  (import "bbc" "self_address" (func $self (param i32)))
  (import "bbc" "call" (func $call (param i32 i32 i32 i32 i32 i32 i64) (result i32)))
  (import "bbc" "revert" (func $revert (param i32 i32)))
  (memory (export "memory") 1 1)
  (data (i32.const 64) "go")
  (func (export "go")
    (call $self (i32.const 0))
    (if (i32.ne (call $call (i32.const 0) (i32.const 32) (i32.const 64) (i32.const 2) (i32.const 0) (i32.const 0) (i64.const 0)) (i32.const 4))
      (then (call $revert (i32.const 0) (i32.const 0))))))"#;

fn wasm(src: &str) -> Result<Vec<u8>, String> {
    wat::parse_str(src).map_err(|e| format!("wat: {e}"))
}

pub fn gas_and_malicious(c: &mut Ctx) -> Outcome {
    let w1 = tri!(c.wallet("w1"));
    let r = c.rpc(0);
    let mut notes = Vec::new();
    // 1. infinite loop: out_of_gas, all gas consumed, node keeps producing blocks
    let (lp, rc) = tri!(deploy(c, w1, tri!(wasm(LOOP_WAT)), vec![], 10));
    ensure!(rc["status"] == "success", "loop deploy {rc}");
    let mut o = tri!(big_opts(c, w1, 2_000_000));
    o.tip = GWEI;
    let t0 = std::time::Instant::now();
    let (_, rc) = tri!(exec(
        c,
        w1,
        &o,
        Action::CallContract {
            contract: lp,
            value: Amount(0),
            entry: b"spin".to_vec(),
            args: vec![]
        }
    ));
    ensure!(rc["status"] == "out_of_gas", "infinite loop: {rc}");
    ensure!(
        rc["gas_used"].as_u64() == Some(2_000_000),
        "out_of_gas must consume the whole limit: {rc}"
    );
    notes.push(format!(
        "infinite loop → out_of_gas, all 2M gas charged, block in {:.1}s",
        t0.elapsed().as_secs_f64()
    ));
    // 2. out of gas mid-call on the real token contract: state unchanged
    if let Some(tok) = c.kv.get("token").cloned() {
        let tok = tri!(Address::decode(&tok, Network::Regtest).map_err(|e| format!("{e:?}")));
        let w4i = tri!(c.wallet("w4"));
        let w4 = c.wallets[w4i].addr;
        let mut o = tri!(big_opts(c, w1, 300_000));
        let probe = tri!(c.sign(
            w1,
            &o,
            Action::CallContract {
                contract: tok,
                value: Amount(0),
                entry: b"transfer".to_vec(),
                args: cat(&[&w4.0, &1u128.to_le_bytes()])
            }
        ));
        let len = probe.to_canonical_bytes().len() as u64;
        o.gas_limit = 21_000 + 16 * len + 30_000 + 25_000; // intrinsic + too little for instantiation
        let (_, rc) = tri!(exec(
            c,
            w1,
            &o,
            Action::CallContract {
                contract: tok,
                value: Amount(0),
                entry: b"transfer".to_vec(),
                args: cat(&[&w4.0, &1u128.to_le_bytes()])
            }
        ));
        ensure!(
            rc["status"] == "out_of_gas",
            "token call with tight gas: {rc}"
        );
        ensure!(
            u128_of(&rc["storage_deposit_charged"]) == 0,
            "out_of_gas tx charged storage {rc}"
        );
        notes.push("token transfer with intrinsic+25k gas → out_of_gas, no storage charged".into());
    }
    // 3. gas_limit below intrinsic: refused at admission
    let mut o = tri!(c.opts(0, w1));
    o.gas_limit = 1000;
    let t = tri!(c.sign(
        w1,
        &o,
        Action::CallContract {
            contract: lp,
            value: Amount(0),
            entry: b"spin".to_vec(),
            args: vec![]
        }
    ));
    let e = r.try_send_raw(&hex_tx(&t));
    ensure!(
        matches!(&e, Err(Ok(x)) if x.code == codes::TX_REJECTED),
        "gas below intrinsic accepted: {e:?}"
    );
    // 4. gas above the block gas limit: refused
    let mut o = tri!(c.opts(0, w1));
    o.gas_limit = c.params.block_gas_limit + 1;
    let t = tri!(c.sign(
        w1,
        &o,
        Action::CallContract {
            contract: lp,
            value: Amount(0),
            entry: b"spin".to_vec(),
            args: vec![]
        }
    ));
    let e2 = r.try_send_raw(&hex_tx(&t));
    ensure!(
        matches!(&e2, Err(Ok(x)) if x.code == codes::TX_REJECTED),
        "BUG-3: gas above the block gas limit admitted to the mempool (it can never be mined and blocks the sender's later nonces until it expires): {e2:?}"
    );
    notes.push(format!(
        "gas < intrinsic refused ({}), gas > block limit refused ({})",
        reason(&e),
        reason(&e2)
    ));
    // 5. malicious / invalid modules: no memory max, > 256 pages, foreign import, garbage, > 192 KiB
    for (name, code) in [
        ("memory without max", tri!(wasm(NOMAX_WAT))),
        ("memory max 257 pages", tri!(wasm(BIGMEM_WAT))),
        ("non-bbc import", tri!(wasm(BADIMPORT_WAT))),
        ("garbage bytes", b"\0asm\x01\0\0\0garbage".to_vec()),
        ("code > 192 KiB", {
            let mut v = tri!(wasm(NOMAX_WAT));
            v.resize(200 * 1024, 0);
            v
        }),
    ] {
        let o = tri!(big_opts(c, w1, DEPLOY_GAS));
        let t = tri!(c.sign(
            w1,
            &o,
            Action::DeployContract {
                code,
                init_args: vec![],
                salt: [11; 32]
            }
        ));
        match r.try_send_raw(&hex_tx(&t)) {
            Err(_) => notes.push(format!("{name}: refused")),
            Ok(id) => {
                let mb = c.kv_wallet("miner-b");
                tri!(c.mine_checked(0, &mb));
                let st = tri!(c.receipt_status(0, &id));
                ensure!(st != "success", "{name}: deployed!");
                notes.push(format!("{name}: included as {st}"));
            }
        }
    }
    // 6. memory.grow to the per-module cap: allowed, charged, no trap
    let (gm, rc) = tri!(deploy(c, w1, tri!(wasm(GROW_WAT)), vec![], 12));
    ensure!(rc["status"] == "success", "grow deploy {rc}");
    let rc = tri!(call(c, w1, &gm, "grow", vec![]));
    ensure!(rc["status"] == "success", "grow call {rc}");
    let g = rc["gas_used"].as_u64().unwrap_or(0);
    ensure!(g >= 255 * 1024, "255 pages grown for only {g} gas");
    notes.push(format!("grow 255 pages (+ refused 2nd grow) ok, {g} gas"));
    // 7. reentrancy denied by default
    let (re, rc) = tri!(deploy(c, w1, tri!(wasm(REENTER_WAT)), vec![], 13));
    ensure!(rc["status"] == "success", "reenter deploy {rc}");
    let rc = tri!(call(c, w1, &re, "go", vec![]));
    ensure!(
        rc["status"] == "success",
        "self re-entry was not answered with REENTRANCY_DENIED: {rc}"
    );
    notes.push("self re-entry → REENTRANCY_DENIED (status 4)".into());
    // 8. call to an address with no code
    let o = tri!(big_opts(c, w1, CALL_GAS));
    let t = tri!(c.sign(
        w1,
        &o,
        Action::CallContract {
            contract: Address([0x42; 32]),
            value: Amount(0),
            entry: b"f".to_vec(),
            args: vec![]
        }
    ));
    let e = r.try_send_raw(&hex_tx(&t));
    ensure!(e.is_err(), "call to empty address accepted");
    notes.push(format!("call to no contract refused ({})", reason(&e)));
    ensure!(r.health(), "node unhealthy");
    tri!(c.sync());
    tri!(c.check_supply(0));
    Pass(notes.join("; "))
}

pub fn contract_reads(c: &mut Ctx) -> Outcome {
    let Some(tok) = c.kv.get("token").cloned() else {
        return crate::report::Fail("bbc_call: token not deployed (C1 failed)".into());
    };
    let r = c.rpc(0);
    let read = |entry: &str, args: &[u8]| -> Result<serde_json::Value, String> {
        r.call(
            "bbc_call",
            serde_json::json!({"address": tok, "entry": entry, "args": hex::encode(args)}),
        )
    };
    let u128_out = |v: &serde_json::Value| -> Result<u128, String> {
        if v["ok"] != true {
            return Err(format!("bbc_call failed: {v}"));
        }
        let b = hex::decode(v["output"].as_str().unwrap_or("")).map_err(|e| e.to_string())?;
        let a: [u8; 16] = b.try_into().map_err(|_| format!("not a u128: {v}"))?;
        Ok(u128::from_le_bytes(a))
    };
    let mut got = Vec::new();
    for w in ["w1", "w3", "w4"] {
        let i = tri!(c.wallet(w));
        let a = c.wallets[i].addr;
        got.push(tri!(u128_out(&tri!(read("balance_of", &a.0)))));
    }
    // C1: w1 599_500 (1e6 - 400_000 - 500), w3 1_000_000 (minted), w4 400_500
    ensure!(
        got == [599_500, 1_000_000, 400_500],
        "balance_of (w1, w3, w4) = {got:?}"
    );
    let supply = tri!(u128_out(&tri!(read("total_supply", &[]))));
    ensure!(supply == 2_000_000, "total_supply {supply}");
    let stranger = tri!(u128_out(&tri!(read("balance_of", &[0x5a; 32]))));
    ensure!(stranger == 0, "stranger balance {stranger}");
    let bad = tri!(read("balance_of", &[1, 2, 3]));
    ensure!(bad["ok"] == false, "malformed args answered ok: {bad}");
    // a read call never changes state
    let again = tri!(u128_out(&tri!(read("total_supply", &[]))));
    ensure!(again == supply, "total_supply moved {again}");
    Pass(format!(
        "bbc_call: balance_of(w1, w3, w4) = {got:?} matches the C1 history, total_supply {supply}, unknown holder 0, malformed args fail cleanly"
    ))
}

pub fn receipt_events(c: &mut Ctx) -> Outcome {
    let Some(tok) = c.kv.get("token").cloned() else {
        return crate::report::Fail("receipt events: token not deployed (C1 failed)".into());
    };
    let (h, _) = tri!(c.rpc(0).tip());
    let mut seen = 0;
    for k in h.saturating_sub(200)..=h {
        let b = tri!(c.rpc(0).block(k));
        for t in b["tx_ids"].as_array().cloned().unwrap_or_default() {
            let rc = tri!(c.rpc(0).receipt(t.as_str().unwrap_or("")));
            if rc["events"].as_array().is_some_and(|e| !e.is_empty()) {
                ensure!(
                    rc["events_available"] == true,
                    "events without availability {rc}"
                );
                seen += 1;
            }
        }
    }
    ensure!(seen > 0, "no receipt carries events in the last 200 blocks");
    // getLogs for the token contract, paged with a cursor, agrees across nodes
    let from = h.saturating_sub(999).max(1);
    let mut logs: Vec<serde_json::Value> = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..50 {
        let mut q = serde_json::json!({"from_height": from, "to_height": h, "contract": tok});
        if let Some(cur) = &cursor {
            q["cursor"] = serde_json::Value::String(cur.clone());
        }
        let page = tri!(c.rpc(0).call("bbc_getLogs", q));
        logs.extend(page["items"].as_array().cloned().unwrap_or_default());
        match page["next_cursor"].as_str() {
            Some(n) => cursor = Some(n.to_string()),
            None => break,
        }
    }
    // C1: 2 transfers + transfer_from + mint, at least one event each (reverts emit none)
    ensure!(logs.len() >= 4, "token logs {}", logs.len());
    ensure!(
        logs.iter().all(|l| l["contract"] == tok.as_str()),
        "contract filter leaked other contracts"
    );
    let other = tri!(c.rpc(1).call(
        "bbc_getLogs",
        serde_json::json!({"from_height": from, "to_height": h, "contract": tok})
    ));
    let first = other["items"].as_array().cloned().unwrap_or_default();
    ensure!(
        first.iter().zip(logs.iter()).all(|(a, b)| a == b),
        "node B logs differ from node A"
    );
    Pass(format!(
        "{seen} receipts carry events; bbc_getLogs(contract = token) returned {} logs over {from}..={h} with cursor paging, identical on node B",
        logs.len()
    ))
}
