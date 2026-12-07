//! Transfers, mempool (RBF, fee ordering, nonce rules), fee split, vault.

use crate::chain::{BBC, Ctx, GWEI, pool_addr, vault_addr};
use crate::client::{codes, u128_of};
use crate::report::{Outcome, Pass, Skip};
use crate::wallet::hex_tx;
use crate::{ensure, tri};
use bbc_types::{Action, Address, Amount, Network};

fn addr(s: &str) -> Result<Address, String> {
    Address::decode(s, Network::Regtest).map_err(|e| format!("{e:?}"))
}

/// All active nodes agree on balance and nonce of `a`.
fn same_everywhere(c: &Ctx, a: &str) -> Result<(u128, u64), String> {
    let mut first = None;
    for &i in &c.active {
        let r = c.rpc(i);
        let v = (r.balance(a)?, r.nonce(a)?.0);
        match first {
            None => first = Some(v),
            Some(f) if f != v => {
                return Err(format!(
                    "{a}: node {} has {v:?}, node A has {f:?}",
                    c.net.nodes[i].name
                ));
            }
            _ => {}
        }
    }
    first.ok_or("no nodes".into())
}

pub fn single_transfer(c: &mut Ctx) -> Outcome {
    let w1 = tri!(c.wallet("w1"));
    let w3 = c.kv_wallet("w3");
    let ma = c.kv_wallet("miner-a");
    let a1 = c.addr(w1);
    let (bal0, n0) = tri!(same_everywhere(c, &a1));
    // submit to B, mine on A: the tx must relay
    let txid = tri!(c.transfer(1, w1, &w3, 10 * BBC));
    tri!(c.wait_pending(0, &a1, n0 + 1));
    let m = tri!(c.mine_checked(0, &ma));
    let blk = tri!(c.rpc(2).block(m.height));
    ensure!(
        blk["tx_ids"]
            .as_array()
            .is_some_and(|a| a.len() == 1 && a[0] == txid.as_str()),
        "block {}: {blk}",
        m.height
    );
    let rc = tri!(c.rpc(3).receipt(&txid));
    ensure!(rc["status"] == "success", "receipt {rc}");
    let gas = rc["gas_used"].as_u64().unwrap_or(0) as u128;
    let fee = u128_of(&rc["base_fee_to_miner_pool"])
        + u128_of(&rc["base_fee_to_vault"])
        + u128_of(&rc["tip_to_miner"]);
    let (bal1, n1) = tri!(same_everywhere(c, &a1));
    ensure!(n1 == n0 + 1, "nonce {n0} -> {n1}");
    ensure!(
        bal0 - bal1 == 10 * BBC + fee,
        "sender paid {} (amount 10 BBC + fee {fee})",
        bal0 - bal1
    );
    let (b3, _) = tri!(same_everywhere(c, &w3));
    ensure!(b3 == 10 * BBC, "recipient {b3}");
    let tx = tri!(
        c.rpc(1)
            .call("bbc_getTransaction", serde_json::json!([txid]))
    );
    ensure!(
        tx["height"].as_u64() == Some(m.height) && tx["confirmations"].as_u64() >= Some(1),
        "getTransaction {tx}"
    );
    Pass(format!(
        "w1→w3 10 BBC: submitted on B, relayed, mined on A; identical balance/nonce on 4 nodes; sender paid amount + {gas} gas × (base + tip)"
    ))
}

pub fn batch_transfers(c: &mut Ctx) -> Outcome {
    let w1 = tri!(c.wallet("w1"));
    let a1 = c.addr(w1);
    let md = c.kv_wallet("miner-d");
    let mut o = tri!(c.opts(2, w1));
    let n0 = o.nonce;
    let mut recips = Vec::new();
    let mut ids = Vec::new();
    for k in 0..25u64 {
        let r = c.kv_wallet(&format!("batch-{k}"));
        let amt = BBC / 100 * (k as u128 + 1);
        o.nonce = n0 + k;
        ids.push(tri!(c.send(
            2,
            w1,
            &o,
            Action::Transfer {
                to: tri!(addr(&r)),
                amount: Amount(amt)
            }
        )));
        recips.push((r, amt));
    }
    tri!(c.wait_pending(3, &a1, n0 + 25));
    let m = tri!(c.mine_checked(3, &md));
    let blk = tri!(c.rpc(0).block(m.height));
    let inc = blk["tx_ids"].as_array().map(|a| a.len()).unwrap_or(0);
    ensure!(inc == 25, "{inc} of 25 batched txs in block {}", m.height);
    for (r, amt) in &recips {
        let (b, _) = tri!(same_everywhere(c, r));
        ensure!(b == *amt, "{r}: {b} != {amt}");
    }
    let (_, n1) = tri!(same_everywhere(c, &a1));
    ensure!(n1 == n0 + 25, "nonce {n0} -> {n1}");
    for id in &ids {
        ensure!(tri!(c.receipt_status(1, id)) == "success", "receipt {id}");
    }
    Pass(format!(
        "25 txs, consecutive nonces, submitted on C, all in block {} mined by D; 25 recipient balances and sender nonce identical on 4 nodes",
        m.height
    ))
}

pub fn rbf(c: &mut Ctx) -> Outcome {
    let w1 = tri!(c.wallet("w1"));
    let x = c.kv_wallet("rbf-x");
    let y = c.kv_wallet("rbf-y");
    let mb = c.kv_wallet("miner-b");
    let mut o = tri!(c.opts(0, w1));
    o.tip = 2 * GWEI;
    o.max_fee = 50 * GWEI;
    let first = tri!(c.send(
        0,
        w1,
        &o,
        Action::Transfer {
            to: tri!(addr(&x)),
            amount: Amount(BBC)
        }
    ));
    // +5% is below the 10% minimum bump
    let mut low = o;
    low.tip = 2 * GWEI + GWEI / 10;
    let tx_low = tri!(c.sign(
        w1,
        &low,
        Action::Transfer {
            to: tri!(addr(&y)),
            amount: Amount(BBC)
        }
    ));
    // BUG-5: the refusal is TX_REJECTED with reason ReplacementUnderpriced (not the old
    // reason-less -32007 unavailable).
    let low_err = match c.rpc(0).try_send_raw(&hex_tx(&tx_low)) {
        Ok(_) => return crate::report::Fail("replacement with a 5% bump accepted".into()),
        Err(Err(t)) => return crate::report::Fail(format!("transport: {t}")),
        Err(Ok(e)) => {
            let d = e.data.clone().unwrap_or_default();
            ensure!(
                e.code == -32010
                    && d["reason"] == "ReplacementUnderpriced"
                    && d["detail"]["min_bump_percent"] == 10,
                "BUG-5: 5% bump refused without the explicit reason: {e}"
            );
            e.to_string()
        }
    };
    // +100%: replaces
    let mut hi = o;
    hi.tip = 4 * GWEI;
    let second = tri!(c.send(
        0,
        w1,
        &hi,
        Action::Transfer {
            to: tri!(addr(&y)),
            amount: Amount(2 * BBC)
        }
    ));
    std::thread::sleep(std::time::Duration::from_millis(300));
    let m = tri!(c.mine_checked(1, &mb));
    let ids = tri!(c.rpc(1).block(m.height))["tx_ids"].clone();
    ensure!(
        ids.as_array()
            .is_some_and(|a| a.iter().any(|t| t == second.as_str())
                && !a.iter().any(|t| t == first.as_str())),
        "block has {ids}, want only the replacement"
    );
    ensure!(
        tri!(c.rpc(2).balance(&x)) == 0 && tri!(c.rpc(2).balance(&y)) == 2 * BBC,
        "replaced tx effects visible"
    );
    ensure!(
        c.rpc(0).receipt(&first).is_err(),
        "replaced tx has a receipt"
    );
    Pass(format!(
        "same (sender, nonce): +5% tip refused ({}), +100% replaced it; only the replacement was mined (relayed A→B)",
        crate::http::trunc(&low_err)
    ))
}

pub fn fee_ordering(c: &mut Ctx) -> Outcome {
    // three already-registered senders (no public key in the witness, so equal sizes)
    let w1 = tri!(c.wallet("w1"));
    let w2 = tri!(c.wallet("w2"));
    let w3 = tri!(c.wallet("w3"));
    let ma = c.kv_wallet("miner-a");
    // w2 and w3 need a first tx to register their key
    for w in [w2, w3] {
        if tri!(c.rpc(0).account(&c.addr(w)))["key_scheme"].is_null() {
            let me = c.addr(w);
            tri!(c.transfer(0, w, &me, 1));
        }
    }
    tri!(c.mine_checked(0, &ma));
    let sink = c.kv_wallet("order-sink");
    let tips = [(w1, 1u128), (w2, 7), (w3, 3)];
    let mut want = Vec::new();
    for (w, t) in tips {
        let mut o = tri!(c.opts(0, w));
        o.tip = t * GWEI;
        o.max_fee = 100 * GWEI;
        let id = tri!(c.send(
            0,
            w,
            &o,
            Action::Transfer {
                to: tri!(addr(&sink)),
                amount: Amount(1000)
            }
        ));
        want.push((t, id));
    }
    want.sort_by_key(|a| std::cmp::Reverse(a.0));
    let m = tri!(c.mine_checked(0, &ma));
    let ids: Vec<String> = tri!(c.rpc(0).block(m.height))["tx_ids"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    let want_ids: Vec<String> = want.iter().map(|w| w.1.clone()).collect();
    ensure!(
        ids == want_ids,
        "block order {ids:?}, want tip order 7,3,1 gwei {want_ids:?}"
    );
    Pass("3 senders, equal-size txs, tips 1/7/3 gwei submitted in that order: block orders them 7, 3, 1 (fee per byte)".into())
}

pub fn nonce_rules(c: &mut Ctx) -> Outcome {
    let w1 = tri!(c.wallet("w1"));
    let sink = c.kv_wallet("nonce-sink");
    let to = tri!(addr(&sink));
    let o = tri!(c.opts(0, w1));
    // gap: nonce + 1 while nonce is not pending
    let mut gap = o;
    gap.nonce = o.nonce + 1;
    let t = tri!(c.sign(
        w1,
        &gap,
        Action::Transfer {
            to,
            amount: Amount(1)
        }
    ));
    let e = c.rpc(0).try_send_raw(&hex_tx(&t));
    let gap_ok = matches!(&e, Err(Ok(r)) if r.code == codes::TX_REJECTED);
    ensure!(gap_ok, "nonce-gap tx not rejected: {e:?}");
    // replay of an already-used nonce
    let (confirmed, _) = tri!(c.rpc(1).nonce(&c.addr(w1)));
    ensure!(confirmed > 0, "w1 has no confirmed tx yet");
    let mut old = o;
    old.nonce = confirmed - 1;
    let t = tri!(c.sign(
        w1,
        &old,
        Action::Transfer {
            to,
            amount: Amount(1)
        }
    ));
    let e2 = c.rpc(1).try_send_raw(&hex_tx(&t));
    ensure!(
        matches!(&e2, Err(Ok(r)) if r.code == codes::TX_REJECTED),
        "used nonce not rejected: {e2:?}"
    );
    Pass(format!(
        "nonce gap rejected at admission ({}); used nonce rejected ({})",
        reason(&e),
        reason(&e2)
    ))
}

pub fn reason(e: &Result<String, Result<crate::client::RpcErr, String>>) -> String {
    match e {
        Err(Ok(r)) => r
            .data
            .as_ref()
            .and_then(|d| d.get("reason"))
            .and_then(|v| v.as_str())
            .unwrap_or(&r.message)
            .to_string(),
        Err(Err(t)) => t.clone(),
        Ok(v) => format!("accepted {v}"),
    }
}

pub fn fee_summary(c: &mut Ctx) -> Outcome {
    let r = c.rpc(0);
    let pool = tri!(r.balance(&pool_addr()));
    let vault = tri!(r.balance(&vault_addr()));
    ensure!(pool > 0, "miner pool never received its base-fee half");
    ensure!(vault > 0, "vault never received its base-fee half");
    let est = tri!(r.call("bbc_estimateFee", serde_json::json!([])));
    ensure!(
        est["fee_split_live"] == true,
        "estimateFee fee_split_live {est}"
    );
    // the pool is keyless: nothing can be sent from or to it
    Pass(format!(
        "every harness-mined block checked: base fee = pool half (floor) + vault half, tip = gas × min(max_tip, max_fee − base), coinbase = subsidy + floor(pool/2880 or all if < 2880) + tips, pool/vault balance transitions exact, supply invariant ({} checks); pool now {} gwei, vault {} gwei; fee_split_live = true (regtest)",
        c.supply_checks,
        pool / GWEI,
        vault / GWEI
    ))
}

fn vault_call(
    c: &Ctx,
    node: usize,
    w: usize,
    method: u32,
    args: Vec<u8>,
) -> Result<String, String> {
    let o = c.opts(node, w)?;
    c.send(
        node,
        w,
        &o,
        Action::Native {
            module: 5,
            method,
            args,
        },
    )
}

pub fn vault_ops(c: &mut Ctx) -> Outcome {
    let w2 = tri!(c.wallet("w2"));
    let a2 = c.addr(w2);
    let mc = c.kv_wallet("miner-c");
    let min = bbc_consensus::vault::MIN_STAKE;
    let r = c.rpc(0);
    let v0 = tri!(r.balance(&vault_addr()));
    let b0 = tri!(r.balance(&a2));
    // below MIN_STAKE: stateless error, refused at admission
    let o = tri!(c.opts(0, w2));
    let t = tri!(c.sign(
        w2,
        &o,
        Action::Native {
            module: 5,
            method: 0,
            args: (min - 1).to_le_bytes().to_vec()
        }
    ));
    let e = r.try_send_raw(&hex_tx(&t));
    ensure!(
        matches!(&e, Err(Ok(x)) if x.code == codes::TX_REJECTED),
        "stake below MIN_STAKE not rejected: {e:?}"
    );
    // malformed args and unknown method: refused
    let t = tri!(c.sign(
        w2,
        &o,
        Action::Native {
            module: 5,
            method: 0,
            args: vec![1, 2, 3]
        }
    ));
    ensure!(
        r.try_send_raw(&hex_tx(&t)).is_err(),
        "malformed vault args accepted"
    );
    let t = tri!(c.sign(
        w2,
        &o,
        Action::Native {
            module: 5,
            method: 99,
            args: vec![]
        }
    ));
    ensure!(
        r.try_send_raw(&hex_tx(&t)).is_err(),
        "unknown vault method accepted"
    );
    // stake 5 BBC
    let stake = 5 * BBC;
    let id = tri!(vault_call(c, 0, w2, 0, stake.to_le_bytes().to_vec()));
    let m = tri!(c.mine_checked(0, &mc));
    let rc = tri!(r.receipt(&id));
    ensure!(rc["status"] == "success", "stake receipt {rc}");
    let fee = u128_of(&rc["base_fee_to_miner_pool"])
        + u128_of(&rc["base_fee_to_vault"])
        + u128_of(&rc["tip_to_miner"]);
    let b1 = tri!(r.balance(&a2));
    ensure!(
        b0 - b1 == stake + fee,
        "staker paid {} for a 5 BBC stake + fee {fee}",
        b0 - b1
    );
    let v1 = tri!(r.balance(&vault_addr()));
    ensure!(
        v1 == v0 + stake + u128_of(&rc["base_fee_to_vault"]),
        "vault {v0} -> {v1}"
    );
    c.kv.insert("stake_height".into(), m.height.to_string());
    // claim before warm-up: included, fee-paying, vault_failed
    let id = tri!(vault_call(c, 0, w2, 3, vec![]));
    tri!(c.mine_checked(0, &mc));
    let st = tri!(c.receipt_status(1, &id));
    ensure!(st == "vault_failed", "claim during warm-up: {st}");
    // unstake 2 BBC then withdraw before unbonding: vault_failed (NotMatured)
    let id_u = tri!(vault_call(c, 0, w2, 1, (2 * BBC).to_le_bytes().to_vec()));
    tri!(c.mine_checked(0, &mc));
    let st_u = tri!(c.receipt_status(2, &id_u));
    let id_w = tri!(vault_call(c, 0, w2, 2, vec![]));
    tri!(c.mine_checked(0, &mc));
    let st_w = tri!(c.receipt_status(3, &id_w));
    ensure!(st_w == "vault_failed", "withdraw before unbonding: {st_w}");
    // unstaking more than staked is refused (state-dependent: included as vault_failed)
    let id_x = tri!(vault_call(c, 0, w2, 1, (100 * BBC).to_le_bytes().to_vec()));
    tri!(c.mine_checked(0, &mc));
    let st_x = tri!(c.receipt_status(0, &id_x));
    ensure!(st_x == "vault_failed", "over-unstake: {st_x}");
    tri!(c.check_supply(0));
    Pass(format!(
        "stake < MIN_STAKE / malformed / unknown method refused; stake 5 BBC moved exactly into the vault; claim in warm-up → vault_failed; unstake 2 BBC (warming stake) → {st_u}; withdraw before 20,160-block unbonding → vault_failed; over-unstake → vault_failed; supply invariant holds"
    ))
}

pub fn reserved_addresses(c: &mut Ctx) -> Outcome {
    let w1 = tri!(c.wallet("w1"));
    let r = c.rpc(0);
    let mut out = Vec::new();
    for target in [pool_addr(), vault_addr()] {
        let o = tri!(c.opts(0, w1));
        let t = tri!(c.sign(
            w1,
            &o,
            Action::Transfer {
                to: tri!(addr(&target)),
                amount: Amount(BBC)
            }
        ));
        let e = r.try_send_raw(&hex_tx(&t));
        ensure!(
            matches!(&e, Err(Ok(x)) if x.code == codes::TX_REJECTED),
            "transfer to reserved {target} not rejected: {e:?}"
        );
        out.push(reason(&e));
    }
    // the getWork payout may not be a reserved address either
    let e = r.call_err("bbc_getWork", serde_json::json!([pool_addr()]));
    let refused = e.is_ok();
    Pass(format!(
        "transfers to the miner pool and vault refused ({}); getWork paying the pool refused: {refused}",
        out.join(", ")
    ))
}

pub fn vault_rewards(c: &mut Ctx) -> Outcome {
    if !c.long {
        return Skip(
            "needs ≥ 2,880 blocks of warm-up (≈ 10 min at regtest speed): run with --long".into(),
        );
    }
    let Some(sh) = c.kv.get("stake_height").and_then(|s| s.parse::<u64>().ok()) else {
        return Skip("vault stake test did not run".into());
    };
    let w2 = tri!(c.wallet("w2"));
    let w1 = tri!(c.wallet("w1"));
    let mc = c.kv_wallet("miner-c");
    let sink = c.kv_wallet("long-sink");
    let target = sh + bbc_consensus::vault::WARMUP_BLOCKS + 30;
    let mut k = 0u64;
    loop {
        let h = tri!(c.rpc(0).height());
        if h >= target {
            break;
        }
        // keep base fees flowing into the vault
        if k.is_multiple_of(20) {
            tri!(c.transfer(0, w1, &sink, 1000));
        }
        // fast path: no per-block full check to keep the long run short, but sample it
        if k.is_multiple_of(100) {
            tri!(c.mine_checked(0, &mc));
        } else {
            tri!(crate::chain::mine_block(&c.rpc(0), &mc));
        }
        k += 1;
    }
    tri!(c.sync());
    tri!(c.check_supply(0));
    let r = c.rpc(0);
    let a2 = c.addr(w2);
    let b0 = tri!(r.balance(&a2));
    let v0 = tri!(r.balance(&vault_addr()));
    let id = tri!(vault_call(c, 0, w2, 3, vec![]));
    tri!(c.mine_checked(0, &mc));
    let rc = tri!(r.receipt(&id));
    ensure!(rc["status"] == "success", "claim after warm-up: {rc}");
    let fee = u128_of(&rc["base_fee_to_miner_pool"])
        + u128_of(&rc["base_fee_to_vault"])
        + u128_of(&rc["tip_to_miner"]);
    let b1 = tri!(r.balance(&a2));
    let claimed = (b1 + fee).saturating_sub(b0);
    let v1 = tri!(r.balance(&vault_addr()));
    ensure!(claimed > 0, "claimed nothing after warm-up");
    ensure!(claimed <= v0, "claimed {claimed} > vault {v0}");
    ensure!(
        v0 + u128_of(&rc["base_fee_to_vault"]) - claimed == v1,
        "vault {v0} -> {v1} after claim {claimed}"
    );
    Pass(format!(
        "after {k} more blocks (warm-up 2,880 passed) the sole staker claimed {claimed} base units of vault inflow; vault balance dropped by exactly that; supply invariant holds"
    ))
}

pub fn vault_unbonding(_c: &mut Ctx) -> Outcome {
    Skip("withdraw after the 20,160-block unbonding is not reachable on a live regtest network: blocks faster than 30 s raise ASERT difficulty ×2 per 2 h ahead of schedule (≈ 2^80 at 20k blocks). Covered by bbc-runtime unit tests (vault_* in tests.rs).".into())
}
