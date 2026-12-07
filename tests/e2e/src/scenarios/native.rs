//! Native modules 1-4 and session keys (module 6) through signed transactions only:
//! token create/transfer, item mint, agent registration, and a scoped session key whose
//! out-of-scope and over-cap uses the node refuses (never included).

use crate::chain::{BBC, Ctx};
use crate::client::u128_of;
use crate::report::{Outcome, Pass};
use crate::wallet::{TxOpts, hex_tx};
use crate::{ensure, tri};
use bbc_crypto::hash::tagged_hash;
use bbc_crypto::sig::{contexts, signing::MlDsa65Keypair};
use bbc_types::encode::Canonical;
use bbc_types::{Action, Address, Network, SignedTx, Witness};
use serde_json::{Value, json};

const TOKENS: u32 = 1;
const NFTS: u32 = 2;
const AGENTS: u32 = 4;
const AUTH: u32 = 6;

fn native(module: u32, method: u32, args: Vec<u8>) -> Action {
    Action::Native {
        module,
        method,
        args,
    }
}

fn opts(c: &Ctx, w: usize) -> Result<TxOpts, String> {
    let mut o = c.opts(0, w)?;
    o.max_storage_deposit = 5 * BBC;
    Ok(o)
}

/// Send as `w`, mine one block, return the receipt.
fn exec(c: &mut Ctx, w: usize, a: Action) -> Result<Value, String> {
    let o = opts(c, w)?;
    let id = c.send(0, w, &o, a)?;
    let mb = c.kv_wallet("miner-b");
    c.mine_checked(0, &mb)?;
    c.rpc(0).receipt(&id)
}

fn holdings(c: &Ctx, addr: &str) -> Result<Vec<Value>, String> {
    let r = c.rpc(0).call("bbc_getTokenBalances", json!([addr]))?;
    Ok(r["items"].as_array().cloned().unwrap_or_default())
}

fn token_amount(h: &[Value], asset: &str) -> u128 {
    h.iter()
        .find(|x| x["module"] == 1 && x["asset"] == asset)
        .map(|x| u128_of(&x["amount"]))
        .unwrap_or(0)
}

fn session_execute(
    c: &Ctx,
    w: usize,
    key: &MlDsa65Keypair,
    sid: &[u8; 32],
    inner: &Action,
) -> Result<SignedTx, String> {
    let o = opts(c, w)?;
    let mut p = sid.to_vec();
    p.extend(inner.to_canonical_bytes());
    let body = crate::wallet::body(&c.wallets[w], &o, native(AUTH, 3, p));
    let signature = key
        .sign_deterministic(
            body.signing_message(&c.genesis).as_bytes(),
            contexts::SESSION_TX,
        )
        .map_err(|e| format!("sign: {e:?}"))?;
    Ok(SignedTx {
        body,
        witness: Witness {
            scheme: 1,
            public_key: None,
            signature,
        },
    })
}

pub fn native_and_sessions(c: &mut Ctx) -> Outcome {
    let w1 = tri!(c.wallet("w1"));
    let w2 = tri!(c.wallet("w2"));
    let w3 = tri!(c.wallet("w3"));
    let (a1, a2, a3) = (c.addr(w1), c.addr(w2), c.addr(w3));
    let addr = |s: &str| Address::decode(s, Network::Regtest).map_err(|e| format!("{e:?}"));
    let (b1, b2, b3) = (tri!(addr(&a1)), tri!(addr(&a2)), tri!(addr(&a3)));
    // Module 1: CREATE 1,000,000 E2E to w1.
    let salt = [0x77u8; 32];
    let mut a = salt.to_vec();
    a.push(0);
    a.extend(1_000_000u128.to_le_bytes());
    a.extend(1_000_000u128.to_le_bytes());
    a.push(0);
    a.extend(0u64.to_le_bytes());
    a.extend(0u128.to_le_bytes());
    for t in [b"E2E Gold".as_slice(), b"EGLD"] {
        a.push(t.len() as u8);
        a.extend(t);
    }
    let rc = tri!(exec(c, w1, native(TOKENS, 1, a)));
    ensure!(rc["status"] == "success", "token CREATE {rc}");
    let tok = tagged_hash("BBC/v1/token-id", &[&b1.0, &salt]).0;
    let tok_hex = hex::encode(tok);
    ensure!(
        token_amount(&tri!(holdings(c, &a1)), &tok_hex) == 1_000_000,
        "creator holdings {:?}",
        holdings(c, &a1)
    );
    c.kv.insert("native_token".into(), tok_hex.clone());
    // TRANSFER 250 to w2.
    let xfer = |to: &Address, amount: u128| {
        let mut v = tok.to_vec();
        v.extend(to.0);
        v.extend(amount.to_le_bytes());
        native(TOKENS, 4, v)
    };
    let rc = tri!(exec(c, w1, xfer(&b2, 250)));
    ensure!(rc["status"] == "success", "token TRANSFER {rc}");
    ensure!(
        token_amount(&tri!(holdings(c, &a2)), &tok_hex) == 250,
        "w2 holdings"
    );
    // Over-balance transfer: included as failed, nothing moves.
    let rc = tri!(exec(c, w2, xfer(&b3, 251)));
    ensure!(rc["status"] == "failed", "over-balance transfer {rc}");
    ensure!(
        token_amount(&tri!(holdings(c, &a3)), &tok_hex) == 0,
        "w3 got tokens"
    );
    // Module 2: MINT unique item 7 into w1's default collection.
    let mut m = b1.0.to_vec();
    m.extend(7u64.to_le_bytes());
    let rc = tri!(exec(c, w1, native(NFTS, 1, m)));
    ensure!(rc["status"] == "success", "item MINT {rc}");
    ensure!(
        tri!(holdings(c, &a1)).iter().any(|x| x["module"] == 2),
        "item missing from holdings"
    );
    // Module 4: REGISTER an agent profile.
    let mut g = vec![9u8];
    g.extend(b"e2e-agent");
    g.extend([0u8; 32]);
    g.extend(0u16.to_le_bytes());
    let rc = tri!(exec(c, w1, native(AGENTS, 1, g)));
    ensure!(rc["status"] == "success", "agent REGISTER {rc}");
    // Module 6: a session key for w1, scoped to token TRANSFER, recipient w2, 100 E2E per
    // period.
    let key = MlDsa65Keypair::from_seed(&tagged_hash("bbc-e2e/session", &[&c.genesis.0]).0);
    let pk = key.public_key();
    let ssalt = [0x5au8; 32];
    let mut gr = ssalt.to_vec();
    gr.push(1);
    gr.extend((pk.len() as u16).to_le_bytes());
    gr.extend(&pk);
    let h = tri!(c.rpc(0).height());
    gr.extend((h + 500).to_le_bytes());
    gr.extend(10u32.to_le_bytes());
    gr.extend(1000u64.to_le_bytes());
    gr.extend((1_000_000 * BBC).to_le_bytes());
    gr.push(3);
    gr.push(2);
    gr.extend(TOKENS.to_le_bytes());
    gr.extend(4u32.to_le_bytes());
    gr.push(3);
    gr.extend(b2.0);
    gr.push(4);
    gr.extend(tok);
    gr.extend(100u128.to_le_bytes());
    let rc = tri!(exec(c, w1, native(AUTH, 1, gr)));
    ensure!(rc["status"] == "success", "session GRANT {rc}");
    let sid = tagged_hash("BBC/v1/session-id", &[&b1.0, &ssalt]).0;
    let t = tri!(session_execute(c, w1, &key, &sid, &xfer(&b2, 60)));
    tri!(c.rpc(0).send_raw(&hex_tx(&t)));
    let mb = c.kv_wallet("miner-b");
    tri!(c.mine_checked(0, &mb));
    let rc = tri!(c.rpc(0).receipt(&t.body.txid().to_hex()));
    ensure!(rc["status"] == "success", "session EXECUTE {rc}");
    ensure!(
        token_amount(&tri!(holdings(c, &a2)), &tok_hex) == 310,
        "w2 after session"
    );
    // Refused before inclusion: over the token cap, an unscoped token recipient, and a
    // BBC transfer to an address that is not a `Recipient` (BBC to w2 would be in scope).
    let refused = [
        tri!(session_execute(c, w1, &key, &sid, &xfer(&b2, 41))),
        tri!(session_execute(c, w1, &key, &sid, &xfer(&b3, 1))),
        tri!(session_execute(
            c,
            w1,
            &key,
            &sid,
            &Action::Transfer {
                to: b3,
                amount: bbc_types::Amount(1)
            }
        )),
    ];
    for t in &refused {
        match c.rpc(0).try_send_raw(&hex_tx(t)) {
            Err(Ok(e)) => ensure!(
                e.data
                    .as_ref()
                    .is_some_and(|d| d.to_string().contains("Session"))
                    || e.message.contains("ession"),
                "unexpected rejection {e}"
            ),
            other => return crate::report::Fail(format!("session misuse accepted: {other:?}")),
        }
    }
    // REVOKE: the key is dead at once.
    let rc = tri!(exec(c, w1, native(AUTH, 2, sid.to_vec())));
    ensure!(rc["status"] == "success", "session REVOKE {rc}");
    let t = tri!(session_execute(c, w1, &key, &sid, &xfer(&b2, 1)));
    ensure!(
        c.rpc(0).try_send_raw(&hex_tx(&t)).is_err(),
        "revoked session accepted"
    );
    Pass("tokens (create, transfer, failed over-balance), item mint, agent register, session key (scoped execute; over-cap, unscoped token recipient, BBC to a non-recipient refused; revoke) — channels covered by runtime tests".into())
}
