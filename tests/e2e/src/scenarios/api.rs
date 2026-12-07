//! Interface consistency: JSON-RPC vs REST on every node, simulate vs execution, SSE,
//! and the MCP surface.

use crate::chain::{BBC, Ctx};
use crate::client::u128_of;
use crate::report::{Outcome, Pass};
use crate::{ensure, tri};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::time::{Duration, Instant};

pub fn rpc_vs_rest(c: &mut Ctx) -> Outcome {
    let (h, _) = tri!(c.sync());
    let w1 = c.kv_wallet("w1");
    let mut compared = 0;
    // a recent block that carries txs, plus genesis and the tip
    let mut heights = vec![0, h, h / 2];
    let mut txid = None;
    for k in (1..=h).rev() {
        let b = tri!(c.rpc(0).block(k));
        if let Some(t) = b["tx_ids"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(Value::as_str)
        {
            heights.push(k);
            txid = Some(t.to_string());
            break;
        }
    }
    let txid = tri!(txid.ok_or("no tx in chain"));
    let reference: Vec<Value> = {
        let r = c.rpc(0);
        let mut v = vec![tri!(r.chain_info())];
        for &k in &heights {
            v.push(tri!(r.block(k)));
        }
        v.push(tri!(r.call("bbc_getTransaction", json!([txid]))));
        v.push(tri!(r.receipt(&txid)));
        v.push(tri!(r.account(&w1)));
        v.push(tri!(r.call("bbc_getBalance", json!([w1]))));
        v.push(tri!(r.call("bbc_estimateFee", json!([]))));
        v
    };
    for &i in &c.active {
        let r = c.rpc(i);
        let mut rest = vec![tri!(r.rest_json("/v1/chain"))];
        for &k in &heights {
            let b = tri!(r.rest_json(&format!("/v1/blocks/{k}")));
            // by id too
            let by_id =
                tri!(r.rest_json(&format!("/v1/blocks/{}", b["id"].as_str().unwrap_or(""))));
            ensure!(
                by_id == b,
                "block {k} by id != by height on {}",
                c.net.nodes[i].name
            );
            rest.push(b);
        }
        rest.push(tri!(r.rest_json(&format!("/v1/txs/{txid}"))));
        rest.push(tri!(r.rest_json(&format!("/v1/txs/{txid}/receipt"))));
        rest.push(tri!(r.rest_json(&format!("/v1/accounts/{w1}"))));
        rest.push(tri!(r.rest_json(&format!("/v1/accounts/{w1}/balance"))));
        rest.push(tri!(r.rest_json("/v1/fees")));
        // also JSON-RPC on this node
        let rpc_chain = tri!(r.chain_info());
        for (k, (a, b)) in reference.iter().zip(&rest).enumerate() {
            let (mut a, mut b) = (a.clone(), b.clone());
            // confirmations grow with height only; tip-dependent fields compared after sync
            for v in [&mut a, &mut b] {
                if let Some(o) = v.as_object_mut() {
                    o.remove("confirmations");
                }
            }
            ensure!(
                a == b,
                "{} item {k}: REST {b} != node A JSON-RPC {a}",
                c.net.nodes[i].name
            );
            compared += 1;
        }
        ensure!(
            rpc_chain == reference[0],
            "chainInfo differs on {}",
            c.net.nodes[i].name
        );
        let tb = tri!(r.rest_json(&format!("/v1/accounts/{w1}/tokens")));
        ensure!(tb["items"].is_array(), "tokens page {tb}");
    }
    let bal = tri!(c.rpc(0).call("bbc_getBalance", json!([w1])));
    ensure!(
        bal["ticker"] == "BBC" && u128_of(&bal["base_units"]) > 0,
        "balance shape {bal}"
    );
    Pass(format!(
        "{compared} REST responses on {} nodes equal node A's JSON-RPC answers (chain, blocks by height and id, tx, receipt, account, balance, fees)",
        c.active.len()
    ))
}

pub fn simulate_matches(c: &mut Ctx) -> Outcome {
    let w1 = tri!(c.wallet("w1"));
    let sink = c.kv_wallet("sim-sink");
    let r = c.rpc(0);
    let o = tri!(c.opts(0, w1));
    let to = tri!(
        bbc_types::Address::decode(&sink, bbc_types::Network::Regtest)
            .map_err(|e| format!("{e:?}"))
    );
    let t = tri!(c.sign(
        w1,
        &o,
        bbc_types::Action::Transfer {
            to,
            amount: bbc_types::Amount(BBC)
        }
    ));
    let hexed = crate::wallet::hex_tx(&t);
    let sim = tri!(r.call("bbc_simulate", json!([hexed])));
    ensure!(sim["ok"] == true, "simulate {sim}");
    let est = tri!(r.call("bbc_estimateFee", json!({"tx": hexed})));
    let id = tri!(r.send_raw(&hexed));
    let ma = c.kv_wallet("miner-a");
    let m = tri!(c.mine_checked(0, &ma));
    let rc = tri!(r.receipt(&id));
    let blk = tri!(r.block(m.height));
    ensure!(
        sim["gas_used"] == rc["gas_used"],
        "simulated gas {} != executed {}",
        sim["gas_used"],
        rc["gas_used"]
    );
    ensure!(
        sim["base_fee_to_vault"] == rc["base_fee_to_vault"]
            && sim["tip_to_miner"] == rc["tip_to_miner"],
        "simulated fees != executed: {sim} vs {rc}"
    );
    ensure!(
        crate::client::u128_of(&est["next_base_fee"]) == crate::client::u128_of(&blk["base_fee"])
            && crate::client::u128_of(&blk["base_fee"]) > 0,
        "estimateFee next_base_fee {} != block base fee {}",
        est["next_base_fee"],
        blk["base_fee"]
    );
    // a failing simulation explains itself and is not relayed
    let mut o2 = tri!(c.opts(0, w1));
    o2.nonce += 5;
    let bad = tri!(c.sign(
        w1,
        &o2,
        bbc_types::Action::Transfer {
            to,
            amount: bbc_types::Amount(1)
        }
    ));
    let sim2 = tri!(r.call("bbc_simulate", json!([crate::wallet::hex_tx(&bad)])));
    ensure!(
        sim2["ok"] == false && sim2["error"]["reason"].is_string(),
        "failing simulate {sim2}"
    );
    Pass(format!(
        "bbc_simulate gas/fees == executed receipt ({} gas); estimateFee next_base_fee == next block's base fee; failing simulation reports `{}`",
        rc["gas_used"],
        sim2["error"]["reason"].as_str().unwrap_or("")
    ))
}

pub fn sse(c: &mut Ctx) -> Outcome {
    let r = c.rpc(2);
    let addr: std::net::SocketAddr = tri!(
        r.base
            .trim_start_matches("http://")
            .parse::<std::net::SocketAddr>()
            .map_err(|e| e.to_string())
    );
    let mut s = tri!(std::net::TcpStream::connect(addr).map_err(|e| e.to_string()));
    s.set_read_timeout(Some(Duration::from_secs(20))).ok();
    tri!(
        s.write_all(
            b"GET /v1/events HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\n\r\n"
        )
        .map_err(|e| e.to_string())
    );
    let mut rd = BufReader::new(s);
    let mut events: Vec<Value> = Vec::new();
    let mut mined = None;
    let deadline = Instant::now() + Duration::from_secs(40);
    let mut line = String::new();
    while events.len() < 2 && Instant::now() < deadline {
        line.clear();
        if rd.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        if let Some(d) = line.trim().strip_prefix("data:")
            && let Ok(v) = serde_json::from_str::<Value>(d.trim())
        {
            events.push(v);
            if events.len() == 1 {
                let ma = c.kv_wallet("miner-a");
                mined = Some(tri!(c.mine_checked(0, &ma)));
            }
        }
    }
    let _ = rd.get_mut().read(&mut [0u8; 1]);
    let m = tri!(mined.ok_or("no first SSE event"));
    ensure!(events.len() == 2, "SSE gave {} events", events.len());
    ensure!(
        events[1]["height"].as_u64() == Some(m.height)
            && events[1]["id"].as_str() == Some(m.block_id.as_str()),
        "SSE head {} != mined {} {}",
        events[1],
        m.height,
        m.block_id
    );
    Pass(format!(
        "GET /v1/events on node C streamed the current head, then head {} mined on node A (relayed)",
        m.height
    ))
}

fn mcp_roundtrip(bin: &std::path::Path, reqs: &[Value]) -> Result<Vec<Value>, String> {
    let mut child = std::process::Command::new(bin)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn bbc-mcp-dev: {e}"))?;
    {
        let stdin = child.stdin.as_mut().ok_or("stdin")?;
        for q in reqs {
            writeln!(stdin, "{q}").map_err(|e| e.to_string())?;
        }
    }
    drop(child.stdin.take());
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect())
}

pub fn mcp(c: &mut Ctx) -> Outcome {
    let bin = c.bindir.join("bbc-mcp-dev");
    let reqs = vec![
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"bbc-e2e","version":"0"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"bbc_chain_info","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"bbc_send_raw_transaction","arguments":{"tx":"00"}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"admin_peers","arguments":{}}}),
    ];
    let res = tri!(mcp_roundtrip(&bin, &reqs));
    let by_id = |i: i64| {
        res.iter()
            .find(|v| v["id"].as_i64() == Some(i))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let tools: Vec<String> = by_id(2)["result"]["tools"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|t| t["name"].as_str().map(str::to_string))
        .collect();
    ensure!(!tools.is_empty(), "no MCP tools: {res:?}");
    for want in [
        "bbc_chain_info",
        "bbc_get_block",
        "bbc_get_balance",
        "bbc_simulate",
        "bbc_estimate_fee",
    ] {
        ensure!(
            tools.iter().any(|t| t == want),
            "MCP tool {want} missing from {tools:?}"
        );
    }
    ensure!(
        !tools.iter().any(|t| t.starts_with("admin")
            || t.contains("send_raw")
            || t.contains("submit_work")
            || t.contains("subscribe")),
        "MCP exposes admin/write/subscribe tools by default: {tools:?}"
    );
    let call = by_id(3);
    ensure!(
        call["result"]["structuredContent"]["untrusted_chain_data"] == true,
        "chain data not marked untrusted: {call}"
    );
    let text = call["result"]["content"][0]["text"].as_str().unwrap_or("");
    ensure!(
        text.contains("<untrusted-chain-data>"),
        "MCP text not fenced: {text}"
    );
    let w = by_id(4);
    ensure!(
        w.get("error").is_some() || w["result"]["isError"] == true,
        "write tool callable without --allow-writes: {w}"
    );
    let a = by_id(5);
    ensure!(
        a.get("error").is_some() || a["result"]["isError"] == true,
        "admin tool callable: {a}"
    );
    c.kv.insert("mcp_tools".into(), tools.len().to_string());
    Pass(format!(
        "bbc-mcp-dev (stdio, in-memory mock chain): {} read tools derived from the RPC table, no admin/write/subscribe tools by default, results fenced and marked untrusted_chain_data",
        tools.len()
    ))
}

pub fn mcp_node(c: &mut Ctx) -> Outcome {
    // bbc-node serves MCP on its loopback `mcp_bind` (read tools only).
    let url = format!("http://{}/mcp", c.net.nodes[0].mcp_addr);
    let mcp = |id: i64, method: &str, params: Value| -> Result<Value, String> {
        let r = crate::http::post_json(
            &url,
            &json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}),
        )?;
        r.json()
    };
    let init = tri!(mcp(
        1,
        "initialize",
        json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"bbc-e2e","version":"0"}})
    ));
    ensure!(
        init["result"]["serverInfo"]["name"] == "bbc-mcp",
        "initialize {init}"
    );
    let list = tri!(mcp(2, "tools/list", json!({})));
    let tools: Vec<String> = list["result"]["tools"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|t| t["name"].as_str().map(str::to_string))
        .collect();
    ensure!(
        tools.iter().any(|t| t == "bbc_get_balance"),
        "tools {tools:?}"
    );
    ensure!(
        !tools.iter().any(|t| t.starts_with("admin")
            || t.contains("send_raw")
            || t.contains("submit_work")
            || t.contains("sign")
            || t.contains("wallet")),
        "write/admin/signing tool exposed: {tools:?}"
    );
    let w1 = c.kv_wallet("w1");
    let tool = |id: i64, name: &str, args: Value| -> Result<Value, String> {
        let r = mcp(id, "tools/call", json!({"name": name, "arguments": args}))?;
        if r["result"]["isError"] != false {
            return Err(format!("{name}: {r}"));
        }
        Ok(r["result"]["structuredContent"]["result"].clone())
    };
    let bal_mcp = tri!(tool(3, "bbc_get_balance", json!({"address": w1})));
    let bal_rpc = tri!(c.rpc(0).call("bbc_getBalance", json!([w1])));
    ensure!(bal_mcp == bal_rpc, "balance MCP {bal_mcp} vs RPC {bal_rpc}");
    let ci_mcp = tri!(tool(4, "bbc_chain_info", json!({})));
    ensure!(
        ci_mcp["genesis_id"] == c.genesis_hex && ci_mcp["chain_id"] == c.chain_id,
        "chain info {ci_mcp}"
    );
    let r = tri!(mcp(
        5,
        "tools/call",
        json!({"name":"bbc_send_raw_transaction","arguments":{"tx":"00"}})
    ));
    ensure!(r.get("error").is_some(), "write tool callable: {r}");
    // A rebound Host header is refused (DNS rebinding guard).
    let addr = c.net.nodes[0].mcp_addr;
    let head = "POST /mcp HTTP/1.1\r\nHost: evil.example\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n";
    let r = tri!(crate::http::raw(
        addr,
        head,
        b"{}",
        std::time::Duration::from_secs(10)
    ));
    ensure!(r.status == 403, "rebound Host: {}", r.status);
    Pass(format!(
        "live-node MCP on {addr}: {} read tools, balance/chain info equal RPC, no write/admin/signing tools, rebound Host refused",
        tools.len()
    ))
}

pub fn token_balances(c: &mut Ctx) -> Outcome {
    // C7 left w1 with a native token and an item.
    let w1 = c.kv_wallet("w1");
    let tb = tri!(c.rpc(0).call("bbc_getTokenBalances", json!([w1])));
    let items = tb["items"].as_array().cloned().unwrap_or_default();
    ensure!(items.len() >= 2, "w1 holdings {tb}");
    if let Some(tok) = c.kv.get("native_token") {
        ensure!(
            items
                .iter()
                .any(|x| x["module"] == 1 && x["asset"] == tok.as_str()),
            "native token missing: {tb}"
        );
    }
    ensure!(items.iter().any(|x| x["module"] == 2), "item missing: {tb}");
    // Paging: limit 1 returns a cursor, and following it yields the same items.
    let mut paged = Vec::new();
    let mut cur: Option<String> = None;
    for _ in 0..10 {
        let p = match &cur {
            None => json!([w1, null, 1]),
            Some(k) => json!([w1, k, 1]),
        };
        let r = tri!(c.rpc(0).call("bbc_getTokenBalances", p));
        paged.extend(r["items"].as_array().cloned().unwrap_or_default());
        match r["next_cursor"].as_str() {
            Some(k) => cur = Some(k.to_string()),
            None => break,
        }
    }
    ensure!(paged == items, "paged {paged:?} vs {items:?}");
    Pass(format!(
        "{} holdings (token + item), cursor paging consistent",
        items.len()
    ))
}
