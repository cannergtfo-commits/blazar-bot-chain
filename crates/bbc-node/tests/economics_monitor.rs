//! R-FM-M1 monitor over a real node (`bbc_getEconomicsMonitor`): miner shares from the
//! coinbase, window bounds and parameter checks. Threshold logic: `monitor` unit tests.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use bbc_rpc::api::{Api, ApiConfig, Caller};
use bbc_rpc::jsonrpc;
use bbc_types::Network;
use common::*;
use serde_json::{Value, json};
use std::sync::Arc;

fn rpc(api: &Api, params: Value) -> Value {
    let body = json!({"jsonrpc":"2.0","id":1,"method":"bbc_getEconomicsMonitor","params":params});
    jsonrpc::handle(api, body.to_string().as_bytes(), Caller::default()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn monitor_reports_miner_shares_and_alerts() {
    let n = node(170);
    mine(&n, 6, 1).await;
    mine(&n, 2, 2).await;
    let api = Api::new(
        Arc::new(bbc_node::rpc::NodeBackend::new(n.clone())),
        ApiConfig::default(),
    );
    let r = rpc(&api, json!({}));
    let res = &r["result"];
    assert_eq!(res["blocks"], 8, "{r}");
    assert_eq!(
        (res["from_height"].clone(), res["to_height"].clone()),
        (json!(1), json!(8))
    );
    assert_eq!(
        res["miners"][0]["address"],
        payout(1).encode(Network::Regtest)
    );
    assert_eq!(res["miners"][0]["blocks"], 6);
    assert_eq!(res["miners"][0]["share_bps"], 7_500);
    assert_eq!(res["miners"][1]["blocks"], 2);
    assert_eq!(res["alerts"], json!(["miner_over_50pct"]));
    assert_eq!(res["stakers"], 0);
    // Window: the last 2 blocks only.
    let r = rpc(&api, json!({"window": 2}));
    assert_eq!(r["result"]["from_height"], 7, "{r}");
    assert_eq!(
        r["result"]["miners"][0]["address"],
        payout(2).encode(Network::Regtest)
    );
    // Bounds.
    for bad in [json!({"window": 0}), json!({"window": 1001})] {
        let r = rpc(&api, bad);
        assert!(r.get("error").is_some(), "{r}");
    }
}
