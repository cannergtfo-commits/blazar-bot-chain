//! `bbc-node`: Blazar Bot Chain full node.
//!
//! `bbc-node [--config node.toml] [--network regtest|testnet]`. Refuses mainnet (there is
//! no mainnet). Prints one JSON status line at start-up.

use bbc_node::{Node, NodeConfig};
use std::sync::Arc;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i.saturating_add(1)))
        .cloned()
}

fn fail(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cfg = match arg(&args, "--config") {
        Some(p) => {
            let s = std::fs::read_to_string(&p).unwrap_or_else(|_| fail("cannot read config"));
            NodeConfig::from_toml(&s).unwrap_or_else(|e| fail(&e.to_string()))
        }
        None => NodeConfig::default(),
    };
    if let Some(n) = arg(&args, "--network") {
        if n == "mainnet" {
            fail("mainnet does not exist yet; refusing to start");
        }
        cfg.network = n;
    }
    if let Err(e) = cfg.validate() {
        fail(&e.to_string());
    }
    if let Err(e) = bbc_node::logging::init(&cfg.log) {
        fail(e);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| fail("cannot start runtime"));
    rt.block_on(async move {
        let node = Node::new(cfg.clone()).unwrap_or_else(|e| fail(&e.to_string()));
        let (p2p, _ep) = bbc_node::net::start(node.clone()).unwrap_or_else(|e| fail(&e));
        let (h, id) = node.tip();
        println!(
            "{{\"name\":\"bbc-node\",\"version\":\"{}\",\"network\":\"{}\",\"p2p\":\"{p2p}\",\"node_id\":\"{}\",\"height\":{h},\"tip\":\"{}\",\"p2p_protocol\":{}}}",
            env!("CARGO_PKG_VERSION"),
            cfg.network,
            node.identity.id().to_hex(),
            id.to_hex(),
            bbc_p2p::PROTOCOL_VERSION,
        );
        tracing::info!(
            target: "bbc_node",
            version = env!("CARGO_PKG_VERSION"),
            network = %cfg.network,
            p2p = %p2p,
            node_id = %node.identity.id().to_hex(),
            height = h,
            rpc = cfg.rpc,
            rpc_bind = %cfg.rpc_bind,
            rpc_writes = cfg.rpc_allow_writes,
            rpc_peer_list = cfg.rpc_peer_list,
            rpc_trust_loopback = cfg.rpc_trust_loopback,
            rpc_operator = cfg.rpc_operator_bind.map(|a| a.to_string()).unwrap_or_else(|| "off".into()),
            mcp = cfg.mcp_bind.map(|a| a.to_string()).unwrap_or_else(|| "off".into()),
            mcp_writes = cfg.mcp_allow_writes,
            max_reorg_depth = cfg.limits.max_reorg_depth,
            recommended_confirmations = cfg.limits.recommended_confirmations(),
            rpc_operator_methods = cfg.rpc_operator_methods,
            "node started"
        );
        // The reorg guard (DECISIONS W3-15) is only as good as the chain it starts on: a
        // fresh node without min_chain_work / a checkpoint can be fed a low-work chain.
        if cfg.network != "regtest" {
            if cfg.min_chain_work.is_none()
                && bbc_node::node::release_min_chain_work(&cfg.network).is_none()
                && bbc_node::node::release_checkpoint(&cfg.network).is_none()
                && cfg.checkpoint.is_none()
            {
                tracing::warn!(
                    target: "bbc_node",
                    network = %cfg.network,
                    "no min_chain_work and no checkpoint: the reorg guard is off (unanchored) until one is set, and initial sync follows the most-work chain it is shown (docs/RUNBOOK-51.md)"
                );
            }
            if cfg.limits.max_reorg_depth < 60 {
                tracing::warn!(
                    target: "bbc_node",
                    max_reorg_depth = cfg.limits.max_reorg_depth,
                    "max_reorg_depth below 60 blocks (30 min): ordinary partitions may split this node off (docs/RUNBOOK-51.md)"
                );
            }
        }
        if cfg.mcp_bind.is_some() {
            let (n, c) = (node.clone(), cfg.clone());
            tokio::spawn(async move {
                if let Err(e) = bbc_node::mcp::serve(n, &c).await {
                    fail(&format!("mcp: {e}"));
                }
            });
        }
        if cfg.rpc {
            if let Some(osc) = bbc_node::rpc::operator_server_config(&cfg) {
                let ob = Arc::new(bbc_node::rpc::NodeBackend::new(node.clone()));
                tokio::spawn(async move {
                    if let Err(e) = bbc_rpc::server::serve(ob, osc).await {
                        fail(&format!("rpc operator listener: {e}"));
                    }
                });
            }
            let backend = Arc::new(bbc_node::rpc::NodeBackend::new(node.clone()));
            let sc = bbc_node::rpc::server_config(&cfg);
            if let Err(e) = bbc_rpc::server::serve(backend, sc).await {
                fail(&e.to_string());
            }
        } else {
            std::future::pending::<()>().await;
        }
    });
}
