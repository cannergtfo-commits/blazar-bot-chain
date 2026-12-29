//! `bbc-node`: Blazar Bot Chain full node.
//!
//! `bbc-node [--config node.toml] [--network mainnet|testnet|regtest]`, see
//! [`bbc_node::cli::USAGE`]. Unknown options are refused (exit 2). Mainnet starts only in a
//! build that pins its genesis. Prints one JSON status line at start-up.

use bbc_node::cli::{Command, USAGE};
use bbc_node::{Node, NodeConfig};
use std::sync::Arc;

fn fail(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(2);
}

/// `--print-genesis`: the network's genesis id from the config, without a data dir,
/// networking or a logger.
fn print_genesis(mut cfg: NodeConfig) {
    cfg.data_dir = None;
    let node = Node::new(cfg.clone()).unwrap_or_else(|e| fail(&e.to_string()));
    let g = node.chain.lock().map(|c| c.genesis().clone());
    let g = g.unwrap_or_else(|_| fail("chain lock poisoned"));
    let message = match (
        cfg.network.as_str(),
        bbc_types::params::MAINNET_GENESIS_MESSAGE,
    ) {
        ("mainnet", Some(m)) => serde_json::Value::from(m),
        _ => serde_json::Value::Null,
    };
    let out = serde_json::json!({
        "network": cfg.network,
        "chain_id": g.chain_id,
        "genesis_id": g.id().to_hex(),
        "timestamp": g.timestamp,
        "message": message,
        "mix_hash": g.mix_hash.to_hex(),
        "pinned_genesis_id": bbc_types::params::MAINNET_GENESIS_ID.filter(|_| cfg.network == "mainnet"),
        "version": env!("CARGO_PKG_VERSION"),
    });
    println!("{out}");
}

fn load_cfg(config: Option<String>, network: Option<String>) -> NodeConfig {
    let body = match config {
        Some(p) => std::fs::read_to_string(&p)
            .unwrap_or_else(|e| fail(&format!("cannot read config {p}: {e}"))),
        None => String::new(),
    };
    NodeConfig::from_toml_for(&body, network.as_deref()).unwrap_or_else(|e| fail(&e.to_string()))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (config, network, only_genesis, archive, prune, keep_blocks) =
        match bbc_node::cli::parse(&args) {
            Ok(Command::Help) => {
                println!("{USAGE}");
                return;
            }
            Ok(Command::Version) => {
                println!(
                    "bbc-node {} {}",
                    env!("CARGO_PKG_VERSION"),
                    bbc_types::params::build_info()
                );
                return;
            }
            Ok(Command::ExportSnapshot {
                config,
                network,
                dir,
            }) => {
                let cfg = load_cfg(config, network);
                if cfg.data_dir.is_none() {
                    fail("--export-snapshot needs data_dir");
                }
                let node = Node::new(cfg).unwrap_or_else(|e| fail(&e.to_string()));
                let pin = bbc_node::fastsync::export_bundle(&node, std::path::Path::new(&dir))
                    .unwrap_or_else(|e| fail(&e));
                println!(
                    "{{\"height\":{},\"tip\":\"{}\",\"sha256\":\"{}\"}}",
                    pin.height,
                    pin.tip.to_hex(),
                    bbc_node::sha256::hex_digest(&pin.sha256)
                );
                return;
            }
            Ok(Command::ImportSnapshot {
                config,
                network,
                dir,
                height,
                tip,
                sha256,
            }) => {
                let cfg = load_cfg(config, network);
                let dest = cfg
                    .data_dir
                    .clone()
                    .unwrap_or_else(|| fail("--import-snapshot needs data_dir"));
                bbc_node::fastsync::cleanup_import_staging(&dest);
                let pin = bbc_node::fastsync::SnapshotPin::parse(height, &tip, &sha256)
                    .unwrap_or_else(|e| fail(&e));
                let mut probe = cfg.clone();
                probe.data_dir = None;
                let genesis_node = Node::new(probe).unwrap_or_else(|e| fail(&e.to_string()));
                let (genesis, chain_id) = genesis_node
                    .chain
                    .lock()
                    .map(|c| (c.genesis_id(), c.params().chain_id))
                    .unwrap_or_else(|_| fail("chain lock poisoned"));
                bbc_node::fastsync::import_bundle(
                    std::path::Path::new(&dir),
                    &dest,
                    &pin,
                    &cfg.network,
                    &genesis,
                    chain_id,
                )
                .unwrap_or_else(|e| fail(&e));
                // Recover once so a bad bundle fails here, not on the next start.
                let node = Node::new(cfg).unwrap_or_else(|e| fail(&e.to_string()));
                let (h, id) = node.tip();
                if h != pin.height || id != pin.tip {
                    fail("imported chain tip does not match the pin after recovery");
                }
                println!(
                    "{{\"imported\":true,\"height\":{h},\"tip\":\"{}\"}}",
                    id.to_hex()
                );
                return;
            }
            Ok(Command::Run {
                config,
                network,
                print_genesis,
                archive,
                prune,
                keep_blocks,
            }) => (config, network, print_genesis, archive, prune, keep_blocks),
            Err(e) => {
                eprintln!("error: {e}\n\n{USAGE}");
                std::process::exit(2);
            }
        };
    // `--network` is applied while the config is parsed, so the per-network defaults
    // (max_reorg_depth) are resolved for the final network; explicit values are kept.
    let body = match config {
        Some(p) => std::fs::read_to_string(&p)
            .unwrap_or_else(|e| fail(&format!("cannot read config {p}: {e}"))),
        None => String::new(),
    };
    let mut cfg = if only_genesis {
        // Computes (never starts) the genesis: allowed once timestamp and headline are
        // pinned, even before the expected id is written (the pin script derives it here).
        NodeConfig::from_toml_for_print_genesis(&body, network.as_deref())
    } else {
        NodeConfig::from_toml_for(&body, network.as_deref())
    }
    .unwrap_or_else(|e| fail(&e.to_string()));
    if archive || prune || keep_blocks.is_some() {
        cfg.apply_cli_storage(archive, prune, keep_blocks)
            .unwrap_or_else(|e| fail(&e.to_string()));
    }
    if only_genesis {
        print_genesis(cfg);
        return;
    }
    if let Err(e) = bbc_node::logging::init(&cfg.log, cfg.data_dir.as_deref()) {
        fail(&e);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| fail("cannot start runtime"));
    rt.block_on(async move {
        // A mainnet build that pins its genesis id refuses any other genesis (a changed
        // headline, a tampered build). Checked on an in-memory node BEFORE the real
        // `Node::new` creates the data dir and writes its CHAIN marker (LP-19): a refused
        // start leaves nothing on disk.
        if cfg.network == "mainnet" && bbc_types::params::mainnet_genesis_id().is_some() {
            let mut mem = cfg.clone();
            mem.data_dir = None;
            let preflight = Node::new(mem).unwrap_or_else(|e| fail(&e.to_string()));
            let want = bbc_types::params::mainnet_genesis_id().unwrap_or_default();
            let got = preflight
                .chain
                .lock()
                .map(|c| c.genesis().id())
                .unwrap_or_else(|_| fail("chain lock poisoned"));
            if got != want {
                fail(&format!(
                    "mainnet genesis {} differs from the id this build pins ({}): wrong genesis_timestamp or build",
                    got.to_hex(),
                    want.to_hex()
                ));
            }
        }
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
            prune = cfg.prune,
            keep_blocks = cfg.effective_keep_blocks(),
            archive = cfg.archive_mode(),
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
