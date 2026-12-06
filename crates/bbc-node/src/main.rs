//! `bbc-node`: Blazar Bot Chain full node (Phase-1 skeleton).
//!
//! Track T8 assembles consensus + runtime + mempool + p2p + RPC here. Until then this
//! binary only reports its build and the selected network's parameters. It refuses to
//! start a mainnet node at all: there is no mainnet.

use bbc_types::params::ChainParams;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let network = args
        .iter()
        .position(|a| a == "--network")
        .and_then(|i| args.get(i.saturating_add(1)))
        .map(String::as_str)
        .unwrap_or("regtest");
    let params = match network {
        "regtest" => ChainParams::regtest(),
        "testnet" => ChainParams::testnet(),
        "mainnet" => {
            eprintln!("error: mainnet does not exist yet; refusing to start");
            std::process::exit(2);
        }
        other => {
            eprintln!("error: unknown network {other:?} (use regtest or testnet)");
            std::process::exit(2);
        }
    };
    let pow_ok = bbc_pow::verifier_for(&params).is_ok();
    let pool = bbc_mempool::Mempool::new(bbc_mempool::PoolLimits::default());
    println!(
        "{{\"name\":\"bbc-node\",\"version\":\"{}\",\"network\":\"{network}\",\"chain_id\":{},\"ticker\":\"{}\",\"block_time_secs\":{},\"reward_h1\":\"{}\",\"pow\":\"{:?}\",\"pow_verifier\":{pow_ok},\"p2p_protocol\":{},\"rpc_methods\":{},\"tx_base_gas\":{},\"mempool_len\":{},\"status\":\"skeleton: not a working node yet\"}}",
        env!("CARGO_PKG_VERSION"),
        params.chain_id,
        bbc_types::TICKER,
        params.target_block_time_secs,
        bbc_consensus::block_reward(&params, 1),
        params.pow,
        bbc_p2p::PROTOCOL_VERSION,
        bbc_rpc::METHODS.len(),
        bbc_runtime::gas::TX_BASE,
        pool.len(),
    );
}
