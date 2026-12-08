//! Node queries (chain info, balance with the immature coinbase part) and estimates.
//!
//! The only network traffic of the app besides the miner's own getwork calls: JSON-RPC to
//! the node the user chose, which `bbc_miner::rpc` has already restricted to loopback.

use bbc_crypto::Network;
use bbc_miner::rpc::{RpcClient, parse_url, sanitize};
use bbc_types::params::ChainParams;
use serde_json::{Value, json};
use std::time::Duration;

/// 10^18 base units per BBC.
const UNIT: u128 = 1_000_000_000_000_000_000;

/// What the UI shows about the node.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NodeView {
    /// Last poll worked.
    pub reachable: bool,
    /// Why not (sanitised).
    pub error: Option<String>,
    /// Network the node reports.
    pub network: String,
    /// Chain id.
    pub chain_id: u32,
    /// Tip height.
    pub height: u64,
    /// Target block time in seconds.
    pub block_time: u64,
    /// Block subsidy of the next block, base units.
    pub reward: u128,
    /// Coinbase maturity in blocks for the network.
    pub maturity: u64,
    /// Balance of the payout address, if one is set.
    pub balance: Option<Balance>,
}

/// Balance split, in base units.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Balance {
    /// Total, including immature coinbase.
    pub total: u128,
    /// Immature coinbase (not spendable yet).
    pub immature: u128,
    /// Spendable now.
    pub mature: u128,
}

/// Base units as a BBC decimal string: up to 8 decimals, trailing zeros trimmed.
pub fn format_bbc(units: u128) -> String {
    let whole = units.checked_div(UNIT).unwrap_or(0);
    let frac = units.checked_rem(UNIT).unwrap_or(0);
    // keep 8 of 18 decimals (truncate)
    let f8 = frac.checked_div(10_000_000_000).unwrap_or(0);
    if f8 == 0 {
        return whole.to_string();
    }
    let s = format!("{f8:08}");
    format!("{whole}.{}", s.trim_end_matches('0'))
}

fn u128_field(v: &Value, k: &str) -> Option<u128> {
    match v.get(k)? {
        Value::String(s) => s.parse().ok(),
        Value::Number(n) => n.as_u64().map(u128::from),
        _ => None,
    }
}

/// Parse a `bbc_getBalance` result.
pub fn parse_balance(v: &Value) -> Option<Balance> {
    let total = u128_field(v, "base_units")?;
    let immature = u128_field(v, "locked_base_units")?;
    let mature = u128_field(v, "spendable_base_units")?;
    // A node answering inconsistent numbers is not shown as a balance.
    (immature <= total && mature <= total).then_some(Balance {
        total,
        immature,
        mature,
    })
}

/// Chain parameters for a wallet network (mainnet only in a launch build).
pub fn params_for(n: Network) -> ChainParams {
    bbc_miner::cli::chain_params(n)
}

/// Parse a `bbc_chainInfo` result into `(network, chain_id, height, block_time)`.
pub fn parse_chain_info(v: &Value) -> Option<(String, u32, u64, u64)> {
    let network = crate::stats::clean(v.get("network")?.as_str()?, 16);
    let chain_id = u32::try_from(v.get("chain_id")?.as_u64()?).ok()?;
    let height = v.get("best_height")?.as_u64()?;
    let block_time = v.get("target_block_time_secs")?.as_u64()?;
    Some((network, chain_id, height, block_time))
}

/// Query the node once. Never panics; errors become `reachable = false` + text.
pub fn poll(node_url: &str, address: Option<&str>, network: Network) -> NodeView {
    let params = params_for(network);
    let mut view = NodeView {
        maturity: params.coinbase_maturity,
        ..NodeView::default()
    };
    let ep = match parse_url(node_url) {
        Ok(ep) => ep,
        Err(e) => {
            view.error = Some(sanitize(&e.to_string()));
            return view;
        }
    };
    let client = RpcClient::new(ep, Duration::from_secs(3));
    let info = match client.call("bbc_chainInfo", json!({})) {
        Ok(v) => v,
        Err(e) => {
            view.error = Some(sanitize(&e.to_string()));
            return view;
        }
    };
    let Some((net, chain_id, height, block_time)) = parse_chain_info(&info) else {
        view.error = Some("the node's chain info answer was not understood".into());
        return view;
    };
    view.reachable = true;
    view.network = net;
    view.chain_id = chain_id;
    view.height = height;
    view.block_time = block_time;
    view.reward = bbc_consensus::emission::block_reward(&params, height.saturating_add(1));
    if let Some(a) = address {
        match client.call("bbc_getBalance", json!({ "address": a })) {
            Ok(v) => view.balance = parse_balance(&v),
            Err(e) => view.error = Some(sanitize(&e.to_string())),
        }
    }
    view
}

/// Expected hashes per block for a 256-bit big-endian `target` (hex, optional `0x`):
/// about `2^256 / target`. `None` for a zero or malformed target.
pub fn hashes_per_block(target_hex: &str) -> Option<f64> {
    let t = target_hex.strip_prefix("0x").unwrap_or(target_hex);
    if t.len() != 64 {
        return None;
    }
    let mut value = 0.0_f64;
    for pair in t.as_bytes().chunks(2) {
        let byte = u8::from_str_radix(core::str::from_utf8(pair).ok()?, 16).ok()?;
        value = value * 256.0 + f64::from(byte);
    }
    if value <= 0.0 {
        return None;
    }
    // 2^256
    let two256 = 2.0_f64.powi(256);
    Some(two256 / (value + 1.0))
}

/// Solo-mining expectation at the current hashrate. These are statistics, not promises.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Estimate {
    /// Expected seconds per block found by this miner.
    pub secs_per_block: f64,
    /// Expected blocks per day.
    pub blocks_per_day: f64,
    /// Expected BBC per day (block subsidy only; fees not included).
    pub bbc_per_day: f64,
}

/// Estimate from a hashrate (H/s), difficulty (hashes per block) and block subsidy.
pub fn estimate(hashrate: f64, hashes_per_block: f64, reward_units: u128) -> Option<Estimate> {
    if !(hashrate.is_finite() && hashrate > 0.0 && hashes_per_block.is_finite()) {
        return None;
    }
    let secs = hashes_per_block / hashrate;
    if !secs.is_finite() || secs <= 0.0 {
        return None;
    }
    let per_day = 86_400.0 / secs;
    let reward_bbc = reward_units as f64 / 1e18;
    Some(Estimate {
        secs_per_block: secs,
        blocks_per_day: per_day,
        bbc_per_day: per_day * reward_bbc,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn format_bbc_cases() {
        assert_eq!(format_bbc(0), "0");
        assert_eq!(format_bbc(UNIT), "1");
        assert_eq!(format_bbc(UNIT * 50), "50");
        assert_eq!(format_bbc(UNIT / 2), "0.5");
        assert_eq!(format_bbc(UNIT + UNIT / 8), "1.125");
        assert_eq!(format_bbc(1), "0"); // below 8 decimals
        assert_eq!(format_bbc(10_000_000_000), "0.00000001");
        assert!(format_bbc(u128::MAX).starts_with("340282366920938463463.374607"));
    }

    #[test]
    fn balance_parsing_and_consistency() {
        let ok = json!({"base_units":"300","locked_base_units":"100","spendable_base_units":"200"});
        assert_eq!(
            parse_balance(&ok),
            Some(Balance {
                total: 300,
                immature: 100,
                mature: 200
            })
        );
        for bad in [
            json!({}),
            json!({"base_units":"x","locked_base_units":"0","spendable_base_units":"0"}),
            json!({"base_units":"1","locked_base_units":"5","spendable_base_units":"0"}),
            json!({"base_units":"1","locked_base_units":"0","spendable_base_units":"9"}),
        ] {
            assert_eq!(parse_balance(&bad), None, "{bad}");
        }
    }

    #[test]
    fn chain_info_parsing() {
        let v =
            json!({"network":"regtest","chain_id":3,"best_height":12,"target_block_time_secs":30});
        assert_eq!(parse_chain_info(&v), Some(("regtest".into(), 3, 12, 30)));
        assert_eq!(parse_chain_info(&json!({"network":"x"})), None);
        assert_eq!(
            parse_chain_info(
                &json!({"network":"x","chain_id":99999999999u64,"best_height":1,"target_block_time_secs":1})
            ),
            None
        );
    }

    #[test]
    fn difficulty_from_target() {
        // target = 2^252 -> 16 hashes per block
        let t = format!("1{}", "0".repeat(63));
        let h = hashes_per_block(&t).unwrap();
        assert!((h - 16.0).abs() < 1e-6, "{h}");
        assert!(hashes_per_block(&"0".repeat(64)).is_none());
        assert!(hashes_per_block("abc").is_none());
        assert!(hashes_per_block(&"zz".repeat(32)).is_none());
        let max = "f".repeat(64);
        assert!((hashes_per_block(&max).unwrap() - 1.0).abs() < 1e-9);
        assert!(hashes_per_block(&format!("0x{max}")).is_some());
    }

    #[test]
    fn estimates() {
        // 100 H/s, 1000 hashes/block -> 10 s/block, 8640 blocks/day, reward 2 BBC
        let e = estimate(100.0, 1000.0, 2 * UNIT).unwrap();
        assert!((e.secs_per_block - 10.0).abs() < 1e-9);
        assert!((e.blocks_per_day - 8640.0).abs() < 1e-6);
        assert!((e.bbc_per_day - 17_280.0).abs() < 1e-6);
        assert!(estimate(0.0, 1000.0, UNIT).is_none());
        assert!(estimate(f64::NAN, 1000.0, UNIT).is_none());
        assert!(estimate(1.0, f64::INFINITY, UNIT).is_none());
    }

    #[test]
    fn unreachable_node_is_a_view_not_a_panic() {
        // port 1 on loopback: nothing listens there
        let v = poll("http://127.0.0.1:1/rpc", None, Network::Regtest);
        assert!(!v.reachable && v.error.is_some());
        assert_eq!(v.maturity, 10);
        let v = poll("http://192.0.2.1:8645/rpc", None, Network::Testnet);
        assert!(!v.reachable && v.error.as_deref().is_some_and(|e| e.contains("loopback")));
        assert_eq!(v.maturity, 120);
    }
}
