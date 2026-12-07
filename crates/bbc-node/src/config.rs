//! Node configuration (TOML). Every queue, cache and rate in the node has a bound here;
//! [`NodeConfig::validate`] refuses values outside sane ranges, so a typo cannot turn a
//! limit off. Unknown keys are rejected.

use serde::Deserialize;
use std::net::SocketAddr;
use std::path::PathBuf;

/// Resource limits (T8 "bounded queues and memory everywhere").
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Max outbound peers (one per network group unless listed in `connect`).
    pub max_outbound: usize,
    /// Max inbound peers.
    pub max_inbound: usize,
    /// Max inbound peers from one network group (/16 v4, /32 v6).
    pub max_inbound_per_netgroup: usize,
    /// Max reorg depth (blocks below the active tip a fork may start). Default 1,000.
    pub max_reorg_depth: u64,
    /// Max stored side-branch headers (least-work leaves are evicted first).
    pub max_side_headers: usize,
    /// Max headers in flight waiting for PoW verification (global).
    pub header_queue: usize,
    /// Header PoW verification workers (bounded pool).
    pub header_workers: usize,
    /// Per-peer outgoing message queue (messages).
    pub peer_send_queue: usize,
    /// Per-peer block bodies in flight.
    pub blocks_in_flight_per_peer: usize,
    /// Per-peer message rate (messages/s, burst = 4 s worth).
    pub peer_msgs_per_sec: f64,
    /// Per-peer byte rate (bytes/s, burst = 4 s worth).
    pub peer_bytes_per_sec: f64,
    /// Per-peer relayed txs per second.
    pub peer_txs_per_sec: f64,
    /// Off-window PoW epoch builds allowed per peer per hour (R-FE-M1b). Default 1.
    pub offwindow_builds_per_peer_per_hour: f64,
    /// Off-window PoW epoch builds allowed per hour across all peers.
    pub offwindow_builds_global_per_hour: f64,
    /// Mempool transactions.
    pub mempool_txs: usize,
    /// Mempool accounted bytes.
    pub mempool_bytes: usize,
    /// Mempool txs per sender.
    pub mempool_per_sender: usize,
    /// Rejected-wtxid cache entries.
    pub reject_cache: usize,
    /// Ban list entries.
    pub max_bans: usize,
    /// Ban duration (seconds).
    pub ban_secs: u64,
    /// Mining templates kept for `bbc_submitWork`.
    pub work_templates: usize,
    /// Blocks between state snapshots kept for reorgs.
    pub snapshot_interval: u64,
    /// Max known-tx relay ids remembered per peer.
    pub peer_known_txs: usize,
    /// Max inbound connections still in the QUIC/identity handshake (each costs an
    /// ML-DSA verify and a sign), total.
    pub max_pending_handshakes: usize,
    /// Max pending inbound handshakes from one IP address.
    pub max_pending_handshakes_per_ip: usize,
    /// Seconds a `GetTxs` request may stay unanswered before another peer may be asked.
    pub tx_request_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_outbound: bbc_p2p::OUTBOUND_PEERS,
            max_inbound: bbc_p2p::MAX_INBOUND_PEERS,
            max_inbound_per_netgroup: 8,
            max_reorg_depth: 1_000,
            max_side_headers: 10_000,
            header_queue: 4_096,
            header_workers: 4,
            peer_send_queue: 256,
            blocks_in_flight_per_peer: 16,
            peer_msgs_per_sec: 200.0,
            peer_bytes_per_sec: 4.0 * 1024.0 * 1024.0,
            peer_txs_per_sec: 50.0,
            offwindow_builds_per_peer_per_hour: 1.0,
            offwindow_builds_global_per_hour: 6.0,
            mempool_txs: 50_000,
            mempool_bytes: 300 * 1024 * 1024,
            mempool_per_sender: 64,
            reject_cache: 50_000,
            max_bans: 10_000,
            ban_secs: 24 * 3600,
            work_templates: 64,
            snapshot_interval: 64,
            peer_known_txs: 20_000,
            max_pending_handshakes: 64,
            max_pending_handshakes_per_ip: 8,
            tx_request_secs: 30,
        }
    }
}

/// Node configuration.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct NodeConfig {
    /// `regtest` or `testnet` (mainnet does not exist and is refused).
    pub network: String,
    /// Data directory (`None`: in-memory store only).
    pub data_dir: Option<PathBuf>,
    /// P2P (QUIC/UDP) bind address.
    pub p2p_bind: SocketAddr,
    /// JSON-RPC bind address (loopback by default; see bbc-rpc for public binds).
    pub rpc_bind: SocketAddr,
    /// Enable the RPC server.
    pub rpc: bool,
    /// Allow write methods (sendRawTransaction, submitWork).
    pub rpc_allow_writes: bool,
    /// Peers to always keep connected (exempt from the netgroup rule).
    pub connect: Vec<SocketAddr>,
    /// Seed addresses for the address manager.
    pub seeds: Vec<SocketAddr>,
    /// Accept inbound connections.
    pub listen: bool,
    /// Optional checkpoint floor `(height, block id hex)`: no fork below it is accepted
    /// and a header at that height must have that id.
    pub checkpoint: Option<(u64, String)>,
    /// Release-pinned minimum cumulative chain work (hex, big-endian, up to 64 digits,
    /// optional `0x`). While the best header chain has less, the node is in IBD and
    /// presyncs headers before storing them (see `presync`). Absent = 0 (regtest).
    pub min_chain_work: Option<String>,
    /// Genesis timestamp (regtest/devnets; part of the genesis id).
    pub genesis_timestamp: u64,
    /// Regtest genesis allocations (bech32m address, decimal base units).
    pub genesis_alloc: Vec<(String, String)>,
    /// Node key seed (hex, 32 bytes) for a stable node id; random if absent.
    /// Never logged.
    pub node_key_seed: Option<String>,
    /// Limits.
    pub limits: Limits,
}

impl Default for NodeConfig {
    fn default() -> Self {
        NodeConfig {
            network: "regtest".into(),
            data_dir: None,
            p2p_bind: SocketAddr::from(([127, 0, 0, 1], 18_645)),
            rpc_bind: SocketAddr::from(([127, 0, 0, 1], 8_645)),
            rpc: true,
            rpc_allow_writes: false,
            connect: Vec::new(),
            seeds: Vec::new(),
            listen: true,
            checkpoint: None,
            min_chain_work: None,
            genesis_timestamp: 1_767_225_600, // 2026-01-01T00:00:00Z
            genesis_alloc: Vec::new(),
            node_key_seed: None,
            limits: Limits::default(),
        }
    }
}

/// Configuration errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// TOML parse error.
    #[error("config parse error: {0}")]
    Parse(String),
    /// A value is out of range.
    #[error("config value out of range: {0}")]
    Range(&'static str),
    /// Unsupported network.
    #[error("unsupported network {0:?} (use regtest or testnet; there is no mainnet)")]
    Network(String),
}

fn range<T: PartialOrd>(v: T, lo: T, hi: T, what: &'static str) -> Result<(), ConfigError> {
    // Written so that an unordered value (a NaN rate from TOML `nan`) is out of range:
    // a NaN token-bucket rate would otherwise disable the limit.
    if !(v >= lo && v <= hi) {
        return Err(ConfigError::Range(what));
    }
    Ok(())
}

impl NodeConfig {
    /// Parse and validate TOML.
    pub fn from_toml(s: &str) -> Result<NodeConfig, ConfigError> {
        let c: NodeConfig = toml::from_str(s).map_err(|e| ConfigError::Parse(e.to_string()))?;
        c.validate()?;
        Ok(c)
    }

    /// Chain parameters for the configured network.
    pub fn params(&self) -> Result<bbc_types::params::ChainParams, ConfigError> {
        match self.network.as_str() {
            "regtest" => Ok(bbc_types::params::ChainParams::regtest()),
            "testnet" => Ok(bbc_types::params::ChainParams::testnet()),
            other => Err(ConfigError::Network(other.to_string())),
        }
    }

    /// Parsed [`Self::min_chain_work`] (0 when absent).
    pub fn min_chain_work(&self) -> Result<bbc_types::U256, ConfigError> {
        let Some(s) = &self.min_chain_work else {
            return Ok(bbc_types::U256::ZERO);
        };
        let t = s.strip_prefix("0x").unwrap_or(s);
        if t.is_empty() || t.len() > 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ConfigError::Range(
                "min_chain_work (hex, at most 64 digits)",
            ));
        }
        let padded = format!("{t:0>64}");
        let bytes = hex::decode(padded).map_err(|_| ConfigError::Range("min_chain_work"))?;
        Ok(bbc_types::U256::from_be_slice(&bytes))
    }

    /// Reject out-of-range limits (no limit can be disabled by setting it to 0 or huge).
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.params()?;
        self.min_chain_work()?;
        let l = &self.limits;
        range(l.max_outbound, 1, 64, "limits.max_outbound")?;
        range(l.max_inbound, 0, 1_000, "limits.max_inbound")?;
        range(
            l.max_inbound_per_netgroup,
            1,
            1_000,
            "limits.max_inbound_per_netgroup",
        )?;
        range(l.max_reorg_depth, 1, 100_000, "limits.max_reorg_depth")?;
        range(l.max_side_headers, 16, 1_000_000, "limits.max_side_headers")?;
        range(l.header_queue, 1, 100_000, "limits.header_queue")?;
        range(l.header_workers, 1, 64, "limits.header_workers")?;
        range(l.peer_send_queue, 8, 100_000, "limits.peer_send_queue")?;
        range(
            l.blocks_in_flight_per_peer,
            1,
            128,
            "limits.blocks_in_flight_per_peer",
        )?;
        range(l.peer_msgs_per_sec, 1.0, 1e6, "limits.peer_msgs_per_sec")?;
        range(l.peer_bytes_per_sec, 1e4, 1e10, "limits.peer_bytes_per_sec")?;
        range(l.peer_txs_per_sec, 0.1, 1e5, "limits.peer_txs_per_sec")?;
        range(
            l.offwindow_builds_per_peer_per_hour,
            0.0,
            60.0,
            "limits.offwindow_builds_per_peer_per_hour",
        )?;
        range(
            l.offwindow_builds_global_per_hour,
            0.0,
            600.0,
            "limits.offwindow_builds_global_per_hour",
        )?;
        range(l.mempool_txs, 1, 10_000_000, "limits.mempool_txs")?;
        range(l.mempool_bytes, 1 << 16, 1 << 34, "limits.mempool_bytes")?;
        range(l.mempool_per_sender, 1, 10_000, "limits.mempool_per_sender")?;
        range(l.reject_cache, 1, 10_000_000, "limits.reject_cache")?;
        range(l.max_bans, 1, 10_000_000, "limits.max_bans")?;
        range(l.ban_secs, 1, 365 * 24 * 3600, "limits.ban_secs")?;
        range(l.work_templates, 1, 10_000, "limits.work_templates")?;
        range(l.snapshot_interval, 1, 100_000, "limits.snapshot_interval")?;
        range(l.peer_known_txs, 16, 10_000_000, "limits.peer_known_txs")?;
        range(
            l.max_pending_handshakes,
            1,
            10_000,
            "limits.max_pending_handshakes",
        )?;
        range(
            l.max_pending_handshakes_per_ip,
            1,
            1_000,
            "limits.max_pending_handshakes_per_ip",
        )?;
        range(l.tx_request_secs, 1, 3_600, "limits.tx_request_secs")?;
        if self.connect.len() > 64 || self.seeds.len() > 1_024 || self.genesis_alloc.len() > 10_000
        {
            return Err(ConfigError::Range("connect / seeds / genesis_alloc length"));
        }
        if self.network != "regtest" && !self.genesis_alloc.is_empty() {
            return Err(ConfigError::Range("genesis_alloc is regtest-only"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate_and_toml_parses() {
        assert_eq!(NodeConfig::default().validate(), Ok(()));
        let c = NodeConfig::from_toml(
            "network = \"regtest\"\n[limits]\nmax_reorg_depth = 50\nheader_workers = 2\n",
        )
        .unwrap();
        assert_eq!(c.limits.max_reorg_depth, 50);
        assert_eq!(c.limits.mempool_txs, Limits::default().mempool_txs);
    }

    #[test]
    fn bad_values_and_unknown_keys_rejected() {
        assert!(matches!(
            NodeConfig::from_toml("network = \"mainnet\""),
            Err(ConfigError::Network(_))
        ));
        assert!(matches!(
            NodeConfig::from_toml("[limits]\nmax_reorg_depth = 0"),
            Err(ConfigError::Range(_))
        ));
        assert!(matches!(
            NodeConfig::from_toml("[limits]\nheader_queue = 0"),
            Err(ConfigError::Range(_))
        ));
        // NaN must not slip through the range check (it would disable a rate limit).
        assert!(matches!(
            NodeConfig::from_toml("[limits]\npeer_msgs_per_sec = nan"),
            Err(ConfigError::Range(_))
        ));
        assert!(matches!(
            NodeConfig::from_toml("[limits]\noffwindow_builds_global_per_hour = nan"),
            Err(ConfigError::Range(_))
        ));
        assert!(matches!(
            NodeConfig::from_toml("[limits]\nmax_pending_handshakes = 0"),
            Err(ConfigError::Range(_))
        ));
        assert!(matches!(
            NodeConfig::from_toml("min_chain_work = \"0xzz\""),
            Err(ConfigError::Range(_))
        ));
        assert!(matches!(
            NodeConfig::from_toml(&format!("min_chain_work = \"{}\"", "f".repeat(65))),
            Err(ConfigError::Range(_))
        ));
        assert_eq!(
            NodeConfig::from_toml("min_chain_work = \"0x1_0\"").map(|_| ()),
            Err(ConfigError::Range(
                "min_chain_work (hex, at most 64 digits)"
            ))
        );
        assert_eq!(
            NodeConfig::from_toml("min_chain_work = \"0x100\"")
                .unwrap()
                .min_chain_work(),
            Ok(bbc_types::U256::from(256u32))
        );
        assert!(matches!(
            NodeConfig::from_toml("no_such_key = 1"),
            Err(ConfigError::Parse(_))
        ));
        assert!(matches!(
            NodeConfig::from_toml("network = \"testnet\"\ngenesis_alloc = [[\"x\", \"1\"]]"),
            Err(ConfigError::Range(_))
        ));
    }
}
