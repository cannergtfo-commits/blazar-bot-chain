//! Node configuration (TOML). Every queue, cache and rate in the node has a bound here;
//! [`NodeConfig::validate`] refuses values outside sane ranges, so a typo cannot turn a
//! limit off. Unknown keys are rejected.

use serde::Deserialize;
use std::net::SocketAddr;
use std::path::PathBuf;

/// Default `keep_blocks` when `prune = true` and the key is omitted or 0.
pub const DEFAULT_KEEP_BLOCKS: u64 = 10_000;
/// Upper bound on `keep_blocks`.
pub const MAX_KEEP_BLOCKS: u64 = 10_000_000;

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
    /// Reorg guard (node policy, not consensus; DECISIONS W3-15, docs/RUNBOOK-51.md): the
    /// most **active** blocks a reorg may disconnect. A branch with more work whose switch
    /// would disconnect more is refused ("parked"), alerted (ERROR log,
    /// `bbc_getReorgAlerts`) and left to the operator. Per-network default when the key is
    /// absent from the TOML: [`default_max_reorg_depth`] (testnet 100, regtest 1,000).
    /// Off during IBD and while the active chain is below `min_chain_work` or the
    /// configured checkpoint.
    pub max_reorg_depth: u64,
    /// DoS bound on header acceptance (pre-PoW): a header whose fork point is more than
    /// this many blocks below the best header tip is refused before any PoW work.
    /// Default 1,000. The effective bound is `max(max_fork_header_depth,
    /// max_reorg_depth)` ([`Limits::header_depth`]); it also sets how far back in-memory
    /// reorg bases are kept.
    pub max_fork_header_depth: u64,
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
    /// Blocks between **persistent** state snapshots (start-up replays at most this many
    /// blocks). Default 500.
    pub state_snapshot_interval: u64,
    /// Persistent snapshots kept on the active chain (older ones are deleted). Default 2.
    pub state_snapshots_kept: usize,
    /// Block bodies in flight per peer while catching up / IBD. Default 64 (live sync
    /// stays at [`Self::blocks_in_flight_per_peer`]). Wire cap is still 16 ids per
    /// `GetBlocks`; the larger window pipelines several requests.
    pub ibd_blocks_in_flight_per_peer: usize,
    /// Node-wide cap on outstanding body requests during IBD (bounds RAM on 1–3 GB
    /// seeds: at most this many 2 MiB blocks). Default 96.
    pub ibd_inflight_global: usize,
    /// Outbound bytes/s per peer for gossip (Inv, Addr, unsolicited frames). Requested
    /// blocks and header replies are exempt so IBD and block relay are never throttled.
    /// Default 1 MiB/s.
    pub peer_serve_bytes_per_sec: f64,
    /// Seconds between backup `GetHeaders` to a peer that is not ahead of us. Default 60
    /// (was a hard-coded 10 s poll). Catch-up still asks every 10 s.
    pub getheaders_idle_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_outbound: bbc_p2p::OUTBOUND_PEERS,
            max_inbound: bbc_p2p::MAX_INBOUND_PEERS,
            max_inbound_per_netgroup: 8,
            max_reorg_depth: REGTEST_MAX_REORG_DEPTH,
            max_fork_header_depth: 1_000,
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
            mempool_bytes: 64 * 1024 * 1024,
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
            state_snapshot_interval: 500,
            state_snapshots_kept: 2,
            ibd_blocks_in_flight_per_peer: 64,
            ibd_inflight_global: 96,
            peer_serve_bytes_per_sec: 1024.0 * 1024.0,
            getheaders_idle_secs: 60,
        }
    }
}

/// Reorg guard default for public networks (testnet, and mainnet when it exists):
/// 100 blocks ≈ 50 min at 30 s blocks, below the 120-block coinbase maturity. Reasoning
/// in docs/DECISIONS.md W3-15.
pub const DEFAULT_MAX_REORG_DEPTH: u64 = 100;
/// Reorg guard default on regtest: large, so the reorg-based e2e / adversarial suites run
/// unchanged; tests that exercise the guard set a small value.
pub const REGTEST_MAX_REORG_DEPTH: u64 = 1_000;
/// Blocks added to `max_reorg_depth` for the recommended confirmation count
/// ([`Limits::recommended_confirmations`]): block / header propagation and the time for an
/// operator to see a refused-reorg alert before value is released.
pub const CONFIRMATION_MARGIN: u64 = 20;

/// Per-network default for [`Limits::max_reorg_depth`].
pub fn default_max_reorg_depth(network: &str) -> u64 {
    match network {
        "regtest" => REGTEST_MAX_REORG_DEPTH,
        _ => DEFAULT_MAX_REORG_DEPTH,
    }
}

impl Limits {
    /// Effective pre-PoW header fork-depth bound (and in-memory reorg-base reach):
    /// `max(max_fork_header_depth, max_reorg_depth)`, so a branch the guard would allow is
    /// never refused earlier as "too deep".
    pub fn header_depth(&self) -> u64 {
        self.max_fork_header_depth.max(self.max_reorg_depth)
    }

    /// Confirmations a wallet, exchange or swap bot should wait for before treating a
    /// payment as final on a node with this policy: `max_reorg_depth + CONFIRMATION_MARGIN`
    /// (always more than the guard depth).
    pub fn recommended_confirmations(&self) -> u64 {
        self.max_reorg_depth.saturating_add(CONFIRMATION_MARGIN)
    }
}

/// JSON-RPC rate limits (`[rpc_limits]`). Every client is keyed by IP (IPv6 by /64).
///
/// * `burst` / `per_sec`: the general budget, for every caller and every method
///   (per-method cost weights apply; `bbc_getWork` / `bbc_submitWork` cost 2).
/// * `mining_burst` / `mining_per_sec`: a **separate** budget used only for requests made
///   up entirely of `bbc_getWork` / `bbc_submitWork` from a loopback peer on a loopback
///   listener, and only when `rpc_allow_writes` is on (mining enabled). A local miner then
///   never competes with (or starves) other local clients, and remote callers stay on the
///   strict general budget (they cannot call the mining methods at all).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct RpcLimits {
    /// General bucket size (tokens). Default 100.
    pub burst: u32,
    /// General refill (tokens per second). Default 20.
    pub per_sec: u32,
    /// Max tracked clients (fail closed when full). Default 65,536.
    pub max_clients: usize,
    /// Local mining bucket size. Default 2,000.
    pub mining_burst: u32,
    /// Local mining refill per second. Default 1,000.
    pub mining_per_sec: u32,
    /// Max in-flight RPC requests. Default 256.
    pub max_concurrency: usize,
}

impl Default for RpcLimits {
    fn default() -> Self {
        RpcLimits {
            burst: 100,
            per_sec: 20,
            max_clients: 65_536,
            mining_burst: 2_000,
            mining_per_sec: 1_000,
            max_concurrency: 256,
        }
    }
}

impl RpcLimits {
    /// Range checks (no limit can be switched off with 0 or a huge value).
    pub fn validate(&self) -> Result<(), ConfigError> {
        range(self.burst, 1, 10_000, "rpc_limits.burst")?;
        range(self.per_sec, 1, 10_000, "rpc_limits.per_sec")?;
        range(self.max_clients, 16, 1_000_000, "rpc_limits.max_clients")?;
        range(self.mining_burst, 2, 100_000, "rpc_limits.mining_burst")?;
        range(self.mining_per_sec, 1, 50_000, "rpc_limits.mining_per_sec")?;
        range(self.max_concurrency, 1, 4_096, "rpc_limits.max_concurrency")?;
        if self.per_sec > self.burst {
            return Err(ConfigError::Range(
                "rpc_limits.per_sec above rpc_limits.burst",
            ));
        }
        if self.mining_per_sec > self.mining_burst {
            return Err(ConfigError::Range(
                "rpc_limits.mining_per_sec above rpc_limits.mining_burst",
            ));
        }
        Ok(())
    }

    /// The general limiter config.
    pub fn general(&self) -> bbc_rpc::ratelimit::RateConfig {
        bbc_rpc::ratelimit::RateConfig {
            burst: self.burst,
            per_sec: self.per_sec,
            max_clients: self.max_clients,
        }
    }

    /// The local-mining limiter config.
    pub fn mining(&self) -> bbc_rpc::ratelimit::RateConfig {
        bbc_rpc::ratelimit::RateConfig {
            burst: self.mining_burst,
            per_sec: self.mining_per_sec,
            // Loopback only: a handful of keys (127.0.0.0/8 addresses, ::1).
            max_clients: 1_024,
        }
    }
}

/// Built-in mainnet seed nodes (`host:port`, UDP/QUIC): the original project seed, the
/// EU public seed, and the NYC archive seed. Nodes that cannot reach one keep the others
/// and their own `connect` / `seeds`.
pub const MAINNET_SEEDS: &[&str] = &[
    "64.23.185.55:18645",
    "146.190.24.206:18645",
    "192.241.250.20:18645",
];

/// Built-in seeds for `network` (mainnet only; testnet and regtest have none, so a
/// rehearsal or devnet never dials the mainnet seed by accident).
pub fn default_seeds(network: &str) -> Vec<SocketAddr> {
    let list: &[&str] = match network {
        "mainnet" => MAINNET_SEEDS,
        _ => &[],
    };
    list.iter().filter_map(|s| s.parse().ok()).collect()
}

/// Node configuration.
#[derive(Clone, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct NodeConfig {
    /// `regtest` or `testnet` (mainnet does not exist and is refused).
    pub network: String,
    /// Data directory (`None`: in-memory store only).
    pub data_dir: Option<PathBuf>,
    /// Only `--print-genesis` sets this (never a config key): compute the mainnet genesis
    /// when timestamp and headline are pinned but the expected id is not yet written.
    #[serde(skip)]
    pub allow_unpinned_mainnet_genesis: bool,
    /// P2P (QUIC/UDP) bind address.
    pub p2p_bind: SocketAddr,
    /// JSON-RPC bind address (loopback by default; see bbc-rpc for public binds).
    pub rpc_bind: SocketAddr,
    /// Enable the RPC server.
    pub rpc: bool,
    /// Allow write methods (sendRawTransaction, submitWork).
    pub rpc_allow_writes: bool,
    /// RPC rate limits.
    pub rpc_limits: RpcLimits,
    /// Serve the read-only peer list (`admin_peers`, `GET /admin/peers`) to loopback
    /// callers without an admin token. Never served to remote callers. Default off.
    pub rpc_peer_list: bool,
    /// Grant loopback privileges on `rpc_bind` (default `true`). `false` is the
    /// proxied-listener mode (HoS E2R-a): no caller on `rpc_bind` is ever local, whatever
    /// its headers, so a reverse proxy in front of it cannot hand out mining, admin or the
    /// peer list. Run the operator's own calls on `rpc_operator_bind`.
    pub rpc_trust_loopback: bool,
    /// Second RPC listener for the operator (loopback only, never proxied), with loopback
    /// privileges: mining, `rpc_peer_list`, the mining budget. `None` (default): off. Only
    /// allowed together with `rpc_trust_loopback = false`.
    pub rpc_operator_bind: Option<SocketAddr>,
    /// Header that keys the proxied rate-limit bucket (HoS E3-b). Default
    /// `x-forwarded-for` (right-most entry). An `X-Real-IP`-only proxy must set this to
    /// `x-real-ip`; otherwise a client-supplied `X-Forwarded-For` chooses the bucket.
    pub rpc_proxy_client_header: String,
    /// Serve the operator chain-control methods `admin_invalidateBlock` /
    /// `admin_reconsiderBlock` (split recovery, docs/RUNBOOK-51.md) on the operator
    /// listener only. Default off; requires `rpc_operator_bind`. Never on `rpc_bind`, never
    /// over MCP, never to a caller with a proxy forwarding header.
    pub rpc_operator_methods: bool,
    /// MCP (Model Context Protocol) HTTP endpoint `POST /mcp` over this node's state.
    /// `None` (default): off. Must be a loopback address. Read tools mirror the RPC read
    /// methods; there are never signing, wallet or admin tools.
    pub mcp_bind: Option<SocketAddr>,
    /// Gas cap for one `bbc_call` view call (review W3-C). It runs under the chain lock,
    /// so it is kept well below the block gas limit. Default 5,000,000; 100,000..=30,000,000.
    pub rpc_call_gas_cap: u64,
    /// Max `gas_limit` of a tx that `bbc_simulate` / `bbc_estimateFee` will dry-run
    /// (review R2-4); larger ones are refused (`GasAboveSimulateCap`). It runs under the
    /// chain lock. Default 5,000,000; 100,000..=30,000,000.
    pub rpc_simulate_gas_cap: u64,
    /// Node-wide budget of gas per second for view execution under the chain lock
    /// (`bbc_call`, `bbc_simulate`, `bbc_estimateFee` with a tx), shared by every caller
    /// and transport (HoS W3-C). Each call reserves its gas cap up front and gets the
    /// unused part back; when the budget is spent, calls are refused (`busy` /
    /// `ViewGasBudgetExhausted`) instead of queueing on the lock, so rotating client
    /// addresses cannot keep the chain lock busy. Default 20,000,000 (one burst second);
    /// 1,000,000..=300,000,000 and at least both gas caps above.
    pub rpc_view_gas_per_sec: u64,
    /// Expose the MCP write tool (relay an already-signed tx). Default off; requires
    /// `rpc_allow_writes` too.
    pub mcp_allow_writes: bool,
    /// Allow `bbc_simulatePlan` for non-loopback / proxied callers. Default false:
    /// unsigned dry-runs skip signatures and stay loopback-only unless the operator
    /// opts in. Loopback callers (and MCP, which is loopback-only) may always use it.
    pub rpc_simulate_plan_remote: bool,
    /// Logging (`[log]`; env `BBC_LOG` / `BBC_LOG_FORMAT` override).
    pub log: crate::logging::LogConfig,
    /// Peers to always keep connected (exempt from the netgroup rule).
    pub connect: Vec<SocketAddr>,
    /// Seed addresses for the address manager (added to the network's built-in seeds,
    /// [`default_seeds`], unless `default_seeds = false`).
    pub seeds: Vec<SocketAddr>,
    /// Also use the network's built-in seeds (mainnet: the public seed nodes). Default
    /// `true`; set `false` on a private network or on the seed node itself.
    pub default_seeds: bool,
    /// Accept inbound connections.
    pub listen: bool,
    /// Optional checkpoint floor `(height, block id hex)`: no fork below it is accepted
    /// and a header at that height must have that id.
    pub checkpoint: Option<(u64, String)>,
    /// Release-pinned minimum cumulative chain work (hex, big-endian, up to 64 digits,
    /// optional `0x`). While the best header chain has less, the node is in IBD and
    /// presyncs headers before storing them (see `presync`). Absent = 0 (regtest).
    pub min_chain_work: Option<String>,
    /// Genesis timestamp override (part of the genesis id). `0` (default) = the network's
    /// pinned value (`bbc_types::params::*_GENESIS_TIMESTAMP`). An override is allowed on
    /// regtest and testnet (private devnets, e.g. a short live session); never on
    /// mainnet. See [`Self::genesis_time`].
    pub genesis_timestamp: u64,
    /// Regtest genesis allocations (bech32m address, decimal base units).
    pub genesis_alloc: Vec<(String, String)>,
    /// Node key seed (hex, 32 bytes) for a stable node id; random if absent.
    /// Never logged (the `Debug` impl redacts it).
    pub node_key_seed: Option<String>,
    /// Re-verify the PoW of every stored header at start-up instead of trusting headers
    /// at or below a verified persistent snapshot. Default off.
    pub recovery_full_pow: bool,
    /// Drop old block bodies and events, keeping headers, state snapshots and the newest
    /// [`Self::keep_blocks`] bodies. Default `false`: full archive from genesis (the
    /// setting seed and backup nodes must keep). Downloadable user nodes may set `true`.
    pub prune: bool,
    /// Newest finalized block bodies kept when [`Self::prune`] is true. `0` or
    /// `"archive"` means keep every body (archive mode). Default 0 (archive). When
    /// `prune = true` and this is 0, [`DEFAULT_KEEP_BLOCKS`] is used. Must sit above
    /// the retention floor ([`Self::prune_floor`]).
    #[serde(default, deserialize_with = "de_keep_blocks")]
    pub keep_blocks: u64,
    /// Limits.
    pub limits: Limits,
}

impl Default for NodeConfig {
    fn default() -> Self {
        NodeConfig {
            network: "regtest".into(),
            data_dir: None,
            allow_unpinned_mainnet_genesis: false,
            p2p_bind: SocketAddr::from(([127, 0, 0, 1], 18_645)),
            rpc_bind: SocketAddr::from(([127, 0, 0, 1], 8_645)),
            rpc: true,
            rpc_allow_writes: false,
            rpc_limits: RpcLimits::default(),
            rpc_peer_list: false,
            rpc_trust_loopback: true,
            rpc_operator_bind: None,
            rpc_proxy_client_header: bbc_rpc::server::DEFAULT_PROXY_CLIENT_HEADER.into(),
            rpc_operator_methods: false,
            mcp_bind: None,
            rpc_call_gas_cap: 5_000_000,
            rpc_simulate_gas_cap: 5_000_000,
            rpc_view_gas_per_sec: 20_000_000,
            mcp_allow_writes: false,
            rpc_simulate_plan_remote: false,
            log: crate::logging::LogConfig::default(),
            connect: Vec::new(),
            seeds: Vec::new(),
            default_seeds: true,
            listen: true,
            checkpoint: None,
            min_chain_work: None,
            genesis_timestamp: 0, // the network's pinned value
            genesis_alloc: Vec::new(),
            node_key_seed: None,
            recovery_full_pow: false,
            prune: false,
            keep_blocks: 0,
            limits: Limits::default(),
        }
    }
}

/// Accept `keep_blocks` as an integer or the string `"archive"` (stored as 0).
fn de_keep_blocks<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum V {
        N(u64),
        S(String),
    }
    match V::deserialize(d)? {
        V::N(n) => Ok(n),
        V::S(s) if s.eq_ignore_ascii_case("archive") => Ok(0),
        V::S(_) => Err(serde::de::Error::custom(
            "keep_blocks must be an integer or \"archive\"",
        )),
    }
}

impl std::fmt::Debug for NodeConfig {
    /// Redacts `node_key_seed` (a secret: it is the node's long-term identity key).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeConfig")
            .field("network", &self.network)
            .field("data_dir", &self.data_dir)
            .field("p2p_bind", &self.p2p_bind)
            .field("rpc_bind", &self.rpc_bind)
            .field("rpc", &self.rpc)
            .field("rpc_allow_writes", &self.rpc_allow_writes)
            .field("rpc_limits", &self.rpc_limits)
            .field("rpc_peer_list", &self.rpc_peer_list)
            .field("rpc_trust_loopback", &self.rpc_trust_loopback)
            .field("rpc_operator_bind", &self.rpc_operator_bind)
            .field("rpc_proxy_client_header", &self.rpc_proxy_client_header)
            .field("rpc_operator_methods", &self.rpc_operator_methods)
            .field("mcp_bind", &self.mcp_bind)
            .field("rpc_call_gas_cap", &self.rpc_call_gas_cap)
            .field("rpc_simulate_gas_cap", &self.rpc_simulate_gas_cap)
            .field("rpc_view_gas_per_sec", &self.rpc_view_gas_per_sec)
            .field("mcp_allow_writes", &self.mcp_allow_writes)
            .field("rpc_simulate_plan_remote", &self.rpc_simulate_plan_remote)
            .field("log", &self.log)
            .field("connect", &self.connect)
            .field("seeds", &self.seeds)
            .field("default_seeds", &self.default_seeds)
            .field("listen", &self.listen)
            .field("checkpoint", &self.checkpoint)
            .field("min_chain_work", &self.min_chain_work)
            .field("genesis_timestamp", &self.genesis_timestamp)
            .field("genesis_alloc", &self.genesis_alloc.len())
            .field(
                "node_key_seed",
                &self.node_key_seed.as_ref().map(|_| "<redacted>"),
            )
            .field("recovery_full_pow", &self.recovery_full_pow)
            .field("prune", &self.prune)
            .field("keep_blocks", &self.keep_blocks)
            .field("limits", &self.limits)
            .finish()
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
    #[error("unsupported network {0:?} (use regtest, testnet or mainnet)")]
    Network(String),
    /// Mainnet is not launched: this build does not pin the full mainnet genesis
    /// (timestamp and headline, `bbc_types::params::mainnet_launched`).
    #[error(
        "mainnet is not launched in this build: its genesis (timestamp, headline and genesis id) is not pinned (docs/BETA-MAINNET-CHECKLIST.md)"
    )]
    MainnetNotPinned,
    /// A testnet config still sets the pre-regenesis genesis timestamp (PB-10).
    #[error(
        "testnet genesis_timestamp = {0} is the retired pre-regenesis value; the testnet was reset (regenesis). Remove genesis_timestamp from the config (0 = the release's pinned genesis) and start with an empty data dir"
    )]
    RetiredTestnetGenesis(u64),
}

fn range<T: PartialOrd>(v: T, lo: T, hi: T, what: &'static str) -> Result<(), ConfigError> {
    // Written so that an unordered value (a NaN rate from TOML `nan`) is out of range:
    // a NaN token-bucket rate would otherwise disable the limit.
    if !(v >= lo && v <= hi) {
        return Err(ConfigError::Range(what));
    }
    Ok(())
}

/// A TOML parse error without the source snippet the `toml` crate prints (N4: a typo on
/// the `node_key_seed` line would otherwise echo the seed to stderr / the journal). Only
/// the line, column and the parser's message are kept; the message is dropped when the
/// offending line mentions `node_key_seed`, and any long hex run in it is redacted.
fn parse_error(src: &str, e: &toml::de::Error) -> String {
    let Some(span) = e.span() else {
        return redact_hex(e.message());
    };
    let before = src.get(..span.start).unwrap_or(src);
    let line_no = before.matches('\n').count().saturating_add(1);
    let col = before
        .rsplit('\n')
        .next()
        .map_or(0, |l| l.chars().count())
        .saturating_add(1);
    let line = src.lines().nth(line_no.saturating_sub(1)).unwrap_or("");
    let span_text = src.get(span.clone()).unwrap_or("");
    if line.contains("node_key_seed") || span_text.contains("node_key_seed") {
        return format!(
            "line {line_no}, column {col}: invalid node_key_seed line (value redacted)"
        );
    }
    format!("line {line_no}, column {col}: {}", redact_hex(e.message()))
}

/// Replace every run of 16+ hex digits with `<redacted>`.
fn redact_hex(m: &str) -> String {
    let mut out = String::with_capacity(m.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.len() >= 16 {
            out.push_str("<redacted>");
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for ch in m.chars() {
        if ch.is_ascii_hexdigit() {
            run.push(ch);
        } else {
            flush(&mut run, &mut out);
            out.push(ch);
        }
    }
    flush(&mut run, &mut out);
    out
}

impl NodeConfig {
    /// Parse and validate TOML.
    pub fn from_toml(s: &str) -> Result<NodeConfig, ConfigError> {
        Self::from_toml_for(s, None)
    }

    /// [`Self::from_toml`] with the command line's `--network` applied BEFORE the
    /// per-network defaults are resolved: an absent `limits.max_reorg_depth` becomes the
    /// final network's default (testnet/mainnet 100), an explicit value is never changed.
    pub fn from_toml_for(
        s: &str,
        network_override: Option<&str>,
    ) -> Result<NodeConfig, ConfigError> {
        let c: NodeConfig =
            toml::from_str(s).map_err(|e| ConfigError::Parse(parse_error(s, &e)))?;
        Self::finish_parse(c, s, network_override, false)
    }

    /// [`Self::from_toml_for`] for `--print-genesis`: mainnet is accepted as soon as its
    /// timestamp and headline are pinned, before `MAINNET_GENESIS_ID` is written. Nothing is
    /// started or written by `--print-genesis`.
    pub fn from_toml_for_print_genesis(
        s: &str,
        network_override: Option<&str>,
    ) -> Result<NodeConfig, ConfigError> {
        let c: NodeConfig =
            toml::from_str(s).map_err(|e| ConfigError::Parse(parse_error(s, &e)))?;
        Self::finish_parse(c, s, network_override, true)
    }

    fn finish_parse(
        mut c: NodeConfig,
        s: &str,
        network_override: Option<&str>,
        print_genesis: bool,
    ) -> Result<NodeConfig, ConfigError> {
        c.allow_unpinned_mainnet_genesis = print_genesis;
        if let Some(n) = network_override {
            c.network = n.to_string();
        }
        // Per-network default for the reorg guard when the key is absent (the struct
        // default is the regtest value). Parsing succeeded above, so this re-parse does too.
        let set = toml::from_str::<toml::Table>(s)
            .ok()
            .and_then(|t| t.get("limits").cloned())
            .and_then(|l| l.get("max_reorg_depth").cloned())
            .is_some();
        if !set {
            c.limits.max_reorg_depth = default_max_reorg_depth(&c.network);
        }
        c.validate()?;
        Ok(c)
    }

    /// Mainnet is usable: launched, or (`--print-genesis` only) its genesis is defined.
    fn mainnet_allowed(&self) -> bool {
        use bbc_types::params as p;
        p::mainnet_launched()
            || (self.allow_unpinned_mainnet_genesis && p::mainnet_genesis_defined())
    }

    /// Chain parameters for the configured network. `mainnet` only once a release pins
    /// its genesis ([`bbc_types::params::MAINNET_GENESIS_TIMESTAMP`]).
    pub fn params(&self) -> Result<bbc_types::params::ChainParams, ConfigError> {
        match self.network.as_str() {
            "regtest" => Ok(bbc_types::params::ChainParams::regtest()),
            "testnet" => Ok(bbc_types::params::ChainParams::testnet()),
            "mainnet" if self.mainnet_allowed() => Ok(bbc_types::params::ChainParams::mainnet()),
            "mainnet" => Err(ConfigError::MainnetNotPinned),
            other => Err(ConfigError::Network(other.to_string())),
        }
    }

    /// Effective genesis timestamp: the override, else the network's pinned value.
    pub fn genesis_time(&self) -> Result<u64, ConfigError> {
        use bbc_types::params as p;
        match (self.network.as_str(), self.genesis_timestamp) {
            ("mainnet", 0) => p::MAINNET_GENESIS_TIMESTAMP
                .filter(|_| self.mainnet_allowed())
                .ok_or(ConfigError::MainnetNotPinned),
            ("mainnet", _) => Err(ConfigError::Range(
                "genesis_timestamp cannot be overridden on mainnet",
            )),
            ("testnet", 0) => Ok(p::TESTNET_GENESIS_TIMESTAMP),
            ("regtest", 0) => Ok(p::REGTEST_GENESIS_TIMESTAMP),
            ("testnet", p::RETIRED_TESTNET_GENESIS_TIMESTAMP) => Err(
                ConfigError::RetiredTestnetGenesis(p::RETIRED_TESTNET_GENESIS_TIMESTAMP),
            ),
            ("testnet" | "regtest", t) => Ok(t),
            (other, _) => Err(ConfigError::Network(other.to_string())),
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

    /// Archive mode: every block body from genesis is kept. Seed and backup nodes stay
    /// here. `prune = false` (the default) or `keep_blocks = 0` / `"archive"`.
    pub fn archive_mode(&self) -> bool {
        !self.prune
    }

    /// Bodies retained in pruned mode (`0` in archive mode).
    pub fn effective_keep_blocks(&self) -> u64 {
        if !self.prune {
            0
        } else if self.keep_blocks == 0 {
            DEFAULT_KEEP_BLOCKS
        } else {
            self.keep_blocks
        }
    }

    /// Minimum safe `keep_blocks`: above reorg depth, coinbase maturity, snapshot
    /// coverage and recommended confirmations, plus one snapshot interval of bodies
    /// so start-up can replay the tail above the newest snapshot.
    pub fn prune_floor(&self) -> Result<u64, ConfigError> {
        let maturity = self.params()?.coinbase_maturity;
        let l = &self.limits;
        let kept = u64::try_from(l.state_snapshots_kept).unwrap_or(1);
        let snap = l.state_snapshot_interval.saturating_mul(kept);
        Ok(l.max_reorg_depth
            .max(maturity)
            .max(snap)
            .max(l.recommended_confirmations())
            .saturating_add(l.state_snapshot_interval))
    }

    /// Apply `--archive` / `--prune` / `--keep-blocks` after the file is parsed.
    pub fn apply_cli_storage(
        &mut self,
        archive: bool,
        prune: bool,
        keep_blocks: Option<u64>,
    ) -> Result<(), ConfigError> {
        if archive && prune {
            return Err(ConfigError::Range(
                "--archive and --prune cannot be combined",
            ));
        }
        if archive {
            self.prune = false;
            self.keep_blocks = 0;
        }
        if prune {
            self.prune = true;
        }
        if let Some(n) = keep_blocks {
            self.keep_blocks = n;
            if n > 0 {
                self.prune = true;
            } else if !prune {
                self.prune = false;
            }
        }
        self.validate()
    }

    /// Seeds the address manager starts from: `seeds`, then the network's built-in
    /// [`default_seeds`] (unless `default_seeds = false`), without duplicates.
    pub fn effective_seeds(&self) -> Vec<SocketAddr> {
        let mut v = self.seeds.clone();
        if self.default_seeds {
            for s in default_seeds(&self.network) {
                if !v.contains(&s) {
                    v.push(s);
                }
            }
        }
        v
    }

    /// Reject out-of-range limits (no limit can be disabled by setting it to 0 or huge).
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.params()?;
        self.genesis_time()?;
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
        range(
            l.max_fork_header_depth,
            1,
            100_000,
            "limits.max_fork_header_depth",
        )?;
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
            l.ibd_blocks_in_flight_per_peer,
            16,
            128,
            "limits.ibd_blocks_in_flight_per_peer",
        )?;
        range(l.ibd_inflight_global, 16, 256, "limits.ibd_inflight_global")?;
        range(
            l.peer_serve_bytes_per_sec,
            1e4,
            1e10,
            "limits.peer_serve_bytes_per_sec",
        )?;
        range(
            l.getheaders_idle_secs,
            10,
            600,
            "limits.getheaders_idle_secs",
        )?;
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
        range(
            l.state_snapshot_interval,
            16,
            1_000_000,
            "limits.state_snapshot_interval",
        )?;
        range(l.state_snapshots_kept, 1, 16, "limits.state_snapshots_kept")?;
        if self.prune {
            if self.keep_blocks == 0 {
                // filled in below after the floor is known: treated as DEFAULT_KEEP_BLOCKS
            }
            let keep = self.effective_keep_blocks();
            range(keep, 1, MAX_KEEP_BLOCKS, "keep_blocks")?;
            let floor = self.prune_floor()?;
            if keep < floor {
                return Err(ConfigError::Range(
                    "keep_blocks below the prune retention floor (max of max_reorg_depth, coinbase_maturity, snapshot coverage, recommended confirmations, plus one snapshot interval)",
                ));
            }
        } else if self.keep_blocks > MAX_KEEP_BLOCKS {
            return Err(ConfigError::Range("keep_blocks"));
        }
        if self.connect.len() > 64 || self.seeds.len() > 1_024 || self.genesis_alloc.len() > 10_000
        {
            return Err(ConfigError::Range("connect / seeds / genesis_alloc length"));
        }
        // The RPC server refuses a non-loopback bind; public RPC goes only through a
        // same-host proxy in proxied-listener mode (docs/NODE.md, "Public RPC");
        // refuse it here so the node fails at start-up with a config error instead of
        // printing its status line and then exiting when the listener is refused (e2e A5).
        if self.rpc && !self.rpc_bind.ip().is_loopback() {
            return Err(ConfigError::Range(
                "rpc_bind must be a loopback address (public RPC: proxied-listener mode behind a same-host proxy; see docs/NODE.md)",
            ));
        }
        if let Some(op) = self.rpc_operator_bind {
            if !op.ip().is_loopback() {
                return Err(ConfigError::Range(
                    "rpc_operator_bind must be a loopback address",
                ));
            }
            if self.rpc_trust_loopback || !self.rpc {
                return Err(ConfigError::Range(
                    "rpc_operator_bind needs rpc = true and rpc_trust_loopback = false",
                ));
            }
            if op == self.rpc_bind || self.mcp_bind == Some(op) {
                return Err(ConfigError::Range(
                    "rpc_operator_bind must differ from rpc_bind and mcp_bind",
                ));
            }
        }
        if bbc_rpc::server::parse_proxy_client_header(&self.rpc_proxy_client_header).is_none() {
            return Err(ConfigError::Range(
                "rpc_proxy_client_header must be a client-address header (x-forwarded-for, x-real-ip, forwarded, ...; see docs/NODE.md)",
            ));
        }
        if self.rpc_operator_methods && self.rpc_operator_bind.is_none() {
            return Err(ConfigError::Range(
                "rpc_operator_methods needs rpc_operator_bind (operator methods are served only on the operator listener)",
            ));
        }
        if self.network != "regtest" && !self.genesis_alloc.is_empty() {
            return Err(ConfigError::Range("genesis_alloc is regtest-only"));
        }
        range(
            self.rpc_call_gas_cap,
            100_000,
            30_000_000,
            "rpc_call_gas_cap",
        )?;
        range(
            self.rpc_simulate_gas_cap,
            100_000,
            30_000_000,
            "rpc_simulate_gas_cap",
        )?;
        range(
            self.rpc_view_gas_per_sec,
            1_000_000,
            300_000_000,
            "rpc_view_gas_per_sec",
        )?;
        if self.rpc_view_gas_per_sec < self.rpc_call_gas_cap.max(self.rpc_simulate_gas_cap) {
            return Err(ConfigError::Range(
                "rpc_view_gas_per_sec must be at least rpc_call_gas_cap and rpc_simulate_gas_cap",
            ));
        }
        if self.mcp_bind.is_some_and(|a| !a.ip().is_loopback()) {
            return Err(ConfigError::Range("mcp_bind must be a loopback address"));
        }
        if self.mcp_allow_writes && (self.mcp_bind.is_none() || !self.rpc_allow_writes) {
            return Err(ConfigError::Range(
                "mcp_allow_writes needs mcp_bind and rpc_allow_writes",
            ));
        }
        self.rpc_limits.validate()?;
        self.log.validate().map_err(ConfigError::Range)?;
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
    fn reorg_guard_defaults_per_network() {
        // Absent key: per-network default.
        let t = NodeConfig::from_toml("network = \"testnet\"\n").unwrap();
        assert_eq!(t.limits.max_reorg_depth, DEFAULT_MAX_REORG_DEPTH);
        assert_eq!(t.limits.recommended_confirmations(), 120);
        assert_eq!(t.limits.header_depth(), 1_000);
        let r = NodeConfig::from_toml("network = \"regtest\"\n").unwrap();
        assert_eq!(r.limits.max_reorg_depth, REGTEST_MAX_REORG_DEPTH);
        assert_eq!(
            NodeConfig::from_toml("").unwrap().limits.max_reorg_depth,
            1_000
        );
        // Explicit key wins, on any network.
        let t = NodeConfig::from_toml("network = \"testnet\"\n[limits]\nmax_reorg_depth = 300\n")
            .unwrap();
        assert_eq!(t.limits.max_reorg_depth, 300);
        let r = NodeConfig::from_toml("[limits]\nmax_reorg_depth = 4\n").unwrap();
        assert_eq!(r.limits.max_reorg_depth, 4);
        // `--network` is applied before the default is resolved; explicit values stay.
        let o = NodeConfig::from_toml_for("", Some("testnet")).unwrap();
        assert_eq!(o.limits.max_reorg_depth, DEFAULT_MAX_REORG_DEPTH);
        let o = NodeConfig::from_toml_for("network = \"regtest\"\n", Some("testnet")).unwrap();
        assert_eq!(o.limits.max_reorg_depth, DEFAULT_MAX_REORG_DEPTH);
        let o =
            NodeConfig::from_toml_for("[limits]\nmax_reorg_depth = 30\n", Some("testnet")).unwrap();
        assert_eq!(o.limits.max_reorg_depth, 30);
        let o = NodeConfig::from_toml_for("network = \"testnet\"\n", Some("regtest")).unwrap();
        assert_eq!(o.limits.max_reorg_depth, REGTEST_MAX_REORG_DEPTH);
        // The header bound never undercuts the guard.
        let big = NodeConfig::from_toml("[limits]\nmax_reorg_depth = 5000\n").unwrap();
        assert_eq!(big.limits.header_depth(), 5_000);
        // A 100-block guard is below coinbase maturity and the confirmation count above it.
        let p = bbc_types::params::ChainParams::testnet();
        assert!(DEFAULT_MAX_REORG_DEPTH < p.coinbase_maturity);
        assert!(t.limits.recommended_confirmations() > t.limits.max_reorg_depth);
        assert!(NodeConfig::from_toml("[limits]\nmax_fork_header_depth = 0").is_err());
    }

    #[test]
    fn operator_methods_need_the_operator_listener() {
        assert!(NodeConfig::from_toml("rpc_operator_methods = true\n").is_err());
        let ok = NodeConfig::from_toml(
            "rpc_operator_methods = true\nrpc_trust_loopback = false\nrpc_operator_bind = \"127.0.0.1:18646\"\n",
        )
        .unwrap();
        assert!(ok.rpc_operator_methods);
        assert!(!NodeConfig::default().rpc_operator_methods);
    }

    #[test]
    fn mainnet_has_the_project_seed_and_others_none() {
        let seeds: Vec<SocketAddr> = [
            "64.23.185.55:18645",
            "146.190.24.206:18645",
            "192.241.250.20:18645",
        ]
        .into_iter()
        .map(|s| s.parse().unwrap())
        .collect();
        assert_eq!(default_seeds("mainnet"), seeds);
        assert!(default_seeds("testnet").is_empty() && default_seeds("regtest").is_empty());
        let m = NodeConfig {
            network: "mainnet".into(),
            seeds: vec![
                "64.23.185.55:18645".parse().unwrap(),
                "10.0.0.1:18645".parse().unwrap(),
            ],
            ..NodeConfig::default()
        };
        assert_eq!(m.effective_seeds().len(), 4); // no duplicate of the first seed
        let off = NodeConfig {
            network: "mainnet".into(),
            default_seeds: false,
            ..NodeConfig::default()
        };
        assert!(off.effective_seeds().is_empty());
        let t = NodeConfig::from_toml("network = \"testnet\"\ndefault_seeds = false").unwrap();
        assert!(!t.default_seeds);
    }

    #[test]
    fn genesis_time_is_pinned_per_network() {
        use bbc_types::params as p;
        let r = NodeConfig::from_toml("network = \"regtest\"").unwrap();
        assert_eq!(r.genesis_time().unwrap(), p::REGTEST_GENESIS_TIMESTAMP);
        let t = NodeConfig::from_toml("network = \"testnet\"").unwrap();
        // Pre-beta regenesis (W3R3-a / F6): 2026-12-08T00:00:00Z, not the old 2026-01-01.
        assert_eq!(t.genesis_time().unwrap(), 1_796_688_000);
        assert_ne!(p::TESTNET_GENESIS_TIMESTAMP, p::REGTEST_GENESIS_TIMESTAMP);
        // Private devnets may override on testnet / regtest.
        let d =
            NodeConfig::from_toml("network = \"testnet\"\ngenesis_timestamp = 1800000000").unwrap();
        assert_eq!(d.genesis_time().unwrap(), 1_800_000_000);
        // Never on mainnet. Mainnet has its pinned timestamp, but it starts only once the
        // headline and id are pinned too.
        assert!(p::MAINNET_GENESIS_TIMESTAMP.is_some());
        let mn = NodeConfig {
            network: "mainnet".into(),
            ..NodeConfig::default()
        };
        if p::mainnet_launched() {
            assert_eq!(
                Some(mn.genesis_time().unwrap()),
                p::MAINNET_GENESIS_TIMESTAMP
            );
        } else {
            assert_eq!(mn.genesis_time(), Err(ConfigError::MainnetNotPinned));
        }
        let m = NodeConfig {
            network: "mainnet".into(),
            genesis_timestamp: 1_800_000_000,
            ..NodeConfig::default()
        };
        assert!(m.genesis_time().is_err());
    }

    /// PB-10: the retired testnet genesis (the old default, 1767225600) is refused on testnet
    /// with the regenesis message; regtest legitimately uses that value; other overrides stay.
    #[test]
    fn retired_testnet_genesis_is_refused() {
        let t = "network = \"testnet\"\ngenesis_timestamp = 1767225600";
        let e = NodeConfig::from_toml(t).unwrap_err();
        assert_eq!(e, ConfigError::RetiredTestnetGenesis(1_767_225_600));
        assert!(e.to_string().contains("regenesis"), "{e}");
        let cfg = NodeConfig {
            network: "testnet".into(),
            genesis_timestamp: 1_767_225_600,
            ..NodeConfig::default()
        };
        assert!(cfg.validate().is_err() && cfg.genesis_time().is_err());
        assert!(
            NodeConfig::from_toml("network = \"regtest\"\ngenesis_timestamp = 1767225600").is_ok()
        );
        assert!(
            NodeConfig::from_toml("network = \"testnet\"\ngenesis_timestamp = 1767225601").is_ok()
        );
    }

    #[test]
    fn bad_values_and_unknown_keys_rejected() {
        // Mainnet is refused until this build pins its whole genesis (time and headline).
        if !bbc_types::params::mainnet_launched() {
            assert!(matches!(
                NodeConfig::from_toml("network = \"mainnet\""),
                Err(ConfigError::MainnetNotPinned)
            ));
        } else {
            assert!(NodeConfig::from_toml("network = \"mainnet\"").is_ok());
        }
        assert!(matches!(
            NodeConfig::from_toml("network = \"devnet\""),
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

    #[test]
    fn rpc_limits_log_and_snapshot_settings_are_bounded() {
        let c = NodeConfig::from_toml(
            "rpc_peer_list = true\n[rpc_limits]\nburst = 50\nper_sec = 10\nmining_burst = 500\nmining_per_sec = 250\n[log]\nfilter = \"warn,bbc_node::net=debug\"\nformat = \"json\"\n[limits]\nstate_snapshot_interval = 100\nstate_snapshots_kept = 3\n",
        )
        .unwrap();
        assert!(c.rpc_peer_list);
        assert_eq!(c.rpc_limits.general().burst, 50);
        assert_eq!(c.rpc_limits.mining().per_sec, 250);
        assert_eq!(c.log.format, "json");
        assert_eq!(c.limits.state_snapshot_interval, 100);
        for bad in [
            "[rpc_limits]\nper_sec = 0",
            "[rpc_limits]\nburst = 0",
            "[rpc_limits]\nburst = 1000000",
            "[rpc_limits]\nmining_per_sec = 0",
            "[rpc_limits]\nmining_per_sec = 100000",
            "[rpc_limits]\nburst = 10\nper_sec = 20",
            "[rpc_limits]\nmax_clients = 0",
            "[rpc_limits]\nunknown = 1",
            "[log]\nfilter = \"loud\"",
            "[log]\nformat = \"xml\"",
            "[limits]\nstate_snapshot_interval = 0",
            "[limits]\nstate_snapshots_kept = 0",
        ] {
            assert!(NodeConfig::from_toml(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn prune_defaults_to_archive_and_enforces_the_floor() {
        let c = NodeConfig::from_toml("").unwrap();
        assert!(c.archive_mode());
        assert_eq!(c.effective_keep_blocks(), 0);
        let c = NodeConfig::from_toml("prune = false\nkeep_blocks = \"archive\"\n").unwrap();
        assert!(c.archive_mode());
        let c = NodeConfig::from_toml(
            "network = \"regtest\"\nprune = true\nkeep_blocks = 10000\n[limits]\nmax_reorg_depth = 8\nstate_snapshot_interval = 16\n",
        )
        .unwrap();
        assert!(!c.archive_mode());
        assert_eq!(c.effective_keep_blocks(), 10_000);
        assert!(c.prune_floor().unwrap() < 10_000);
        assert!(NodeConfig::from_toml("prune = true\nkeep_blocks = 2\n").is_err());
        let mut c = NodeConfig::from_toml("network = \"regtest\"\n").unwrap();
        c.apply_cli_storage(false, true, Some(10_000)).unwrap();
        assert!(c.prune);
        assert_eq!(c.effective_keep_blocks(), 10_000);
        c.apply_cli_storage(true, false, None).unwrap();
        assert!(c.archive_mode());
    }

    #[test]
    fn non_loopback_rpc_bind_is_a_config_error() {
        // e2e A5: such a node used to print its status line and then die when the RPC
        // server refused the public bind.
        let e = NodeConfig::from_toml("rpc_bind = \"10.0.0.5:8645\"\n").unwrap_err();
        assert!(e.to_string().contains("loopback"), "{e}");
        assert!(NodeConfig::from_toml("rpc_bind = \"0.0.0.0:8645\"").is_err());
        assert!(NodeConfig::from_toml("rpc_bind = \"127.0.0.1:1\"").is_ok());
        assert!(NodeConfig::from_toml("rpc_bind = \"[::1]:1\"").is_ok());
        // RPC off: the bind address is unused
        assert!(NodeConfig::from_toml("rpc = false\nrpc_bind = \"10.0.0.5:1\"").is_ok());
    }

    #[test]
    fn debug_never_shows_the_node_key_seed() {
        let seed = "ab".repeat(32);
        let c = NodeConfig {
            node_key_seed: Some(seed.clone()),
            ..NodeConfig::default()
        };
        let d = format!("{c:?}");
        assert!(!d.contains(&seed) && !d.contains("abab"), "{d}");
        assert!(d.contains("<redacted>"));
    }

    #[test]
    fn parse_error_never_echoes_the_seed() {
        let seed = "ab".repeat(32);
        for src in [
            format!("node_key_seed = \"{seed}\nlisten = true\n"),
            format!("listen = true\nnode_key_seed = {seed}\n"),
            format!("node_key_seed = \"{seed}\"\nlisten = 5 5\n"),
            format!("[limits]\nnode_key_seed = [\"{seed}\"]\n"),
        ] {
            let e = NodeConfig::from_toml(&src).unwrap_err();
            let m = format!("{e} {e:?}");
            assert!(!m.contains(&seed[..16]), "{m}");
            assert!(m.contains("line "), "{m}");
        }
        let e = NodeConfig::from_toml("listen = maybe\n").unwrap_err();
        assert!(format!("{e}").contains("line 1, column 10"), "{e}");
    }
}
