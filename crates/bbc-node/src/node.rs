//! The node: chain manager + PoW gate + verifier pool + mining templates + events.

use crate::chain::{Activation, AdmitError, BlockReject, ChainManager, HeaderPlan, HeaderReject};
use crate::config::NodeConfig;
use crate::net::NetState;
use crate::powgate::{HeaderVerifier, PowGate, VerifyError, oracle_for};
use crate::presync::{Accepted, Phase, Presync};
use crate::store::{ChainStore, FileStore, MemStore};
use bbc_consensus::chain::InsertOutcome;
use bbc_crypto::hash::{tagged_hash, tags};
use bbc_p2p::codec::{Hello, PROTOCOL_VERSION, network_byte};
use bbc_p2p::handshake::{NodeId, NodeIdentity};
use bbc_pow::PowAlgorithm;
use bbc_types::{Address, Block, BlockHeader, Hash32, SignedTx};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::broadcast;

/// Header-vs-tip gap (blocks) above which [`Node::catching_up`] holds back tip announcements.
pub const CATCH_UP_SLACK: u64 = 2;

/// Things peers should hear about.
#[derive(Clone, Debug)]
pub enum Event {
    /// New active tip (after its body executed). `from` is the peer key that delivered the
    /// block that became the tip: it already has that header, so it is not told about it
    /// again (PB-02: the echo cost the serving peer a message token per synced block).
    Tip(Box<BlockHeader>, Option<u64>),
    /// A tx entered the mempool (`from` = peer key that sent it, if any).
    Tx {
        /// wtxid.
        wtxid: Hash32,
        /// Origin peer.
        from: Option<u64>,
    },
}

/// Outcome of processing one header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeaderOutcome {
    /// Already stored.
    Known,
    /// Inserted.
    Added(InsertOutcome),
    /// Refused before PoW.
    Rejected(HeaderReject),
    /// PoW invalid (ban).
    PowInvalid,
    /// Verifier queue full (dropped, not scored).
    Busy,
}

/// The local pseudo-peer key (mining, RPC, recovery).
pub const LOCAL_PEER: u64 = 0;

/// Seconds since the Unix epoch.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The node.
pub struct Node {
    /// Configuration.
    pub cfg: NodeConfig,
    /// Chain (lock never held across `.await`).
    pub chain: Mutex<ChainManager>,
    /// PoW gate.
    pub gate: PowGate,
    /// Verifier pool.
    pub verifier: HeaderVerifier,
    /// Node identity (ML-DSA-65).
    pub identity: NodeIdentity,
    /// Event bus.
    pub events: broadcast::Sender<Event>,
    /// Network state.
    pub net: Mutex<NetState>,
    templates: Mutex<VecDeque<(Hash32, Block)>>,
    hello_nonce: u64,
    shutdown: tokio::sync::watch::Sender<bool>,
    /// The IBD sync slot (lock order: `presync` before `chain`; never with `net`).
    presync: Mutex<Option<Presync>>,
    /// Peers whose chain ended below `min_chain_work` recently (not re-chosen for a while).
    presync_skip: Mutex<VecDeque<(NodeId, std::time::Instant)>>,
    /// Start-up recovery report and its duration (set once by `Node::new`).
    recovery: std::sync::OnceLock<(crate::chain::Recovery, std::time::Duration)>,
    /// View-execution gas budget shared by RPC and MCP (HoS W3-C).
    pub view_gas: ViewGasBudget,
}

/// Node-wide token bucket of view gas per second (HoS W3-C): `bbc_call` and dry runs
/// execute under the chain lock, so their total gas, not just the per-call cap and the
/// per-IP rate, is bounded. Capacity is one second of refill. Shared by every RPC
/// listener and MCP because it lives on the [`Node`].
#[derive(Debug)]
pub struct ViewGasBudget {
    per_sec: u64,
    state: Mutex<(u64, std::time::Instant)>,
}

impl ViewGasBudget {
    /// A full bucket of `per_sec` gas.
    pub fn new(per_sec: u64) -> Self {
        ViewGasBudget {
            per_sec,
            state: Mutex::new((per_sec, std::time::Instant::now())),
        }
    }

    /// Reserve `gas`; `false` (nothing taken) when the bucket holds less.
    pub fn take(&self, gas: u64) -> bool {
        let mut g = lock(&self.state);
        let now = std::time::Instant::now();
        let ms = u64::try_from(now.saturating_duration_since(g.1).as_millis()).unwrap_or(u64::MAX);
        let refill = u128::from(self.per_sec)
            .saturating_mul(u128::from(ms))
            .checked_div(1_000)
            .unwrap_or(0);
        let refill = u64::try_from(refill).unwrap_or(u64::MAX);
        if refill > 0 {
            g.0 = g.0.saturating_add(refill).min(self.per_sec);
            g.1 = now;
        }
        if g.0 < gas {
            return false;
        }
        g.0 = g.0.saturating_sub(gas);
        true
    }

    /// Give back the unused part of a reservation.
    pub fn refund(&self, gas: u64) {
        let mut g = lock(&self.state);
        g.0 = g.0.saturating_add(gas).min(self.per_sec);
    }
}

/// Outcome of one header offered to the IBD presync.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PresyncOutcome {
    /// This peer does not hold the presync slot (or it is in redownload): not handled.
    NotSyncPeer,
    /// Validated, not stored; keep going.
    Continue,
    /// The presynced chain has `min_chain_work`: redownload it now.
    Reached,
    /// Does not connect to the presynced chain (or to anything we store).
    NonConnecting,
    /// Refused before PoW (`provable()` says whether to score).
    Rejected(HeaderReject),
    /// PoW invalid (ban).
    PowInvalid,
    /// Verifier queue full.
    Busy,
}

/// How long a peer whose chain ended below `min_chain_work` is not chosen again.
pub const PRESYNC_SKIP: std::time::Duration = std::time::Duration::from_secs(600);

/// Startup errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NodeError {
    /// Bad configuration.
    #[error("{0}")]
    Config(String),
}

fn parse_seed(s: &str) -> Option<[u8; 32]> {
    let b = hex::decode(s).ok()?;
    <[u8; 32]>::try_from(b.as_slice()).ok()
}

/// Hard-coded release checkpoint per network `(height, block id hex)`, used when the
/// config sets none. Empty until the public testnet is restarted for good (F6): each
/// release then pins a recent block of the honest chain here (no online signing key; the
/// release itself is the signature). See docs/RUNBOOK-51.md.
pub fn release_checkpoint(network: &str) -> Option<(u64, &'static str)> {
    RELEASE_CHECKPOINTS
        .iter()
        .find(|(n, _, _)| *n == network)
        .map(|(_, h, id)| (*h, *id))
}

/// `(network, height, block id hex)` entries pinned at release time.
///
/// Mainnet: height 22,338 / `27987151…befc`, the pin the three seeds already run.
/// Deeply buried versus the ~40,731 tip at the 2026-12-27 review. Not re-derived from a
/// public RPC in that review (there is none); operators may override in config.
pub const RELEASE_CHECKPOINTS: &[(&str, u64, &str)] = &[(
    "mainnet",
    22_338,
    "2798715188a67c3c93c90632221ab14d276d83492eb32e63808f39ba31cdbefc",
)];

/// Hard-coded release `min_chain_work` per network (hex), used when the config sets none.
/// Pinned together with [`RELEASE_CHECKPOINTS`] from an honest node's
/// `bbc_getReorgAlerts.anchor` at release time, so a fresh node of that release is in
/// IBD (presync, no reorg guard) until it has seen that much work and then **anchored**
/// (reorg guard on). Empty until the beta mainnet / regenesis'd testnet has history
/// (docs/BETA-MAINNET-CHECKLIST.md "Anchors").
pub const RELEASE_MIN_CHAIN_WORK: &[(&str, &str)] = &[(
    "mainnet",
    "0000000000000000000000000000000000000000000000000000c8660dd07bc5",
)];

/// The release `min_chain_work` for `network`, if pinned.
pub fn release_min_chain_work(network: &str) -> Option<&'static str> {
    RELEASE_MIN_CHAIN_WORK
        .iter()
        .find(|(n, _)| *n == network)
        .map(|(_, w)| *w)
}

/// Chain identity file in the data dir (pre-beta, HoS F6): `network` and genesis id of
/// the chain whose blocks the directory holds. A node refuses a data dir of another
/// chain (e.g. the pre-regenesis testnet) instead of replaying history the current rules
/// reject. Not secret; written atomically.
pub const CHAIN_FILE: &str = "CHAIN";

/// Consensus-rules version recorded in [`CHAIN_FILE`] (HoS PB2-03). Bump it with every
/// consensus rule change, so a data dir written under older rules is never adopted with its
/// old-rule snapshot state. 1 = the unversioned marker (up to 9b2b5a0, before PB-09);
/// 2 = PB-09 (channel SUBMIT_STATE deadline) and later.
pub const CHAIN_RULES: u32 = 2;

fn chain_file_prefix(network: &str, genesis: &Hash32) -> String {
    format!(
        "BBC chain v1\nnetwork={network}\ngenesis={}\n",
        genesis.to_hex()
    )
}

fn chain_file_body(network: &str, genesis: &Hash32) -> String {
    format!(
        "{}rules={CHAIN_RULES}\n",
        chain_file_prefix(network, genesis)
    )
}

/// What a data dir's [`CHAIN_FILE`] says about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainMark {
    /// This chain, current rules.
    Current,
    /// No marker (fresh or pre-F6 dir).
    Missing,
    /// This chain (network + genesis), but written under older consensus rules.
    OlderRules(u32),
}

/// Refuse a data dir whose [`CHAIN_FILE`] names another chain (or rules newer than this
/// release); otherwise say whether it is current, missing or from older rules.
pub fn check_chain_file(
    dir: &std::path::Path,
    network: &str,
    genesis: &Hash32,
) -> Result<ChainMark, NodeError> {
    let path = dir.join(CHAIN_FILE);
    let Ok(meta) = std::fs::metadata(&path) else {
        return Ok(ChainMark::Missing);
    };
    if meta.len() > 4_096 {
        return Err(NodeError::Config(format!(
            "{} is not a chain file",
            path.display()
        )));
    }
    let got = std::fs::read_to_string(&path)
        .map_err(|e| NodeError::Config(format!("cannot read {}: {e}", path.display())))?;
    if got == chain_file_body(network, genesis) {
        return Ok(ChainMark::Current);
    }
    let prefix = chain_file_prefix(network, genesis);
    if let Some(rest) = got.strip_prefix(&prefix) {
        let rules = if rest.is_empty() {
            Some(1)
        } else {
            rest.strip_prefix("rules=")
                .and_then(|r| r.strip_suffix('\n'))
                .filter(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|r| r.parse::<u32>().ok())
        };
        match rules {
            Some(r) if r < CHAIN_RULES => return Ok(ChainMark::OlderRules(r)),
            Some(r) if r > CHAIN_RULES => {
                return Err(NodeError::Config(format!(
                    "data dir {} was written by a newer release (consensus rules {r}, this release has {CHAIN_RULES}); use that release or start with an empty data dir",
                    dir.display()
                )));
            }
            _ => {}
        }
    }
    // PB3-04: same network and genesis, but the rules line (or the line endings) is
    // damaged: say so instead of blaming a regenesis. Still fails closed.
    if got.replace('\r', "").starts_with(&prefix) {
        return Err(NodeError::Config(format!(
            "data dir {}: unrecognised {CHAIN_FILE} marker (it names this {network} chain, but its rules line or line endings are damaged; expected `rules=<number>` with LF line endings). Restore the file from a backup or move the data dir aside and start with an empty one",
            dir.display()
        )));
    }
    Err(NodeError::Config(format!(
        "data dir {} belongs to another chain (its {CHAIN_FILE} file does not match {network} genesis {}); the chain was probably reset (regenesis). Move the old data dir aside and start with an empty one",
        dir.display(),
        genesis.to_hex()
    )))
}

/// PB2-03 adoption policy for a data dir that is not [`ChainMark::Current`]: `Ok(true)`
/// means "adopt, but replay every block from genesis" (testnet/regtest), `Ok(false)` means
/// nothing to adopt (current marker, or an empty/fresh dir), `Err(why)` means refuse
/// (mainnet never adopts an unmarked dir with blocks or a dir from older rules).
pub fn adoption_replays(
    network: &str,
    mark: ChainMark,
    holds_blocks: bool,
) -> Result<bool, String> {
    let old = match mark {
        ChainMark::Current => return Ok(false),
        ChainMark::Missing if !holds_blocks => return Ok(false),
        ChainMark::Missing => format!("no {CHAIN_FILE} marker"),
        ChainMark::OlderRules(r) => format!("consensus rules {r}, this release has {CHAIN_RULES}"),
    };
    if network == "mainnet" {
        Err(old)
    } else {
        Ok(true)
    }
}

fn write_chain_file(
    dir: &std::path::Path,
    network: &str,
    genesis: &Hash32,
) -> Result<(), NodeError> {
    let path = dir.join(CHAIN_FILE);
    let tmp = dir.join(format!("{CHAIN_FILE}.tmp"));
    std::fs::write(&tmp, chain_file_body(network, genesis))
        .and_then(|()| std::fs::rename(&tmp, &path))
        .map_err(|e| NodeError::Config(format!("cannot write {}: {e}", path.display())))
}

/// OS randomness. Fails closed: the addrman bucket key must be secret (a predictable key
/// lets an attacker pick addresses that land in chosen buckets, an eclipse aid).
fn random_u64() -> Result<u64, NodeError> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).map_err(|_| NodeError::Config("OS randomness unavailable".into()))?;
    Ok(u64::from_le_bytes(b))
}

impl Node {
    /// Build a node (no networking started).
    pub fn new(cfg: NodeConfig) -> Result<Arc<Node>, NodeError> {
        cfg.validate()
            .map_err(|e| NodeError::Config(e.to_string()))?;
        let params = cfg.params().map_err(|e| NodeError::Config(e.to_string()))?;
        // The config's min_chain_work wins; otherwise the release's for the network.
        let min_work = match (&cfg.min_chain_work, release_min_chain_work(&cfg.network)) {
            (None, Some(w)) => NodeConfig {
                min_chain_work: Some(w.to_string()),
                ..NodeConfig::default()
            }
            .min_chain_work(),
            _ => cfg.min_chain_work(),
        }
        .map_err(|e| NodeError::Config(e.to_string()))?;
        let pow: Arc<dyn PowAlgorithm> = Arc::from(
            bbc_pow::verifier_for(&params).map_err(|e| NodeError::Config(e.to_string()))?,
        );
        let store: Arc<dyn ChainStore> = match &cfg.data_dir {
            Some(d) => Arc::new(FileStore::open(d).map_err(|e| NodeError::Config(e.to_string()))?),
            None => Arc::new(MemStore::new()),
        };
        let mut alloc = Vec::with_capacity(cfg.genesis_alloc.len());
        for (a, v) in &cfg.genesis_alloc {
            let addr = Address::decode(a, params.network)
                .map_err(|_| NodeError::Config("genesis_alloc: bad address".into()))?;
            let amt: u128 = v
                .parse()
                .map_err(|_| NodeError::Config("genesis_alloc: bad amount".into()))?;
            alloc.push((addr, amt));
        }
        // The config's checkpoint wins; otherwise the one shipped with this release for
        // the network (docs/RUNBOOK-51.md "Ship it").
        let configured = cfg
            .checkpoint
            .clone()
            .or_else(|| release_checkpoint(&cfg.network).map(|(h, id)| (h, id.to_string())));
        let checkpoint = match &configured {
            Some((h, id)) => Some((
                *h,
                Hash32(parse_seed(id).ok_or(NodeError::Config("checkpoint: bad block id".into()))?),
            )),
            None => None,
        };
        let chain = ChainManager::new(
            params.clone(),
            cfg.genesis_time()
                .map_err(|e| NodeError::Config(e.to_string()))?,
            &alloc,
            store,
            cfg.limits.clone(),
            checkpoint,
            pow.clone(),
        )
        .map_err(NodeError::Config)?;
        let identity = match &cfg.node_key_seed {
            Some(s) => NodeIdentity::from_seed(
                &parse_seed(s).ok_or(NodeError::Config("node_key_seed: 32 hex bytes".into()))?,
            ),
            None => NodeIdentity::generate()
                .map_err(|_| NodeError::Config("cannot generate a node key".into()))?,
        };
        let gate = PowGate::new(
            oracle_for(&params),
            cfg.limits.offwindow_builds_per_peer_per_hour,
            cfg.limits.offwindow_builds_global_per_hour,
        );
        gate.on_tip(0);
        let verifier = HeaderVerifier::new(pow, cfg.limits.header_workers, cfg.limits.header_queue);
        let (events, _) = broadcast::channel(1_024);
        let net = NetState::new(&cfg, random_u64()?);
        let node = Arc::new(Node {
            chain: Mutex::new(chain),
            gate,
            verifier,
            identity,
            events,
            net: Mutex::new(net),
            templates: Mutex::new(VecDeque::new()),
            hello_nonce: random_u64()?,
            shutdown: tokio::sync::watch::channel(false).0,
            presync: Mutex::new(None),
            presync_skip: Mutex::new(VecDeque::new()),
            recovery: std::sync::OnceLock::new(),
            view_gas: ViewGasBudget::new(cfg.rpc_view_gas_per_sec),
            cfg,
        });
        {
            let mut c = lock(&node.chain);
            c.set_min_chain_work(min_work);
            c.set_recovery_full_pow(node.cfg.recovery_full_pow);
            c.set_storage_policy(node.cfg.prune, node.cfg.effective_keep_blocks());
            if let Some(dir) = &node.cfg.data_dir {
                c.set_guard_file(dir.join(crate::reorg_guard::OPERATOR_FILE))
                    .map_err(NodeError::Config)?;
            }
            // F6: never replay another chain's blocks (pre-regenesis data dirs).
            let genesis = c.genesis_id();
            let mark = match &node.cfg.data_dir {
                Some(dir) => check_chain_file(dir, &node.cfg.network, &genesis)?,
                None => ChainMark::Current,
            };
            let marked = mark == ChainMark::Current;
            let holds_blocks = c.store().tip().is_some_and(|t| t != genesis);
            // PB-01: decide whether an unmarked (pre-F6) dir is ours BEFORE recovery, which
            // rewrites the stored tip and compacts the header log. A refused dir must stay
            // byte-for-byte as it was, so the operator can keep it as the rollback copy.
            if let (false, Some(dir)) = (marked, &node.cfg.data_dir)
                && holds_blocks
                && !c.stored_chain_links_to_genesis()
            {
                return Err(NodeError::Config(format!(
                    "data dir {} holds blocks that do not connect to this release's {} genesis {}; the chain was probably reset (regenesis). Move the old data dir aside and start with an empty one (nothing was modified)",
                    dir.display(),
                    node.cfg.network,
                    genesis.to_hex()
                )));
            }
            // PB2-03: never adopt another rule set's state on mainnet; on testnet/regtest
            // adopt it only by replaying every block from genesis under the current rules
            // (the stored snapshots were computed under the old rules, so they go).
            if let Some(dir) = &node.cfg.data_dir
                && adoption_replays(&node.cfg.network, mark, holds_blocks)
                    .map_err(|why| {
                        NodeError::Config(format!(
                            "data dir {} was written by an older release ({why}); mainnet never adopts it. Move it aside and start with an empty data dir",
                            dir.display()
                        ))
                    })?
            {
                let n = c.forget_snapshots();
                tracing::warn!(
                    target: "bbc_node::node",
                    ?mark,
                    rules = CHAIN_RULES,
                    snapshots_removed = n,
                    "data dir from an older release: replaying every block from genesis under the current rules"
                );
            }
            let t = std::time::Instant::now();
            let rep = c.recover(&node.gate, unix_now());
            let took = t.elapsed();
            crate::logging::recovery(&rep, took, node.cfg.data_dir.is_none());
            if let (false, Some(dir)) = (marked, &node.cfg.data_dir) {
                // A pre-F6 dir that linked to our genesis (checked above), or this chain
                // under older rules (replayed above): adopt it under the current rules.
                write_chain_file(dir, &node.cfg.network, &genesis)?;
            }
            let _ = node.recovery.set((rep, took));
        }
        Ok(node)
    }

    /// What start-up recovery did (snapshot used, blocks replayed, ...) and how long it took.
    pub fn recovery(&self) -> Option<&(crate::chain::Recovery, std::time::Duration)> {
        self.recovery.get()
    }

    /// Stop networking: the accept and dial loops end and every peer connection closes.
    /// (In-process devnets use this to "kill" a node; the binary exits instead.)
    pub fn shutdown(&self) {
        self.shutdown.send_replace(true);
    }

    /// A receiver that changes once `shutdown` is called.
    pub fn shutdown_signal(&self) -> tokio::sync::watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    /// `true` once `shutdown` was called.
    pub fn is_shut_down(&self) -> bool {
        *self.shutdown.borrow()
    }

    // ------------------------------------------------------------------ IBD presync

    /// Initial block download (best header work below `min_chain_work`).
    pub fn in_ibd(&self) -> bool {
        lock(&self.chain).in_ibd()
    }

    /// Current sync slot holder and phase.
    pub fn sync_peer(&self) -> Option<(u64, Phase)> {
        lock(&self.presync).as_ref().map(|p| (p.peer, p.phase))
    }

    /// Claim the IBD sync slot for `peer` (node id `id`) if we are in IBD and the slot is
    /// free or its holder stalled. Clears the slot once IBD is over.
    pub fn claim_sync_peer(&self, peer: u64, id: &NodeId) -> bool {
        let now = std::time::Instant::now();
        let mut ps = lock(&self.presync);
        if !lock(&self.chain).in_ibd() {
            *ps = None;
            return false;
        }
        if let Some(p) = ps.as_ref() {
            if p.peer == peer {
                return true;
            }
            if !p.stalled(now) {
                return false;
            }
        }
        {
            let mut skip = lock(&self.presync_skip);
            skip.retain(|(_, t)| now.duration_since(*t) < PRESYNC_SKIP);
            if skip.iter().any(|(n, _)| n == id) {
                return false;
            }
        }
        let mtp = lock(&self.chain).params().mtp_window;
        *ps = Some(Presync::new(peer, mtp, now));
        true
    }

    /// Whether `id` recently failed to show `min_chain_work` (skipped for the slot).
    pub fn presync_skipped(&self, id: &NodeId) -> bool {
        let now = std::time::Instant::now();
        lock(&self.presync_skip)
            .iter()
            .any(|(n, t)| n == id && now.duration_since(*t) < PRESYNC_SKIP)
    }

    /// Give up the slot held by `peer` (disconnect, stall, or exhausted chain). With
    /// `skip`, the peer is not chosen again for [`PRESYNC_SKIP`].
    pub fn release_sync_peer(&self, peer: u64, skip: Option<NodeId>) {
        let mut ps = lock(&self.presync);
        if ps.as_ref().is_some_and(|p| p.peer == peer) {
            *ps = None;
        }
        drop(ps);
        if let Some(id) = skip {
            let mut s = lock(&self.presync_skip);
            if s.len() >= 64 {
                s.pop_front();
            }
            s.push_back((id, std::time::Instant::now()));
        }
    }

    /// Height and id of the last presynced header, if `peer` holds the presync slot.
    pub fn presync_tip(&self, peer: u64) -> Option<(u64, Hash32)> {
        let ps = lock(&self.presync);
        ps.as_ref()
            .filter(|p| p.peer == peer && p.phase == Phase::Presync)
            .and_then(|p| p.tip())
    }

    /// Whether `peer`'s presync has a rolling context.
    pub fn presync_started(&self, peer: u64) -> bool {
        lock(&self.presync)
            .as_ref()
            .is_some_and(|p| p.peer == peer && p.phase == Phase::Presync && p.started())
    }

    /// Whether `prev_id` continues `peer`'s presync, or can start it from a stored header.
    pub fn presync_connects(&self, peer: u64, prev_id: &Hash32) -> bool {
        let holds_unstarted = {
            let ps = lock(&self.presync);
            match ps.as_ref() {
                Some(p) if p.peer == peer && p.phase == Phase::Presync => {
                    if p.started() {
                        return p.connects(prev_id);
                    }
                    true
                }
                _ => false,
            }
        };
        holds_unstarted && lock(&self.chain).presync_seed(prev_id).is_some()
    }

    /// Locator for the sync peer in presync phase: the presync tip first, then ours.
    pub fn presync_locator(&self, peer: u64) -> Option<Vec<Hash32>> {
        let tip = {
            let ps = lock(&self.presync);
            let p = ps
                .as_ref()
                .filter(|p| p.peer == peer && p.phase == Phase::Presync)?;
            p.tip()
        };
        let mut loc = lock(&self.chain).index().locator();
        if let Some((_, id)) = tip {
            loc.insert(0, id);
            loc.truncate(bbc_p2p::codec::MAX_LOCATOR);
        }
        Some(loc)
    }

    /// Redownload rule for the sync peer: `false` if `h` contradicts a commitment.
    pub fn redownload_ok(&self, peer: u64, h: &BlockHeader) -> bool {
        let mut ps = lock(&self.presync);
        match ps.as_mut() {
            Some(p) if p.peer == peer && p.phase == Phase::Redownload => {
                let ok = p.redownload_ok(h);
                if ok {
                    p.progressed(std::time::Instant::now());
                }
                ok
            }
            _ => true,
        }
    }

    /// Offer one header from `peer` to the presync (validated, never stored).
    pub async fn presync_header(&self, peer: u64, h: BlockHeader) -> PresyncOutcome {
        let now = unix_now();
        // 1. Context (and lazily the start point), then all cheap checks.
        let (parent, recent) = {
            let mut ps = lock(&self.presync);
            let Some(p) = ps
                .as_mut()
                .filter(|p| p.peer == peer && p.phase == Phase::Presync)
            else {
                return PresyncOutcome::NotSyncPeer;
            };
            if !p.connects(&h.prev_id) {
                // Start once, from a header we store. A holder that jumps back to start
                // over (a new low-work chain each time) would keep the slot forever, so a
                // started presync that stops connecting ends this holder's turn.
                if p.started() {
                    return PresyncOutcome::NonConnecting;
                }
                match lock(&self.chain).presync_seed(&h.prev_id) {
                    Some((ph, recent, w)) => p.begin(ph, recent, w),
                    None => return PresyncOutcome::NonConnecting,
                }
            }
            let Some(ctx) = p.context() else {
                return PresyncOutcome::NonConnecting;
            };
            ctx
        };
        if let Err(r) =
            lock(&self.chain).presync_precheck(&parent, &recent, &h, now, &self.gate, peer)
        {
            return PresyncOutcome::Rejected(r);
        }
        // 2. Full PoW off-lock on the bounded pool.
        match self.verifier.verify(h.clone()).await {
            Ok(()) => {}
            Err(VerifyError::Invalid(_)) => return PresyncOutcome::PowInvalid,
            Err(VerifyError::Busy) => return PresyncOutcome::Busy,
        }
        // 3. Record (the slot may have moved while unlocked).
        let header_work = bbc_consensus::difficulty::work_from_target(h.target);
        let min = {
            // Read under the chain lock only; never nest chain -> presync.
            let c = lock(&self.chain);
            c.min_chain_work()
        };
        let mut ps = lock(&self.presync);
        let Some(p) = ps
            .as_mut()
            .filter(|p| p.peer == peer && p.phase == Phase::Presync)
        else {
            return PresyncOutcome::NotSyncPeer;
        };
        match p.accept(h, header_work, min, std::time::Instant::now()) {
            Some(Accepted::Continue) => PresyncOutcome::Continue,
            Some(Accepted::Reached) => PresyncOutcome::Reached,
            None => PresyncOutcome::NonConnecting,
        }
    }

    /// Our hello for a handshake.
    pub fn hello(&self) -> Hello {
        let c = lock(&self.chain);
        Hello {
            version: PROTOCOL_VERSION,
            network: network_byte(c.params().network),
            chain_id: c.params().chain_id,
            genesis_hash: c.genesis_id(),
            best_height: c.tip_height(),
            listen_port: self.cfg.p2p_bind.port(),
            nonce: self.hello_nonce,
        }
    }

    /// Active tip (height, id).
    pub fn tip(&self) -> (u64, Hash32) {
        let c = lock(&self.chain);
        (c.tip_height(), c.tip_id())
    }

    /// Process one header: cheap checks under the lock, PoW off-lock on the bounded pool,
    /// insert under the lock.
    pub async fn process_header(&self, peer: u64, h: BlockHeader) -> HeaderOutcome {
        let now = unix_now();
        let plan = lock(&self.chain).precheck_header(&h, now, &self.gate, peer);
        match plan {
            Ok(HeaderPlan::Known) => return HeaderOutcome::Known,
            Err(r) => return HeaderOutcome::Rejected(r),
            Ok(HeaderPlan::Verify(_)) => {}
        }
        match self.verifier.verify(h.clone()).await {
            Ok(()) => {}
            Err(VerifyError::Invalid(_)) => return HeaderOutcome::PowInvalid,
            Err(VerifyError::Busy) => return HeaderOutcome::Busy,
        }
        match lock(&self.chain).insert_verified(h, now, &self.gate) {
            Ok(o) => HeaderOutcome::Added(o),
            Err(r) => HeaderOutcome::Rejected(r),
        }
    }

    /// Operator: invalidate block `id` (split recovery; `admin_invalidateBlock`).
    pub fn invalidate_block(
        &self,
        id: &Hash32,
    ) -> Result<crate::chain::OperatorOutcome, crate::chain::OperatorError> {
        let (r, tip) = {
            let mut c = lock(&self.chain);
            let r = c.invalidate_block(id, unix_now());
            (r, c.tip_header())
        };
        self.after_operator(&r, tip);
        r
    }

    /// Operator: reconsider a parked or invalidated block (`admin_reconsiderBlock`).
    pub fn reconsider_block(
        &self,
        id: &Hash32,
    ) -> Result<crate::chain::OperatorOutcome, crate::chain::OperatorError> {
        let (r, tip) = {
            let mut c = lock(&self.chain);
            let r = c.reconsider_block(id, unix_now());
            (r, c.tip_header())
        };
        self.after_operator(&r, tip);
        r
    }

    fn after_operator(
        &self,
        r: &Result<crate::chain::OperatorOutcome, crate::chain::OperatorError>,
        tip: BlockHeader,
    ) {
        if let Ok(o) = r {
            self.gate.on_tip(lock(&self.chain).header_tip_height());
            if o.connected > 0 || o.disconnected > 0 {
                let _ = self.events.send(Event::Tip(Box::new(tip), None));
            }
        }
    }

    /// Reorg guard status (`bbc_getReorgAlerts`).
    pub fn reorg_status(&self) -> crate::reorg_guard::ReorgStatus {
        lock(&self.chain).reorg_status()
    }

    /// Process a body for a known header; announces a new tip.
    pub fn process_block(&self, b: Block) -> Result<Activation, BlockReject> {
        self.process_block_from(b, None)
    }

    /// [`Self::process_block`] for a body delivered by peer `from`. If that block became the
    /// tip, the announcement skips that peer (PB-02).
    pub fn process_block_from(
        &self,
        b: Block,
        from: Option<u64>,
    ) -> Result<Activation, BlockReject> {
        let id = b.header.id();
        let (r, tip) = {
            let mut c = lock(&self.chain);
            let r = c.accept_block(b);
            (r, c.tip_header())
        };
        if let Ok(a) = &r
            && !a.connected.is_empty()
        {
            // Only when the delivered block IS the new tip does its sender know it; a longer
            // chain assembled from several peers' blocks is announced to everyone.
            let source = if tip.id() == id { from } else { None };
            let _ = self.events.send(Event::Tip(Box::new(tip), source));
        }
        r
    }

    /// `true` while this node is clearly catching up: the best known header is more than
    /// [`CATCH_UP_SLACK`] blocks ahead of the executed tip. Tip announcements are not sent
    /// then (PB-02): peers learn the tip when the gap closes, and an initial sync does not
    /// fan one message per block out to every peer. A gap held open by a body that already
    /// missed a request (withheld, PB2-01/PB2-06) does not count: the node keeps relaying.
    pub fn catching_up(&self) -> bool {
        let next = {
            let c = lock(&self.chain);
            if c.header_tip_height() <= c.tip_height().saturating_add(CATCH_UP_SLACK) {
                return false;
            }
            c.missing_bodies(1, &|_| false).first().copied()
        };
        match next {
            Some(id) => !lock(&self.net).body_misses.contains_key(&id),
            None => true,
        }
    }

    /// `(tip height, catching up)` without holding the chain and net locks together.
    pub fn sync_progress(&self) -> (u64, bool) {
        let (tip, header_tip, missing) = {
            let c = lock(&self.chain);
            (
                c.tip_height(),
                c.header_tip_height(),
                c.missing_bodies(1, &|_| false).first().copied(),
            )
        };
        let catching = if header_tip <= tip.saturating_add(CATCH_UP_SLACK) {
            false
        } else {
            match missing {
                Some(id) => !lock(&self.net).body_misses.contains_key(&id),
                None => true,
            }
        };
        (tip, catching)
    }

    /// PB2-01: forget a header nobody serves the body of (see
    /// [`crate::chain::ChainManager::drop_unavailable`]); announces a new tip if the honest
    /// chain connected as a result.
    pub fn drop_unavailable(&self, id: &Hash32) -> Vec<Hash32> {
        let (removed, moved, tip, header_tip) = {
            let mut c = lock(&self.chain);
            let before = c.tip_id();
            let removed = c.drop_unavailable(id);
            (
                removed,
                c.tip_id() != before,
                c.tip_header(),
                c.header_tip_height(),
            )
        };
        if !removed.is_empty() {
            self.gate.on_tip(header_tip);
        }
        if moved {
            let _ = self.events.send(Event::Tip(Box::new(tip), None));
        }
        removed
    }

    /// Admit a tx (RPC or peer) and announce it.
    pub fn submit_tx(&self, tx: SignedTx, from: Option<u64>) -> Result<Hash32, AdmitError> {
        let w = lock(&self.chain).admit(tx)?;
        let _ = self.events.send(Event::Tx { wtxid: w, from });
        Ok(w)
    }

    /// Mining template for `payout` (kept for `submit_work`).
    ///
    /// Refused (the RPC answers "unavailable", which miners retry with backoff) while the
    /// chain's median-time rule forces a timestamp within a quarter of
    /// `max_future_drift_secs` of the future-time limit: a solution for such a template
    /// would be rejected as too far in the future by the time it is submitted. Happens
    /// only when blocks come faster than one per second for a while (regtest).
    pub fn work(&self, payout: Address) -> Result<(Hash32, crate::chain::Template), String> {
        let now = unix_now();
        let (t, drift) = {
            let mut c = lock(&self.chain);
            let drift = c.params().max_future_drift_secs;
            (c.template(payout, now)?, drift)
        };
        let limit = now.saturating_add(drift.saturating_sub(drift / 4));
        if t.block.header.timestamp > limit {
            tracing::debug!(
                target: "bbc_node::chain",
                ahead_secs = t.block.header.timestamp.saturating_sub(now),
                "mining template refused: chain time ahead of the clock"
            );
            return Err("chain time is ahead of the clock; retry later".into());
        }
        let id = tagged_hash(
            tags::WORK_TEMPLATE,
            &[t.block.header.pow_preimage_hash().as_bytes(), &payout.0],
        );
        let mut ts = lock(&self.templates);
        if !ts.iter().any(|(k, _)| *k == id) {
            if ts.len() >= self.cfg.limits.work_templates {
                ts.pop_front();
            }
            ts.push_back((id, t.block.clone()));
        }
        Ok((id, t))
    }

    /// Submit a solved template: `accepted`, `stale` or `invalid`.
    pub async fn submit_work(&self, template: &Hash32, nonce: u64, mix: &Hash32) -> &'static str {
        let Some(mut b) = lock(&self.templates)
            .iter()
            .find(|(k, _)| k == template)
            .map(|(_, b)| b.clone())
        else {
            return "stale";
        };
        if b.header.prev_id != self.tip().1 {
            return "stale";
        }
        b.header.nonce = nonce;
        b.header.mix_hash = *mix;
        self.submit_block(b).await
    }

    /// Submit a complete local block (header + body).
    pub async fn submit_block(&self, b: Block) -> &'static str {
        match self.process_header(LOCAL_PEER, b.header.clone()).await {
            HeaderOutcome::Added(_) | HeaderOutcome::Known => {}
            HeaderOutcome::PowInvalid => return "invalid",
            HeaderOutcome::Rejected(HeaderReject::UnknownParent) => return "stale",
            _ => return "invalid",
        }
        match self.process_block(b) {
            Ok(_) => "accepted",
            Err(_) => "invalid",
        }
    }

    /// Mine one block on the CPU (regtest/devnets and tests). Returns the new tip id.
    pub async fn mine_one(&self, payout: Address) -> Option<Hash32> {
        let (_, t) = self.work(payout).ok()?;
        let pow = self.verifier.pow().clone();
        let mut b = t.block;
        let header = b.header.clone();
        let found =
            tokio::task::spawn_blocking(move || bbc_pow::search(pow.as_ref(), &header, 0, 1 << 24))
                .await
                .ok()?
                .ok()??;
        b.header.nonce = found.0;
        b.header.mix_hash = found.1.mix_hash;
        let id = b.id();
        (self.submit_block(b).await == "accepted").then_some(id)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn view_gas_budget_refuses_when_spent_and_refunds() {
        let b = ViewGasBudget::new(10_000_000);
        assert!(b.take(5_000_000));
        assert!(b.take(5_000_000));
        // Spent: refused (without taking anything), not queued.
        assert!(!b.take(5_000_000));
        // Unused gas comes back.
        b.refund(4_000_000);
        assert!(b.take(4_000_000));
        // Never above one second of refill.
        b.refund(u64::MAX);
        assert!(!b.take(10_000_001));
        assert!(b.take(10_000_000));
    }

    #[test]
    fn view_gas_budget_config_bounds() {
        let ok = crate::NodeConfig::from_toml("rpc_view_gas_per_sec = 5000000").unwrap();
        assert_eq!(ok.rpc_view_gas_per_sec, 5_000_000);
        assert!(crate::NodeConfig::from_toml("rpc_view_gas_per_sec = 4000000").is_err());
        assert!(crate::NodeConfig::from_toml("rpc_view_gas_per_sec = 999999").is_err());
        assert!(crate::NodeConfig::from_toml("rpc_view_gas_per_sec = 300000001").is_err());
        assert_eq!(
            crate::NodeConfig::default().rpc_view_gas_per_sec,
            20_000_000
        );
    }

    #[test]
    fn mainnet_release_anchors_are_pinned() {
        let ckpt = release_checkpoint("mainnet").expect("mainnet checkpoint");
        assert_eq!(ckpt.0, 22_338);
        assert_eq!(
            ckpt.1,
            "2798715188a67c3c93c90632221ab14d276d83492eb32e63808f39ba31cdbefc"
        );
        assert_eq!(
            release_min_chain_work("mainnet"),
            Some("0000000000000000000000000000000000000000000000000000c8660dd07bc5")
        );
        assert!(release_checkpoint("testnet").is_none());
        assert!(release_min_chain_work("regtest").is_none());
    }
}
