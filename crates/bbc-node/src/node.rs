//! The node: chain manager + PoW gate + verifier pool + mining templates + events.

use crate::chain::{Activation, AdmitError, BlockReject, ChainManager, HeaderPlan, HeaderReject};
use crate::config::NodeConfig;
use crate::net::NetState;
use crate::powgate::{HeaderVerifier, PowGate, VerifyError, oracle_for};
use crate::store::{ChainStore, FileStore, MemStore};
use bbc_consensus::chain::InsertOutcome;
use bbc_crypto::hash::{tagged_hash, tags};
use bbc_p2p::codec::{Hello, PROTOCOL_VERSION, network_byte};
use bbc_p2p::handshake::NodeIdentity;
use bbc_pow::PowAlgorithm;
use bbc_types::{Address, Block, BlockHeader, Hash32, SignedTx};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::broadcast;

/// Things peers should hear about.
#[derive(Clone, Debug)]
pub enum Event {
    /// New active tip (after its body executed).
    Tip(Box<BlockHeader>),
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
}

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

fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    if getrandom::fill(&mut b).is_err() {
        // Fall back to time; only used for nonces that need uniqueness, not secrecy.
        return unix_now() ^ u64::from(std::process::id()).rotate_left(32);
    }
    u64::from_le_bytes(b)
}

impl Node {
    /// Build a node (no networking started).
    pub fn new(cfg: NodeConfig) -> Result<Arc<Node>, NodeError> {
        cfg.validate()
            .map_err(|e| NodeError::Config(e.to_string()))?;
        let params = cfg.params().map_err(|e| NodeError::Config(e.to_string()))?;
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
        let checkpoint = match &cfg.checkpoint {
            Some((h, id)) => Some((
                *h,
                Hash32(parse_seed(id).ok_or(NodeError::Config("checkpoint: bad block id".into()))?),
            )),
            None => None,
        };
        let chain = ChainManager::new(
            params.clone(),
            cfg.genesis_timestamp,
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
        let net = NetState::new(&cfg, random_u64());
        let node = Arc::new(Node {
            chain: Mutex::new(chain),
            gate,
            verifier,
            identity,
            events,
            net: Mutex::new(net),
            templates: Mutex::new(VecDeque::new()),
            hello_nonce: random_u64(),
            shutdown: tokio::sync::watch::channel(false).0,
            cfg,
        });
        {
            let mut c = lock(&node.chain);
            c.recover(&node.gate, unix_now());
        }
        Ok(node)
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

    /// Process a body for a known header; announces a new tip.
    pub fn process_block(&self, b: Block) -> Result<Activation, BlockReject> {
        let (r, tip) = {
            let mut c = lock(&self.chain);
            let r = c.accept_block(b);
            (r, c.tip_header())
        };
        if let Ok(a) = &r
            && !a.connected.is_empty()
        {
            let _ = self.events.send(Event::Tip(Box::new(tip)));
        }
        r
    }

    /// Admit a tx (RPC or peer) and announce it.
    pub fn submit_tx(&self, tx: SignedTx, from: Option<u64>) -> Result<Hash32, AdmitError> {
        let w = lock(&self.chain).admit(tx)?;
        let _ = self.events.send(Event::Tx { wtxid: w, from });
        Ok(w)
    }

    /// Mining template for `payout` (kept for `submit_work`).
    pub fn work(&self, payout: Address) -> Result<(Hash32, crate::chain::Template), String> {
        let t = lock(&self.chain).template(payout, unix_now())?;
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
