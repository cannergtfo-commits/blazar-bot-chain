//! PoW admission for headers (T8, R-FE-M1b).
//!
//! Expensive PoW (a ProgPoW epoch build is seconds of CPU and tens of MiB) is only spent
//! when it can matter:
//! 1. every cheap check runs first under the chain lock (parent known, MTP/time, the
//!    **expected target** and base fee from the parent, gas, epoch cap, and the claimed-mix
//!    pre-check) via [`DeferPow`];
//! 2. the fork point must lie within `max_reorg_depth` of the active tip and above the
//!    checkpoint floor (checked by the chain manager);
//! 3. [`PowGate::decide`]: headers in the pinned tip window `[tip-1, tip+1]` (epochs) are
//!    verified (the pinned lane never waits behind off-window builds); an off-window epoch
//!    that is already cached is verified; an off-window **miss** needs a token from the
//!    peer's bucket (default 1 per hour) and the global bucket, otherwise it is refused;
//! 4. verification runs on a bounded worker pool ([`HeaderVerifier`]) with a bounded
//!    queue; callers hold no lock while waiting (the chain lock is a `std` guard and
//!    cannot be held across an `.await`);
//! 5. the header is inserted with [`PreVerified`], which vouches for exactly that id.

use bbc_p2p::policy::TokenBucket;
use bbc_pow::{PowAlgorithm, PowError, PowOutput};
use bbc_types::params::ChainParams;
use bbc_types::{BlockHeader, Hash32, U256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::Semaphore;

/// Which epochs are cheap to verify right now, and the hook to pin the tip window.
pub trait EpochOracle: Send + Sync {
    /// Epoch of a height (`None` beyond the supported epochs).
    fn epoch_of(&self, height: u64) -> Option<u32>;
    /// Whether verifying a header in `epoch` needs no build (cache hit or no cache at all).
    fn is_cached(&self, epoch: u32) -> bool;
    /// Pin the tip window `[tip-1, tip+1]` (called on every tip-epoch change).
    fn pin_tip(&self, tip_epoch: u32);
    /// Pin caches for this tip height. Default: epoch of `height`.
    fn pin_height(&self, height: u64) {
        if let Some(e) = self.epoch_of(height) {
            self.pin_tip(e);
        }
    }
}

/// The real ProgPoW cache (process-wide, `bbc_pow::progpow`).
pub struct ProgPowEpochs(pub bbc_pow::progpow::ProgPowConfig);

impl EpochOracle for ProgPowEpochs {
    fn epoch_of(&self, height: u64) -> Option<u32> {
        bbc_pow::progpow::epoch_of(&self.0, height).ok()
    }
    fn is_cached(&self, epoch: u32) -> bool {
        bbc_pow::progpow::is_cached(&self.0, epoch)
    }
    fn pin_tip(&self, tip_epoch: u32) {
        bbc_pow::progpow::pin_tip_epoch(tip_epoch);
        prebuild_pinned(self.0);
    }
    fn pin_height(&self, height: u64) {
        bbc_pow::progpow::pin_tip_height(height, self.0.params.epoch_length);
        prebuild_pinned(self.0);
    }
}

/// Set while a background prebuild thread runs (at most one per process).
static PREBUILDING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// HoS fedaba3 R-FE-M1b recommendation 3 (operational): build the pinned window's epoch
/// contexts in the background as soon as the window moves (node start and every tip-epoch
/// change), so tip+1 is ready before the first header of the next epoch arrives instead
/// of being built on that header's verify path. Order: tip, tip+1, then tip-1. At most
/// one prebuild thread runs; it only builds pinned epochs (the pinned lane and the
/// memory the pinned window already reserves), and it loops until the *current* window
/// is cached, so a pin change during a build is picked up. Errors are ignored: the
/// on-demand path still builds (and fails closed) as before.
fn prebuild_pinned(cfg: bbc_pow::progpow::ProgPowConfig) {
    if PREBUILDING.swap(true, Ordering::AcqRel) {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("bbc-epoch-prebuild".into())
        .spawn(move || {
            loop {
                let mut w = bbc_pow::progpow::pinned_epochs();
                w.sort_unstable();
                // [tip-1, tip, tip+1] (clamped at 0 / max_epoch): tip and tip+1 first.
                let order: Vec<u32> = match w.as_slice() {
                    [a, b, c] => vec![*b, *c, *a],
                    other => other.to_vec(),
                };
                let todo: Vec<u32> = order
                    .into_iter()
                    .filter(|e| !bbc_pow::progpow::is_cached(&cfg, *e))
                    .collect();
                if todo.is_empty() {
                    break;
                }
                let mut progressed = false;
                for e in todo {
                    let h = u64::from(e).saturating_mul(cfg.params.epoch_length);
                    progressed |= bbc_pow::progpow::context_for(&cfg, h).is_ok();
                }
                if !progressed {
                    break;
                }
            }
            PREBUILDING.store(false, Ordering::Release);
        });
    if spawned.is_err() {
        PREBUILDING.store(false, Ordering::Release);
    }
}

/// Regtest `DevSha3`: no epoch context; epochs only matter for the window rule.
pub struct FlatEpochs {
    /// Blocks per epoch (`params.progpow.epoch_length`).
    pub epoch_length: u64,
}

impl EpochOracle for FlatEpochs {
    fn epoch_of(&self, height: u64) -> Option<u32> {
        u32::try_from(height.checked_div(self.epoch_length)?).ok()
    }
    fn is_cached(&self, _epoch: u32) -> bool {
        true
    }
    fn pin_tip(&self, _tip_epoch: u32) {}
}

/// Oracle for the chain's PoW.
pub fn oracle_for(params: &ChainParams) -> Arc<dyn EpochOracle> {
    match bbc_pow::ProgPow094::for_params(params) {
        Ok(p) if params.pow == bbc_types::params::PowKind::ProgPow094 => {
            Arc::new(ProgPowEpochs(*p.config()))
        }
        _ => Arc::new(FlatEpochs {
            epoch_length: params.progpow.epoch_length.max(1),
        }),
    }
}

/// Why a header's PoW is not checked (the header is dropped, the peer is not trusted).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Epoch beyond the supported range.
    EpochCap,
    /// Off-window cache miss and this peer's build budget is spent.
    PeerBudget,
    /// Off-window cache miss and the global build budget is spent.
    GlobalBudget,
}

/// Gate decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Inside the pinned tip window.
    InWindow,
    /// Off-window but cached (no build).
    Cached,
    /// Off-window miss paid for with a budget token (one build).
    OffWindowBuild,
    /// Refused.
    Refuse(Refusal),
}

impl Decision {
    /// Whether PoW should be verified.
    pub fn verify(self) -> bool {
        !matches!(self, Decision::Refuse(_))
    }
}

/// Max per-peer budget entries remembered (oldest dropped; a dropped peer restarts with a
/// full bucket of capacity 1, so churn cannot buy more than 1 build per new identity,
/// and the global bucket still caps the total).
const MAX_PEER_BUCKETS: usize = 4_096;

/// Rate limits on off-window epoch builds plus tip-window pinning.
pub struct PowGate {
    oracle: Arc<dyn EpochOracle>,
    per_peer_per_hour: f64,
    global: Mutex<TokenBucket>,
    peers: Mutex<HashMap<u64, (TokenBucket, u64)>>,
    pinned: Mutex<Option<u32>>,
    seq: AtomicU64,
    /// Off-window builds allowed so far (metrics/tests).
    pub offwindow_builds: AtomicU64,
    /// Headers refused by the gate (metrics/tests).
    pub refused: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl PowGate {
    /// New gate. Budgets are per hour; capacity is `max(1, per_hour)` tokens.
    pub fn new(oracle: Arc<dyn EpochOracle>, per_peer_per_hour: f64, global_per_hour: f64) -> Self {
        let now = Instant::now();
        PowGate {
            oracle,
            per_peer_per_hour,
            global: Mutex::new(TokenBucket::new(
                global_per_hour.max(1.0),
                global_per_hour / 3600.0,
                now,
            )),
            peers: Mutex::new(HashMap::new()),
            pinned: Mutex::new(None),
            seq: AtomicU64::new(0),
            offwindow_builds: AtomicU64::new(0),
            refused: AtomicU64::new(0),
        }
    }

    /// The oracle.
    pub fn oracle(&self) -> &Arc<dyn EpochOracle> {
        &self.oracle
    }

    /// Call on every best-tip change (extension or reorg). Pins `[tip-1, tip+1]` whenever
    /// the tip's epoch changed (including a reorg back into an older epoch).
    pub fn on_tip(&self, tip_height: u64) {
        let Some(e) = self.oracle.epoch_of(tip_height) else {
            return;
        };
        let mut p = lock(&self.pinned);
        if *p != Some(e) {
            *p = Some(e);
            self.oracle.pin_height(tip_height);
        } else {
            // Same epoch: still refresh the height window so the neighbour epoch is
            // pinned as the tip approaches a boundary.
            self.oracle.pin_height(tip_height);
        }
    }

    /// The tip epoch last pinned.
    pub fn pinned_epoch(&self) -> Option<u32> {
        *lock(&self.pinned)
    }

    /// Decide for a header at `height` from `peer` when the active tip is `tip_height`.
    /// The caller has already applied the reorg-depth / checkpoint rule.
    pub fn decide(&self, peer: u64, height: u64, tip_height: u64, now: Instant) -> Decision {
        let d = self.decide_inner(peer, height, tip_height, now);
        match d {
            Decision::Refuse(_) => {
                self.refused.fetch_add(1, Ordering::Relaxed);
            }
            Decision::OffWindowBuild => {
                self.offwindow_builds.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        d
    }

    fn decide_inner(&self, peer: u64, height: u64, tip_height: u64, now: Instant) -> Decision {
        let (Some(e), Some(tip)) = (
            self.oracle.epoch_of(height),
            self.oracle.epoch_of(tip_height),
        ) else {
            return Decision::Refuse(Refusal::EpochCap);
        };
        if e.abs_diff(tip) <= 1 {
            return Decision::InWindow;
        }
        if self.oracle.is_cached(e) {
            return Decision::Cached;
        }
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let mut peers = lock(&self.peers);
        if !peers.contains_key(&peer)
            && peers.len() >= MAX_PEER_BUCKETS
            && let Some(oldest) = peers.iter().min_by_key(|(_, (_, s))| *s).map(|(k, _)| *k)
        {
            peers.remove(&oldest);
        }
        let per = self.per_peer_per_hour;
        let entry = peers
            .entry(peer)
            .or_insert_with(|| (TokenBucket::new(per.max(1.0), per / 3600.0, now), seq));
        entry.1 = seq;
        if per <= 0.0 || entry.0.available(now) < 1.0 {
            return Decision::Refuse(Refusal::PeerBudget);
        }
        let mut g = lock(&self.global);
        if !g.try_take(1.0, now) {
            return Decision::Refuse(Refusal::GlobalBudget);
        }
        let _ = entry.0.try_take(1.0, now);
        Decision::OffWindowBuild
    }
}

/// Runs only the cheap PoW checks (epoch cap, claimed-mix pre-check) inside
/// `validate_header`; the full evaluation is deferred to [`HeaderVerifier`].
pub struct DeferPow<'a>(pub &'a dyn PowAlgorithm);

impl PowAlgorithm for DeferPow<'_> {
    fn evaluate(&self, _p: &Hash32, _h: u64, _n: u64) -> Result<PowOutput, PowError> {
        Err(PowError::NotImplemented)
    }
    fn binds_to(&self, params: &ChainParams) -> bool {
        self.0.binds_to(params)
    }
    fn check_height(&self, height: u64) -> Result<(), PowError> {
        self.0.check_height(height)
    }
    fn claimed_value(&self, header: &BlockHeader) -> Option<U256> {
        self.0.claimed_value(header)
    }
    fn verify(&self, header: &BlockHeader) -> Result<U256, PowError> {
        self.0.check_height(header.height)?;
        if self
            .0
            .claimed_value(header)
            .is_some_and(|claimed| claimed > header.target)
        {
            return Err(PowError::InsufficientWork);
        }
        Ok(U256::ZERO)
    }
}

/// Vouches for the PoW of exactly one header id (already fully verified); anything else
/// fails. Cheap checks still run.
pub struct PreVerified<'a> {
    /// The chain's verifier.
    pub inner: &'a dyn PowAlgorithm,
    /// The verified header id.
    pub id: Hash32,
}

impl PowAlgorithm for PreVerified<'_> {
    fn evaluate(&self, _p: &Hash32, _h: u64, _n: u64) -> Result<PowOutput, PowError> {
        Err(PowError::NotImplemented)
    }
    fn binds_to(&self, params: &ChainParams) -> bool {
        self.inner.binds_to(params)
    }
    fn verify(&self, header: &BlockHeader) -> Result<U256, PowError> {
        if header.id() == self.id {
            Ok(U256::ZERO)
        } else {
            Err(PowError::InsufficientWork)
        }
    }
}

/// Verification failure or overload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// The header's PoW is invalid.
    Invalid(PowError),
    /// The queue is full (header dropped, not scored).
    Busy,
}

/// Bounded header-verification pool.
#[derive(Clone)]
pub struct HeaderVerifier {
    pow: Arc<dyn PowAlgorithm>,
    queue: Arc<Semaphore>,
    workers: Arc<Semaphore>,
}

impl HeaderVerifier {
    /// `workers` concurrent verifications, at most `queue` waiting or running.
    pub fn new(pow: Arc<dyn PowAlgorithm>, workers: usize, queue: usize) -> Self {
        HeaderVerifier {
            pow,
            queue: Arc::new(Semaphore::new(queue.max(1))),
            workers: Arc::new(Semaphore::new(workers.max(1))),
        }
    }

    /// The verifier.
    pub fn pow(&self) -> &Arc<dyn PowAlgorithm> {
        &self.pow
    }

    /// Verify off the async threads. Must be called with no lock held.
    pub async fn verify(&self, header: BlockHeader) -> Result<(), VerifyError> {
        let Ok(_q) = self.queue.clone().try_acquire_owned() else {
            return Err(VerifyError::Busy);
        };
        let Ok(_w) = self.workers.clone().acquire_owned().await else {
            return Err(VerifyError::Busy);
        };
        let pow = self.pow.clone();
        match tokio::task::spawn_blocking(move || pow.verify(&header)).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(VerifyError::Invalid(e)),
            Err(_) => Err(VerifyError::Busy),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;
    use std::time::Duration;

    /// Small epochs; only the pinned window and one LRU slot are "cached".
    struct Fake {
        len: u64,
        pinned: AtomicU32,
        lru: Mutex<Option<u32>>,
        pins: AtomicU64,
    }
    impl EpochOracle for Fake {
        fn epoch_of(&self, h: u64) -> Option<u32> {
            u32::try_from(h / self.len).ok()
        }
        fn is_cached(&self, e: u32) -> bool {
            e.abs_diff(self.pinned.load(Ordering::Relaxed)) <= 1 || *lock(&self.lru) == Some(e)
        }
        fn pin_tip(&self, e: u32) {
            self.pinned.store(e, Ordering::Relaxed);
            self.pins.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn fake() -> Arc<Fake> {
        Arc::new(Fake {
            len: 10,
            pinned: AtomicU32::new(0),
            lru: Mutex::new(None),
            pins: AtomicU64::new(0),
        })
    }

    #[test]
    fn window_is_free_offwindow_misses_are_budgeted_per_peer_and_globally() {
        let f = fake();
        let g = PowGate::new(f.clone(), 1.0, 3.0);
        let now = Instant::now();
        g.on_tip(1_000); // epoch 100
        assert_eq!(f.pinned.load(Ordering::Relaxed), 100);
        for h in [990, 1_000, 1_019] {
            assert_eq!(g.decide(1, h, 1_000, now), Decision::InWindow);
        }
        // Peer 1 gets one off-window build per hour, then is refused.
        assert_eq!(g.decide(1, 500, 1_000, now), Decision::OffWindowBuild);
        assert_eq!(
            g.decide(1, 400, 1_000, now),
            Decision::Refuse(Refusal::PeerBudget)
        );
        // Global budget (3/h) caps all peers together.
        assert_eq!(g.decide(2, 400, 1_000, now), Decision::OffWindowBuild);
        assert_eq!(g.decide(3, 300, 1_000, now), Decision::OffWindowBuild);
        assert_eq!(
            g.decide(4, 200, 1_000, now),
            Decision::Refuse(Refusal::GlobalBudget)
        );
        // A refused global attempt did not spend peer 4's own token.
        let later = now + Duration::from_secs(3_600);
        assert_eq!(g.decide(4, 200, 1_000, later), Decision::OffWindowBuild);
        // Cached off-window epochs cost nothing.
        *lock(&f.lru) = Some(7);
        assert_eq!(g.decide(1, 75, 1_000, now), Decision::Cached);
    }

    /// TRACKS T8 adversarial: a peer cycling 100 old epochs gets at most its budget of
    /// builds; the tip window stays verifiable throughout.
    #[test]
    fn cycling_100_old_epochs_is_bounded() {
        let f = fake();
        let g = PowGate::new(f.clone(), 1.0, 6.0);
        let now = Instant::now();
        g.on_tip(5_000); // epoch 500
        let mut builds = 0;
        for round in 0..10u64 {
            for e in 0..100u64 {
                let t = now + Duration::from_millis(round * 100 + e);
                if g.decide(9, e * 10, 5_000, t) == Decision::OffWindowBuild {
                    builds += 1;
                }
                assert_eq!(g.decide(9, 5_000, 5_000, t), Decision::InWindow);
            }
        }
        assert_eq!(builds, 1, "one build per peer per hour");
        // 50 sybil identities share the global budget.
        let sybil = (100..150)
            .filter(|p| g.decide(*p, 30, 5_000, now) == Decision::OffWindowBuild)
            .count();
        assert!(sybil <= 5, "{sybil}");
        assert_eq!(
            g.offwindow_builds.load(Ordering::Relaxed),
            (1 + sybil) as u64
        );
    }

    #[test]
    fn pin_follows_every_tip_epoch_change_including_reorg_back() {
        let f = fake();
        let g = PowGate::new(f.clone(), 1.0, 1.0);
        g.on_tip(5);
        g.on_tip(9);
        // Same epoch still refreshes the height window (neighbour pin near a boundary).
        assert_eq!(f.pins.load(Ordering::Relaxed), 2);
        g.on_tip(10);
        assert_eq!(g.pinned_epoch(), Some(1));
        g.on_tip(8); // reorg back into epoch 0
        assert_eq!(g.pinned_epoch(), Some(0));
        assert_eq!(f.pins.load(Ordering::Relaxed), 4);
    }

    /// R-FE-M1b op. 3: pinning the tip window prebuilds tip and tip+1 in the background.
    #[test]
    fn pin_prebuilds_the_tip_window() {
        let mut p = bbc_types::params::PROGPOW_BBC_PROPOSED;
        p.cache_bytes_init = 1 << 20;
        p.cache_bytes_growth = 1 << 10;
        p.dataset_bytes_init = 1 << 28;
        let cfg = bbc_pow::progpow::bbc_config(p);
        let o = ProgPowEpochs(cfg);
        assert!(!o.is_cached(5) && !o.is_cached(6));
        o.pin_tip(5);
        let t0 = Instant::now();
        while !(o.is_cached(4) && o.is_cached(5) && o.is_cached(6)) {
            assert!(t0.elapsed().as_secs() < 60, "prebuild did not finish");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!o.is_cached(7), "only the pinned window is prebuilt");
    }

    #[test]
    fn defer_and_preverified_wrappers() {
        let dev = bbc_pow::DevSha3;
        let p = ChainParams::regtest();
        let mut h = BlockHeader {
            version: 1,
            chain_id: p.chain_id,
            height: 1,
            prev_id: Hash32::ZERO,
            timestamp: 1,
            tx_root: Hash32::ZERO,
            state_root: Hash32::ZERO,
            receipts_root: Hash32::ZERO,
            target: U256::ZERO,
            base_fee: 1,
            gas_used: 0,
            gas_limit: 1,
            nonce: 0,
            mix_hash: Hash32::ZERO,
        };
        assert!(DeferPow(&dev).binds_to(&p));
        assert!(DeferPow(&dev).verify(&h).is_ok());
        assert!(dev.verify(&h).is_err());
        let pv = PreVerified {
            inner: &dev,
            id: h.id(),
        };
        assert!(pv.verify(&h).is_ok());
        h.nonce = 1;
        assert!(pv.verify(&h).is_err());
    }

    #[tokio::test]
    async fn verifier_queue_is_bounded() {
        let v = HeaderVerifier::new(Arc::new(bbc_pow::DevSha3), 1, 1);
        let _hold = v.queue.clone().try_acquire_owned().unwrap();
        let h = BlockHeader {
            version: 1,
            chain_id: 3,
            height: 1,
            prev_id: Hash32::ZERO,
            timestamp: 1,
            tx_root: Hash32::ZERO,
            state_root: Hash32::ZERO,
            receipts_root: Hash32::ZERO,
            target: U256::MAX,
            base_fee: 1,
            gas_used: 0,
            gas_limit: 1,
            nonce: 0,
            mix_hash: Hash32::ZERO,
        };
        assert_eq!(v.verify(h).await, Err(VerifyError::Busy));
    }
}
