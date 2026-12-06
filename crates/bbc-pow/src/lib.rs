//! # bbc-pow
//!
//! Proof-of-work verification and the search interface used by miners.
//!
//! * [`ProgPow094`]: the mainnet/testnet algorithm, ProgPoW 0.9.4 (ifdefelse/ProgPOW
//!   reference spec; EIP-1057 lineage). Light verification only ([`progpow`] +
//!   [`ethash`]). The core is unmodified 0.9.4 and passes the published 0.9.4 test
//!   vectors with the reference parameters; BBC runs it with its own
//!   [`ProgPowParams`](bbc_types::params::ProgPowParams) (`PROGPOW_BBC_PROPOSED`,
//!   flagged for review) and the `BBC/v1/progpow-epoch-seed` epoch seed, pinned by our
//!   own generated vectors.
//! * [`DevSha3`]: trivial SHA3-256 work for unit tests and local regtest only.
//!   [`verifier_for`] refuses it on any other network.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod ethash;
pub mod progpow;

use bbc_crypto::hash::{Hash32, tagged_hash};
use bbc_types::params::{ChainParams, PowKind};
use bbc_types::{BlockHeader, Network, U256};

/// PoW failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PowError {
    /// Work does not meet the header's target.
    #[error("insufficient work")]
    InsufficientWork,
    /// Mix digest does not match the recomputed one.
    #[error("bad mix hash")]
    BadMix,
    /// PoW kind not allowed on this network.
    #[error("pow kind not allowed on this network")]
    NotAllowed,
    /// Algorithm not implemented (kept for API stability; no shipped algorithm returns it).
    #[error("pow algorithm not implemented")]
    NotImplemented,
    /// Height is beyond the highest supported ProgPoW epoch.
    #[error("height beyond supported pow epochs")]
    EpochTooHigh,
}

impl From<progpow::ProgPowError> for PowError {
    fn from(e: progpow::ProgPowError) -> Self {
        match e {
            progpow::ProgPowError::EpochTooHigh | progpow::ProgPowError::BadEpoch => {
                PowError::EpochTooHigh
            }
        }
    }
}

/// Result of evaluating one nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowOutput {
    /// Value compared against the target (lower is better).
    pub value: U256,
    /// Mix digest to put in the header.
    pub mix_hash: Hash32,
}

/// A proof-of-work function.
pub trait PowAlgorithm: Send + Sync {
    /// Evaluate `nonce` for a header pre-image at `height` (height selects the epoch/DAG).
    fn evaluate(
        &self,
        pow_preimage: &Hash32,
        height: u64,
        nonce: u64,
    ) -> Result<PowOutput, PowError>;

    /// Whether this verifier is the one `params` mandates (security review R27-L1).
    /// Consensus calls this before trusting any verifier it is handed, so a wiring mistake
    /// cannot validate mainnet/testnet headers with dev work.
    fn binds_to(&self, params: &ChainParams) -> bool;

    /// Cheap, context-free height check (epoch cap), run first by [`Self::verify`].
    fn check_height(&self, _height: u64) -> Result<(), PowError> {
        Ok(())
    }

    /// Cheap pre-check on the header's **claimed** mix, run before any expensive work
    /// (R-FE-M1). Returns the final-hash value implied by the claimed mix, or `None` when
    /// the algorithm has no such shortcut. A value above the target means the header is
    /// invalid whatever the true mix is.
    fn claimed_value(&self, _header: &BlockHeader) -> Option<U256> {
        None
    }

    /// Full verification of a header: recompute, check mix, check target.
    fn verify(&self, header: &BlockHeader) -> Result<U256, PowError> {
        // Order: epoch cap, then the claimed-mix target check (both cheap, no epoch
        // context), then the full evaluation that binds the mix.
        self.check_height(header.height)?;
        if self
            .claimed_value(header)
            .is_some_and(|claimed| claimed > header.target)
        {
            return Err(PowError::InsufficientWork);
        }
        let out = self.evaluate(&header.pow_preimage_hash(), header.height, header.nonce)?;
        if out.mix_hash != header.mix_hash {
            return Err(PowError::BadMix);
        }
        if out.value > header.target {
            return Err(PowError::InsufficientWork);
        }
        Ok(out.value)
    }
}

/// Regtest-only SHA3 work.
#[derive(Debug, Default, Clone, Copy)]
pub struct DevSha3;

impl PowAlgorithm for DevSha3 {
    fn binds_to(&self, params: &ChainParams) -> bool {
        params.pow == PowKind::DevSha3 && params.network == Network::Regtest
    }

    fn evaluate(&self, pre: &Hash32, height: u64, nonce: u64) -> Result<PowOutput, PowError> {
        let h = tagged_hash(
            "BBC/v1/dev-pow",
            &[pre.as_bytes(), &height.to_le_bytes(), &nonce.to_le_bytes()],
        );
        Ok(PowOutput {
            value: U256::from_be_bytes(h.0),
            mix_hash: h,
        })
    }
}

/// ProgPoW 0.9.4 bound to one chain's [`ProgPowParams`](bbc_types::params::ProgPowParams)
/// and the BBC epoch seed.
///
/// `value` is the final hash read as a big-endian 256-bit integer; `mix_hash` is the
/// ProgPoW mix digest. The first call for an epoch builds the light cache (cached for
/// later calls in a process-wide single-flight LRU, see [`progpow::EpochCache`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgPow094 {
    cfg: progpow::ProgPowConfig,
}

impl Default for ProgPow094 {
    /// The shipped BBC configuration ([`progpow::BBC`]).
    fn default() -> Self {
        Self { cfg: progpow::BBC }
    }
}

impl ProgPow094 {
    /// Verifier for `params.progpow` (fails on out-of-range parameters).
    pub fn for_params(params: &ChainParams) -> Result<Self, PowError> {
        progpow::check_params(&params.progpow).map_err(|_| PowError::NotAllowed)?;
        Ok(Self {
            cfg: progpow::bbc_config(params.progpow),
        })
    }

    /// The configuration in use.
    pub fn config(&self) -> &progpow::ProgPowConfig {
        &self.cfg
    }
}

impl PowAlgorithm for ProgPow094 {
    fn check_height(&self, height: u64) -> Result<(), PowError> {
        progpow::epoch_of(&self.cfg, height)?;
        Ok(())
    }

    fn claimed_value(&self, header: &BlockHeader) -> Option<U256> {
        progpow::claimed_final_hash(
            &self.cfg.variant,
            header.pow_preimage_hash().as_bytes(),
            header.nonce,
            header.mix_hash.as_bytes(),
        )
        .map(U256::from_be_bytes)
    }

    fn evaluate(&self, pre: &Hash32, height: u64, nonce: u64) -> Result<PowOutput, PowError> {
        let r = progpow::evaluate(&self.cfg, height, pre.as_bytes(), nonce)?;
        Ok(PowOutput {
            value: U256::from_be_bytes(r.final_hash),
            mix_hash: Hash32(r.mix_hash),
        })
    }

    fn binds_to(&self, params: &ChainParams) -> bool {
        params.pow == PowKind::ProgPow094
            && self.cfg.seed == ethash::SeedKind::Bbc
            && self.cfg.variant == progpow::V0_9_4
            && self.cfg.params == params.progpow
    }
}

/// Pick the verifier for a chain. Dev PoW is only ever returned for regtest.
pub fn verifier_for(params: &ChainParams) -> Result<Box<dyn PowAlgorithm>, PowError> {
    match (params.pow, params.network) {
        (PowKind::DevSha3, Network::Regtest) => Ok(Box::new(DevSha3)),
        (PowKind::DevSha3, _) => Err(PowError::NotAllowed),
        (PowKind::ProgPow094, _) => Ok(Box::new(ProgPow094::for_params(params)?)),
    }
}

/// Search `count` nonces starting at `start` (CPU reference search used by the CPU/agent
/// miner and tests). Returns the first winning nonce and its output.
pub fn search(
    algo: &dyn PowAlgorithm,
    header: &BlockHeader,
    start: u64,
    count: u64,
) -> Result<Option<(u64, PowOutput)>, PowError> {
    let pre = header.pow_preimage_hash();
    let mut nonce = start;
    for _ in 0..count {
        let out = algo.evaluate(&pre, header.height, nonce)?;
        if out.value <= header.target {
            return Ok(Some((nonce, out)));
        }
        nonce = nonce.wrapping_add(1);
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bbc_types::header::HEADER_VERSION;

    fn header(target: U256) -> BlockHeader {
        BlockHeader {
            version: HEADER_VERSION,
            chain_id: 1,
            height: 1,
            prev_id: Hash32::ZERO,
            timestamp: 0,
            tx_root: Hash32::ZERO,
            state_root: Hash32::ZERO,
            receipts_root: Hash32::ZERO,
            target,
            base_fee: 0,
            gas_used: 0,
            gas_limit: 0,
            nonce: 0,
            mix_hash: Hash32::ZERO,
        }
    }

    #[test]
    fn verifiers_bind_to_their_params_only() {
        let (m, t, r) = (
            ChainParams::mainnet(),
            ChainParams::testnet(),
            ChainParams::regtest(),
        );
        assert!(!DevSha3.binds_to(&m) && !DevSha3.binds_to(&t) && DevSha3.binds_to(&r));
        let pp = ProgPow094::for_params(&m).unwrap();
        assert!(pp.binds_to(&m) && pp.binds_to(&t) && !pp.binds_to(&r));
        assert_eq!(pp, ProgPow094::default());
        // A ProgPoW verifier with other tuning does not bind.
        let mut other = m.clone();
        other.progpow = progpow::PROGPOW_REFERENCE_0_9_4;
        assert!(!pp.binds_to(&other));
        assert!(ProgPow094::for_params(&other).unwrap().binds_to(&other));
        // verifier_for always returns a bound verifier.
        for p in [&m, &t, &r] {
            assert!(verifier_for(p).unwrap().binds_to(p));
        }
        let mut bad = m.clone();
        bad.progpow.cnt_dag = 0;
        assert!(verifier_for(&bad).is_err());
    }

    #[test]
    fn claimed_mix_precheck_rejects_before_any_cache_work() {
        // R-FE-M1: a header at an epoch no other test touches, with a target of zero and
        // an arbitrary claimed mix, is rejected by the pre-check; no context is built.
        let mut h = header(U256::ZERO);
        h.height = 5 * progpow::BBC.params.epoch_length + 7;
        h.mix_hash = Hash32([0x5A; 32]);
        let algo = ProgPow094::default();
        assert_eq!(algo.verify(&h), Err(PowError::InsufficientWork));
        assert!(!progpow::cached_epochs().contains(&5));
        // The cap is still checked first (and also builds nothing).
        h.height = u64::MAX;
        assert_eq!(algo.verify(&h), Err(PowError::EpochTooHigh));
        // The pre-check is consistent with the full evaluation for the true mix.
        let mut ok = header(U256::MAX);
        ok.mix_hash = algo
            .evaluate(&ok.pow_preimage_hash(), ok.height, ok.nonce)
            .unwrap()
            .mix_hash;
        let claimed = algo.claimed_value(&ok).unwrap();
        assert_eq!(algo.verify(&ok), Ok(claimed));
    }

    #[test]
    fn dev_pow_mines_and_verifies() {
        let mut h = header(U256::MAX >> 8);
        let (nonce, out) = search(&DevSha3, &h, 0, 1_000_000).unwrap().unwrap();
        h.nonce = nonce;
        h.mix_hash = out.mix_hash;
        assert!(DevSha3.verify(&h).is_ok());
        h.mix_hash.0[0] ^= 1;
        assert_eq!(DevSha3.verify(&h), Err(PowError::BadMix));
    }

    #[test]
    fn dev_pow_refused_off_regtest() {
        let mut p = ChainParams::mainnet();
        p.pow = PowKind::DevSha3;
        assert!(matches!(verifier_for(&p), Err(PowError::NotAllowed)));
        assert!(verifier_for(&ChainParams::regtest()).is_ok());
    }

    #[test]
    fn progpow_rejects_wrong_mix_and_far_epochs() {
        // Any target: a zero mix hash is (overwhelmingly) wrong.
        assert_eq!(
            ProgPow094::default().verify(&header(U256::MAX)),
            Err(PowError::BadMix)
        );
        let mut h = header(U256::MAX);
        h.height = (u64::from(progpow::MAX_EPOCH) + 1) * progpow::BBC.params.epoch_length;
        assert_eq!(
            ProgPow094::default().verify(&h),
            Err(PowError::EpochTooHigh)
        );
        h.height = u64::MAX;
        assert_eq!(
            ProgPow094::default().verify(&h),
            Err(PowError::EpochTooHigh)
        );
    }

    #[test]
    fn progpow_mines_and_verifies_at_easy_target() {
        let mut h = header(U256::MAX >> 4);
        let (nonce, out) = search(&ProgPow094::default(), &h, 0, 1_000)
            .unwrap()
            .unwrap();
        h.nonce = nonce;
        h.mix_hash = out.mix_hash;
        assert_eq!(ProgPow094::default().verify(&h), Ok(out.value));
        // Changing any pre-image field invalidates the proof.
        let mut x = h.clone();
        x.timestamp = 1;
        assert!(ProgPow094::default().verify(&x).is_err());
        let mut x = h.clone();
        x.nonce ^= 1;
        assert!(ProgPow094::default().verify(&x).is_err());
        // Correct mix but value above target -> InsufficientWork (target is in the
        // pre-image, so find a losing nonce for the same header instead).
        let pre = h.pow_preimage_hash();
        let losing = (0u64..)
            .find_map(|n| {
                let o = ProgPow094::default().evaluate(&pre, h.height, n).unwrap();
                (o.value > h.target).then_some((n, o))
            })
            .unwrap();
        let mut x = h.clone();
        x.nonce = losing.0;
        x.mix_hash = losing.1.mix_hash;
        assert_eq!(
            ProgPow094::default().verify(&x),
            Err(PowError::InsufficientWork)
        );
    }
}
