//! # bbc-pow
//!
//! Proof-of-work verification and the search interface used by miners.
//!
//! * [`ProgPow094`]: the mainnet/testnet algorithm (ProgPoW 0.9.4, EIP-1057 lineage,
//!   same core as Ravencoin's KawPow). **Stub in Phase 1**: verification returns
//!   `NotImplemented` so no network can accidentally run without real PoW. Track T2
//!   implements it from the spec and validates against published test vectors.
//! * [`DevSha3`]: trivial SHA3-256 work for unit tests and local regtest only.
//!   [`verifier_for`] refuses it on any other network.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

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
    /// Algorithm not implemented yet (Phase-1 stub).
    #[error("pow algorithm not implemented")]
    NotImplemented,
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

    /// Full verification of a header: recompute, check mix, check target.
    fn verify(&self, header: &BlockHeader) -> Result<U256, PowError> {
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

/// ProgPoW 0.9.4 parameters (spec section 4.2). Constants from the ProgPoW spec; the
/// chain-specific parts are the epoch length and the epoch seed domain tag.
pub mod progpow_params {
    /// Blocks per DAG epoch (~5.2 days at 30 s blocks).
    pub const EPOCH_LENGTH: u64 = 15_000;
    /// Blocks per random-program period.
    pub const PERIOD_LENGTH: u64 = 10;
    /// Lanes.
    pub const LANES: u32 = 16;
    /// Registers.
    pub const REGS: u32 = 32;
    /// DAG loads per lane per loop.
    pub const DAG_LOADS: u32 = 4;
    /// Cache bytes.
    pub const CACHE_BYTES: u32 = 16 * 1024;
    /// Main loop count.
    pub const CNT_DAG: u32 = 64;
    /// Cache ops.
    pub const CNT_CACHE: u32 = 11;
    /// Math ops.
    pub const CNT_MATH: u32 = 18;
    /// Domain tag for the epoch seed (makes BBC's DAG distinct from other ProgPoW chains).
    pub const EPOCH_SEED_TAG: &str = "BBC/v1/progpow-epoch-seed";
}

/// ProgPoW 0.9.4. Phase-1 stub: always `NotImplemented`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProgPow094;

impl PowAlgorithm for ProgPow094 {
    fn evaluate(&self, _pre: &Hash32, _height: u64, _nonce: u64) -> Result<PowOutput, PowError> {
        Err(PowError::NotImplemented)
    }
}

/// Pick the verifier for a chain. Dev PoW is only ever returned for regtest.
pub fn verifier_for(params: &ChainParams) -> Result<Box<dyn PowAlgorithm>, PowError> {
    match (params.pow, params.network) {
        (PowKind::DevSha3, Network::Regtest) => Ok(Box::new(DevSha3)),
        (PowKind::DevSha3, _) => Err(PowError::NotAllowed),
        (PowKind::ProgPow094, _) => Ok(Box::new(ProgPow094)),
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
    fn progpow_stub_fails_closed() {
        assert_eq!(
            ProgPow094.verify(&header(U256::MAX)),
            Err(PowError::NotImplemented)
        );
    }
}
