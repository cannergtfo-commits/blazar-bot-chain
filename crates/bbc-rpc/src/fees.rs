//! Deterministic fee estimates and the no-burn base-fee split.
//!
//! Everything in [`estimate`] is a pure function of the chain parameters and the head
//! header: two nodes at the same head return byte-identical answers, and there is no
//! mempool sampling an attacker could skew.
//!
//! Of each transaction's base fee (`gas_used × base_fee`), half (rounded down) is the
//! miner half and the remainder goes to the protocol-native holder staking vault. The
//! miner half is credited to the keyless protocol miner pool and released to miners over
//! ~2,880 blocks (`floor(pool / 2880)` per block, R-FE-M2), not to the miner of the
//! block that includes the tx. Tips go 100% to that block's miner. Nothing is burned.
//! The canonical JSON field is `base_fee_to_miner_pool`. `base_fee_to_miner` is kept as a
//! deprecated serialized alias (same value, one release; R-FM-L1).

use crate::backend::{Head, Rejection};
use bbc_consensus::fees::next_base_fee;
use bbc_types::Network;
use bbc_types::params::ChainParams;
use serde::Serialize;

/// Suggested tips per gas (base units): slow / normal / fast. Fixed constants: tips
/// only order txs within a block (the base fee is deterministic and not burned).
pub const TIPS: [u128; 3] = [1_000_000_000, 2_000_000_000, 5_000_000_000];

/// Whether receipts, simulations and fee estimates present the miner/vault split as
/// settled on this network.
///
/// `true` only on [`Network::Regtest`]. The in-memory mock reports the same flag as the
/// `ChainParams` it was built with (the usual mock is regtest, so it is live). `false` on
/// [`Network::Testnet`] and [`Network::Mainnet`]. A public multi-party testnet must not
/// flip this until the R-FM-M1 monitoring in SPEC §4.8.2 is implemented (top-staker share,
/// miner/staker correlation, base fee vs utilisation, per-miner full-block share). Mainnet
/// stays blocked by JMT persistence, the real-DB benchmark, native modules 1–4 and session
/// keys.
///
/// The split itself is consensus code (`bbc_consensus::fees::split_base_fee`, re-exported
/// here; no local mirror), applied **per transaction** by `bbc_runtime::apply_tx`, and
/// receipts copy the executor's own figures ([`TxFees::from_receipt`]).
pub fn fee_split_live(network: Network) -> bool {
    matches!(network, Network::Regtest)
}

pub use bbc_consensus::fees::{BaseFeeSplit, split_base_fee};

/// JSON-facing fee disposition for one transaction (decimal strings, base units).
/// Flattened onto receipts, simulations and (when a gas limit is given) fee estimates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TxFees {
    /// Miner share of the base fee (`floor(base_fee_total / 2)`), credited to the miner
    /// pool and released to miners over ~2,880 blocks (not to this block's miner at once).
    pub base_fee_to_miner_pool: String,
    /// Deprecated serialized alias of [`Self::base_fee_to_miner_pool`] for one release
    /// (R-FM-L1). Always the same value; agents should read the new name.
    pub base_fee_to_miner: String,
    /// Vault share of the base fee (the remainder).
    /// `base_fee_to_miner_pool + base_fee_to_vault` equals the base fee total.
    pub base_fee_to_vault: String,
    /// Tip paid to the miner (100% of the effective tip).
    pub tip_to_miner: String,
    /// Storage deposit this tx locked (gross, base units; M-1). Never more than the
    /// signed `max_storage_deposit`. `"0"` for failed txs and fee estimates.
    pub storage_deposit_charged: String,
    /// Storage deposit this tx released (base units). Paid to each slot's original payer
    /// (M-2), which need not be this tx's sender. `"0"` for failed txs.
    pub storage_deposit_refunded: String,
    /// See [`fee_split_live`]: `true` on regtest (and a mock built with regtest params);
    /// `false` on testnet and mainnet until those networks are cleared to flip it.
    pub fee_split_live: bool,
}

impl TxFees {
    /// Split `base_fee_total` and attach `tip`. `network` selects [`fee_split_live`].
    pub fn new(base_fee_total: u128, tip: u128, network: Network) -> Self {
        let s = split_base_fee(base_fee_total);
        let miner = s.miner.to_string();
        TxFees {
            base_fee_to_miner_pool: miner.clone(),
            base_fee_to_miner: miner,
            base_fee_to_vault: s.vault.to_string(),
            tip_to_miner: tip.to_string(),
            storage_deposit_charged: "0".into(),
            storage_deposit_refunded: "0".into(),
            fee_split_live: fee_split_live(network),
        }
    }

    /// Exactly what the executor moved for one transaction (receipt fields are copied,
    /// not recomputed, so the API can never disagree with the state deltas).
    pub fn from_receipt(r: &bbc_runtime::Receipt, network: Network) -> Self {
        let miner = r.base_fee_to_miner_pool.to_string();
        TxFees {
            base_fee_to_miner_pool: miner.clone(),
            base_fee_to_miner: miner,
            base_fee_to_vault: r.base_fee_to_vault.to_string(),
            tip_to_miner: r.tip.to_string(),
            storage_deposit_charged: r.storage_deposit_charged.to_string(),
            storage_deposit_refunded: r.storage_deposit_refunded.to_string(),
            fee_split_live: fee_split_live(network),
        }
    }

    /// Zero fees (invalid / failed simulation).
    pub fn zero(network: Network) -> Self {
        Self::new(0, 0, network)
    }
}

/// Fee estimate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FeeEstimate {
    /// Height of the head the estimate is based on.
    pub based_on_height: u64,
    /// Exact base fee per gas of the next block (decimal string).
    pub next_base_fee: String,
    /// Suggested tips (decimal strings).
    pub tip_slow: String,
    /// Suggested tips (decimal strings).
    pub tip_normal: String,
    /// Suggested tips (decimal strings).
    pub tip_fast: String,
    /// Suggested `max_fee_per_gas` = 2 x next base fee + normal tip: stays valid through
    /// about 5 consecutive full blocks (+12.5% each).
    pub max_fee_per_gas: String,
    /// If a gas limit was given: worst-case total fee = gas_limit x max_fee_per_gas.
    pub max_total_fee: Option<String>,
    /// Gas limit used for `max_total_fee` and the split totals below.
    pub gas_limit: Option<u64>,
    /// Miner-pool share of `gas_limit × next_base_fee` (absent if no gas limit was given).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_fee_to_miner_pool: Option<String>,
    /// Deprecated serialized alias of [`Self::base_fee_to_miner_pool`] for one release
    /// (R-FM-L1).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_fee_to_miner: Option<String>,
    /// Vault share of `gas_limit × next_base_fee`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_fee_to_vault: Option<String>,
    /// Suggested normal tip total (`gas_limit × tip_normal`), paid 100% to the miner.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tip_to_miner: Option<String>,
    /// Storage deposit per byte stored (base units). A tx locks
    /// `bytes × storage_deposit_per_byte` for every byte it adds (slot overhead included)
    /// and must sign `max_storage_deposit` at least that high or it fails (fee-paying).
    pub storage_deposit_per_byte: String,
    /// When a `tx` was given: storage deposit (decimal base units) that tx would lock,
    /// i.e. the `max_storage_deposit` to sign (T3). From a dry run on head state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_deposit_needed: Option<String>,
    /// When a `tx` was given but its dry run was refused or failed validation (for
    /// example `GasAboveSimulateCap`, see `rpc_simulate_gas_cap`): the typed reason, and
    /// `storage_deposit_needed` is then **absent** (never a misleading `"0"`; review
    /// W3R3-c). Don't sign a `max_storage_deposit` from an estimate that carries this.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_deposit_error: Option<Rejection>,
    /// Receipt status of the dry run when a `tx` was given (`success`, `failed`,
    /// `reverted`, `storage_deposit_limit`, ...). `storage_deposit_needed` is
    /// present when the dry run succeeded, or when a failed run still computed a
    /// non-zero figure (typically `storage_deposit_limit`). A failed run with
    /// needed `"0"` omits the field (review W3R4-b). Absent when no `tx` was
    /// given, or when the dry run was refused before it ran (`storage_deposit_error`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// See [`fee_split_live`]: while `false` the split fields are a preview.
    pub fee_split_live: bool,
    /// Exact gas of a plain ML-DSA-65 transfer that carries the public key (the
    /// account's first spend): 21,000 + 16/byte (≈5.4 kB) + 30,000 signature + 40,000 key
    /// storage. Use at least this as `gas_limit` for a first spend.
    pub transfer_gas_first_spend: u64,
    /// Exact gas of a plain ML-DSA-65 transfer from an account whose key is on chain.
    pub transfer_gas: u64,
}

/// Compute the estimate.
pub fn estimate(params: &ChainParams, head: &Head, gas_limit: Option<u64>) -> FeeEstimate {
    let base = next_base_fee(params, head.base_fee, head.gas_used);
    let [slow, normal, fast] = TIPS;
    let max_fee = base.saturating_mul(2).saturating_add(normal);
    let split = gas_limit.map(|g| {
        let fees = TxFees::new(
            u128::from(g).saturating_mul(base),
            u128::from(g).saturating_mul(normal),
            params.network,
        );
        (
            fees.base_fee_to_miner_pool,
            fees.base_fee_to_vault,
            fees.tip_to_miner,
        )
    });
    FeeEstimate {
        based_on_height: head.height,
        next_base_fee: base.to_string(),
        tip_slow: slow.to_string(),
        tip_normal: normal.to_string(),
        tip_fast: fast.to_string(),
        max_fee_per_gas: max_fee.to_string(),
        max_total_fee: gas_limit.map(|g| u128::from(g).saturating_mul(max_fee).to_string()),
        gas_limit,
        base_fee_to_miner_pool: split.as_ref().map(|s| s.0.clone()),
        base_fee_to_miner: split.as_ref().map(|s| s.0.clone()),
        base_fee_to_vault: split.as_ref().map(|s| s.1.clone()),
        tip_to_miner: split.as_ref().map(|s| s.2.clone()),
        storage_deposit_per_byte: bbc_runtime::deposit::PER_BYTE.to_string(),
        storage_deposit_needed: None,
        storage_deposit_error: None,
        status: None,
        fee_split_live: fee_split_live(params.network),
        transfer_gas_first_spend: transfer_gas(params, true),
        transfer_gas: transfer_gas(params, false),
    }
}

/// Intrinsic gas (= total gas: a plain transfer executes no metered code) of an ML-DSA-65
/// `Transfer`, with or without the public key in the witness. Every field is fixed-width,
/// so the size does not depend on the values.
pub fn transfer_gas(params: &ChainParams, with_key: bool) -> u64 {
    use bbc_crypto::sig::{ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN, SigScheme};
    use bbc_types::encode::Canonical;
    use bbc_types::{Action, Address, Amount, SignedTx, TxBody, Witness};
    let tx = SignedTx {
        body: TxBody {
            chain_id: params.chain_id,
            sender: Address([0; 32]),
            nonce: 0,
            valid_until: 0,
            gas_limit: 0,
            max_fee_per_gas: 0,
            max_priority_fee_per_gas: 0,
            action: Action::Transfer {
                to: Address([0; 32]),
                amount: Amount(0),
            },
            max_storage_deposit: 0,
        },
        witness: Witness {
            scheme: SigScheme::MlDsa65.id(),
            public_key: with_key.then(|| vec![0; ML_DSA_65_PK_LEN]),
            signature: vec![0; ML_DSA_65_SIG_LEN],
        },
    };
    let len = tx.to_canonical_bytes().len();
    bbc_runtime::intrinsic_gas(&tx, len).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bbc_types::Hash32;

    #[test]
    fn deterministic_and_tracks_base_fee_rule() {
        let p = ChainParams::regtest();
        let head = Head {
            height: 9,
            id: Hash32::ZERO,
            base_fee: 8_000_000_000,
            gas_used: p.block_gas_limit,
            timestamp: 0,
        };
        let a = estimate(&p, &head, Some(21_000));
        let b = estimate(&p, &head, Some(21_000));
        assert_eq!(a, b);
        assert_eq!(a.next_base_fee, "9000000000"); // full block: +12.5%
        assert_eq!(
            a.max_fee_per_gas,
            (2 * 9_000_000_000u128 + 2_000_000_000).to_string()
        );
        assert_eq!(
            a.max_total_fee,
            Some((21_000u128 * 20_000_000_000).to_string())
        );
        let base_total = 21_000u128 * 9_000_000_000;
        let s = split_base_fee(base_total);
        assert_eq!(s.miner.checked_add(s.vault), Some(base_total));
        assert_eq!(
            a.base_fee_to_miner_pool.as_deref(),
            Some(s.miner.to_string().as_str())
        );
        assert_eq!(a.base_fee_to_miner, a.base_fee_to_miner_pool);
        assert_eq!(
            a.base_fee_to_vault.as_deref(),
            Some(s.vault.to_string().as_str())
        );
        assert_eq!(
            a.tip_to_miner.as_deref(),
            Some((21_000u128 * 2_000_000_000).to_string().as_str())
        );
        let no_g = estimate(&p, &head, None);
        assert!(
            no_g.base_fee_to_miner_pool.is_none()
                && no_g.base_fee_to_miner.is_none()
                && no_g.tip_to_miner.is_none()
        );
    }

    #[test]
    fn serializes_canonical_pool_field_and_deprecated_alias() {
        let fees = TxFees::new(7, 3, Network::Mainnet);
        let v = serde_json::to_value(&fees).unwrap();
        assert_eq!(v["base_fee_to_miner_pool"], "3");
        assert_eq!(v["base_fee_to_miner"], "3");
        assert_eq!(v["base_fee_to_vault"], "4");
        assert!(v.get("fee_split_live") == Some(&serde_json::json!(false)));
        assert_eq!(v["storage_deposit_charged"], "0");
        assert_eq!(v["storage_deposit_refunded"], "0");
        let est = estimate(
            &ChainParams::regtest(),
            &Head {
                height: 1,
                id: Hash32::ZERO,
                base_fee: 8_000_000_000,
                gas_used: 0,
                timestamp: 0,
            },
            Some(21_000),
        );
        let ev = serde_json::to_value(&est).unwrap();
        assert_eq!(ev["base_fee_to_miner_pool"], ev["base_fee_to_miner"]);
        assert!(ev["base_fee_to_miner_pool"].is_string());
        assert_eq!(
            ev["storage_deposit_per_byte"],
            bbc_runtime::deposit::PER_BYTE.to_string()
        );
        assert!(est.fee_split_live);
    }

    #[test]
    fn fee_split_live_is_true_only_on_regtest() {
        assert!(fee_split_live(Network::Regtest));
        assert!(!fee_split_live(Network::Testnet));
        assert!(!fee_split_live(Network::Mainnet));
        let head = Head {
            height: 1,
            id: Hash32::ZERO,
            base_fee: 8_000_000_000,
            gas_used: 0,
            timestamp: 0,
        };
        assert!(estimate(&ChainParams::regtest(), &head, Some(21_000)).fee_split_live);
        assert!(!estimate(&ChainParams::testnet(), &head, Some(21_000)).fee_split_live);
        assert!(!estimate(&ChainParams::mainnet(), &head, Some(21_000)).fee_split_live);
        assert!(TxFees::new(2, 0, Network::Regtest).fee_split_live);
        assert!(!TxFees::new(2, 0, Network::Testnet).fee_split_live);
        assert!(!TxFees::new(2, 0, Network::Mainnet).fee_split_live);
        assert!(TxFees::zero(Network::Regtest).fee_split_live);
        assert!(!TxFees::zero(Network::Mainnet).fee_split_live);
    }

    #[test]
    fn split_matches_consensus_vectors() {
        // Vectors from wave1-crypto-consensus `bbc_consensus::fees` tests.
        assert_eq!(split_base_fee(0), BaseFeeSplit { miner: 0, vault: 0 });
        assert_eq!(split_base_fee(1), BaseFeeSplit { miner: 0, vault: 1 });
        assert_eq!(split_base_fee(7), BaseFeeSplit { miner: 3, vault: 4 });
        let m = split_base_fee(u128::MAX);
        assert_eq!(m.miner, u128::MAX / 2);
        assert_eq!(m.miner + m.vault, u128::MAX);
        assert!(m.miner <= m.vault && m.vault - m.miner <= 1);
    }
}
