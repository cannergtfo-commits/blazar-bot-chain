//! Work templates (`bbc_getWork` results) and solutions.

use crate::MinerError;
use bbc_consensus::block_reward;
use bbc_consensus::coinbase::COINBASE_DUST_FLOOR;
use bbc_crypto::Hash32;
use bbc_crypto::hash::merkle_root_from_first;
use bbc_pow::{PowAlgorithm, PowOutput};
use bbc_types::params::ChainParams;
use bbc_types::{Address, BlockHeader, Network, U256};
use serde_json::Value;

/// Longest hex string accepted for a 32-byte field (with `0x`).
const MAX_HEX32: usize = 66;

/// One mining job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Job {
    /// Template id (echoed back in `bbc_submitWork`).
    pub template: Hash32,
    /// Header pre-image hash the PoW commits to (`BlockHeader::pow_preimage_hash`).
    pub pow_preimage: Hash32,
    /// Block height (selects the ProgPoW epoch and period).
    pub height: u64,
    /// Target: a solution's value must be `<= target`.
    pub target: U256,
}

/// A verified solution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Solution {
    /// Winning nonce.
    pub nonce: u64,
    /// Mix digest for the header.
    pub mix: Hash32,
    /// Final value (`<= target`).
    pub value: U256,
}

/// Parse 32 bytes of hex (optional `0x`, either case).
pub fn parse_hex32(field: &str, s: &str) -> Result<[u8; 32], MinerError> {
    if s.len() > MAX_HEX32 {
        return Err(MinerError::BadWork(format!("{field}: too long")));
    }
    let h = s.strip_prefix("0x").unwrap_or(s);
    if h.len() != 64 {
        return Err(MinerError::BadWork(format!(
            "{field}: expected 64 hex digits"
        )));
    }
    // `from_str_radix` alone would accept a leading '+' ("+1"): require hex digits only.
    if !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(MinerError::BadWork(format!("{field}: invalid hex")));
    }
    let mut out = [0u8; 32];
    for (o, pair) in out.iter_mut().zip(h.as_bytes().chunks(2)) {
        let txt = core::str::from_utf8(pair).map_err(|_| MinerError::BadWork(field.into()))?;
        *o = u8::from_str_radix(txt, 16)
            .map_err(|_| MinerError::BadWork(format!("{field}: invalid hex")))?;
    }
    Ok(out)
}

/// Lowercase hex of 32 bytes.
pub fn hex32(b: &[u8; 32]) -> String {
    Hash32(*b).to_hex()
}

fn field<'a>(v: &'a Value, name: &str) -> Result<&'a Value, MinerError> {
    v.get(name)
        .ok_or_else(|| MinerError::BadWork(format!("missing {name}")))
}

fn u64_field(v: &Value, name: &str) -> Result<u64, MinerError> {
    match field(v, name)? {
        Value::Number(n) => n.as_u64(),
        // Decimal digits only: `str::parse` alone would also take a leading '+'.
        Value::String(s)
            if s.len() <= 20 && !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) =>
        {
            s.parse().ok()
        }
        _ => None,
    }
    .ok_or_else(|| MinerError::BadWork(format!("{name}: expected a u64")))
}

fn str_field<'a>(v: &'a Value, name: &str) -> Result<&'a str, MinerError> {
    field(v, name)?
        .as_str()
        .ok_or_else(|| MinerError::BadWork(format!("{name}: expected a string")))
}

/// getwork protocol version this miner speaks.
pub const WORK_VERSION: u64 = 2;
/// Most coinbase outputs / branch entries accepted in a template.
const MAX_LIST: usize = 64;

/// What a template must match before the miner hashes it (R-T6-M3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkPolicy<'a> {
    /// Network name of the payout address (`testnet`, `regtest`).
    pub network: &'a str,
    /// The payout address's network (decodes coinbase output addresses).
    pub payout_network: Network,
    /// The miner's chain parameters' chain id.
    pub chain_id: u32,
    /// PoW algorithm label (`PowKind::algo_name`).
    pub algo: &'a str,
    /// ProgPoW epoch length (for the `epoch` cross-check).
    pub epoch_length: u64,
    /// The payout address: every coinbase output must pay it.
    pub payout: Address,
    /// Expected genesis id (`--genesis-hash`, or pinned from the first template).
    pub genesis: Option<Hash32>,
}

/// A template that passed every check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckedWork {
    /// The job to mine (its `pow_preimage` is the miner's own recomputation).
    pub job: Job,
    /// Genesis id the node reported (equal to the policy's, when that is set).
    pub genesis: Hash32,
}

fn cfg_err(m: String) -> MinerError {
    MinerError::Config(m)
}

fn bad(m: &str) -> MinerError {
    MinerError::BadWork(m.into())
}

/// Official params for the network the miner is bound to. Used to decide whether
/// an empty coinbase is a legitimate below-dust subsidy (testnet slow-start) or
/// a node offering unpaid work at a height that should pay.
fn official_params(network: &str) -> Option<ChainParams> {
    match network {
        "regtest" => Some(ChainParams::regtest()),
        "testnet" => Some(ChainParams::testnet()),
        // Only once a release pins the mainnet genesis (it is not launched).
        "mainnet" => bbc_types::params::MAINNET_GENESIS_TIMESTAMP.map(|_| ChainParams::mainnet()),
        _ => None,
    }
}

fn u32_field(v: &Value, name: &str) -> Result<u32, MinerError> {
    u32::try_from(u64_field(v, name)?)
        .map_err(|_| MinerError::BadWork(format!("{name}: expected a u32")))
}

fn u128_dec(v: &Value, name: &str) -> Result<u128, MinerError> {
    let s = str_field(v, name)?;
    if s.is_empty() || s.len() > 39 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(MinerError::BadWork(format!(
            "{name}: expected a decimal u128 string"
        )));
    }
    s.parse()
        .map_err(|_| MinerError::BadWork(format!("{name}: expected a decimal u128 string")))
}

fn hash_field(v: &Value, name: &str) -> Result<Hash32, MinerError> {
    Ok(Hash32(parse_hex32(name, str_field(v, name)?)?))
}

fn list<'a>(v: &'a Value, name: &str) -> Result<&'a Vec<Value>, MinerError> {
    let l = field(v, name)?
        .as_array()
        .ok_or_else(|| MinerError::BadWork(format!("{name}: expected an array")))?;
    if l.len() > MAX_LIST {
        return Err(MinerError::BadWork(format!("{name}: too many entries")));
    }
    Ok(l)
}

impl Job {
    /// Parse and check a getwork v2 `bbc_getWork` result (docs/MINING-RPC.md). The node
    /// must name the miner's network, chain id, genesis (when known) and algorithm; the
    /// miner rebuilds the header from the sent fields, recomputes the PoW pre-image, and
    /// checks that every coinbase output (if any) pays `policy.payout` and that the
    /// coinbase is leaf 0 of the header's `tx_root`. Height 0 is refused. An empty
    /// coinbase is accepted only when `block_reward(params, height)` is below
    /// [`COINBASE_DUST_FLOOR`]; a non-empty output below that floor (including
    /// zero) is also [`MinerError::BadWork`]. Chain or payout mismatches are
    /// [`MinerError::Config`] (fatal); malformed or inconsistent templates are
    /// [`MinerError::BadWork`]. Unknown fields are ignored.
    pub fn from_work(v: &Value, policy: &WorkPolicy<'_>) -> Result<CheckedWork, MinerError> {
        if !v.is_object() {
            return Err(bad("result is not an object"));
        }
        let version = u64_field(v, "version")?;
        if version != WORK_VERSION {
            return Err(MinerError::BadWork(format!(
                "getwork version {version}; this miner needs {WORK_VERSION} (update the node or miner)"
            )));
        }
        let network = str_field(v, "network")?;
        if network != policy.network {
            return Err(cfg_err(format!(
                "node is on network {network:?} but the payout address is for {:?}",
                policy.network
            )));
        }
        let chain_id = u32_field(v, "chain_id")?;
        if chain_id != policy.chain_id {
            return Err(cfg_err(format!(
                "node chain id {chain_id:#x} differs from the miner's {:#x}",
                policy.chain_id
            )));
        }
        let genesis = hash_field(v, "genesis_hash")?;
        if let Some(g) = policy.genesis
            && g != genesis
        {
            return Err(cfg_err(format!(
                "node genesis {} differs from the expected {}",
                genesis.to_hex(),
                g.to_hex()
            )));
        }
        let algo = str_field(v, "algo")?;
        if algo != policy.algo {
            return Err(cfg_err(format!(
                "node mines {algo:?}, the miner's chain parameters use {:?}",
                policy.algo
            )));
        }
        let height = u64_field(v, "height")?;
        let epoch = u64_field(v, "epoch")?;
        if epoch != height.checked_div(policy.epoch_length).unwrap_or(0) {
            return Err(bad("epoch does not match height"));
        }
        let target = U256::from_be_bytes(parse_hex32("target", str_field(v, "target")?)?);
        if target.is_zero() {
            return Err(bad("target is zero"));
        }
        let h = field(v, "header")?;
        if !h.is_object() {
            return Err(bad("header is not an object"));
        }
        let header = BlockHeader {
            version: u32_field(h, "version")?,
            chain_id: u32_field(h, "chain_id")?,
            height: u64_field(h, "height")?,
            prev_id: hash_field(h, "prev_id")?,
            timestamp: u64_field(h, "timestamp")?,
            tx_root: hash_field(h, "tx_root")?,
            state_root: hash_field(h, "state_root")?,
            receipts_root: hash_field(h, "receipts_root")?,
            target: U256::from_be_bytes(parse_hex32("header.target", str_field(h, "target")?)?),
            base_fee: u128_dec(h, "base_fee")?,
            gas_used: u64_field(h, "gas_used")?,
            gas_limit: u64_field(h, "gas_limit")?,
            nonce: 0,
            mix_hash: Hash32::ZERO,
        };
        if header.version != bbc_types::header::HEADER_VERSION {
            return Err(bad("unknown header version"));
        }
        if header.chain_id != chain_id || header.height != height || header.target != target {
            return Err(bad(
                "header chain_id/height/target differ from the template",
            ));
        }
        // TD2-b: genesis is not a getwork height. block_reward(_, 0) == 0 would
        // otherwise let an empty coinbase through the below-dust rule.
        if height == 0 {
            return Err(bad("height 0 is genesis, not a mining template"));
        }
        let pow_preimage = header.pow_preimage_hash();
        if hash_field(v, "pow_preimage")? != pow_preimage {
            return Err(bad("pow_preimage does not match the header fields"));
        }
        // Payout: every coinbase output must pay the miner's address. An empty
        // coinbase is valid only when the official subsidy at this height is
        // below the dust floor (testnet slow-start); "every output pays
        // --address" then holds vacuously. A consistent empty template at a
        // height that should pay is refused (TD-2).
        let cb = field(v, "coinbase")?;
        let outs = list(cb, "outputs")?;
        let mut outputs = Vec::with_capacity(outs.len());
        for o in outs {
            let a = str_field(o, "address")?;
            let addr = Address::decode(a, policy.payout_network)
                .map_err(|_| bad("coinbase output address is not a valid address"))?;
            if addr != policy.payout {
                return Err(cfg_err(
                    "the node's template pays a coinbase output to another address than --address; refusing to mine it"
                        .into(),
                ));
            }
            outputs.push((addr, u128_dec(o, "amount")?));
        }
        // TD2-a: consensus settle_coinbase rejects any output below the dust
        // floor, including zero. Checked after the payout-address loop so a
        // template that pays someone else stays a fatal Config error even when
        // the amount is also below dust.
        if outputs
            .iter()
            .any(|(_, amount)| *amount < COINBASE_DUST_FLOOR)
        {
            return Err(bad("coinbase output amount is below the dust floor"));
        }
        if outputs.is_empty() {
            let params = official_params(policy.network)
                .ok_or_else(|| bad("empty coinbase: unknown network"))?;
            if block_reward(&params, height) >= COINBASE_DUST_FLOOR {
                return Err(bad(
                    "empty coinbase is only valid when the block subsidy is below the dust floor",
                ));
            }
        }
        let branch = list(v, "coinbase_branch")?
            .iter()
            .map(|b| {
                b.as_str()
                    .ok_or_else(|| bad("coinbase_branch: expected hex strings"))
                    .and_then(|s| parse_hex32("coinbase_branch", s).map(Hash32))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let tx_count = u64_field(v, "tx_count")?;
        let leaf = bbc_types::coinbase_id(chain_id, height, &outputs);
        if merkle_root_from_first(&leaf, &branch, tx_count) != Some(header.tx_root) {
            return Err(bad("coinbase is not leaf 0 of the header's tx_root"));
        }
        Ok(CheckedWork {
            job: Job {
                template: hash_field(v, "template")?,
                pow_preimage,
                height,
                target,
            },
            genesis,
        })
    }

    /// Re-verify a candidate with the reference verifier: recompute, compare the mix and
    /// check the target. Every backend's candidates pass through here before submission.
    pub fn verify(&self, algo: &dyn PowAlgorithm, nonce: u64, mix: &Hash32) -> Option<Solution> {
        let PowOutput { value, mix_hash } =
            algo.evaluate(&self.pow_preimage, self.height, nonce).ok()?;
        (mix_hash == *mix && value <= self.target).then_some(Solution {
            nonce,
            mix: mix_hash,
            value,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use bbc_crypto::hash::{merkle_branch_first, merkle_root};
    use serde_json::json;

    pub(crate) const CHAIN: u32 = 0xBBC0_0003;

    pub(crate) fn payout() -> Address {
        Address([9; 32])
    }

    pub(crate) fn policy() -> WorkPolicy<'static> {
        WorkPolicy {
            network: "regtest",
            payout_network: Network::Regtest,
            chain_id: CHAIN,
            algo: "dev-sha3",
            epoch_length: 15_000,
            payout: payout(),
            genesis: None,
        }
    }

    /// A consistent v2 template paying `outs`, with `extra` other transactions.
    pub(crate) fn work_with(outs: &[(Address, u128)], extra: usize) -> Value {
        let mut header = BlockHeader {
            version: 1,
            chain_id: CHAIN,
            height: 5,
            prev_id: Hash32([1; 32]),
            timestamp: 1_800_000_000,
            tx_root: Hash32::ZERO,
            state_root: Hash32([3; 32]),
            receipts_root: Hash32([4; 32]),
            target: U256::from_be_bytes([0x7f; 32]),
            base_fee: 1_000_000_000,
            gas_used: 0,
            gas_limit: 30_000_000,
            nonce: 0,
            mix_hash: Hash32::ZERO,
        };
        let mut leaves = vec![bbc_types::coinbase_id(CHAIN, 5, outs)];
        leaves.extend((0..extra).map(|i| Hash32([u8::try_from(i).unwrap(); 32])));
        header.tx_root = merkle_root(&leaves);
        json!({
            "version": 2,
            "network": "regtest",
            "chain_id": CHAIN,
            "genesis_hash": "ab".repeat(32),
            "algo": "dev-sha3",
            "epoch": 0,
            "template": "11".repeat(32),
            "pow_preimage": format!("0x{}", header.pow_preimage_hash().to_hex()),
            "height": 5,
            "target": "7f".repeat(32),
            "header": {
                "version": 1, "chain_id": CHAIN, "height": 5,
                "prev_id": header.prev_id.to_hex(), "timestamp": header.timestamp,
                "tx_root": header.tx_root.to_hex(), "state_root": header.state_root.to_hex(),
                "receipts_root": header.receipts_root.to_hex(), "target": "7f".repeat(32),
                "base_fee": "1000000000", "gas_used": 0, "gas_limit": 30_000_000u64,
            },
            "coinbase": { "outputs": outs.iter().map(|(a, v)| json!({
                "address": a.encode(Network::Regtest), "amount": v.to_string() })).collect::<Vec<_>>() },
            "coinbase_branch": merkle_branch_first(&leaves).iter().map(Hash32::to_hex).collect::<Vec<_>>(),
            "tx_count": leaves.len(),
        })
    }

    pub(crate) fn work() -> Value {
        work_with(&[(payout(), COINBASE_DUST_FLOOR)], 3)
    }

    #[test]
    fn parses_and_checks_v2_work() {
        let c = Job::from_work(&work(), &policy()).unwrap();
        assert_eq!(c.job.height, 5);
        assert_eq!(c.job.template, Hash32([0x11; 32]));
        assert_eq!(c.genesis, Hash32([0xab; 32]));
        // Two outputs both paying us, no other txs.
        assert!(
            Job::from_work(
                &work_with(
                    &[
                        (payout(), COINBASE_DUST_FLOOR),
                        (payout(), COINBASE_DUST_FLOOR)
                    ],
                    0,
                ),
                &policy(),
            )
            .is_ok()
        );
        // Regtest pays a full subsidy from height 1, so an empty coinbase at
        // height 5 is refused even when the tx_root is consistent (TD-2).
        assert!(
            matches!(
                Job::from_work(&work_with(&[], 0), &policy()),
                Err(MinerError::BadWork(ref m))
                    if m.contains("dust floor")
            ),
            "regtest empty coinbase at height 5 must be refused"
        );
        assert!(Job::from_work(&work_with(&[], 3), &policy()).is_err());
        for (k, bad) in [
            ("target", json!("00".repeat(32))),
            ("target", json!("7f")),
            ("template", json!("zz".repeat(32))),
            ("height", json!(-1)),
            ("height", json!(6)),
            ("height", json!("+5")),
            ("version", json!("+2")),
            ("pow_preimage", json!(5)),
            ("pow_preimage", json!("22".repeat(32))),
            ("epoch", json!(1)),
            ("version", json!(1)),
            ("tx_count", json!(5)),
            ("coinbase_branch", json!([])),
            ("coinbase", json!({ "outputs": [] })),
            ("header", json!(null)),
        ] {
            let mut w = work();
            w[k] = bad;
            assert!(
                matches!(Job::from_work(&w, &policy()), Err(MinerError::BadWork(_))),
                "{k} accepted"
            );
        }
        // Any header field change breaks pow_preimage or tx_root.
        for (k, bad) in [
            ("timestamp", json!(1)),
            ("prev_id", json!("00".repeat(32))),
            ("tx_root", json!("00".repeat(32))),
            ("state_root", json!("00".repeat(32))),
            ("base_fee", json!("1")),
            ("base_fee", json!("-1")),
            ("base_fee", json!(1)),
            ("gas_limit", json!(1)),
            ("chain_id", json!(1)),
            ("version", json!(2)),
        ] {
            let mut w = work();
            w["header"][k] = bad;
            assert!(
                Job::from_work(&w, &policy()).is_err(),
                "header.{k} accepted"
            );
        }
        // Mandatory chain identity fields.
        for k in [
            "network",
            "chain_id",
            "genesis_hash",
            "algo",
            "header",
            "coinbase",
        ] {
            let mut w = work();
            w.as_object_mut().unwrap().remove(k);
            assert!(
                Job::from_work(&w, &policy()).is_err(),
                "missing {k} accepted"
            );
        }
        assert!(Job::from_work(&json!([1]), &policy()).is_err());
    }

    #[test]
    fn chain_and_payout_mismatches_are_fatal_config_errors() {
        let cfg = |w: &Value, p: &WorkPolicy<'_>| {
            matches!(Job::from_work(w, p), Err(MinerError::Config(_)))
        };
        let mut w = work();
        w["network"] = json!("testnet");
        assert!(cfg(&w, &policy()));
        let mut w = work();
        w["chain_id"] = json!(1);
        assert!(cfg(&w, &policy()));
        let mut w = work();
        w["algo"] = json!("progpow-0.9.4-bbc");
        assert!(cfg(&w, &policy()));
        let p = WorkPolicy {
            genesis: Some(Hash32([0xac; 32])),
            ..policy()
        };
        assert!(cfg(&work(), &p));
        let p = WorkPolicy {
            genesis: Some(Hash32([0xab; 32])),
            ..policy()
        };
        assert!(Job::from_work(&work(), &p).is_ok());
        // A consistent template that pays someone else (even partly) is refused.
        let thief = Address([7; 32]);
        assert!(cfg(&work_with(&[(thief, 5)], 2), &policy()));
        assert!(cfg(&work_with(&[(payout(), 5), (thief, 1)], 0), &policy()));
    }

    fn testnet_policy() -> WorkPolicy<'static> {
        static P: std::sync::OnceLock<bbc_types::params::ChainParams> = std::sync::OnceLock::new();
        let p = P.get_or_init(bbc_types::params::ChainParams::testnet);
        WorkPolicy {
            network: "testnet",
            payout_network: Network::Testnet,
            chain_id: p.chain_id,
            algo: p.pow.algo_name(),
            epoch_length: p.progpow.epoch_length,
            payout: payout(),
            genesis: None,
        }
    }

    /// A consistent v2 testnet template at `height`, paying `outs`.
    #[allow(clippy::arithmetic_side_effects)]
    fn testnet_work_with(outs: &[(Address, u128)], extra: usize, height: u64) -> Value {
        let p = bbc_types::params::ChainParams::testnet();
        let epoch = height.checked_div(p.progpow.epoch_length).unwrap_or(0);
        let mut header = BlockHeader {
            version: 1,
            chain_id: p.chain_id,
            height,
            prev_id: Hash32([1; 32]),
            timestamp: 1_800_000_000,
            tx_root: Hash32::ZERO,
            state_root: Hash32([3; 32]),
            receipts_root: Hash32([4; 32]),
            target: U256::from_be_bytes([0x7f; 32]),
            base_fee: 1_000_000_000,
            gas_used: 0,
            gas_limit: 30_000_000,
            nonce: 0,
            mix_hash: Hash32::ZERO,
        };
        let mut leaves = vec![bbc_types::coinbase_id(p.chain_id, height, outs)];
        leaves.extend((0..extra).map(|i| Hash32([u8::try_from(i).unwrap(); 32])));
        header.tx_root = merkle_root(&leaves);
        json!({
            "version": 2,
            "network": "testnet",
            "chain_id": p.chain_id,
            "genesis_hash": "ab".repeat(32),
            "algo": p.pow.algo_name(),
            "epoch": epoch,
            "template": "11".repeat(32),
            "pow_preimage": format!("0x{}", header.pow_preimage_hash().to_hex()),
            "height": height,
            "target": "7f".repeat(32),
            "header": {
                "version": 1, "chain_id": p.chain_id, "height": height,
                "prev_id": header.prev_id.to_hex(), "timestamp": header.timestamp,
                "tx_root": header.tx_root.to_hex(), "state_root": header.state_root.to_hex(),
                "receipts_root": header.receipts_root.to_hex(), "target": "7f".repeat(32),
                "base_fee": "1000000000", "gas_used": 0, "gas_limit": 30_000_000u64,
            },
            "coinbase": { "outputs": outs.iter().map(|(a, v)| json!({
                "address": a.encode(Network::Testnet), "amount": v.to_string() })).collect::<Vec<_>>() },
            "coinbase_branch": merkle_branch_first(&leaves).iter().map(Hash32::to_hex).collect::<Vec<_>>(),
            "tx_count": leaves.len(),
        })
    }

    #[test]
    fn empty_coinbase_accepted_only_when_subsidy_is_below_dust() {
        let p = bbc_types::params::ChainParams::testnet();
        assert!(block_reward(&p, 1) < COINBASE_DUST_FLOOR);
        assert!(block_reward(&p, 3) < COINBASE_DUST_FLOOR);
        assert!(block_reward(&p, 4) >= COINBASE_DUST_FLOOR);
        assert!(block_reward(&ChainParams::regtest(), 1) >= COINBASE_DUST_FLOOR);

        for h in [1u64, 2, 3] {
            let c = Job::from_work(&testnet_work_with(&[], 0, h), &testnet_policy())
                .expect("below-dust empty coinbase");
            assert_eq!(c.job.height, h);
            assert!(Job::from_work(&testnet_work_with(&[], 3, h), &testnet_policy()).is_ok());
        }
        for h in [4u64, 5, 1_000_000] {
            let e = Job::from_work(&testnet_work_with(&[], 0, h), &testnet_policy())
                .expect_err("must refuse");
            assert!(
                matches!(e, MinerError::BadWork(ref m) if m.contains("dust floor")),
                "{e:?} at height {h}"
            );
        }
        // A paying template at a height that meets the floor is still accepted.
        assert!(
            Job::from_work(
                &testnet_work_with(&[(payout(), COINBASE_DUST_FLOOR)], 0, 4),
                &testnet_policy()
            )
            .is_ok()
        );
    }
}
