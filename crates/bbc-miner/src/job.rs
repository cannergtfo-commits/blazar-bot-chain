//! Work templates (`bbc_getWork` results) and solutions.

use crate::MinerError;
use bbc_crypto::Hash32;
use bbc_pow::{PowAlgorithm, PowOutput};
use bbc_types::U256;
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
        Value::String(s) if s.len() <= 20 => s.parse().ok(),
        _ => None,
    }
    .ok_or_else(|| MinerError::BadWork(format!("{name}: expected a u64")))
}

fn str_field<'a>(v: &'a Value, name: &str) -> Result<&'a str, MinerError> {
    field(v, name)?
        .as_str()
        .ok_or_else(|| MinerError::BadWork(format!("{name}: expected a string")))
}

impl Job {
    /// Parse a `bbc_getWork` result (docs/MINING-RPC.md). Unknown fields are ignored;
    /// the optional `network` field, when present, must equal `expected_network`.
    pub fn from_work(v: &Value, expected_network: &str) -> Result<Job, MinerError> {
        if !v.is_object() {
            return Err(MinerError::BadWork("result is not an object".into()));
        }
        if let Some(n) = v.get("network") {
            let n = n.as_str().unwrap_or("");
            if n != expected_network {
                return Err(MinerError::Config(format!(
                    "node is on network {n:?} but the payout address is for {expected_network:?}"
                )));
            }
        }
        let target = U256::from_be_bytes(parse_hex32("target", str_field(v, "target")?)?);
        if target.is_zero() {
            return Err(MinerError::BadWork("target is zero".into()));
        }
        Ok(Job {
            template: Hash32(parse_hex32("template", str_field(v, "template")?)?),
            pow_preimage: Hash32(parse_hex32("pow_preimage", str_field(v, "pow_preimage")?)?),
            height: u64_field(v, "height")?,
            target,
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
mod tests {
    use super::*;
    use serde_json::json;

    fn work() -> Value {
        json!({
            "template": "11".repeat(32),
            "pow_preimage": format!("0x{}", "22".repeat(32)),
            "height": 5,
            "target": "7f".repeat(32),
        })
    }

    #[test]
    fn parses_and_validates_work() {
        let j = Job::from_work(&work(), "regtest").unwrap();
        assert_eq!(j.height, 5);
        assert_eq!(j.template, Hash32([0x11; 32]));
        assert_eq!(j.pow_preimage, Hash32([0x22; 32]));
        let mut w = work();
        w["height"] = json!("18446744073709551615");
        assert_eq!(Job::from_work(&w, "regtest").unwrap().height, u64::MAX);
        for (k, bad) in [
            ("target", json!("00".repeat(32))),
            ("target", json!("7f")),
            ("template", json!("zz".repeat(32))),
            ("height", json!(-1)),
            ("height", json!("1e3")),
            ("pow_preimage", json!(5)),
        ] {
            let mut w = work();
            w[k] = bad;
            assert!(Job::from_work(&w, "regtest").is_err(), "{k} accepted");
        }
        let mut w = work();
        w["network"] = json!("testnet");
        assert!(matches!(
            Job::from_work(&w, "regtest"),
            Err(MinerError::Config(_))
        ));
        assert!(Job::from_work(&json!([1]), "regtest").is_err());
    }
}
