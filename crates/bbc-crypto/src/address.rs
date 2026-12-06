//! Addresses: 32 bytes, bech32m encoded with a network prefix.
//!
//! `address = tagged_hash("BBC/v1/address", scheme_id || public_key)`.
//!
//! 32 bytes (not Ethereum's 20) keeps classical collision resistance at 128 bits, which
//! matters for counterfactual contract addresses, and leaves margin against quantum
//! collision search. Encoding: bech32m (BIP 350) with version byte 0, HRP `bbc` (mainnet),
//! `tbbc` (testnet), `rbbc` (regtest). Only lowercase is emitted; decoding rejects legacy
//! bech32 checksums, wrong HRPs, and wrong lengths.

use crate::hash::{Hash32, tagged_hash, tags};
use crate::{CryptoError, SigScheme};
use bech32::{Bech32m, Hrp, primitives::decode::CheckedHrpstring};

/// Address format version carried in the encoded string.
pub const ADDRESS_VERSION: u8 = 0;

/// Which network an address belongs to. Prevents pasting a testnet address on mainnet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Network {
    /// Production network (not launched).
    Mainnet,
    /// Public test network.
    Testnet,
    /// Local developer network.
    Regtest,
}

impl Network {
    /// Human-readable prefix for bech32m.
    pub fn hrp(self) -> &'static str {
        match self {
            Network::Mainnet => "bbc",
            Network::Testnet => "tbbc",
            Network::Regtest => "rbbc",
        }
    }
}

/// A 32-byte account or contract address.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct Address(pub [u8; 32]);

impl Address {
    /// Derive the address of a public key.
    pub fn from_public_key(scheme: SigScheme, pk: &[u8]) -> Address {
        let Hash32(h) = tagged_hash(tags::ADDRESS, &[&[scheme.id()], pk]);
        Address(h)
    }

    /// Encode as bech32m for `network`.
    pub fn encode(&self, network: Network) -> String {
        let mut data = [0u8; 33];
        if let Some((first, rest)) = data.split_first_mut() {
            *first = ADDRESS_VERSION;
            rest.copy_from_slice(&self.0);
        }
        // HRPs are static valid constants and 33 bytes is far under the length limit,
        // so these cannot fail; fall back to an empty string rather than panic.
        match Hrp::parse(network.hrp()) {
            Ok(hrp) => bech32::encode_lower::<Bech32m>(hrp, &data).unwrap_or_default(),
            Err(_) => String::new(),
        }
    }

    /// Decode a bech32m address and check it belongs to `network`.
    pub fn decode(s: &str, network: Network) -> Result<Address, CryptoError> {
        if s.len() > 90 {
            return Err(CryptoError::BadAddress("too long"));
        }
        let checked = CheckedHrpstring::new::<Bech32m>(s)
            .map_err(|_| CryptoError::BadAddress("bad bech32m checksum or charset"))?;
        if checked.hrp().as_str() != network.hrp() {
            return Err(CryptoError::BadAddress("wrong network prefix"));
        }
        let bytes: Vec<u8> = checked.byte_iter().collect();
        let (version, rest) = bytes
            .split_first()
            .ok_or(CryptoError::BadAddress("empty"))?;
        if *version != ADDRESS_VERSION {
            return Err(CryptoError::BadAddress("unknown version"));
        }
        let arr: [u8; 32] = rest
            .try_into()
            .map_err(|_| CryptoError::BadAddress("wrong length"))?;
        Ok(Address(arr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_network_check() {
        let a = Address([0xab; 32]);
        let s = a.encode(Network::Mainnet);
        assert!(s.starts_with("bbc1"));
        assert_eq!(Address::decode(&s, Network::Mainnet).unwrap(), a);
        assert!(Address::decode(&s, Network::Testnet).is_err());
    }

    #[test]
    fn rejects_bit_flip_and_legacy_bech32() {
        let a = Address([1; 32]);
        let s = a.encode(Network::Regtest);
        let mut chars: Vec<char> = s.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == 'q' { 'p' } else { 'q' };
        let bad: String = chars.into_iter().collect();
        assert!(Address::decode(&bad, Network::Regtest).is_err());
        let mut data = vec![0u8];
        data.extend_from_slice(&[1; 32]);
        let legacy = bech32::encode::<bech32::Bech32>(Hrp::parse("rbbc").unwrap(), &data).unwrap();
        assert!(Address::decode(&legacy, Network::Regtest).is_err());
    }

    proptest::proptest! {
        #[test]
        fn decode_never_panics(s in "\\PC{0,120}") {
            let _ = Address::decode(&s, Network::Mainnet);
        }

        #[test]
        fn roundtrip_any(bytes in proptest::array::uniform32(0u8..)) {
            let a = Address(bytes);
            proptest::prop_assert_eq!(Address::decode(&a.encode(Network::Testnet), Network::Testnet).unwrap(), a);
        }
    }
}
