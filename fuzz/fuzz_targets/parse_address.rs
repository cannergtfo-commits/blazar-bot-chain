#![no_main]
use bbc_crypto::{Address, Network};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = core::str::from_utf8(data) {
        if let Ok(a) = Address::decode(s, Network::Mainnet) {
            // Only the canonical lowercase form round-trips; uppercase input is valid bech32m.
            assert_eq!(a.encode(Network::Mainnet), s.to_ascii_lowercase());
        }
    }
});
