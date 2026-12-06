#![no_main]
use bbc_types::encode::Canonical;
use bbc_types::SignedTx;
use libfuzzer_sys::fuzz_target;

// Property: decoding never panics, and anything that decodes re-encodes to the same bytes
// (canonical encoding => no malleability).
fuzz_target!(|data: &[u8]| {
    if let Ok(tx) = SignedTx::decode_untrusted(data) {
        assert_eq!(tx.to_canonical_bytes(), data);
    }
});
