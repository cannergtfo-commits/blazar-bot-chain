#![no_main]
use bbc_types::BlockHeader;
use bbc_types::encode::Canonical;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(h) = BlockHeader::from_canonical_bytes(data) {
        assert_eq!(h.to_canonical_bytes(), data);
    }
});
