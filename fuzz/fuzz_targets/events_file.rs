//! Wave 3 per-block events file (bbc-node events.rs): arbitrary bytes never panic or
//! over-allocate, and anything accepted is canonical (re-encodes to the same bytes).
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut framed = bbc_node::events::MAGIC.to_vec();
    framed.extend_from_slice(data);
    for input in [data, framed.as_slice()] {
        if let Some(v) = bbc_node::events::decode(input) {
            assert_eq!(bbc_node::events::encode(&v).as_slice(), input, "not canonical");
            assert!(v.len() <= bbc_node::events::MAX_TXS);
            for evs in &v {
                assert!(evs.len() <= bbc_node::events::MAX_EVENTS_PER_TX);
            }
        }
    }
});
