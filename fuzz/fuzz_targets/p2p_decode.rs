#![no_main]
//! T3: the p2p frame/message decoder on untrusted bytes.
//!
//! Properties: never panics or over-allocates (frame length checked before any
//! allocation, every vector capped); a decoded message re-encodes to the exact input
//! (canonical, so one byte string per message), and a frame of it decodes back to it.
use bbc_p2p::codec::{MAX_MESSAGE_BYTES, decode_frames, decode_message, encode_frame};
use bbc_types::encode::Canonical;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = decode_message(data) {
        assert_eq!(m.to_canonical_bytes(), data);
        let f = encode_frame(&m).expect("decoded messages fit a frame");
        assert!(f.len() <= MAX_MESSAGE_BYTES + 4);
        assert_eq!(decode_frames(&f).expect("own frame decodes"), vec![m]);
    }
    if let Ok(ms) = decode_frames(data) {
        let mut re = Vec::new();
        for m in &ms {
            re.extend(encode_frame(m).expect("fits"));
        }
        assert_eq!(re, data);
    }
});
