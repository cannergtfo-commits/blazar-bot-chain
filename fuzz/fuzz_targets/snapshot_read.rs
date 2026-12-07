//! Persistent snapshot decoder (bbc-node snapshot.rs): arbitrary bytes never panic or
//! over-allocate; anything accepted is canonical (re-encodes to the same bytes).
#![no_main]
use bbc_types::Hash32;
use libfuzzer_sys::fuzz_target;

const CID: u32 = 7;
const GID: Hash32 = Hash32([1; 32]);

fuzz_target!(|data: &[u8]| {
    // Also try the input as a body behind a valid header and with a correct trailer, so
    // the fuzzer reaches the section parsers and the post-trailer identity checks.
    let mut framed = Vec::with_capacity(data.len() + 128);
    framed.extend_from_slice(b"BBCSNAP1");
    framed.extend_from_slice(&1u32.to_le_bytes());
    framed.extend_from_slice(&CID.to_le_bytes());
    framed.extend_from_slice(&GID.0);
    framed.extend_from_slice(data);
    let mut h = sha3_tagged_start();
    sha3::Digest::update(&mut h, &framed);
    let t = sha3::Digest::finalize(h);
    framed.extend_from_slice(&t);
    for input in [data, framed.as_slice()] {
        let mut r = std::io::Cursor::new(input);
        // Height / id come from the file itself when it parses far enough; any value works.
        let (eh, eid) = peek(input);
        if let Ok(l) = bbc_node::snapshot::read(&mut r, CID, &GID, eh, &eid) {
            let mut out = Vec::new();
            bbc_node::snapshot::write(&mut out, CID, &GID, eh, &eid, &l.state, &l.txs).unwrap();
            assert_eq!(out.as_slice(), input, "accepted snapshot is not canonical");
            assert_eq!(l.meta.height, eh);
            assert!(l.txs.values().all(|t| t.height <= eh));
        }
    }
});

fn sha3_tagged_start() -> sha3::Sha3_256 {
    let tag = bbc_node::snapshot::SNAPSHOT_TAG.as_bytes();
    let mut h = <sha3::Sha3_256 as sha3::Digest>::new();
    sha3::Digest::update(&mut h, [tag.len() as u8]);
    sha3::Digest::update(&mut h, tag);
    h
}

fn peek(b: &[u8]) -> (u64, Hash32) {
    let off = 8 + 4 + 4 + 32;
    let h = b
        .get(off..off + 8)
        .map(|x| u64::from_le_bytes(x.try_into().unwrap()))
        .unwrap_or(0);
    let id = b
        .get(off + 8..off + 40)
        .map(|x| Hash32(x.try_into().unwrap()))
        .unwrap_or(Hash32([0; 32]));
    (h, id)
}
