//! Header log reader (bbc-node store.rs): arbitrary / torn bytes never panic; the log is
//! cut back to its valid prefix exactly once (a second pass sees the same records and
//! cuts nothing), and appending a record after the cut is read back.
#![no_main]
use bbc_node::store::{ChainStore, MemStore};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let s = MemStore::new();
    s.with_raw(|h, _| h.extend_from_slice(data));
    let mut first = Vec::new();
    let n1 = s.for_each_header(&mut |h| {
        first.push(h.id());
        true
    });
    let mut len1 = 0usize;
    s.with_raw(|h, _| len1 = h.len());
    assert!(len1 <= data.len());
    assert_eq!(&data[..len1], {
        let mut v = Vec::new();
        s.with_raw(|h, _| v = h.clone());
        v
    }
    .as_slice());
    let mut second = Vec::new();
    let n2 = s.for_each_header(&mut |h| {
        second.push(h.id());
        true
    });
    let mut len2 = 0usize;
    s.with_raw(|h, _| len2 = h.len());
    assert_eq!((n1, &first, len1), (n2, &second, len2), "repair not idempotent");
    if let Some(h0) = first.first().and_then(|_| {
        let mut x = None;
        s.for_each_header(&mut |h| {
            x = Some(h);
            false
        });
        x
    }) {
        s.append_headers(std::slice::from_ref(&h0)).unwrap();
        let n3 = s.for_each_header(&mut |_| true);
        assert_eq!(n3, n2 + 1);
    }
});
