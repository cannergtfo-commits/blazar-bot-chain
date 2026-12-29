//! Metadata registry tests.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use bbc_agent_testhost::Chain;

const C: Addr = [0xC5; 32];
const ALICE: Addr = [1; 32];
const EVE: Addr = [4; 32];
const CODE: [u8; 32] = [0x11; 32];
const ABI: [u8; 32] = [0x22; 32];
const REC: [u8; 32] = [0x33; 32];

fn body(url: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(CODE);
    v.extend(ABI);
    v.extend(REC);
    v.extend((url.len() as u16).to_le_bytes());
    v.extend(url);
    v
}

fn get_args(code: [u8; 32], publisher: Addr) -> Vec<u8> {
    let mut v = code.to_vec();
    v.extend(publisher);
    v
}

#[test]
fn publish_and_get() {
    let mut c = Chain::new(C);
    c.run(ALICE, 0, &body(b"https://example.invalid/src"), publish)
        .unwrap();
    let got = c.run(EVE, 0, &get_args(CODE, ALICE), get).unwrap();
    assert_eq!(&got[..32], &ALICE);
}

#[test]
fn t_md_1_stranger_cannot_update_alice_record() {
    let mut c = Chain::new(C);
    c.run(ALICE, 0, &body(b"https://a.invalid"), publish)
        .unwrap();
    assert_eq!(
        c.run(EVE, 0, &body(b"https://evil.invalid"), update),
        Err(Error::NotFound)
    );
    // Alice's record is untouched.
    let got = c.run(EVE, 0, &get_args(CODE, ALICE), get).unwrap();
    assert_eq!(&got[..32], &ALICE);
}

#[test]
fn t_md_2_empty_and_space_url_refused() {
    let mut c = Chain::new(C);
    assert_eq!(
        c.run(ALICE, 0, &body(b""), publish),
        Err(Error::InvalidArgument)
    );
    assert_eq!(
        c.run(ALICE, 0, &body(b"https://a.invalid/with space"), publish),
        Err(Error::InvalidArgument)
    );
}

#[test]
fn t_md_3_zero_code_hash_refused() {
    let mut c = Chain::new(C);
    let mut v = body(b"https://a.invalid");
    v[..32].copy_from_slice(&[0; 32]);
    assert_eq!(c.run(ALICE, 0, &v, publish), Err(Error::InvalidArgument));
}

#[test]
fn t_md_4_duplicate_publish_by_same_publisher_refused() {
    let mut c = Chain::new(C);
    c.run(ALICE, 0, &body(b"https://a.invalid"), publish)
        .unwrap();
    assert_eq!(
        c.run(ALICE, 0, &body(b"https://b.invalid"), publish),
        Err(Error::AlreadyExists)
    );
}

#[test]
fn md_1_squatter_cannot_block_author_and_md_2_remove() {
    let mut c = Chain::new(C);
    // Eve publishes first (attempting to squat CODE), Alice can still publish her own record.
    c.run(EVE, 0, &body(b"https://squat.invalid"), publish)
        .unwrap();
    c.run(ALICE, 0, &body(b"https://author.invalid"), publish)
        .unwrap();
    let got = c.run(EVE, 0, &get_args(CODE, ALICE), get).unwrap();
    assert!(got.ends_with(b"https://author.invalid"));

    // Alice can remove her own record; Eve's record remains separate.
    c.run(ALICE, 0, &CODE, remove).unwrap();
    assert_eq!(
        c.run(EVE, 0, &get_args(CODE, ALICE), get),
        Err(Error::NotFound)
    );
    assert!(c.run(EVE, 0, &get_args(CODE, EVE), get).is_ok());
}
