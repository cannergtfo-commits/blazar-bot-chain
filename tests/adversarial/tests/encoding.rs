//! Canonical-encoding attacks.

use bbc_adversarial::*;
use bbc_types::encode::{Canonical, DecodeError};
use bbc_types::tx::MAX_TX_BYTES;
use bbc_types::{Action, BlockHeader, SignedTx};
use proptest::prelude::*;

fn sample() -> SignedTx {
    let a = user(1);
    sign(
        &a,
        &body(
            a.addr,
            3,
            Action::CallContract {
                contract: MINER,
                value: bbc_types::Amount(1),
                entry: b"play".to_vec(),
                args: vec![1, 2, 3],
            },
        ),
        true,
    )
}

#[test]
fn every_truncation_rejected() {
    let bytes = sample().to_canonical_bytes();
    for n in 0..bytes.len() {
        assert!(
            SignedTx::decode_untrusted(&bytes[..n]).is_err(),
            "prefix {n} decoded"
        );
    }
}

#[test]
fn trailing_bytes_rejected() {
    let mut bytes = sample().to_canonical_bytes();
    bytes.push(0);
    assert_eq!(
        SignedTx::decode_untrusted(&bytes),
        Err(DecodeError::TrailingBytes)
    );
}

#[test]
fn hostile_length_prefix_rejected_without_allocation() {
    // Body (fixed 92 bytes) then RotateKey tag + scheme + u32::MAX length.
    let mut b = body(
        MINER,
        0,
        Action::Transfer {
            to: MINER,
            amount: bbc_types::Amount(0),
        },
    )
    .to_canonical_bytes();
    b.truncate(92);
    b.extend_from_slice(&[1, 1]);
    b.extend_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(SignedTx::decode_untrusted(&b), Err(DecodeError::TooLong));
}

#[test]
fn oversize_rejected_before_parsing() {
    assert_eq!(
        SignedTx::decode_untrusted(&vec![0u8; MAX_TX_BYTES + 1]),
        Err(DecodeError::TooLong)
    );
}

#[test]
fn bad_option_tag_rejected() {
    let t = sample();
    let mut bytes = t.to_canonical_bytes();
    let body_len = t.body.to_canonical_bytes().len();
    bytes[body_len + 1] = 2; // witness option tag
    assert_eq!(
        SignedTx::decode_untrusted(&bytes),
        Err(DecodeError::BadTag(2))
    );
}

proptest! {
    #[test]
    fn single_byte_mutation_never_yields_same_value_with_different_bytes(i in 0usize..4096, x in 1u8..=255) {
        let bytes = sample().to_canonical_bytes();
        let i = i % bytes.len();
        let mut m = bytes.clone();
        m[i] ^= x;
        if let Ok(v) = SignedTx::decode_untrusted(&m) {
            prop_assert_eq!(v.to_canonical_bytes(), m);
        }
    }

    #[test]
    fn header_decode_roundtrip_or_reject(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        if let Ok(h) = BlockHeader::from_canonical_bytes(&bytes) {
            prop_assert_eq!(h.to_canonical_bytes(), bytes);
        }
    }
}
