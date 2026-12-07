#![no_main]
//! T3: the identity handshake (hello check + exporter-bound ML-DSA proof).
//!
//! Inputs: two hellos, an exporter, and an attacker-chosen proof message.
//! Properties:
//! * `check_hello` accepts exactly when version, network, chain id and genesis match and
//!   the nonces differ (and is symmetric);
//! * an attacker-chosen proof never verifies for the honest key's node id unless it is
//!   byte-identical to a real proof (it cannot be forged or replayed across sessions);
//! * a real proof verifies for its own session and fails if the exporter, either hello
//!   or the role differs.
use arbitrary::{Arbitrary, Unstructured};
use bbc_p2p::codec::{Hello, Message, decode_message};
use bbc_p2p::handshake::{NodeIdentity, Role, check_hello, verify_proof};
use bbc_types::Hash32;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fn hello(u: &mut Unstructured<'_>) -> arbitrary::Result<Hello> {
    // Small domains so matches and mismatches both occur.
    Ok(Hello {
        version: u32::from(u.int_in_range(0..=2u8)?),
        network: u.int_in_range(0..=3u8)?,
        chain_id: u32::from(u.int_in_range(0..=2u8)?),
        genesis_hash: Hash32([u.int_in_range(0..=2u8)?; 32]),
        best_height: u64::arbitrary(u)?,
        listen_port: u16::arbitrary(u)?,
        nonce: u64::from(u.int_in_range(0..=3u8)?),
    })
}

fn honest() -> &'static NodeIdentity {
    static ID: OnceLock<NodeIdentity> = OnceLock::new();
    ID.get_or_init(|| NodeIdentity::from_seed(&[42; 32]))
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let (Ok(a), Ok(b), Ok(exp), Ok(exp2), Ok(flip)) = (
        hello(&mut u),
        hello(&mut u),
        <[u8; 32]>::arbitrary(&mut u),
        <[u8; 32]>::arbitrary(&mut u),
        u8::arbitrary(&mut u),
    ) else {
        return;
    };
    let ab = check_hello(&a, &b);
    assert_eq!(ab.is_ok(), check_hello(&b, &a).is_ok());
    let want = a.version == bbc_p2p::codec::PROTOCOL_VERSION
        && b.version == a.version
        && a.network == b.network
        && a.chain_id == b.chain_id
        && a.genesis_hash == b.genesis_hash
        && a.nonce != b.nonce;
    assert_eq!(ab.is_ok(), want, "{a:?} {b:?}");

    // Attacker-chosen proof: the rest of the input as a message.
    let rest = u.take_rest();
    if let Ok(m) = decode_message(rest)
        && let Ok(id) = verify_proof(&exp, Role::Dialer, &a, &b, &m)
    {
        // Only possible with a real signature by the key it names; never for the honest
        // key without its secret.
        assert_ne!(id, honest().id(), "forged proof for the honest identity");
    }

    // Real proof, then every single-field change must fail.
    if flip % 8 != 0 {
        return; // signing is slow; do it on 1 in 8 inputs
    }
    let me = honest();
    let p = me.proof(&exp, Role::Dialer, &a, &b).expect("sign");
    assert_eq!(verify_proof(&exp, Role::Dialer, &a, &b, &p).ok(), Some(me.id()));
    assert!(verify_proof(&exp, Role::Listener, &a, &b, &p).is_err());
    if exp2 != exp {
        assert!(verify_proof(&exp2, Role::Dialer, &a, &b, &p).is_err());
    }
    if a != b {
        assert!(verify_proof(&exp, Role::Dialer, &b, &a, &p).is_err());
    }
    let _: Message = p;
});
