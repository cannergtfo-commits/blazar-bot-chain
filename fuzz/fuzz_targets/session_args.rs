//! Wave 3 session keys (review 03e28a6): `session::parse` never panics; an accepted
//! EXECUTE's inner action is canonical, never targets the auth module or the vault and
//! never names a forbidden method; stored records decode canonically (one encoding).
#![no_main]
use bbc_runtime::session::{self, Call, FORBIDDEN_METHODS, Session};
use bbc_types::Action;
use bbc_types::encode::Canonical;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    if sel & 0x80 != 0 {
        if let Some(s) = Session::decode(rest) {
            assert_eq!(s.encode(), rest, "non-canonical session record");
        }
        return;
    }
    let method = u32::from(sel % 5);
    let Ok(call) = session::parse(method, rest) else {
        return;
    };
    match call {
        Call::Execute(_, inner) => {
            assert_eq!(method, session::methods::EXECUTE);
            assert_eq!(
                inner.to_canonical_bytes(),
                rest[32..],
                "inner not canonical"
            );
            match &*inner {
                Action::Transfer { .. } | Action::CallContract { .. } => {}
                Action::Native { module, method, .. } => {
                    assert!(
                        (1..=4).contains(module),
                        "module {module} reachable by a session"
                    );
                    assert!(!FORBIDDEN_METHODS.contains(&(*module, *method)));
                }
                a => panic!("out-of-scope action accepted: {a:?}"),
            }
        }
        Call::Grant(_) => assert_eq!(method, session::methods::GRANT),
        Call::Revoke(_) => assert_eq!(method, session::methods::REVOKE),
    }
});
