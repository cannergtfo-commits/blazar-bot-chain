//! N4: `NodeConfig::from_toml` errors never echo the node key seed. The fuzzer writes
//! arbitrary TOML-ish text; every `@` is replaced by a fixed public test seed (64 hex),
//! so the seed lands in any syntactic position (values, keys, comments, strings, tables).
//! Invariant: no 16-char window of the seed appears in a parse/validation error, as long
//! as the seed sits on a line that assigns `node_key_seed` (the redaction contract).
#![no_main]
use libfuzzer_sys::fuzz_target;

const SEED: &str = "9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c";

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    if s.len() > 4096 {
        return;
    }
    let src = s.replace('@', SEED);
    // Contract scope: every seed occurrence is on a `node_key_seed` line.
    if !src.lines().all(|l| !l.contains(SEED) || l.contains("node_key_seed")) {
        return;
    }
    if let Err(e) = bbc_node::NodeConfig::from_toml(&src) {
        let m = format!("{e} {e:?}");
        for w in 0..=(SEED.len() - 16) {
            assert!(!m.contains(&SEED[w..w + 16]), "seed echoed: {m}");
        }
    }
});
