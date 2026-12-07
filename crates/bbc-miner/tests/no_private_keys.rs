//! TRACKS T6 acceptance: "No private key paths exist anywhere in the miner." The miner
//! crates must not enable key-handling features of `bbc-crypto` nor name key types or
//! keystore APIs anywhere in their sources.
#![allow(clippy::panic, missing_docs, clippy::unwrap_used)]

use std::path::Path;

const FORBIDDEN: [&str; 9] = [
    "SecretSeed",
    "MlDsa65Keypair",
    "AccountKey",
    "keystore",
    "sign_randomized",
    "private_key",
    "secret_key",
    "mnemonic",
    "seed_phrase",
];

fn scan(dir: &Path, hits: &mut Vec<String>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            scan(&p, hits);
        } else if p
            .extension()
            .is_some_and(|x| x == "rs" || x == "h" || x == "in" || x == "toml")
        {
            let s = std::fs::read_to_string(&p).unwrap();
            for f in FORBIDDEN {
                if s.contains(f) && !p.ends_with("no_private_keys.rs") {
                    hits.push(format!("{}: {f}", p.display()));
                }
            }
        }
    }
}

#[test]
fn miner_crates_have_no_key_paths() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut hits = Vec::new();
    for c in ["bbc-miner", "bbc-miner-gpu"] {
        for sub in ["src", "kernels"] {
            let d = root.join(c).join(sub);
            if d.exists() {
                scan(&d, &mut hits);
            }
        }
        let toml = std::fs::read_to_string(root.join(c).join("Cargo.toml")).unwrap();
        for line in toml.lines().filter(|l| l.starts_with("bbc-crypto")) {
            assert!(
                !line.contains("signing") && !line.contains("keystore"),
                "{c}: {line}"
            );
        }
    }
    assert!(
        hits.is_empty(),
        "key-handling identifiers in miner sources:\n{}",
        hits.join("\n")
    );
}
