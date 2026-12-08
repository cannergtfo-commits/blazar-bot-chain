//! Wallet files: create a key pair with the SDK and store only an encrypted keystore.
//!
//! * The key is generated in memory and encrypted with the user's password (Argon2id
//!   256 MiB + XChaCha20-Poly1305, `bbc-crypto::keystore`). The file is written to
//!   `<data dir>/wallets/<address>.keystore` (created new, 0600 on Unix, never
//!   overwritten) and read back and decrypted once to prove it works.
//! * Nothing here returns, prints or logs the key, the seed or the password. The UI and
//!   the miner only ever see the public address and the file's location.
//! * The miner process never reads the file: it gets `--address` only.

use bbc_crypto::keystore::{KdfParams, decrypt_seed, encrypt_seed};
use bbc_crypto::sig::signing::MlDsa65Keypair;
use bbc_crypto::{Address, Network};
use std::path::{Path, PathBuf};

/// Shortest accepted password, in characters.
pub const MIN_PASSWORD_CHARS: usize = 12;
/// Longest accepted password, in bytes.
pub const MAX_PASSWORD_BYTES: usize = 256;

/// A wallet the app created.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletInfo {
    /// Payout address.
    pub address: String,
    /// Where the encrypted key file is (shown so the user can back it up).
    pub file: PathBuf,
    /// The key file's Argon2id cost is below `KdfParams::DEFAULT` (or its header is
    /// unreadable): the app warns (docs/ML-DSA-PREMAINNET.md B). Files this app creates
    /// always use the default.
    pub weak_kdf: bool,
}

/// Whether the keystore at `file` is below the default KDF cost (unreadable counts as
/// weak: warn rather than stay silent).
pub fn weak_kdf(file: &Path) -> bool {
    match std::fs::read(file) {
        Ok(b) => bbc_crypto::keystore::kdf_params(&b).map_or(true, KdfParams::below_default),
        Err(_) => true,
    }
}

/// `<data>/wallets`.
pub fn wallet_dir(data: &Path) -> PathBuf {
    data.join("wallets")
}

/// Common / trivial passwords that must be refused even when they meet the length.
const DENY_LIST: &[&str] = &[
    "password",
    "passwordpassword",
    "password123",
    "password1234",
    "passw0rd",
    "qwerty",
    "qwertyuiop",
    "qwerty123",
    "asdfghjkl",
    "zxcvbnm",
    "123456",
    "12345678",
    "123456789",
    "1234567890",
    "0123456789",
    "abcdefghijkl",
    "letmein",
    "iloveyou",
    "admin",
    "welcome",
    "monkey",
    "dragon",
    "master",
    "login",
    "abc123",
    "111111",
    "000000",
    "123123",
    "qwertyuiopasdf",
];

fn is_sequential(p: &str) -> bool {
    let b: Vec<u8> = p.bytes().collect();
    if b.len() < 10 {
        return false;
    }
    let inc = b.windows(2).all(|w| match (w.first(), w.get(1)) {
        (Some(a), Some(c)) => *c == a.wrapping_add(1),
        _ => false,
    });
    let dec = b.windows(2).all(|w| match (w.first(), w.get(1)) {
        (Some(a), Some(c)) => *c == a.wrapping_sub(1),
        _ => false,
    });
    inc || dec
}

fn is_trivial(p: &str) -> bool {
    if p.is_empty() {
        return true;
    }
    let mut it = p.chars();
    if let Some(c) = it.next()
        && it.all(|x| x == c)
    {
        return true;
    }
    if is_sequential(p) {
        return true;
    }
    let uniq = p.chars().collect::<std::collections::HashSet<_>>().len();
    if uniq < 4 {
        return true;
    }
    let lower = p.to_ascii_lowercase();
    let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
    DENY_LIST
        .iter()
        .any(|d| lower == *d || compact == *d || compact.contains(d) && d.len() >= 8)
}

/// Password policy: at least 12 characters, not all-same / sequential / deny-listed.
pub fn check_password(p: &str) -> Result<(), String> {
    if p.chars().count() < MIN_PASSWORD_CHARS {
        return Err(format!(
            "choose a password of at least {MIN_PASSWORD_CHARS} characters"
        ));
    }
    if p.len() > MAX_PASSWORD_BYTES {
        return Err("password is too long".into());
    }
    if is_trivial(p) {
        return Err(
            "that password is too easy to guess (common word, repeated or sequential characters)"
                .into(),
        );
    }
    Ok(())
}

/// Short strength hint for the page (never logs the password).
pub fn password_hint(p: &str) -> &'static str {
    if p.is_empty() {
        return "At least 12 characters. A short phrase of several words is strongest.";
    }
    if check_password(p).is_err() {
        return if p.chars().count() < MIN_PASSWORD_CHARS {
            "Too short (12 or more characters)."
        } else if p.len() > MAX_PASSWORD_BYTES {
            "Too long."
        } else {
            "Too easy to guess. Use a longer phrase, not a common word or a keyboard row."
        };
    }
    let classes = [
        p.chars().any(|c| c.is_ascii_lowercase()),
        p.chars().any(|c| c.is_ascii_uppercase()),
        p.chars().any(|c| c.is_ascii_digit()),
        p.chars().any(|c| !c.is_ascii_alphanumeric()),
    ]
    .iter()
    .filter(|x| **x)
    .count();
    let words = p.split_whitespace().filter(|w| w.len() >= 3).count();
    if p.chars().count() >= 16 && (classes >= 3 || words >= 3) {
        "Strong."
    } else {
        "Acceptable. A longer phrase would be stronger."
    }
}

/// Create a wallet for `network`, encrypted under `password`, with the given KDF cost.
pub fn create_with(
    data: &Path,
    network: Network,
    password: &str,
    kdf: KdfParams,
) -> Result<WalletInfo, String> {
    check_password(password)?;
    let dir = wallet_dir(data);
    crate::settings::ensure_private_dir(&dir)
        .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let kp = MlDsa65Keypair::generate().map_err(|_| "the system random generator failed")?;
    let addr = bbc_sdk::sign::address(&kp);
    let address = addr.encode(network);
    let blob = encrypt_seed(&kp.secret_seed(), password.as_bytes(), kdf)
        .map_err(|_| "could not encrypt the key".to_string())?;
    let file = dir.join(format!("{address}.keystore"));
    let tmp = dir.join(format!("{address}.keystore.tmp"));
    let _ = std::fs::remove_file(&tmp);
    crate::settings::write_private_file(&tmp, &blob)
        .map_err(|e| format!("could not write the key file: {e}"))?;
    // Prove the file decrypts to the same key before anyone is told to use the address.
    let check = std::fs::read(&tmp)
        .map_err(|e| e.to_string())
        .and_then(|b| {
            decrypt_seed(&b, password.as_bytes()).map_err(|_| "verify failed".to_string())
        })
        .map(|seed| MlDsa65Keypair::from_secret_seed(&seed))
        .map(|k| bbc_sdk::sign::address(&k));
    if check.as_ref().ok() != Some(&addr) {
        let _ = std::fs::remove_file(&tmp);
        return Err("the key file failed its read-back check; nothing was saved".into());
    }
    if file.exists() {
        let _ = std::fs::remove_file(&tmp);
        return Err("a wallet with that address already exists".into());
    }
    std::fs::rename(&tmp, &file).map_err(|e| format!("could not save the key file: {e}"))?;
    Ok(WalletInfo {
        address,
        file,
        weak_kdf: kdf.below_default(),
    })
}

/// Create a wallet with the default (strong) key derivation.
pub fn create(data: &Path, network: Network, password: &str) -> Result<WalletInfo, String> {
    create_with(data, network, password, KdfParams::DEFAULT)
}

/// Entry of the short-lived `__wallet` helper: password on stdin (never argv or env),
/// writes the keystore, prints `{"address":"...","file":"..."}` or `{"error":"..."}`,
/// then exits so the seed and password do not stay in the long-lived UI process.
pub fn run_helper(args: &[String]) -> i32 {
    match run_helper_inner(args) {
        Ok(info) => {
            println!(
                "{}",
                serde_json::json!({
                    "address": info.address,
                    "file": info.file.display().to_string(),
                })
            );
            0
        }
        Err(e) => {
            println!("{}", serde_json::json!({ "error": e }));
            1
        }
    }
}

fn run_helper_inner(args: &[String]) -> Result<WalletInfo, String> {
    let mut data: Option<PathBuf> = None;
    let mut network: Option<&str> = None;
    let mut it = args.iter();
    let cmd = it.next().map(String::as_str).unwrap_or("");
    if cmd != "create" {
        return Err("unknown wallet helper command".into());
    }
    while let Some(a) = it.next() {
        match a.as_str() {
            "--data-dir" => {
                data = Some(PathBuf::from(it.next().ok_or("--data-dir needs a path")?));
            }
            "--network" => {
                network = Some(it.next().ok_or("--network needs a name")?.as_str());
            }
            other => return Err(format!("unknown option {other}")),
        }
    }
    let data = data.ok_or("missing --data-dir")?;
    let network = crate::settings::parse_network(network.ok_or("missing --network")?)?;
    let mut password = zeroize::Zeroizing::new(Vec::<u8>::new());
    std::io::Read::read_to_end(&mut std::io::stdin(), &mut password)
        .map_err(|e| format!("could not read the password: {e}"))?;
    // Trim a single trailing newline some pipes add; keep other whitespace.
    if password.last() == Some(&b'\n') {
        let _ = password.pop();
        if password.last() == Some(&b'\r') {
            let _ = password.pop();
        }
    }
    let pass = std::str::from_utf8(&password).map_err(|_| "password is not valid text")?;
    create(&data, network, pass)
}

/// Wallets in the data dir that belong to `network` (by their address prefix).
pub fn list(data: &Path, network: Network) -> Vec<WalletInfo> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(wallet_dir(data)) else {
        return out;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(stem) = name.strip_suffix(".keystore") else {
            continue;
        };
        if Address::decode(stem, network).is_ok() {
            let file = e.path();
            out.push(WalletInfo {
                address: stem.to_string(),
                weak_kdf: weak_kdf(&file),
                file,
            });
        }
    }
    out.sort_by(|a, b| a.address.cmp(&b.address));
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    /// Cheap KDF for tests (still within the accepted range).
    const FAST: KdfParams = KdfParams {
        m_cost_kib: 8 * 1024,
        t_cost: 1,
        p_cost: 1,
    };

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("bbc-ui-w-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn create_list_decrypt_and_permissions() {
        let d = tmp("a");
        let w = create_with(&d, Network::Testnet, "correct horse battery", FAST).unwrap();
        assert!(w.address.starts_with("tbbc1"));
        assert!(w.file.ends_with(format!("{}.keystore", w.address)));
        assert_eq!(list(&d, Network::Testnet), vec![w.clone()]);
        // FAST is below the default cost: flagged (ML-DSA-PREMAINNET B), and an
        // unreadable file counts as weak.
        assert!(w.weak_kdf && weak_kdf(&w.file));
        assert!(weak_kdf(&d.join("missing.keystore")));
        assert!(
            list(&d, Network::Regtest).is_empty(),
            "other network: hidden"
        );
        // The file is exactly the keystore format and is not readable as plaintext.
        let blob = std::fs::read(&w.file).unwrap();
        assert_eq!(blob.len(), bbc_crypto::keystore::KEYSTORE_LEN);
        assert!(blob.starts_with(b"BBCKEYS1"));
        // Right password gives the key of the address; a wrong one fails.
        let seed = decrypt_seed(&blob, b"correct horse battery").unwrap();
        let kp = MlDsa65Keypair::from_secret_seed(&seed);
        assert_eq!(
            bbc_sdk::sign::address(&kp).encode(Network::Testnet),
            w.address
        );
        assert!(decrypt_seed(&blob, b"wrong password here").is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(m(&w.file), 0o600);
            assert_eq!(m(&wallet_dir(&d)), 0o700);
        }
        // No temp file is left behind.
        let names: Vec<_> = std::fs::read_dir(wallet_dir(&d))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn two_wallets_differ_and_regtest_prefix() {
        let d = tmp("b");
        let a = create_with(&d, Network::Regtest, "correct horse battery", FAST).unwrap();
        let b = create_with(&d, Network::Regtest, "correct horse battery", FAST).unwrap();
        assert_ne!(a.address, b.address);
        assert!(a.address.starts_with("rbbc1"));
        assert_eq!(list(&d, Network::Regtest).len(), 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn password_policy() {
        assert!(check_password("short").is_err());
        assert!(check_password(&"x".repeat(MAX_PASSWORD_BYTES + 1)).is_err());
        assert!(check_password("correct horse battery").is_ok());
        assert!(check_password("aaaaaaaaaaaa").is_err());
        assert!(check_password("passwordpassword").is_err());
        let d = tmp("c");
        assert!(create_with(&d, Network::Testnet, "short", FAST).is_err());
        assert!(!wallet_dir(&d).exists() || list(&d, Network::Testnet).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn debug_of_wallet_info_has_no_key() {
        let d = tmp("d");
        let w = create_with(&d, Network::Testnet, "correct horse battery", FAST).unwrap();
        let blob = std::fs::read(&w.file).unwrap();
        let dbg = format!("{w:?}");
        assert!(!dbg.contains(&hex_of(&blob[57..])));
        let _ = std::fs::remove_dir_all(&d);
    }

    fn hex_of(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
