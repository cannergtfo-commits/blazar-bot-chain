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
pub const MIN_PASSWORD_CHARS: usize = 10;
/// Longest accepted password, in bytes.
pub const MAX_PASSWORD_BYTES: usize = 256;

/// A wallet the app created.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletInfo {
    /// Payout address.
    pub address: String,
    /// Where the encrypted key file is (shown so the user can back it up).
    pub file: PathBuf,
}

/// `<data>/wallets`.
pub fn wallet_dir(data: &Path) -> PathBuf {
    data.join("wallets")
}

/// Password policy.
pub fn check_password(p: &str) -> Result<(), String> {
    if p.chars().count() < MIN_PASSWORD_CHARS {
        return Err(format!(
            "choose a password of at least {MIN_PASSWORD_CHARS} characters"
        ));
    }
    if p.len() > MAX_PASSWORD_BYTES {
        return Err("password is too long".into());
    }
    Ok(())
}

fn create_new_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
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
    create_new_private(&tmp, &blob).map_err(|e| format!("could not write the key file: {e}"))?;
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
    Ok(WalletInfo { address, file })
}

/// Create a wallet with the default (strong) key derivation.
pub fn create(data: &Path, network: Network, password: &str) -> Result<WalletInfo, String> {
    create_with(data, network, password, KdfParams::DEFAULT)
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
            out.push(WalletInfo {
                address: stem.to_string(),
                file: e.path(),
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
        let a = create_with(&d, Network::Regtest, "0123456789", FAST).unwrap();
        let b = create_with(&d, Network::Regtest, "0123456789", FAST).unwrap();
        assert_ne!(a.address, b.address);
        assert!(a.address.starts_with("rbbc1"));
        assert_eq!(list(&d, Network::Regtest).len(), 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn password_policy() {
        assert!(check_password("short").is_err());
        assert!(check_password(&"x".repeat(MAX_PASSWORD_BYTES + 1)).is_err());
        assert!(check_password("long enough pw").is_ok());
        let d = tmp("c");
        assert!(create_with(&d, Network::Testnet, "short", FAST).is_err());
        assert!(!wallet_dir(&d).exists() || list(&d, Network::Testnet).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn debug_of_wallet_info_has_no_key() {
        let d = tmp("d");
        let w = create_with(&d, Network::Testnet, "0123456789", FAST).unwrap();
        let blob = std::fs::read(&w.file).unwrap();
        let dbg = format!("{w:?}");
        assert!(!dbg.contains(&hex_of(&blob[57..])));
        let _ = std::fs::remove_dir_all(&d);
    }

    fn hex_of(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
