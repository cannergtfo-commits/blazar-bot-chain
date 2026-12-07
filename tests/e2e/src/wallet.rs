//! Test-only ML-DSA-65 wallets. Seeds live only in a 0700 temp directory (encrypted
//! keystore files, 0600) and in memory; nothing secret is ever printed or logged.

use bbc_crypto::keystore::{KdfParams, decrypt_seed, encrypt_seed};
use bbc_crypto::sig::{SigScheme, contexts, signing::MlDsa65Keypair};
use bbc_sdk::FeeParams;
use bbc_types::encode::Canonical;
use bbc_types::{Action, Address, Amount, Hash32, Network, SignedTx, TxBody, Witness};
use std::path::{Path, PathBuf};

pub struct Wallet {
    pub name: String,
    pub kp: MlDsa65Keypair,
    pub addr: Address,
    pub keystore: Option<PathBuf>,
}

impl std::fmt::Debug for Wallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Wallet({}, {})", self.name, self.address())
    }
}

/// Cheap Argon2id parameters: these are throwaway regtest keys, the KDF cost is not the
/// point of the test (the format and round trip are).
const TEST_KDF: KdfParams = KdfParams {
    m_cost_kib: 8 * 1024,
    t_cost: 1,
    p_cost: 1,
};

impl Wallet {
    /// Fresh random wallet; its seed is written encrypted to `dir/<name>.key` (0600).
    pub fn generate(name: &str, dir: &Path) -> Result<Wallet, String> {
        let kp = MlDsa65Keypair::generate().map_err(|e| format!("keygen: {e:?}"))?;
        let addr = bbc_sdk::sign::address(&kp);
        let path = dir.join(format!("{name}.key"));
        let pw = password(name);
        let blob = encrypt_seed(&kp.secret_seed(), pw.as_bytes(), TEST_KDF)
            .map_err(|e| format!("keystore: {e:?}"))?;
        write_private(&path, &blob)?;
        Ok(Wallet {
            name: name.into(),
            kp,
            addr,
            keystore: Some(path),
        })
    }

    /// Re-open from the keystore file.
    pub fn open(name: &str, path: &Path) -> Result<Wallet, String> {
        let blob = std::fs::read(path).map_err(|e| format!("read keystore: {e}"))?;
        let seed = decrypt_seed(&blob, password(name).as_bytes())
            .map_err(|e| format!("decrypt: {e:?}"))?;
        let kp = MlDsa65Keypair::from_secret_seed(&seed);
        let addr = bbc_sdk::sign::address(&kp);
        Ok(Wallet {
            name: name.into(),
            kp,
            addr,
            keystore: Some(path.to_path_buf()),
        })
    }

    pub fn address(&self) -> String {
        self.addr.encode(Network::Regtest)
    }

    pub fn sign_body(
        &self,
        body: TxBody,
        genesis: &Hash32,
        include_pk: bool,
    ) -> Result<SignedTx, String> {
        bbc_sdk::sign::sign(&self.kp, body, genesis, include_pk).map_err(|e| format!("sign: {e:?}"))
    }
}

/// Per-wallet test password (not a secret: regtest throwaway keys, never funded with value).
fn password(name: &str) -> String {
    format!("bbc-e2e-test-only-{name}")
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("create keystore: {e}"))?;
    f.write_all(bytes)
        .map_err(|e| format!("write keystore: {e}"))
}

pub fn private_dir(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|e| format!("mkdir: {e}"))
}

/// Everything a test needs to build a tx.
#[derive(Clone, Copy, Debug)]
pub struct TxOpts {
    pub chain_id: u32,
    pub nonce: u64,
    pub valid_until: u64,
    pub gas_limit: u64,
    pub max_fee: u128,
    pub tip: u128,
    pub max_storage_deposit: u128,
}

pub fn body(w: &Wallet, o: &TxOpts, action: Action) -> TxBody {
    let mut b = bbc_sdk::transfer(
        o.chain_id,
        w.addr,
        o.nonce,
        o.valid_until,
        Address([0; 32]),
        Amount(0),
        FeeParams {
            max_fee_per_gas: o.max_fee,
            max_priority_fee_per_gas: o.tip,
            gas_limit: o.gas_limit,
        },
    );
    b.action = action;
    b.max_storage_deposit = o.max_storage_deposit;
    b
}

pub fn hex_tx(tx: &SignedTx) -> String {
    hex::encode(tx.to_canonical_bytes())
}

/// Sign/verify and tamper checks for one wallet (no node involved).
pub fn self_test(w: &Wallet, genesis: &Hash32) -> Result<(), String> {
    // address round trip, and the regtest HRP
    let s = w.address();
    if !s.starts_with("rbbc1") {
        return Err(format!("regtest address must start rbbc1: {s}"));
    }
    let back = Address::decode(&s, Network::Regtest).map_err(|e| format!("decode: {e:?}"))?;
    if back != w.addr {
        return Err("address round trip mismatch".into());
    }
    if Address::decode(&s, Network::Testnet).is_ok() {
        return Err("regtest address decoded as testnet".into());
    }
    let mut bad = s.clone().into_bytes();
    let last = bad.len() - 1;
    bad[last] = if bad[last] == b'q' { b'p' } else { b'q' };
    if Address::decode(std::str::from_utf8(&bad).unwrap_or(""), Network::Regtest).is_ok() {
        return Err("checksum not enforced".into());
    }
    let main = w.addr.encode(Network::Mainnet);
    if !main.starts_with("bbc1") || Address::decode(&main, Network::Mainnet).ok() != Some(w.addr) {
        return Err("mainnet bbc1 encoding round trip failed".into());
    }
    // address = H(scheme, pk)
    if Address::from_public_key(SigScheme::MlDsa65, &w.kp.public_key()) != w.addr {
        return Err("address is not derived from the public key".into());
    }
    // raw sign / verify, wrong context, wrong message, wrong key
    let msg = b"bbc e2e message";
    let sig = w.kp.sign(msg, contexts::TX).map_err(|e| format!("{e:?}"))?;
    let pk = w.kp.public_key();
    if pk.len() != SigScheme::MlDsa65.public_key_len()
        || sig.len() != SigScheme::MlDsa65.signature_len()
    {
        return Err("ML-DSA-65 sizes".into());
    }
    bbc_crypto::verify_signature(SigScheme::MlDsa65, &pk, msg, contexts::TX, &sig)
        .map_err(|e| format!("verify: {e:?}"))?;
    if bbc_crypto::verify_signature(SigScheme::MlDsa65, &pk, msg, contexts::P2P_HANDSHAKE, &sig)
        .is_ok()
    {
        return Err("signature valid under another context".into());
    }
    if bbc_crypto::verify_signature(SigScheme::MlDsa65, &pk, b"other", contexts::TX, &sig).is_ok() {
        return Err("signature valid for another message".into());
    }
    let mut flipped = sig.clone();
    flipped[10] ^= 1;
    if bbc_crypto::verify_signature(SigScheme::MlDsa65, &pk, msg, contexts::TX, &flipped).is_ok() {
        return Err("bit-flipped signature verified".into());
    }
    // tx signature binds chain id + genesis
    let o = TxOpts {
        chain_id: 0xBBC0_0003,
        nonce: 0,
        valid_until: 10,
        gas_limit: 300_000,
        max_fee: 10,
        tip: 1,
        max_storage_deposit: 0,
    };
    let tx = w.sign_body(
        body(
            w,
            &o,
            Action::Transfer {
                to: w.addr,
                amount: Amount(1),
            },
        ),
        genesis,
        true,
    )?;
    tx.verify_with_key(o.chain_id, genesis, SigScheme::MlDsa65, &pk)
        .map_err(|e| format!("tx verify: {e:?}"))?;
    if tx
        .verify_with_key(o.chain_id, &Hash32([7; 32]), SigScheme::MlDsa65, &pk)
        .is_ok()
    {
        return Err("tx signature valid under another genesis".into());
    }
    if tx
        .verify_with_key(0xBBC0_0002, genesis, SigScheme::MlDsa65, &pk)
        .is_ok()
    {
        return Err("tx signature valid under another chain id".into());
    }
    // canonical encoding round trip
    let bytes = tx.to_canonical_bytes();
    let back = SignedTx::decode_untrusted(&bytes).map_err(|e| format!("decode tx: {e:?}"))?;
    if back.wtxid() != tx.wtxid() || back.body.txid() != tx.body.txid() {
        return Err("tx encoding round trip".into());
    }
    // Witness must be there; keep the type used.
    let _w: &Witness = &tx.witness;
    Ok(())
}
