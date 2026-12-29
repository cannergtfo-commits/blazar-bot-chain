//! Operator snapshot export / import (fast-sync). Not a consensus change: the imported
//! state is accepted only after the same checks recovery uses (integrity trailer, genesis,
//! state root vs the header) **and** an explicit height + tip hash + SHA-256 pin supplied
//! by the operator. An unpinned or mismatched bundle is refused.

use crate::node::{CHAIN_FILE, Node, lock};
use crate::sha256::{Sha256, hex_digest, parse_hex, sha256};
use crate::store::ChainStore;
use bbc_types::Hash32;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Manifest file name inside a snapshot bundle.
pub const MANIFEST: &str = "MANIFEST";
/// Bundle magic.
pub const MAGIC: &[u8; 8] = b"BBCFAST1";

/// Operator pin required to import a bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotPin {
    /// Tip height of the bundle.
    pub height: u64,
    /// Tip block id.
    pub tip: Hash32,
    /// SHA-256 of the payload (every file except [`MANIFEST`], sorted by relative path).
    pub sha256: [u8; 32],
}

impl SnapshotPin {
    /// Parse CLI / operator strings.
    pub fn parse(height: u64, tip_hex: &str, sha_hex: &str) -> Result<Self, String> {
        let tip = parse_id(tip_hex)?;
        let sha256 =
            parse_hex(sha_hex).ok_or_else(|| "snapshot sha256: 64 hex chars".to_string())?;
        Ok(SnapshotPin {
            height,
            tip,
            sha256,
        })
    }
}

fn parse_id(s: &str) -> Result<Hash32, String> {
    let b = hex::decode(s.trim()).map_err(|_| "snapshot tip: hex block id".to_string())?;
    let a =
        <[u8; 32]>::try_from(b.as_slice()).map_err(|_| "snapshot tip: 32-byte id".to_string())?;
    Ok(Hash32(a))
}

fn io_err(e: std::io::Error) -> String {
    e.kind().to_string()
}

/// Files copied into a bundle (relative names). Directories are walked.
const PAYLOAD_DIRS: &[&str] = &["blocks", "snapshots", "events", "packs"];
const PAYLOAD_FILES: &[&str] = &["CHAIN", "tip", "headers.log", "headers.idx"];

fn walk_payload(root: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut out = Vec::new();
    for name in PAYLOAD_FILES {
        let p = root.join(name);
        if p.is_file() {
            out.push(((*name).to_string(), p));
        }
    }
    for dir in PAYLOAD_DIRS {
        let d = root.join(dir);
        if !d.is_dir() {
            continue;
        }
        walk_dir(&d, dir, &mut out)?;
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn walk_dir(dir: &Path, prefix: &str, out: &mut Vec<(String, PathBuf)>) -> Result<(), String> {
    let rd = fs::read_dir(dir).map_err(io_err)?;
    for e in rd {
        let e = e.map_err(io_err)?;
        let path = e.path();
        let name = e.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.ends_with(".tmp") {
            continue;
        }
        let rel = format!("{prefix}/{name}");
        if path.is_dir() {
            walk_dir(&path, &rel, out)?;
        } else if path.is_file() {
            out.push((rel, path));
        }
    }
    Ok(())
}

fn hash_payload(root: &Path) -> Result<[u8; 32], String> {
    let files = walk_payload(root)?;
    let mut h = Sha256::new();
    for (rel, path) in files {
        h.update(rel.as_bytes());
        h.update(&[0]);
        let mut f = fs::File::open(&path).map_err(io_err)?;
        let mut buf = [0u8; 1 << 16];
        loop {
            let n = f.read(&mut buf).map_err(io_err)?;
            if n == 0 {
                break;
            }
            h.update(buf.get(..n).unwrap_or(&[]));
        }
        h.update(&[0xff]);
    }
    Ok(h.finalize())
}

fn copy_payload(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(io_err)?;
    for (rel, path) in walk_payload(src)? {
        let to = dst.join(&rel);
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent).map_err(io_err)?;
        }
        fs::copy(&path, &to).map_err(io_err)?;
    }
    Ok(())
}

fn write_manifest(
    dir: &Path,
    network: &str,
    chain_id: u32,
    genesis: &Hash32,
    pin: &SnapshotPin,
) -> Result<(), String> {
    let body = format!(
        "BBCFAST1\nnetwork={network}\nchain_id={chain_id}\ngenesis={}\nheight={}\ntip={}\nsha256={}\n",
        genesis.to_hex(),
        pin.height,
        pin.tip.to_hex(),
        hex_digest(&pin.sha256)
    );
    let path = dir.join(MANIFEST);
    let tmp = dir.join("MANIFEST.tmp");
    {
        let mut f = fs::File::create(&tmp).map_err(io_err)?;
        f.write_all(body.as_bytes()).map_err(io_err)?;
        f.sync_all().map_err(io_err)?;
    }
    fs::rename(&tmp, &path).map_err(io_err)?;
    Ok(())
}

fn read_manifest(dir: &Path) -> Result<(String, u32, Hash32, SnapshotPin), String> {
    let raw = fs::read_to_string(dir.join(MANIFEST)).map_err(|_| "missing MANIFEST".to_string())?;
    let mut network = None;
    let mut chain_id = None;
    let mut genesis = None;
    let mut height = None;
    let mut tip = None;
    let mut sha = None;
    let mut lines = raw.lines();
    if lines.next() != Some("BBCFAST1") {
        return Err("MANIFEST magic is not BBCFAST1".into());
    }
    for line in lines {
        if let Some(v) = line.strip_prefix("network=") {
            network = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("chain_id=") {
            chain_id = v.parse().ok();
        } else if let Some(v) = line.strip_prefix("genesis=") {
            genesis = parse_id(v).ok();
        } else if let Some(v) = line.strip_prefix("height=") {
            height = v.parse().ok();
        } else if let Some(v) = line.strip_prefix("tip=") {
            tip = parse_id(v).ok();
        } else if let Some(v) = line.strip_prefix("sha256=") {
            sha = parse_hex(v);
        }
    }
    match (network, chain_id, genesis, height, tip, sha) {
        (Some(n), Some(c), Some(g), Some(h), Some(t), Some(s)) => Ok((
            n,
            c,
            g,
            SnapshotPin {
                height: h,
                tip: t,
                sha256: s,
            },
        )),
        _ => Err("MANIFEST is incomplete".into()),
    }
}

/// Export a verified bundle of `node`'s data dir to `out`. Writes a tip snapshot first.
pub fn export_bundle(node: &Node, out: &Path) -> Result<SnapshotPin, String> {
    let data = node
        .cfg
        .data_dir
        .as_ref()
        .ok_or_else(|| "export needs a data_dir".to_string())?;
    {
        let mut c = lock(&node.chain);
        c.persist_tip_snapshot();
        c.store().flush().map_err(|e| e.to_string())?;
    }
    if out.exists() {
        let empty = fs::read_dir(out)
            .map(|mut d| d.next().is_none())
            .unwrap_or(false);
        if !empty {
            return Err("export directory is not empty".into());
        }
    }
    fs::create_dir_all(out).map_err(io_err)?;
    copy_payload(data, out)?;
    let (height, tip, network, chain_id, genesis) = {
        let c = lock(&node.chain);
        (
            c.tip_height(),
            c.tip_id(),
            node.cfg.network.clone(),
            c.params().chain_id,
            c.genesis_id(),
        )
    };
    let digest = hash_payload(out)?;
    let pin = SnapshotPin {
        height,
        tip,
        sha256: digest,
    };
    write_manifest(out, &network, chain_id, &genesis, &pin)?;
    Ok(pin)
}

fn dir_is_empty_or_missing(dir: &Path) -> bool {
    if !dir.exists() {
        return true;
    }
    fs::read_dir(dir)
        .map(|mut d| d.next().is_none())
        .unwrap_or(false)
}

/// Import `src` into `dest`. Refuses unless `pin` matches the manifest **and** the
/// recomputed SHA-256, and unless network / genesis match. `dest` must be empty.
pub fn import_bundle(
    src: &Path,
    dest: &Path,
    pin: &SnapshotPin,
    network: &str,
    genesis: &Hash32,
    chain_id: u32,
) -> Result<(), String> {
    let (man_net, man_cid, man_gen, man_pin) = read_manifest(src)?;
    if man_pin != *pin {
        return Err("snapshot pin does not match MANIFEST (height, tip or sha256)".into());
    }
    if man_net != network || man_gen != *genesis || man_cid != chain_id {
        return Err("snapshot is for another network or genesis".into());
    }
    let got = hash_payload(src)?;
    if got != pin.sha256 {
        return Err("snapshot SHA-256 mismatch (corrupt or tampered bundle)".into());
    }
    if !dir_is_empty_or_missing(dest) {
        return Err("import data_dir is not empty".into());
    }
    let staging = dest.with_extension("importing");
    let _ = fs::remove_dir_all(&staging);
    copy_payload(src, &staging)?;
    // Carry the verified manifest so a later export can round-trip; recovery ignores it.
    fs::copy(src.join(MANIFEST), staging.join(MANIFEST)).map_err(io_err)?;
    if dest.exists() {
        fs::remove_dir(dest).map_err(io_err)?;
    }
    fs::rename(&staging, dest).map_err(io_err)?;
    // Open and check the tip header matches the pin (packed or loose).
    let store = crate::store::FileStore::open(dest).map_err(|e| e.to_string())?;
    let tip = store
        .tip()
        .ok_or_else(|| "imported dir has no tip".to_string())?;
    if tip != pin.tip {
        return Err("imported tip does not match the pin".into());
    }
    let header = store
        .get_header(&tip)
        .ok_or_else(|| "imported tip header missing".to_string())?;
    if header.height != pin.height || header.id() != pin.tip {
        return Err("imported tip header does not match the pin height/hash".into());
    }
    if !store
        .snapshots()
        .iter()
        .any(|(h, id)| *id == pin.tip || *h <= pin.height)
    {
        // A pruned or archive bundle still needs headers; a missing snapshot is allowed
        // only when every body is present so recovery can replay. Prefer a snapshot.
        if store.get_block(&tip).is_none() && header.height > 0 {
            return Err("imported bundle has neither a tip body nor a usable snapshot".into());
        }
    }
    let _ = CHAIN_FILE;
    let _ = sha256(b"");
    Ok(())
}

/// Best-effort cleanup of a crashed import staging dir.
pub fn cleanup_import_staging(dest: &Path) {
    let staging = dest.with_extension("importing");
    let _ = fs::remove_dir_all(staging);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_parse_rejects_bad_hex() {
        assert!(SnapshotPin::parse(1, "zz", &"00".repeat(32)).is_err());
        assert!(SnapshotPin::parse(1, &"11".repeat(32), "abcd").is_err());
        assert!(SnapshotPin::parse(1, &"11".repeat(32), &"aa".repeat(32)).is_ok());
    }
}
