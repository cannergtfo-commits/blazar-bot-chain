//! Security re-check of wave2-t6-miner @ c3fe114 (HoS, 2026-12-06). Defense-in-depth
//! properties and pinned residual findings; no exploit code.
//!
//! * `finding_*` tests pin behaviour the re-check still flags (R2-*). They PASS while the
//!   gap exists; the builder flips each one to assert the fix.
//! * The other tests assert properties that hold at c3fe114 and must keep holding.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use bbc_consensus::coinbase::COINBASE_DUST_FLOOR;
use bbc_crypto::Hash32;
use bbc_crypto::address::{Address, Network};
use bbc_crypto::hash::{merkle_branch_first, merkle_root, merkle_root_from_first};
use bbc_gpu_ffi::source::{Backend as FfiBackend, Banner, LOOP_BEGIN, LOOP_END, Shape, assemble};
use bbc_miner::MinerError;
use bbc_miner::job::{Job, WorkPolicy};
use bbc_miner_gpu::kernel::{Backend, KernelConfig, kernel_source};
use bbc_pow::progpow::PROGPOW_BBC_PROPOSED;
use bbc_rpc::backend::Work;
use bbc_types::{BlockHeader, ChainParams, U256};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

// ---------------------------------------------------------------------------------
// 1. check-unsafe.sh residual gaps (R2-L1). The compiler-level `forbid` is intact for
//    every workspace member (t6_miner.rs proves rustc rejects each attribute spelling);
//    these are gaps in the *script's* claim "unsafe only in crates/bbc-gpu-ffi".

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.file_name() == "target" {
            continue;
        }
        let t = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &t);
        } else {
            std::fs::copy(e.path(), t).unwrap();
        }
    }
}

const FFI: &str = "crates/bbc-gpu-ffi";
const GPU: &str = "crates/bbc-miner-gpu";

fn scratch(tag: &str) -> PathBuf {
    let r = repo();
    let d = std::env::temp_dir().join(format!("bbc-t6r2-cu-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::copy(r.join("Cargo.toml"), d.join("Cargo.toml")).unwrap();
    copy_dir(&r.join("scripts"), &d.join("scripts"));
    copy_dir(&r.join(".github"), &d.join(".github"));
    for e in std::fs::read_dir(r.join("crates")).unwrap() {
        let e = e.unwrap();
        let name = e.file_name();
        let dst = d.join("crates").join(&name);
        if name == "bbc-miner-gpu" || name == "bbc-gpu-ffi" {
            copy_dir(&e.path(), &dst);
        } else {
            std::fs::create_dir_all(dst.join("src")).unwrap();
            std::fs::copy(e.path().join("Cargo.toml"), dst.join("Cargo.toml")).unwrap();
        }
    }
    // The two allowlisted agent test crates and the pinned version build script.
    for t in ["tests/agent-vm", "tests/agent-regtest"] {
        copy_dir(&r.join(t), &d.join(t));
    }
    std::fs::copy(
        r.join("crates/bbc-types/build.rs"),
        d.join("crates/bbc-types/build.rs"),
    )
    .unwrap();
    d
}

fn passes_after(tag: &str, f: impl FnOnce(&Path)) -> bool {
    let d = scratch(tag);
    f(&d);
    let ok = Command::new("bash")
        .arg("scripts/check-unsafe.sh")
        .current_dir(&d)
        .output()
        .unwrap()
        .status
        .success();
    let _ = std::fs::remove_dir_all(&d);
    ok
}

fn write(p: &Path, text: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

fn append(p: &Path, text: &str) {
    let mut s = std::fs::read_to_string(p).unwrap_or_default();
    s.push_str(text);
    std::fs::write(p, s).unwrap();
}

/// An undocumented unsafe block that also lowers the FFI crate's SAFETY lint (benign).
const UNDOC: &str = "/// p\n#[allow(clippy::undocumented_unsafe_blocks)]\n\
                     pub fn _probe() -> u8 { let x = 7u8; unsafe { core::ptr::read(&x) } }\n";

#[test]
fn check_unsafe_baseline_still_passes() {
    assert!(passes_after("base", |_| {}));
}

/// R2-L1a (FIXED on wave2-t6-followup, flipped): a path dependency outside `crates/` is
/// not a workspace member, so it would get no workspace lints and no scan. check-unsafe.sh
/// now parses every manifest (tomllib) and requires each dependency `path` to be a
/// workspace member, each target `path` to stay in its crate, and no `[patch]`/`[replace]`.
#[test]
fn check_unsafe_rejects_out_of_workspace_path_deps() {
    let evil_crate = |d: &Path| {
        write(
            &d.join("tools/evil/Cargo.toml"),
            "[package]\nname = \"evil\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
        );
        write(&d.join("tools/evil/src/lib.rs"), UNDOC);
    };
    let add_dep = |d: &Path, line: &str| {
        let t = d.join(GPU).join("Cargo.toml");
        let s = std::fs::read_to_string(&t).unwrap();
        std::fs::write(
            &t,
            s.replacen("[dependencies]\n", &format!("[dependencies]\n{line}\n"), 1),
        )
        .unwrap();
    };
    for (tag, line) in [
        ("pathdep", "evil = { path = \"../../tools/evil\" }"),
        (
            "pathdep-quoted",
            "evil = { \"path\" = \"../../tools/evil\" }",
        ),
        ("pathdep-dotted", "evil.path = \"../../tools/evil\""),
        (
            "pathdep-ml",
            "evil = { path = \"\"\"../../tools/evil\"\"\" }",
        ),
        ("pathdep-lit", "evil = { path = '../../tools/evil' }"),
    ] {
        assert!(
            !passes_after(tag, |d| {
                evil_crate(d);
                add_dep(d, line);
            }),
            "{tag}: out-of-workspace path dep accepted"
        );
    }
    // Sub-table form.
    assert!(!passes_after("pathdep-table", |d| {
        evil_crate(d);
        append(
            &d.join(GPU).join("Cargo.toml"),
            "\n[dependencies.evil]\npath = \"../../tools/evil\"\n",
        );
    }));
    // Target-specific and workspace dependency tables.
    assert!(!passes_after("pathdep-target", |d| {
        evil_crate(d);
        append(
            &d.join(GPU).join("Cargo.toml"),
            "\n[target.'cfg(unix)'.dependencies]\nevil = { path = \"../../tools/evil\" }\n",
        );
    }));
    assert!(!passes_after("pathdep-ws", |d| {
        evil_crate(d);
        let t = d.join("Cargo.toml");
        let s = std::fs::read_to_string(&t).unwrap();
        std::fs::write(
            &t,
            s.replacen(
                "[workspace.dependencies]\n",
                "[workspace.dependencies]\nevil = { path = \"tools/evil\" }\n",
                1,
            ),
        )
        .unwrap();
    }));
    // A [lib] path leaving the crate.
    assert!(!passes_after("lib-path", |d| {
        write(&d.join("tools/x.rs"), UNDOC);
        append(
            &d.join(GPU).join("Cargo.toml"),
            "\n[lib]\npath = \"../../tools/x.rs\"\n",
        );
    }));
    for (tag, patch) in [
        (
            "patch",
            "\n[patch.crates-io]\nsha3 = { path = \"tools/sha3\" }\n",
        ),
        (
            "patch-git",
            "\n[patch.'https://github.com/x/y']\nsha3 = { path = \"tools/sha3\" }\n",
        ),
        (
            "replace",
            "\n[replace]\n\"sha3:0.12.0\" = { path = \"tools/sha3\" }\n",
        ),
    ] {
        assert!(
            !passes_after(tag, |d| append(&d.join("Cargo.toml"), patch)),
            "{tag}: root [patch]/[replace] accepted"
        );
    }
    // A path dependency on a workspace member is still fine (bbc-miner-gpu -> bbc-gpu-ffi
    // in the baseline), and so is a [lib] path inside the crate.
    assert!(passes_after("lib-inside", |d| append(
        &d.join(GPU).join("Cargo.toml"),
        "\n[lib]\npath = \"src/lib.rs\"\n"
    )));
}

/// R2-L1b (FIXED, flipped): `use core::include as inc; inc!(..)` pulled an out-of-tree file
/// into the FFI crate unseen. check-unsafe.sh now rejects the token `include` anywhere in
/// code (comments and string literals blanked first), in every crate.
#[test]
fn check_unsafe_rejects_aliased_include() {
    for (tag, code) in [
        (
            "alias-include",
            "use core::include as inc;\ninc!(\"../../../tools/x.rs\");\n",
        ),
        (
            "alias-std",
            "use std::include as i2;\ni2!(\"../../../tools/x.rs\");\n",
        ),
        (
            "alias-group",
            "use core::{include as i3};\ni3!(\"../../../tools/x.rs\");\n",
        ),
        ("raw-ident", "r#include!(\"../../../tools/x.rs\");\n"),
        ("path-call", "core::include ! (\"../../../tools/x.rs\");\n"),
    ] {
        assert!(
            !passes_after(tag, |d| {
                write(&d.join("tools/x.rs"), UNDOC);
                append(&d.join(FFI).join("src/lib.rs"), code);
            }),
            "{tag}: aliased include accepted"
        );
    }
    // Also outside the FFI crate.
    assert!(!passes_after("alias-gpu", |d| {
        write(&d.join("tools/x.rs"), "/// x\npub fn x() {}\n");
        append(
            &d.join(GPU).join("src/lib.rs"),
            "use core::include as inc;\ninc!(\"../../../tools/x.rs\");\n",
        );
    }));
    // The word in comments, doc comments and string literals is fine; so are the data
    // macros.
    assert!(passes_after("include-words", |d| append(
        &d.join(FFI).join("src/lib.rs"),
        "// include this\n/// we include no code\n/// m\npub const INC: &str = \"#include <x.h>\";\n\
         /// m\npub const RAW: &str = r#\"use include as x\"#;\n"
    )));
}

/// R2-L1c (FIXED, flipped): `rs_files` pruned every directory named `target`, so
/// `src/target/mod.rs` in the FFI crate was never scanned. Only the crate's own build dir
/// is skipped now.
#[test]
fn check_unsafe_scans_module_dirs_named_target() {
    assert!(!passes_after("target-dir", |d| {
        write(
            &d.join(FFI).join("src/target/mod.rs"),
            &format!("//! m\n{UNDOC}"),
        );
        append(&d.join(FFI).join("src/lib.rs"), "/// m\npub mod target;\n");
    }));
    // Nested deeper, and in a non-FFI crate with an unsafe_code mention.
    assert!(!passes_after("target-deep", |d| {
        write(
            &d.join(FFI).join("src/a/target/b.rs"),
            &format!("//! m\n{UNDOC}"),
        );
    }));
    assert!(!passes_after("target-gpu", |d| {
        write(
            &d.join(GPU).join("src/target/mod.rs"),
            "//! m\n#![allow(unsafe_code)]\n",
        );
    }));
    // A clean module directory named target is fine.
    assert!(passes_after("target-clean", |d| {
        write(
            &d.join(FFI).join("src/target/mod.rs"),
            "//! m\n/// x\npub fn x() {}\n",
        );
        append(&d.join(FFI).join("src/lib.rs"), "/// m\npub mod target;\n");
    }));
}

#[cfg(unix)]
#[test]
fn check_unsafe_rejects_symlinked_sources() {
    assert!(!passes_after("symlink", |d| {
        write(&d.join("tools/x.rs"), UNDOC);
        std::os::unix::fs::symlink(d.join("tools/x.rs"), d.join(FFI).join("src/linked.rs"))
            .unwrap();
    }));
}

// ---------------------------------------------------------------------------------
// 2. Kernel loop validator (R2-L2). `assemble` is a safe API whose output is launched by
//    safe wrappers, but `validate_loop` checks identifiers only, not index expressions.

fn loop_with(body: &str) -> String {
    format!(
        "{LOOP_BEGIN}: prog_seed=1 cnt_cache=1 cnt_math=1 */\n\
         PP_FN void bbc_progpow_loop(unsigned int *mix, PP_CDAG const unsigned int *c_dag,\n\
         unsigned int d0, unsigned int d1, unsigned int d2, unsigned int d3) {{\n\
         unsigned int data;\n    unsigned int offset;\n{body}\n\
         (void)data;\n    (void)offset;\n}}\n{LOOP_END}\n"
    )
}

/// R2-L2 (FIXED on wave2-t6-followup, flipped): a loop that indexes past `mix[32]` /
/// `c_dag[4096]` or does pointer arithmetic used to pass `validate_loop`. The validator
/// now accepts only the generator's exact statement shapes (literal register indices
/// below 32, cache reads always `offset = mix[R] % 4096u; data = c_dag[offset];`).
#[test]
fn loop_validator_rejects_unbounded_indexing() {
    let banner = Banner {
        prog_seed: 1,
        cnt_dag: 1,
        cnt_cache: 1,
        cnt_math: 1,
        period_length: 3,
    };
    let shape = Shape {
        max_results: 4,
        group: 64,
        dag_parts: 1,
    };
    for body in [
        "    mix[4096u] = d0;",
        "    *(mix + 100u) = d1;",
        "    offset = mix[0];\n    data = c_dag[offset];",
        "    mix[32] = (mix[32] * 33u) + data;",
        "    data = c_dag[mix[1]];",
    ] {
        assert!(
            assemble(FfiBackend::Cuda, banner, &loop_with(body), shape).is_err(),
            "validator accepts {body:?}"
        );
    }
    // The bounded shapes still assemble.
    let ok = "    offset = mix[0] % 4096u;\n    data = c_dag[offset];\n    \
              mix[31] = pp_rotl(mix[31], 5u) ^ data;";
    assert!(assemble(FfiBackend::Cuda, banner, &loop_with(ok), shape).is_ok());
}

/// The generator's own loops only use the bounded shapes: `mix[<literal < 32>]`,
/// `offset = mix[<lit>] % 4096u;` then `c_dag[offset]`, no pointer arithmetic.
#[test]
fn generated_loops_index_only_in_bounds() {
    let kc = KernelConfig {
        max_results: 4,
        opencl_group: 64,
    };
    for seed in (0u64..200).chain([u64::MAX, u64::MAX / 3, 1 << 40]) {
        let s = kernel_source(Backend::Cuda, &PROGPOW_BBC_PROPOSED, seed, &kc).unwrap();
        let a = s.find(LOOP_BEGIN).unwrap();
        let b = s.find(LOOP_END).unwrap();
        let lp = &s[a..b];
        let mut rest = lp;
        while let Some(i) = rest.find("mix[") {
            let tail = &rest[i + 4..];
            let j = tail.find(']').unwrap();
            let idx: u32 = tail[..j].trim_end_matches('u').parse().unwrap_or(u32::MAX);
            assert!(idx < 32, "seed {seed}: mix[{}]", &tail[..j]);
            rest = &tail[j..];
        }
        for line in lp.lines().filter(|l| l.contains("offset =")) {
            assert!(line.trim_end().ends_with("% 4096u;"), "seed {seed}: {line}");
        }
        for line in lp.lines().filter(|l| l.contains("c_dag[")) {
            assert!(line.contains("c_dag[offset]"), "seed {seed}: {line}");
        }
        assert!(!lp.contains("*("), "seed {seed}: pointer arithmetic");
    }
}

// ---------------------------------------------------------------------------------
// 3. Coinbase commitment / Merkle branch: second-preimage and domain separation.

fn h(i: u32) -> Hash32 {
    let mut b = [0u8; 32];
    b[..4].copy_from_slice(&i.to_le_bytes());
    b[31] = 0x5a;
    Hash32(b)
}

/// An interior node (or the top before the count wrap) can never be presented as leaf 0
/// of a shorter/other-count tree with the same root: leaves are tagged
/// `merkle-leaf`, nodes `merkle-node`, and the root commits to the leaf count.
#[test]
fn merkle_interior_nodes_cannot_pose_as_leaves() {
    use bbc_crypto::hash::{tagged_hash, tags};
    for n in 2u32..=33 {
        let leaves: Vec<Hash32> = (0..n).map(h).collect();
        let root = merkle_root(&leaves);
        let branch = merkle_branch_first(&leaves);
        // Recompute the left spine: node[k] = value after k levels.
        let mut node = tagged_hash(tags::MERKLE_LEAF, &[leaves[0].as_bytes()]);
        let mut spine = vec![node];
        for s in &branch {
            node = tagged_hash(tags::MERKLE_NODE, &[node.as_bytes(), s.as_bytes()]);
            spine.push(node);
        }
        for (k, v) in spine.iter().enumerate() {
            for count in 1u64..=70 {
                for take in [k, 0] {
                    let rest = branch.get(take..).unwrap_or(&[]);
                    if (k, count) == (0, u64::from(n)) && take == 0 && *v == spine[0] {
                        continue; // the honest proof, but `v` is a hashed leaf here
                    }
                    assert_ne!(
                        merkle_root_from_first(v, rest, count),
                        Some(root),
                        "n={n} level={k} count={count} take={take}"
                    );
                }
            }
        }
        // The honest proof works; any other count does not.
        assert_eq!(
            merkle_root_from_first(&leaves[0], &branch, u64::from(n)),
            Some(root)
        );
        for count in (1u64..=70).filter(|c| *c != u64::from(n)) {
            assert_ne!(
                merkle_root_from_first(&leaves[0], &branch, count),
                Some(root),
                "n={n} count={count}"
            );
        }
        // Duplicating the last leaf (CVE-2012-2459 style) changes the root.
        let mut dup = leaves.clone();
        dup.push(*leaves.last().unwrap());
        assert_ne!(merkle_root(&dup), root);
    }
}

/// Coinbase encoding is injective over output lists (fixed-width fields plus a count):
/// moving value between outputs, splitting, or reordering changes the id.
#[test]
fn coinbase_id_is_injective_over_output_lists() {
    let (a, b) = (Address([1; 32]), Address([2; 32]));
    let id = |o: &[(Address, u128)]| bbc_types::coinbase_id(7, 9, o);
    let cases: [&[(Address, u128)]; 6] = [
        &[(a, 3)],
        &[(a, 1), (a, 2)],
        &[(a, 2), (a, 1)],
        &[(a, 3), (b, 0)],
        &[(b, 3)],
        &[],
    ];
    for (i, x) in cases.iter().enumerate() {
        for y in &cases[i + 1..] {
            assert_ne!(id(x), id(y), "{x:?} vs {y:?}");
        }
    }
    assert_ne!(
        bbc_types::coinbase_id(7, 9, &[(a, 3)]),
        bbc_types::coinbase_id(7, 10, &[(a, 3)])
    );
    // A coinbase id is never the plain Merkle leaf of the same bytes.
    assert_ne!(id(&[(a, 3)]), merkle_root(&[id(&[(a, 3)])]));
}

// ---------------------------------------------------------------------------------
// 4. getwork v2: chain and payout mismatches are *fatal* (Config), not retried.

const GENESIS: Hash32 = Hash32([0xab; 32]);

fn me() -> Address {
    Address([9; 32])
}

fn policy() -> WorkPolicy<'static> {
    let p = ChainParams::regtest();
    WorkPolicy {
        network: "regtest",
        payout_network: Network::Regtest,
        chain_id: p.chain_id,
        algo: p.pow.algo_name(),
        epoch_length: p.progpow.epoch_length,
        payout: me(),
        genesis: Some(GENESIS),
    }
}

fn work_paying(outs: &[(Address, u128)], txs: usize) -> serde_json::Value {
    let p = ChainParams::regtest();
    let header = BlockHeader {
        version: 1,
        chain_id: p.chain_id,
        height: 5,
        prev_id: Hash32([1; 32]),
        timestamp: 1_800_000_000,
        tx_root: Hash32::ZERO,
        state_root: Hash32([3; 32]),
        receipts_root: Hash32([4; 32]),
        target: U256::from_be_bytes([0x7f; 32]),
        base_fee: 1_000_000_000,
        gas_used: 0,
        gas_limit: 30_000_000,
        nonce: 0,
        mix_hash: Hash32::ZERO,
    };
    let ids: Vec<Hash32> = (0..txs)
        .map(|i| h(u32::try_from(i).unwrap() + 100))
        .collect();
    serde_json::to_value(Work::build(
        &p,
        &GENESIS,
        &Hash32([0x11; 32]),
        header,
        outs,
        &ids,
    ))
    .unwrap()
}

#[test]
fn chain_and_payout_mismatches_are_fatal_config_errors() {
    assert!(Job::from_work(&work_paying(&[(me(), COINBASE_DUST_FLOOR)], 3), &policy()).is_ok());
    let thief = Address([6; 32]);
    let mut cases: Vec<(&str, serde_json::Value)> = vec![
        ("payout swap", work_paying(&[(thief, 5)], 3)),
        ("split payout", work_paying(&[(me(), 1), (thief, 4)], 3)),
    ];
    for (k, v) in [
        ("network", json!("testnet")),
        ("chain_id", json!(1)),
        ("genesis_hash", json!("cd".repeat(32))),
        ("algo", json!("progpow-0.9.4-bbc")),
    ] {
        let mut w = work_paying(&[(me(), COINBASE_DUST_FLOOR)], 3);
        w[k] = v;
        cases.push((k, w));
    }
    for (tag, w) in cases {
        match Job::from_work(&w, &policy()) {
            Err(MinerError::Config(_)) => {}
            r => panic!("{tag}: expected a fatal Config error, got {r:?}"),
        }
    }
}

/// Tampering with the Merkle proof (count, branch order, an extra sibling, or a coinbase
/// re-pointed at us while the branch proves someone else's) never verifies.
#[test]
fn coinbase_proof_tampering_is_rejected() {
    let thief = Address([6; 32]);
    for txs in [0usize, 1, 2, 5, 8] {
        let good = work_paying(&[(me(), COINBASE_DUST_FLOOR)], txs);
        assert!(Job::from_work(&good, &policy()).is_ok(), "txs={txs}");
        let n = good["tx_count"].as_u64().unwrap();
        for c in [0, n.saturating_sub(1), n + 1, n * 2] {
            if c == n {
                continue;
            }
            let mut w = good.clone();
            w["tx_count"] = json!(c);
            assert!(
                Job::from_work(&w, &policy()).is_err(),
                "txs={txs} count={c}"
            );
        }
        let br = good["coinbase_branch"].as_array().unwrap().clone();
        if br.len() > 1 {
            let mut w = good.clone();
            let mut r = br.clone();
            r.reverse();
            w["coinbase_branch"] = json!(r);
            assert!(Job::from_work(&w, &policy()).is_err(), "txs={txs} reversed");
        }
        let mut w = good.clone();
        let mut r = br.clone();
        r.push(json!("00".repeat(32)));
        w["coinbase_branch"] = json!(r);
        assert!(
            Job::from_work(&w, &policy()).is_err(),
            "txs={txs} long branch"
        );
        // Header committing to the thief's coinbase, outputs relabelled to us.
        let evil = work_paying(&[(thief, 5)], txs);
        let mut w = evil.clone();
        w["coinbase"]["outputs"][0]["address"] = json!(me().encode(Network::Regtest));
        assert!(Job::from_work(&w, &policy()).is_err(), "txs={txs} relabel");
    }
}
