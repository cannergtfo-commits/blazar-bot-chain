//! Pre-beta PB-fix recheck @ cf982aa (defense in depth; tests only).
//! PB-01: what a refused start may still write; adoption of a pre-F6 dir that links to our
//! genesis replays (and truncates at) blocks the current rules reject.
//! PB-09: SUBMIT_STATE boundary through the full `apply_tx` path, and the CLOSE path.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use bbc_adversarial::*;
use bbc_crypto::sig::contexts;
use bbc_runtime::native::channels::{self, methods};
use bbc_runtime::{TxStatus, apply_tx, modules};
use bbc_state::MemoryState;
use bbc_types::{Action, SignedTx};

// ---------------------------------------------------------------------------------------
// PB-01
// ---------------------------------------------------------------------------------------
mod dir {
    use bbc_node::NodeConfig;
    use bbc_node::node::{CHAIN_FILE, Node, unix_now};
    use bbc_types::Address;
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    const SPACING: u64 = 30;
    pub const N: u64 = 40;

    pub fn cfg(dir: &Path, genesis: u64) -> NodeConfig {
        NodeConfig {
            p2p_bind: "127.0.0.1:0".parse().unwrap(),
            rpc: false,
            node_key_seed: Some(hex::encode([0xA2; 32])), // public test constant
            genesis_timestamp: genesis,
            data_dir: Some(dir.to_path_buf()),
            ..NodeConfig::default()
        }
    }

    fn grow(a: &Node, genesis: u64, to: u64) {
        let pow = a.verifier.pow().clone();
        for h in (a.tip().0 + 1)..=to {
            let ts = genesis + SPACING * h;
            let mut c = a.chain.lock().unwrap();
            let mut b = c.template(Address([3; 32]), ts).unwrap().block;
            let (nonce, o) = bbc_pow::search(pow.as_ref(), &b.header, 0, 1 << 24)
                .unwrap()
                .unwrap();
            b.header.nonce = nonce;
            b.header.mix_hash = o.mix_hash;
            c.insert_verified(b.header.clone(), ts, &a.gate).unwrap();
            c.accept_block(b).unwrap();
        }
    }

    /// Every file and directory under `root` (relative path -> content hash, or "dir").
    pub fn tree(root: &Path) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                let p = e.path();
                let rel = p.strip_prefix(root).unwrap().display().to_string();
                if p.is_dir() {
                    out.insert(rel, "dir".into());
                    stack.push(p);
                } else {
                    let b = std::fs::read(&p).unwrap();
                    let h = bbc_crypto::tagged_hash("pba2/file", &[&b]);
                    out.insert(rel, format!("{} {}", b.len(), h.to_hex()));
                }
            }
        }
        out
    }

    pub fn diff(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> Vec<String> {
        let mut v = Vec::new();
        for (k, x) in a {
            match b.get(k) {
                None => v.push(format!("removed {k}")),
                Some(y) if y != x => v.push(format!("changed {k}")),
                _ => {}
            }
        }
        for k in b.keys() {
            if !a.contains_key(k) {
                v.push(format!("created {k}"));
            }
        }
        v
    }

    pub struct Setup {
        pub dir: PathBuf,
        pub old: NodeConfig,
        pub other: NodeConfig,
        pub ids: Vec<bbc_types::Hash32>,
    }

    /// A pre-F6 dir (CHAIN removed) with `N` blocks; `other` is a different genesis.
    pub fn setup(tag: &str) -> Setup {
        let dir = std::env::temp_dir().join(format!("pba2-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let g = unix_now() - SPACING * (N + 50);
        let old = cfg(&dir, g);
        let n = Node::new(old.clone()).unwrap();
        grow(&n, g, N);
        let ids = {
            let c = n.chain.lock().unwrap();
            (0..=N).map(|h| c.active_at(h).unwrap()).collect()
        };
        drop(n);
        std::fs::remove_file(dir.join(CHAIN_FILE)).unwrap();
        Setup {
            dir: dir.clone(),
            old,
            other: cfg(&dir, g + 1),
            ids,
        }
    }

    pub fn block_file(s: &Setup, h: u64) -> PathBuf {
        s.dir
            .join("blocks")
            .join(format!("{}.blk", s.ids[h as usize].to_hex()))
    }

    pub fn refuse(s: &Setup) {
        let e = Node::new(s.other.clone())
            .err()
            .expect("must refuse")
            .to_string();
        assert!(e.contains("do not connect"), "{e}");
    }

    pub fn start(cfg: &NodeConfig) -> u64 {
        let n = Node::new(cfg.clone()).unwrap();
        let t = n.tip().0;
        drop(n);
        t
    }
}

/// PB-01 (fixed): with no crash debris, a refused start leaves the WHOLE data dir byte for
/// byte identical (every file and directory, not only tip and headers.log), also when the
/// link walk has to fall back to the header log.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pb01_refusal_leaves_whole_tree_identical() {
    let s = dir::setup("clean");
    for h in 10..20 {
        std::fs::remove_file(dir::block_file(&s, h)).unwrap();
    }
    let before = dir::tree(&s.dir);
    dir::refuse(&s);
    let after = dir::tree(&s.dir);
    assert_eq!(dir::diff(&before, &after), Vec::<String>::new());
    assert!(!s.dir.join(bbc_node::node::CHAIN_FILE).exists());
    let _ = std::fs::remove_dir_all(&s.dir);
}

/// PB2-02 (INFO, documents current behaviour): the refusal path is not strictly read-only
/// when the dir holds crash debris. It cuts a torn header-log tail (link-check fallback),
/// deletes `snapshots/*.tmp` (`FileStore::open`) and `reorg-operator.tmp`
/// (`set_guard_file`), all BEFORE the "nothing was modified" refusal. Debris only, no
/// committed data, but the message overstates it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_pb2_02_refusal_still_cleans_crash_debris() {
    let s = dir::setup("debris");
    for h in 10..20 {
        std::fs::remove_file(dir::block_file(&s, h)).unwrap();
    }
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(s.dir.join("headers.log"))
            .unwrap();
        f.write_all(&[0xde, 0xad, 0xbe, 0xef, 0x01]).unwrap();
    }
    std::fs::write(s.dir.join("snapshots").join("zz.tmp"), b"partial").unwrap();
    let op_tmp = s
        .dir
        .join(bbc_node::reorg_guard::OPERATOR_FILE)
        .with_extension("tmp");
    std::fs::write(&op_tmp, b"partial").unwrap();
    let before = dir::tree(&s.dir);
    dir::refuse(&s);
    let after = dir::tree(&s.dir);
    let d = dir::diff(&before, &after);
    eprintln!("refusal wrote: {d:?}");
    assert!(d.contains(&"changed headers.log".to_string()), "{d:?}");
    assert!(d.contains(&"removed snapshots/zz.tmp".to_string()), "{d:?}");
    assert!(
        d.iter().any(|x| x.starts_with("removed reorg-operator")),
        "{d:?}"
    );
    assert_eq!(d.len(), 3, "{d:?}");
    let _ = std::fs::remove_dir_all(&s.dir);
}

/// PB-01 behaviour change: a pre-F6 dir that links to OUR genesis is adopted even when the
/// current rules reject one of its blocks; recovery replays and truncates at the first
/// block it cannot execute, so no rejected state is installed (no snapshot in this dir).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pb01_adopted_dir_is_replayed_and_truncated_at_a_bad_block() {
    let s = dir::setup("adopt");
    // Corrupt block 25's body (its header stays in headers.log, so the link walk passes).
    let p = dir::block_file(&s, 25);
    let mut b = std::fs::read(&p).unwrap();
    let k = b.len() - 1;
    b[k] ^= 0xff;
    std::fs::write(&p, &b).unwrap();
    let tip = dir::start(&s.old);
    assert!(tip < 25, "adopted past a rejected block: tip {tip}");
    assert!(
        s.dir.join(bbc_node::node::CHAIN_FILE).exists(),
        "dir adopted"
    );
    let _ = std::fs::remove_dir_all(&s.dir);
}

// ---------------------------------------------------------------------------------------
// PB-09
// ---------------------------------------------------------------------------------------
const RULES: [u8; 32] = [0x5e; 32];
const SALT: [u8; 32] = [9; 32];

fn nat(method: u32, args: Vec<u8>) -> Action {
    Action::Native {
        module: modules::CHANNELS,
        method,
        args,
    }
}

fn tx(u: &User, nonce: u64, a: Action) -> SignedTx {
    let mut b = body(u.addr, nonce, a);
    b.gas_limit = 2_000_000;
    b.valid_until = 100_000;
    sign(u, &b, nonce == 0)
}

fn state_args(ch: &[u8; 32], seq: u64, fin: bool, bal: &[u128], who: &[&User]) -> Vec<u8> {
    let st = channels::State {
        seq,
        final_: fin,
        balances: bal.to_vec(),
    };
    let e = env(0);
    let d = channels::state_digest(e.chain_id, &e.genesis_id.0, ch, &RULES, &st);
    let mut v = ch.to_vec();
    v.extend(seq.to_le_bytes());
    v.push(u8::from(fin));
    v.push(bal.len() as u8);
    for b in bal {
        v.extend(b.to_le_bytes());
    }
    for u in who {
        let sig =
            u.kp.sign_deterministic(&d, contexts::CHANNEL_STATE)
                .unwrap();
        v.push(1);
        v.extend((u.pk.len() as u16).to_le_bytes());
        v.extend(&u.pk);
        v.extend((sig.len() as u16).to_le_bytes());
        v.extend(&sig);
    }
    v
}

/// `true` when the tx executed successfully.
fn ok_at(s: &mut MemoryState, h: u64, t: &SignedTx) -> bool {
    match apply_tx(s, &env(h), t) {
        Ok(r) => {
            if !matches!(r.status, TxStatus::Success) {
                eprintln!("h={h}: status {:?}", r.status);
            }
            matches!(r.status, TxStatus::Success)
        }
        Err(e) => {
            eprintln!("h={h}: rejected {e:?}");
            false
        }
    }
}

/// Channel open at 10, joined, START_CLOSE at 20 (deadline 260), then SUBMIT_STATE seq 1
/// at 259 (deadline -> min(259 + 240, 20 + 480) = 499). Returns (state, ch, a, b).
fn closing_channel() -> (MemoryState, [u8; 32], User, User) {
    let (a, b) = (user(41), user(42));
    let mut s = funded(&[&a, &b]);
    let mut open = SALT.to_vec();
    open.extend(RULES);
    open.extend(240u64.to_le_bytes());
    open.push(2);
    for u in [&a, &b] {
        open.extend(u.addr.0);
        open.extend(500u128.to_le_bytes());
    }
    // Register both account keys first (channel signers are bound to the account key).
    assert!(ok_at(&mut s, 9, &tx(&a, 0, transfer(MINER, 1))));
    assert!(ok_at(&mut s, 9, &tx(&b, 0, transfer(MINER, 1))));
    assert!(ok_at(&mut s, 10, &tx(&a, 1, nat(methods::OPEN, open))));
    let ch = channels::channel_id(&a.addr, &SALT);
    assert!(ok_at(
        &mut s,
        10,
        &tx(&b, 1, nat(methods::JOIN, ch.to_vec()))
    ));
    assert!(ok_at(
        &mut s,
        20,
        &tx(&b, 2, nat(methods::START_CLOSE, ch.to_vec()))
    ));
    let st = state_args(&ch, 1, false, &[600, 400], &[&a, &b]);
    assert!(ok_at(
        &mut s,
        259,
        &tx(&a, 2, nat(methods::SUBMIT_STATE, st))
    ));
    assert_eq!(channels::load(&s, &ch).unwrap().deadline, 499);
    (s, ch, a, b)
}

/// PB-09 (fixed): through the full `apply_tx` path (the one mempool admission and block
/// execution share, both at `env.height = tip + 1`): SUBMIT_STATE at deadline-1 lands, at
/// the deadline and after it does not; SETTLE is TooEarly at deadline-1 and works at the
/// deadline. The two windows are disjoint and adjacent (no height where both or neither).
#[test]
fn pb09_submit_state_boundary_is_exact_on_apply_tx() {
    let (base, ch, a, b) = closing_channel();
    let late = state_args(&ch, 2, false, &[900, 100], &[&a, &b]);
    let mut s = base.clone();
    assert!(ok_at(
        &mut s,
        498,
        &tx(&a, 3, nat(methods::SUBMIT_STATE, late.clone()))
    ));
    assert_eq!(channels::load(&s, &ch).unwrap().seq, 2);
    for h in [499u64, 500, 10_000] {
        let mut s = base.clone();
        assert!(
            !ok_at(
                &mut s,
                h,
                &tx(&a, 3, nat(methods::SUBMIT_STATE, late.clone()))
            ),
            "{h}"
        );
        assert_eq!(channels::load(&s, &ch).unwrap().seq, 1);
    }
    let mut s = base.clone();
    assert!(!ok_at(
        &mut s,
        498,
        &tx(&b, 3, nat(methods::SETTLE, ch.to_vec()))
    )); // fails (TooEarly) but is included: nonce consumed
    assert!(ok_at(
        &mut s,
        499,
        &tx(&b, 4, nat(methods::SETTLE, ch.to_vec()))
    ));
}

/// PB2-04 (INFO, documents current behaviour): after the dispute deadline, a co-signed
/// FINAL state with a higher seq still lands through CLOSE (pays out at once), so the
/// PB-09 "window is a window" rule holds for SUBMIT_STATE only. It needs every
/// participant's signature on a final state (mutual consent), so it is not a theft path.
#[test]
fn finding_pb2_04_close_with_final_state_after_deadline_is_accepted() {
    let (base, ch, a, b) = closing_channel();
    let fin = state_args(&ch, 3, true, &[100, 900], &[&a, &b]);
    let mut s = base.clone();
    assert!(ok_at(&mut s, 600, &tx(&a, 3, nat(methods::CLOSE, fin))));
    assert!(
        channels::load(&s, &ch).is_err(),
        "channel closed by CLOSE after the deadline"
    );
}

// ---------------------------------------------------------------------------------------
// PB-02 recheck: withheld bodies (eclipse / withholding must not get worse)
// ---------------------------------------------------------------------------------------
mod wh {
    use bbc_node::node::{Node, unix_now};
    use bbc_types::{Address, BlockHeader};
    use std::sync::Arc;
    pub const SP: u64 = 30;

    pub struct Fx {
        pub n: Arc<Node>,
        pub g: u64,
    }

    pub fn node(seed: u8) -> Fx {
        let g = unix_now() - SP * 200;
        let cfg = bbc_node::NodeConfig {
            p2p_bind: "127.0.0.1:0".parse().unwrap(),
            rpc: false,
            node_key_seed: Some(hex::encode([seed; 32])), // public test constant
            genesis_timestamp: g,
            data_dir: None,
            ..bbc_node::NodeConfig::default()
        };
        Fx {
            n: Node::new(cfg).unwrap(),
            g,
        }
    }

    pub fn solve(f: &Fx, h: &mut BlockHeader) {
        let pow = f.n.verifier.pow().clone();
        let (nonce, o) = bbc_pow::search(pow.as_ref(), h, 0, 1 << 24)
            .unwrap()
            .unwrap();
        h.nonce = nonce;
        h.mix_hash = o.mix_hash;
    }

    /// Mine and connect one full block on the active tip (header + body), as a local miner
    /// or a relayed honest block would arrive. Returns the new active height.
    pub fn honest(f: &Fx, payout: u8, ts: u64) -> u64 {
        let mut b = {
            let mut c = f.n.chain.lock().unwrap();
            c.template(Address([payout; 32]), ts).unwrap().block
        };
        solve(f, &mut b.header);
        let mut c = f.n.chain.lock().unwrap();
        let _ = c.insert_verified(b.header.clone(), ts, &f.n.gate);
        c.accept_block(b).unwrap();
        c.tip_height()
    }

    /// Valid-PoW headers on top of the tip whose bodies are never served.
    pub fn withhold(f: &Fx, k: u64) {
        let tip = f.n.tip().0;
        let mut c = f.n.chain.lock().unwrap();
        let ts0 = f.g + SP * (tip + 1);
        let mut hdr = c.template(Address([9; 32]), ts0).unwrap().block.header;
        solve(f, &mut hdr);
        c.insert_verified(hdr.clone(), ts0, &f.n.gate).unwrap();
        for i in 1..k {
            let mut next = hdr.clone();
            next.prev_id = hdr.id();
            next.height = tip + 1 + i;
            next.timestamp = f.g + SP * (tip + 1 + i);
            solve(f, &mut next);
            c.insert_verified(next.clone(), next.timestamp, &f.n.gate)
                .unwrap();
            hdr = next;
        }
    }
}

/// PB2-01 (HIGH, pre-existing, not introduced by the fix range): ONE valid-PoW header whose
/// body is never served halts the node. `activate()` only connects blocks on the best-HEADER
/// chain (`index.best_at`), so honest competing blocks (equal work, first-seen loses) are
/// stored but never connected, the miner template stays on the old tip, and every new
/// honest block is another sibling at the same height. Nothing ever drops a header whose
/// body no peer serves (BLOCK_STALL only re-queues the request), and the header persists in
/// headers.log across restarts. Recovery today: operator `admin_invalidateBlock`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_pb2_01_one_withheld_header_halts_the_chain() {
    let f = wh::node(0xA3);
    for h in 1..=10u64 {
        assert_eq!(wh::honest(&f, 3, f.g + wh::SP * h), h);
    }
    wh::withhold(&f, 1);
    // Honest miners keep finding blocks on the tip; none of them ever connects.
    for i in 0..5u64 {
        let h = wh::honest(&f, 4 + i as u8, f.g + wh::SP * 11 + 1 + i);
        assert_eq!(h, 10, "honest block {i} connected (fixed?)");
    }
    assert_eq!(
        f.n.tip().0,
        10,
        "chain halted at the withheld header's parent"
    );
}

/// PB-02 interaction (INFO): with `CATCH_UP_SLACK + 1` or more withheld headers the node is
/// also "catching up", so `relay_task` would stay silent too; with up to `CATCH_UP_SLACK`
/// it is not (a node 1-2 blocks behind keeps relaying, as intended).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pb02_catching_up_threshold_with_withheld_headers() {
    use bbc_node::node::CATCH_UP_SLACK;
    let f = wh::node(0xA4);
    for h in 1..=10u64 {
        wh::honest(&f, 3, f.g + wh::SP * h);
    }
    wh::withhold(&f, CATCH_UP_SLACK);
    assert!(
        !f.n.catching_up(),
        "{CATCH_UP_SLACK} behind must still relay"
    );
    let g = wh::node(0xA5);
    for h in 1..=10u64 {
        wh::honest(&g, 3, g.g + wh::SP * h);
    }
    wh::withhold(&g, CATCH_UP_SLACK + 1);
    assert!(g.n.catching_up());
}
