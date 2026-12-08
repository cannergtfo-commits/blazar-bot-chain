//! Security re-review of node-ops-r2 @ 8c1ab00 (N1 request ledger + read throttling,
//! N9 manual backoff, N2 older reorg bases, N4/N7). Defense-in-depth checks only.
//! `finding_*` tests PASS while the documented gap exists; flip them when fixed.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use bbc_node::NodeConfig;
use bbc_node::net::{self, NetState};
use bbc_node::node::{Node, unix_now};
use bbc_node::store::{ChainStore, FileStore};
use bbc_p2p::codec::Message;
use bbc_p2p::handshake::{NodeIdentity, Role};
use bbc_p2p::transport::{SERVER_NAME, endpoint, handshake};
use bbc_types::{Address, Hash32};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SPACING: u64 = 30;

fn test_seed(b: u8) -> String {
    hex::encode([b; 32]) // fixed public test constant, never a real key
}

fn base_cfg(seed: u8, genesis: u64) -> NodeConfig {
    NodeConfig {
        p2p_bind: "127.0.0.1:0".parse().unwrap(),
        rpc: false,
        node_key_seed: Some(test_seed(seed)),
        genesis_timestamp: genesis,
        ..NodeConfig::default()
    }
}

/// Grow the active chain to `to` on a synthetic clock (block h at genesis + 30*h).
fn grow(a: &Node, genesis: u64, to: u64) {
    let pow = a.verifier.pow().clone();
    let from = a.tip().0 + 1;
    for h in from..=to {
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

async fn wait_for(secs: u64, mut f: impl FnMut() -> bool) -> bool {
    let end = tokio::time::Instant::now() + Duration::from_secs(secs);
    while tokio::time::Instant::now() < end {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

fn peers(n: &Node) -> usize {
    n.net.lock().unwrap().peers.len()
}

/// A raw protocol peer (our own identity) connected to `a`.
async fn raw_peer(
    a: &Arc<Node>,
    addr: SocketAddr,
    seed: u8,
) -> (bbc_p2p::transport::Established, impl Sized) {
    let me = NodeIdentity::from_seed(&[seed; 32]);
    let mut hello = a.hello();
    hello.nonce ^= 0x5A5A;
    hello.best_height = 0;
    let ep = endpoint("127.0.0.1:0".parse().unwrap(), Duration::from_secs(30)).unwrap();
    let conn = ep.connect(addr, SERVER_NAME).unwrap().await.unwrap();
    let est = handshake(&conn, Role::Dialer, &me, &hello, Duration::from_secs(10))
        .await
        .unwrap();
    let x = a.clone();
    assert!(wait_for(10, || peers(&x) == 1).await, "raw peer admitted");
    (est, (ep, conn))
}

// ---------------------------------------------------------------------------------------
// N1: request ledger / throttle
// ---------------------------------------------------------------------------------------

/// Fixed (node-ops-r3, R1; was LOW-MEDIUM): solicited replies are now free (no message
/// token, no bytes), so this sync completes. Original gap: solicited replies skip the *message* bucket but
/// are still charged to the *byte* bucket, and a continuous byte overrun disconnects the
/// peer (no ban) and cools it down for 60 s. An honest IBD peer that can serve more than
/// `peer_bytes_per_sec` (default 4 MiB/s = two full 2 MiB blocks/s) keeps our request
/// window full, so once the burst (16 x 2 MiB) is spent every read waits and the overrun
/// clock never resets (net.rs `overrun_since` is cleared only by an immediate charge).
/// Scaled reproduction: `peer_bytes_per_sec` at its minimum (10 kB/s, burst 4 MiB =
/// one max frame) and a ~12k-block regtest chain (> 4 MiB of headers + blocks).
/// Expected fix: do not count solicited bytes toward OVERRUN_LIMIT (they are bounded by
/// our own window), or size the byte budget from the request window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bandwidth_bound_honest_sync_peer_completes() {
    let n: u64 = 12_000;
    let g = unix_now() - SPACING * (n + 50);
    let a = Node::new(base_cfg(81, g)).unwrap();
    grow(&a, g, n);
    let mut cb = base_cfg(82, g);
    cb.limits.peer_bytes_per_sec = 1e4;
    cb.limits.blocks_in_flight_per_peer = 1;
    let b = Node::new(cb).unwrap();
    let (a_addr, _ea) = net::start(a.clone()).unwrap();
    let (_b_addr, eb) = net::start(b.clone()).unwrap();
    assert!(net::dial(b.clone(), &eb, a_addr).await);
    let y = b.clone();
    let synced = wait_for(180, || y.tip().0 >= n).await;
    let (bans, od, h) = {
        let s = b.net.lock().unwrap();
        (s.bans_issued, s.overrun_disconnects, b.tip().0)
    };
    eprintln!("overrun_disconnects={od} bans={bans} synced_to={h}/{n}");
    assert_eq!((bans, od), (0, 0), "no ban, no overrun disconnect");
    assert!(
        synced,
        "honest sync peer was throttled or dropped (synced {h}/{n})"
    );
    a.shutdown();
    b.shutdown();
}

/// Guard: an unsolicited Block cannot borrow a ledger credit. Replaying the node's own
/// tip block (valid, known, never requested from this peer) scores `Unrequested` (10)
/// each time and bans after 10, even though `RateLimited` no longer scores.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unrequested_block_replay_is_scored_and_banned() {
    let g = unix_now() - SPACING * 100;
    let a = Node::new(base_cfg(83, g)).unwrap();
    grow(&a, g, 5);
    let tip = {
        let c = a.chain.lock().unwrap();
        c.store().get_block(&c.tip_id()).unwrap()
    };
    let (addr, _ep) = net::start(a.clone()).unwrap();
    let (mut est, _keep) = raw_peer(&a, addr, 0x61).await;
    for _ in 0..12 {
        let _ = tokio::time::timeout(
            Duration::from_millis(200),
            est.send.send(&Message::Block(Box::new(tip.clone()))),
        )
        .await;
    }
    let x = a.clone();
    assert!(wait_for(10, || x.net.lock().unwrap().bans_issued == 1).await);
    assert_eq!(a.net.lock().unwrap().overrun_disconnects, 0);
    a.shutdown();
}

/// Guard: invalid-data bans still fire after the RateLimited change. An unsolicited
/// header with a bad PoW (bad mix) bans the peer at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_pow_header_still_bans() {
    let g = unix_now() - SPACING * 100;
    let a = Node::new(base_cfg(84, g)).unwrap();
    grow(&a, g, 5);
    let mut h = {
        let mut c = a.chain.lock().unwrap();
        let mut t = c.template(Address([4; 32]), g + SPACING * 6).unwrap().block;
        t.header.mix_hash = Hash32([0xEE; 32]);
        t.header
    };
    if a.verifier.pow().verify(&h).is_ok() {
        h.nonce ^= 1;
    }
    assert!(a.verifier.pow().verify(&h).is_err());
    let (addr, _ep) = net::start(a.clone()).unwrap();
    let (mut est, _keep) = raw_peer(&a, addr, 0x62).await;
    let _ = est.send.send(&Message::Headers(vec![h])).await;
    let x = a.clone();
    assert!(
        wait_for(10, || x.net.lock().unwrap().bans_issued == 1).await,
        "no ban"
    );
    a.shutdown();
}

/// Accepted behaviour (documented): a peer just under its message budget (16/s against
/// 20/s) is never throttled into a disconnect and never scored, i.e. it can hold one
/// inbound slot indefinitely at <= the budget. Its cost to us is capped by the budget;
/// slots are capped by max_inbound / max_inbound_per_netgroup (8) and eviction.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn just_under_budget_peer_is_tolerated_not_scored() {
    let mut c = base_cfg(85, unix_now() - 3_000);
    c.limits.peer_msgs_per_sec = 20.0;
    let a = Node::new(c).unwrap();
    let (addr, _ep) = net::start(a.clone()).unwrap();
    let (mut est, _keep) = raw_peer(&a, addr, 0x63).await;
    let t0 = Instant::now();
    let mut i = 0u64;
    while t0.elapsed() < Duration::from_secs(14) {
        let _ =
            tokio::time::timeout(Duration::from_millis(50), est.send.send(&Message::Ping(i))).await;
        i += 1;
        tokio::time::sleep(Duration::from_millis(62)).await;
    }
    let s = a.net.lock().unwrap();
    assert_eq!(s.peers.len(), 1);
    assert_eq!((s.bans_issued, s.overrun_disconnects), (0, 0));
    drop(s);
    a.shutdown();
}

/// Fixed (node-ops-r3, R2): the IP cool-down is keyed by IPv6 /64 (IPv4 exact). Original
/// gap: the overrun cool-down (like bans) was keyed on the exact IP and node id.
/// A new node id is free, and an IPv6 peer can take any address in its /64, so the
/// cool-down only slows churn; concurrent abuse stays bounded by the netgroup and
/// pending-handshake caps (8 inbound per netgroup, 8 pending per IP, 64 pending total).
#[test]
fn cooldown_ipv6_is_keyed_by_64() {
    let cfg = base_cfg(86, unix_now());
    let mut n = NetState::new(&cfg, 7);
    let now = Instant::now();
    let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
    let b: IpAddr = "2001:db8:1:2::2".parse().unwrap();
    let id1 = NodeIdentity::from_seed(&[1; 32]).id();
    let id2 = NodeIdentity::from_seed(&[2; 32]).id();
    n.cool_down(a, id1, now);
    assert!(n.ip_cooling(&a, now) && n.id_cooling(&id1, now));
    assert!(n.ip_cooling(&b, now), "same /64 is cooling (R2)");
    let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
    assert!(!n.ip_cooling(&other, now), "a different /64 is not");
    let v4: IpAddr = "192.0.2.10".parse().unwrap();
    n.cool_down(v4, NodeIdentity::from_seed(&[3; 32]).id(), now);
    assert!(n.ip_cooling(&v4, now) && !n.ip_cooling(&"192.0.2.11".parse().unwrap(), now));
    assert!(!n.id_cooling(&id2, now));
    // Loopback is never IP-cooled (local processes share it).
    let lo: IpAddr = "127.0.0.1".parse().unwrap();
    n.cool_down(lo, id2, now);
    assert!(!n.ip_cooling(&lo, now) && n.id_cooling(&id2, now));
    // Expiry.
    let later = now + net::OVERRUN_COOLDOWN + Duration::from_millis(1);
    assert!(!n.ip_cooling(&a, later) && !n.id_cooling(&id1, later));
}

// ---------------------------------------------------------------------------------------
// N2: older persistent snapshots as reorg bases
// ---------------------------------------------------------------------------------------

fn test_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bbc-nodeops-r2-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn conf_dir(dir: &Path, g: u64, kept: usize) -> NodeConfig {
    let mut c = base_cfg(87, g);
    c.data_dir = Some(dir.to_path_buf());
    c.limits.state_snapshot_interval = 16;
    c.limits.state_snapshots_kept = kept;
    c
}

/// Guard: an older snapshot is installed as a reorg base only if it passes every check
/// the loaded one does. A corrupted 48 is rejected (and reported); 32 is used; the
/// bases stay bounded by `state_snapshots_kept`.
#[tokio::test]
async fn older_reorg_bases_are_verified_and_bounded() {
    let dir = test_dir("bases");
    let g = unix_now() - SPACING * 210;
    let a = Node::new(conf_dir(&dir, g, 3)).unwrap();
    grow(&a, g, 70);
    a.shutdown();
    drop(a);
    let st = FileStore::open(&dir).unwrap();
    let hs: Vec<u64> = st.snapshots().iter().map(|x| x.0).collect();
    assert_eq!(hs, vec![64, 48, 32]);
    let (h48, id48) = st.snapshots()[1];
    let p = st.snapshot_path(h48, &id48);
    let mut bytes = std::fs::read(&p).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    std::fs::write(&p, &bytes).unwrap();

    let b = Node::new(conf_dir(&dir, g, 3)).unwrap();
    let rep = b.recovery().unwrap().0.clone();
    assert_eq!(rep.snapshot, Some(64));
    assert_eq!(rep.extra_reorg_bases, 1, "{rep:?}");
    assert!(
        rep.rejected_snapshots.iter().any(|(h, _)| *h == 48),
        "{rep:?}"
    );
    let count = b.chain.lock().unwrap().snapshot_count();
    assert!(count <= 3, "bases bounded by kept: {count}");
    b.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------------------
// N4 / N7 completeness
// ---------------------------------------------------------------------------------------

/// Guard: more seed-line shapes than the builder's test: multi-line basic/literal
/// strings, inline table, quoted key, a non-hex typo splitting the seed, a type error.
/// No 12-char window of the seed may appear in the error.
#[test]
fn parse_errors_never_echo_any_seed_fragment() {
    let seed = test_seed(0x9c);
    let typo = format!("{}zz{}", &seed[..30], &seed[32..]);
    let cases = [
        format!("node_key_seed = \"\"\"\n{seed}\n"),
        format!("node_key_seed = '''\n{seed}\n"),
        format!("x = {{ node_key_seed = \"{seed}\" }}\n"),
        format!("\"node_key_seed\" = \"{seed}\nlisten = true\n"),
        format!("node_key_seed = \"{typo}\nlisten = true\n"),
        format!("node_key_seed = {seed}\n"),
        format!("node_key_seed = \"{seed}\"\nnode_key_seed = \"{seed}\"\n"),
        format!("listen = true\n# {seed}\nlisten = 1 2\n"),
    ];
    for src in &cases {
        if let Err(e) = NodeConfig::from_toml(src) {
            let m = format!("{e} {e:?}");
            for w in 0..=(seed.len() - 12) {
                assert!(!m.contains(&seed[w..w + 12]), "seed fragment in: {m}");
            }
            for w in 0..=(typo.len() - 12) {
                assert!(!m.contains(&typo[w..w + 12]), "seed fragment in: {m}");
            }
        }
    }
}

/// Fixed (node-ops-r3, R4): escape-by-category (non-alphanumeric non-ASCII, plus blank
/// fillers). Original gap: `is_deceptive` (logging.rs) was a hand list. Other invisible / format
/// characters still pass raw: combining grapheme joiner U+034F, variation selector
/// U+FE0F, Hangul fillers U+115F / U+3164 / U+FFA0, Arabic number sign U+0600 (Cf),
/// Mongolian free variation selector U+180B. Not exploitable today (no peer free text is
/// logged); escaping all of Cf + Mn-invisibles via a table would close it.
#[test]
fn logger_escapes_invisibles_by_category() {
    use bbc_node::logging::{Filter, Format, Logger};
    #[derive(Clone, Default)]
    struct Buf(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buf = Buf::default();
    let lg = Logger::new(Filter::parse("info").unwrap(), Format::Json, buf.clone());
    let v = "a\u{034F}b\u{FE0F}c\u{115F}d\u{3164}e\u{FFA0}f\u{0600}g\u{180B}h";
    tracing::subscriber::with_default(lg, || tracing::info!(target: "t", v, "m"));
    let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    let raw = [
        '\u{034F}', '\u{FE0F}', '\u{115F}', '\u{3164}', '\u{FFA0}', '\u{0600}', '\u{180B}',
    ]
    .iter()
    .filter(|c| out.contains(**c))
    .count();
    assert_eq!(raw, 0, "invisible characters escaped by category (R4)");
    // The fixed set is escaped.
    assert!(!out.contains('\u{202E}'));
}

/// Fixed (node-ops-r3, R3): the credit is single-use. Original gap: a requested block's
/// credit could be used twice. The first delivery removes
/// the `blocks_in_flight` entry but leaves the id in `asked_blocks` (net.rs:1296-1306),
/// so a second copy is treated as a "late" solicited reply: no message token
/// (`solicited`, net.rs:835) and no score. A third copy is `Unrequested`. Bounded to one
/// replay per id, 128 ids per peer (`blocks_in_flight_per_peer * 8`), and bytes are
/// still charged, so this is not a DoS; fix by dropping the id from `asked_blocks` on the
/// first delivery too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requested_block_credit_is_single_use() {
    let g = unix_now() - SPACING * 100;
    let c = Node::new(base_cfg(88, g)).unwrap();
    grow(&c, g, 3);
    let blocks: Vec<bbc_types::Block> = {
        let ch = c.chain.lock().unwrap();
        (1..=3)
            .map(|h| ch.store().get_block(&ch.active_at(h).unwrap()).unwrap())
            .collect()
    };
    let a = Node::new(base_cfg(89, g)).unwrap();
    let (addr, _ep) = net::start(a.clone()).unwrap();
    let me = NodeIdentity::from_seed(&[0x64; 32]);
    let mut hello = c.hello();
    hello.nonce ^= 0x7777;
    let ep = endpoint("127.0.0.1:0".parse().unwrap(), Duration::from_secs(30)).unwrap();
    let conn = ep.connect(addr, SERVER_NAME).unwrap().await.unwrap();
    let mut est = handshake(&conn, Role::Dialer, &me, &hello, Duration::from_secs(10))
        .await
        .unwrap();
    let headers: Vec<_> = blocks.iter().map(|b| b.header.clone()).collect();
    let x = a.clone();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while x.tip().0 < 3 && tokio::time::Instant::now() < deadline {
        let Ok(Ok(m)) = tokio::time::timeout(Duration::from_millis(200), est.recv.recv()).await
        else {
            continue;
        };
        match m {
            Message::GetHeaders { .. } => {
                let _ = est.send.send(&Message::Headers(headers.clone())).await;
            }
            Message::GetBlocks(ids) => {
                for id in ids {
                    if let Some(b) = blocks.iter().find(|b| b.id() == id) {
                        for _ in 0..2 {
                            let _ = est.send.send(&Message::Block(Box::new(b.clone()))).await;
                        }
                    }
                }
            }
            Message::Ping(n) => {
                let _ = est.send.send(&Message::Pong(n)).await;
            }
            _ => {}
        }
    }
    assert_eq!(a.tip().0, 3, "synced from the raw peer");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let score = || {
        x.net
            .lock()
            .unwrap()
            .peers
            .values()
            .map(|p| p.score)
            .max()
            .unwrap_or(999)
    };
    assert!(
        wait_for(5, || score() >= 10).await,
        "the second copy of a requested block is Unrequested (R3), score {}",
        score()
    );
    a.shutdown();
    c.shutdown();
}
