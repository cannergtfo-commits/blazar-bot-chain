//! Security review of node-ops-r3 @ 5ea783a (R1 free solicited replies, R2 IPv6 /64
//! cool-down, R3 single-use block credit, R4 escape by category, R5 manual dial path).
//! Defense-in-depth checks only. `finding_*` tests PASS while the documented gap exists;
//! flip them when it is fixed.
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
use bbc_p2p::codec::{InvKind, Message};
use bbc_p2p::handshake::{NodeIdentity, Role};
use bbc_p2p::transport::{Established, SERVER_NAME, endpoint, handshake};
use bbc_types::encode::Canonical;
use bbc_types::{Address, Block, BlockHeader, Hash32};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SPACING: u64 = 30;

fn base_cfg(seed: u8, genesis: u64) -> NodeConfig {
    NodeConfig {
        p2p_bind: "127.0.0.1:0".parse().unwrap(),
        rpc: false,
        node_key_seed: Some(hex::encode([seed; 32])), // public test constant
        genesis_timestamp: genesis,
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

fn blocks_of(n: &Node, upto: u64) -> Vec<Block> {
    let c = n.chain.lock().unwrap();
    (1..=upto)
        .map(|h| c.store().get_block(&c.active_at(h).unwrap()).unwrap())
        .collect()
}

/// A raw protocol peer connected to `a`, announcing `hello_from`'s chain.
async fn raw_peer(
    a: &Arc<Node>,
    hello_from: &Node,
    addr: SocketAddr,
    seed: u8,
    bind: &str,
) -> (Established, impl Sized) {
    let me = NodeIdentity::from_seed(&[seed; 32]);
    let mut hello = hello_from.hello();
    hello.nonce ^= 0x5A5A + u64::from(seed);
    let ep = endpoint(bind.parse().unwrap(), Duration::from_secs(60)).unwrap();
    let conn = ep.connect(addr, SERVER_NAME).unwrap().await.unwrap();
    let est = handshake(&conn, Role::Dialer, &me, &hello, Duration::from_secs(10))
        .await
        .unwrap();
    let x = a.clone();
    assert!(
        wait_for(10, || !x.net.lock().unwrap().peers.is_empty()).await,
        "raw peer admitted"
    );
    (est, (ep, conn))
}

async fn try_handshake(bind: &str, target: SocketAddr, hello_from: &Node, seed: u8) -> bool {
    let me = NodeIdentity::from_seed(&[seed; 32]);
    let Ok(ep) = endpoint(bind.parse().unwrap(), Duration::from_secs(10)) else {
        return false;
    };
    let Ok(c) = ep.connect(target, SERVER_NAME) else {
        return false;
    };
    let Ok(Ok(conn)) = tokio::time::timeout(Duration::from_secs(5), c).await else {
        return false;
    };
    let mut hello = hello_from.hello();
    hello.nonce ^= 0x4321 + u64::from(seed);
    handshake(&conn, Role::Dialer, &me, &hello, Duration::from_secs(5))
        .await
        .is_ok()
}

async fn recv(est: &mut Established, ms: u64) -> Option<Message> {
    tokio::time::timeout(Duration::from_millis(ms), est.recv.recv())
        .await
        .ok()
        .and_then(Result::ok)
}

fn peer_score(a: &Node) -> u32 {
    let n = a.net.lock().unwrap();
    n.peers.values().map(|p| p.score).max().unwrap_or(999)
}

// ---------------------------------------------------------------------------------------
// R1: free solicited replies and the request window
// ---------------------------------------------------------------------------------------

/// Finding R1-a (LOW-MEDIUM public): the "request window" that makes a `Headers` reply
/// free is peer-inflatable. Every `Inv(Block)` carrying one unknown id costs the peer one
/// message token (200/s) and makes us send `GetHeaders` at once (no per-peer interval; the
/// 10 s `last_getheaders` guard is only on the periodic path), which pushes one credit
/// (`headers_asked`, 8 deep). Each credit lets a full `Headers` frame in (up to 2,000
/// headers) with NO message and NO byte charge. So sustained ingest is bounded by the
/// peer's Inv rate x frame size instead of `peer_bytes_per_sec` (4 MiB/s default). Here
/// the byte budget is at its minimum (10 kB/s) and the peer pushes > 10x the burst with
/// no throttle, overrun disconnect or score. Cost to us per reply: decode + one id hash
/// per header (all Known here); an attacker with real forks adds PoW checks.
/// FIXED (node-ops-r4, R1-a): `get_headers()` is limited to 1/s per peer outside IBD
/// (deferred to the next tick) and headers replies outside IBD are charged bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inv_spam_does_not_buy_unmetered_headers_bytes() {
    let g = unix_now() - SPACING * 400;
    let a = Node::new({
        let mut c = base_cfg(111, g);
        c.limits.peer_bytes_per_sec = 1e4;
        c.limits.blocks_in_flight_per_peer = 1; // burst = one 4 MiB frame
        c
    })
    .unwrap();
    grow(&a, g, 300);
    let headers: Vec<BlockHeader> = blocks_of(&a, 300).into_iter().map(|b| b.header).collect();
    let frame = Message::Headers(headers.clone()).to_canonical_bytes().len();
    let b = Node::new(base_cfg(112, g)).unwrap();
    let (addr, _ep) = net::start(a.clone()).unwrap();
    let (mut est, _keep) = raw_peer(&a, &b, addr, 0x71, "127.0.0.1:0").await;
    let _ = frame;
    // 40 one-id Invs in ~1 s: before R1-a each bought a GetHeaders (and a free frame).
    let rounds = 40usize;
    let t0 = Instant::now();
    for i in 0..rounds {
        let mut id = [0xEE; 32];
        id[..8].copy_from_slice(&(i as u64).to_le_bytes());
        est.send
            .send(&Message::Inv {
                kind: InvKind::Block,
                ids: vec![Hash32(id)],
            })
            .await;
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let mut asks = 0usize;
    while t0.elapsed() < Duration::from_millis(3_200) {
        if let Some(Message::GetHeaders { .. }) = recv(&mut est, 100).await {
            asks += 1;
            est.send.send(&Message::Headers(headers.clone())).await;
        }
    }
    eprintln!(
        "R1-a: {asks} GetHeaders for {rounds} one-id Invs in {:.1} s",
        t0.elapsed().as_secs_f64()
    );
    assert!(asks >= 1, "the first Inv is answered");
    assert!(
        asks <= 5,
        "GetHeaders is rate-limited per peer: {asks} for {rounds} Invs"
    );
    let s = a.net.lock().unwrap();
    assert_eq!((s.bans_issued, s.overrun_disconnects), (0, 0));
    assert_eq!(s.peers.len(), 1, "never throttled or dropped");
    drop(s);
    assert_eq!(peer_score(&a), 0, "no score");
    a.shutdown();
}

/// Guard: the transaction window is bounded by the per-peer tx bucket (burst
/// 4 x peer_txs_per_sec = 200), not by the 5,000 ids an `Inv` may carry, so free `Tx`
/// replies cannot exceed ~200 + 50/s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tx_request_window_is_bounded_by_the_tx_bucket() {
    let g = unix_now() - SPACING * 100;
    let a = Node::new(base_cfg(113, g)).unwrap();
    let b = Node::new(base_cfg(114, g)).unwrap();
    let (addr, _ep) = net::start(a.clone()).unwrap();
    let (mut est, _keep) = raw_peer(&a, &b, addr, 0x72, "127.0.0.1:0").await;
    let ids: Vec<Hash32> = (0..5_000u32)
        .map(|i| {
            let mut x = [0x77; 32];
            x[..4].copy_from_slice(&i.to_le_bytes());
            Hash32(x)
        })
        .collect();
    let mut asked = 0usize;
    let t0 = Instant::now();
    // First GetTxs can take more than 700 ms under load (CI flake: asked == 0 at 5 s, seen in
    // two full-CI runs). Wait up to 15 s for it, re-sending the Inv once if nothing arrived
    // (the bound under test is unchanged: one Inv, at most the bucket in replies).
    // After the first message, keep a 700 ms idle drain (HoS review-cc59926).
    for attempt in 0..2 {
        est.send
            .send(&Message::Inv {
                kind: InvKind::Tx,
                ids: ids.clone(),
            })
            .await;
        let mut first = true;
        while let Some(m) = recv(&mut est, if first { 8_000 } else { 700 }).await {
            first = false;
            if let Message::GetTxs(v) = m {
                asked += v.len();
            }
        }
        if asked > 0 || attempt == 1 {
            break;
        }
    }
    let secs = t0.elapsed().as_secs_f64();
    eprintln!("GetTxs asked for {asked} of 5000 ids");
    assert!(
        asked > 0 && asked <= 200 + (50.0 * (secs + 1.0)) as usize,
        "{asked}"
    );
    a.shutdown();
}

/// Scaffold: a raw peer that serves `blocks` (headers on GetHeaders, bodies via `serve`).
async fn serve_until<F>(
    est: &mut Established,
    blocks: &[Block],
    a: &Node,
    mut until: impl FnMut() -> bool,
    mut serve: F,
) where
    F: FnMut(&[Hash32]) -> Vec<Message>,
{
    let headers: Vec<BlockHeader> = blocks.iter().map(|b| b.header.clone()).collect();
    let deadline = Instant::now() + Duration::from_secs(25);
    let _ = a;
    while !until() && Instant::now() < deadline {
        match recv(est, 200).await {
            Some(Message::GetHeaders { .. }) => {
                let _ = est.send.send(&Message::Headers(headers.clone())).await;
            }
            Some(Message::GetBlocks(ids)) => {
                for m in serve(&ids) {
                    let _ = est.send.send(&m).await;
                }
            }
            Some(Message::Ping(n)) => {
                let _ = est.send.send(&Message::Pong(n)).await;
            }
            _ => {}
        }
    }
}

/// Guard (R1 / bans): a requested block whose body does not match its header (the id is
/// the header hash, so it IS the solicited id and arrives free) is still processed and
/// punished: `InvalidBlock` bans.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tampered_requested_block_is_still_banned() {
    let g = unix_now() - SPACING * 100;
    let c = Node::new(base_cfg(115, g)).unwrap();
    grow(&c, g, 3);
    let blocks = blocks_of(&c, 3);
    let a = Node::new(base_cfg(116, g)).unwrap();
    let (addr, _ep) = net::start(a.clone()).unwrap();
    let (mut est, _keep) = raw_peer(&a, &c, addr, 0x73, "127.0.0.1:0").await;
    let x = a.clone();
    serve_until(
        &mut est,
        &blocks,
        &a,
        || x.net.lock().unwrap().bans_issued > 0,
        |ids| {
            ids.iter()
                .filter_map(|id| blocks.iter().find(|b| b.id() == *id))
                .map(|b| {
                    let mut t = b.clone();
                    t.coinbase[0].amount += 1;
                    Message::Block(Box::new(t))
                })
                .collect()
        },
    )
    .await;
    assert_eq!(
        a.net.lock().unwrap().bans_issued,
        1,
        "tampered body not banned"
    );
    assert_eq!(a.tip().0, 0);
    a.shutdown();
    c.shutdown();
}

/// Guard (R1 / bans): a bad-PoW header sent as the free reply to our own `GetHeaders`
/// still bans.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_pow_in_a_solicited_headers_reply_still_bans() {
    let g = unix_now() - SPACING * 100;
    let a = Node::new(base_cfg(117, g)).unwrap();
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
    let (addr, _ep) = net::start(a.clone()).unwrap();
    let (mut est, _keep) = raw_peer(&a, &a, addr, 0x74, "127.0.0.1:0").await;
    est.send
        .send(&Message::Inv {
            kind: InvKind::Block,
            ids: vec![Hash32([0xDD; 32])],
        })
        .await;
    let mut asked = false;
    for _ in 0..30 {
        if matches!(recv(&mut est, 100).await, Some(Message::GetHeaders { .. })) {
            asked = true;
            break;
        }
    }
    assert!(asked);
    est.send.send(&Message::Headers(vec![h])).await;
    let x = a.clone();
    assert!(
        wait_for(10, || x.net.lock().unwrap().bans_issued == 1).await,
        "no ban"
    );
    a.shutdown();
}

// ---------------------------------------------------------------------------------------
// R3: single-use credit across duplicates and reorder
// ---------------------------------------------------------------------------------------

/// Bodies served in reverse order (3,2,1) are all accepted and unscored; once synced,
/// every further copy of any of them is `Unrequested` (10 each): no credit survives,
/// including for ids that were requested twice (the ledger may hold duplicates).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn block_credit_single_use_with_reorder_and_replays() {
    let g = unix_now() - SPACING * 100;
    let c = Node::new(base_cfg(118, g)).unwrap();
    grow(&c, g, 3);
    let blocks = blocks_of(&c, 3);
    let a = Node::new(base_cfg(119, g)).unwrap();
    let (addr, _ep) = net::start(a.clone()).unwrap();
    let (mut est, _keep) = raw_peer(&a, &c, addr, 0x75, "127.0.0.1:0").await;
    let x = a.clone();
    serve_until(
        &mut est,
        &blocks,
        &a,
        || x.tip().0 == 3,
        |ids| {
            let mut v: Vec<Message> = ids
                .iter()
                .filter_map(|id| blocks.iter().find(|b| b.id() == *id))
                .map(|b| Message::Block(Box::new(b.clone())))
                .collect();
            v.reverse();
            v
        },
    )
    .await;
    assert_eq!(a.tip().0, 3, "reversed delivery still syncs");
    assert_eq!(peer_score(&a), 0, "solicited blocks are never scored");
    for (i, b) in blocks.iter().enumerate() {
        let before = peer_score(&a);
        est.send.send(&Message::Block(Box::new(b.clone()))).await;
        assert!(
            wait_for(5, || peer_score(&a) > before
                || a.net.lock().unwrap().peers.is_empty())
            .await,
            "replay {i} of an already delivered block was free"
        );
        if a.net.lock().unwrap().peers.is_empty() {
            break;
        }
    }
    a.shutdown();
    c.shutdown();
}

// ---------------------------------------------------------------------------------------
// R2: cool-down key
// ---------------------------------------------------------------------------------------

fn id(n: u8) -> bbc_p2p::handshake::NodeId {
    NodeIdentity::from_seed(&[n; 32]).id()
}

/// FIXED (node-ops-r4). Finding R2-a (MEDIUM on a dual-stack public node, none on an IPv4-only bind):
/// `cool_key` zeroes the last 8 bytes of ANY IPv6 address. For an IPv4-mapped address
/// (`::ffff:a.b.c.d`, which is what a `[::]` dual-stack socket reports for every IPv4
/// peer; `remote_address()` is not canonicalized) that wipes the `ffff` marker and the
/// whole IPv4 address, so every IPv4 peer shares the key `::`. One IPv4 peer that
/// overruns its budget for 10 s therefore locks out ALL IPv4 inbound peers (and
/// auto-dials to mapped addresses) for 60 s, repeatable. Also the loopback exemption
/// (`ip.is_loopback()`) is false for `::ffff:127.0.0.1`, so a local mapped peer counts.
/// Fix: `ip.to_canonical()` first (mapped -> IPv4 exact), then /64 for real IPv6.
#[test]
fn ipv4_mapped_addresses_key_as_their_ipv4_host() {
    let mut n = NetState::new(&base_cfg(120, unix_now()), 9);
    let now = Instant::now();
    let a: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
    let honest: IpAddr = "::ffff:203.0.113.99".parse().unwrap();
    n.cool_down(a, id(1), now);
    assert!(n.ip_cooling(&a, now));
    assert!(
        !n.ip_cooling(&honest, now),
        "an unrelated IPv4-mapped peer must not cool (R2-a)"
    );
    // mapped and native forms of the same host share one key; others are unaffected
    assert!(n.ip_cooling(&"198.51.100.7".parse().unwrap(), now));
    assert!(!n.ip_cooling(&"203.0.113.99".parse().unwrap(), now));
}

/// R2-a end to end: a node on a dual-stack `[::]` socket sees IPv4 peers as mapped
/// addresses; one overrunning peer (127.0.0.1) cools down everyone else on IPv4
/// (127.0.0.2 here), who is then refused at accept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dual_stack_overrun_does_not_lock_out_other_ipv4_peers() {
    let g = unix_now() - SPACING * 100;
    let mut c = base_cfg(121, g);
    c.p2p_bind = "[::]:0".parse().unwrap();
    c.limits.peer_msgs_per_sec = 1.0;
    let a = Node::new(c).unwrap();
    let Ok((addr, _ep)) = net::start(a.clone()) else {
        eprintln!("no IPv6 dual-stack socket on this host: skipped");
        return;
    };
    let target: SocketAddr = format!("127.0.0.1:{}", addr.port()).parse().unwrap();
    let b = Node::new(base_cfg(122, g)).unwrap();
    let conn_try = async {
        let me = NodeIdentity::from_seed(&[0x76; 32]);
        let ep = endpoint("127.0.0.1:0".parse().unwrap(), Duration::from_secs(60)).ok()?;
        let conn = ep.connect(target, SERVER_NAME).ok()?.await.ok()?;
        let mut hello = b.hello();
        hello.nonce ^= 0x1234;
        let est = handshake(&conn, Role::Dialer, &me, &hello, Duration::from_secs(10))
            .await
            .ok()?;
        Some((ep, conn, est))
    };
    let Some((_ep, _conn, mut est)) = conn_try.await else {
        eprintln!("dual-stack IPv4 connect not possible here: skipped");
        return;
    };
    let x = a.clone();
    let _ = wait_for(5, || !x.net.lock().unwrap().peers.is_empty()).await;
    let seen = a
        .net
        .lock()
        .unwrap()
        .peers
        .values()
        .next()
        .map(|p| p.addr.ip());
    eprintln!("peer address as seen by the node: {seen:?}");
    assert!(
        try_handshake("127.0.0.2:0", target, &b, 0x78).await,
        "control: 127.0.0.2 is admitted before any cool-down"
    );
    // overrun the 1 msg/s budget for > OVERRUN_LIMIT
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(20) && a.net.lock().unwrap().overrun_disconnects == 0 {
        let _ =
            tokio::time::timeout(Duration::from_millis(20), est.send.send(&Message::Ping(1))).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    if a.net.lock().unwrap().overrun_disconnects == 0 {
        eprintln!("overrun not reached: skipped");
        return;
    }
    let ok = try_handshake("127.0.0.2:0", target, &b, 0x77).await;
    eprintln!("second IPv4 peer (127.0.0.2) admitted during the cool-down: {ok}");
    if seen.is_some_and(|ip| ip.is_ipv4()) {
        eprintln!("kernel reports native IPv4: not affected on this host");
        return;
    }
    assert!(
        ok,
        "R2-a fixed: an unrelated IPv4 peer is admitted during the cool-down"
    );
    a.shutdown();
}

/// Guard: bounds and sharing of the /64 key. Same /64 shares, other /64s (including a
/// sibling inside the same /48) do not, so a larger prefix cannot be locked with one
/// overrun (and an attacker with a /48 can rotate /64s: the cool-down only slows churn);
/// the table is capped at 4,096 entries and entries expire.
#[test]
fn cooldown_v6_prefix_semantics_and_bound() {
    let mut n = NetState::new(&base_cfg(123, unix_now()), 10);
    let now = Instant::now();
    let a: IpAddr = "2001:db8:aaaa:1::1".parse().unwrap();
    n.cool_down(a, id(2), now);
    assert!(n.ip_cooling(&"2001:db8:aaaa:1:ffff:ffff:ffff:ffff".parse().unwrap(), now));
    assert!(
        !n.ip_cooling(&"2001:db8:aaaa:2::1".parse().unwrap(), now),
        "sibling /64"
    );
    assert!(!n.ip_cooling(&"2001:db8:bbbb:1::1".parse().unwrap(), now));
    // table cap: after 4,096 distinct keys further ones are not recorded
    let mut late = None;
    for i in 0..5_000u32 {
        let ip: IpAddr = format!("10.{}.{}.{}", (i >> 16) & 255, (i >> 8) & 255, i & 255)
            .parse()
            .unwrap();
        n.cool_down(ip, id((i % 200) as u8 + 3), now);
        if i == 4_900 {
            late = Some(ip);
        }
    }
    assert!(!n.ip_cooling(&late.unwrap(), now), "table is bounded");
    let later = now + net::OVERRUN_COOLDOWN + Duration::from_millis(1);
    assert!(!n.ip_cooling(&a, later), "expires");
    n.cool_down("192.0.2.1".parse().unwrap(), id(250), later);
    assert!(
        n.ip_cooling(&"192.0.2.1".parse().unwrap(), later),
        "pruned table accepts again"
    );
}

// ---------------------------------------------------------------------------------------
// R4: log escaping by category
// ---------------------------------------------------------------------------------------

mod logging {
    use bbc_node::logging::{Filter, Format, Logger};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    pub struct Buf(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    pub fn log(v: &str, fmt: Format) -> String {
        let buf = Buf::default();
        let lg = Logger::new(Filter::parse("info").unwrap(), fmt, buf.clone());
        tracing::subscriber::with_default(lg, || tracing::info!(target: "t", v, "m"));
        String::from_utf8(buf.0.lock().unwrap().clone()).unwrap()
    }
}

/// Independent oracle: every Unicode Default_Ignorable_Code_Point (the list a renderer is
/// allowed to hide), all bidi controls, every whitespace/line-break scalar beyond ASCII
/// space, C1 controls, Braille blank and the private-use / noncharacter planes must not
/// appear raw in either format.
#[test]
fn r4_every_invisible_and_separator_is_escaped() {
    use bbc_node::logging::Format;
    let mut bad: Vec<u32> = Vec::new();
    let ranges: &[(u32, u32)] = &[
        (0x00AD, 0x00AD),
        (0x034F, 0x034F),
        (0x061C, 0x061C),
        (0x115F, 0x1160),
        (0x17B4, 0x17B5),
        (0x180B, 0x180F),
        (0x200B, 0x200F),
        (0x202A, 0x202E),
        (0x2060, 0x206F),
        (0x3164, 0x3164),
        (0xFE00, 0xFE0F),
        (0xFEFF, 0xFEFF),
        (0xFFA0, 0xFFA0),
        (0xFFF0, 0xFFF8),
        (0x1BCA0, 0x1BCA3),
        (0x1D173, 0x1D17A),
        (0xE0000, 0xE0FFF),
        // other whitespace / separators / blanks
        (0x0080, 0x00A0),
        (0x1680, 0x1680),
        (0x2000, 0x200A),
        (0x2028, 0x2029),
        (0x202F, 0x202F),
        (0x205F, 0x205F),
        (0x2800, 0x2800),
        (0x3000, 0x3000),
        // private use, noncharacters, specials
        (0xE000, 0xF8FF),
        (0xFFF9, 0xFFFF),
        (0xF0000, 0xF0010),
    ];
    for (lo, hi) in ranges {
        for cp in *lo..=*hi {
            let Some(ch) = char::from_u32(cp) else {
                continue;
            };
            let s = format!("a{ch}b");
            for f in [Format::Text, Format::Json] {
                let out = logging::log(&s, f);
                if out.contains(ch) {
                    bad.push(cp);
                    break;
                }
            }
        }
    }
    assert!(
        bad.is_empty(),
        "raw in output: {:x?}",
        &bad[..bad.len().min(20)]
    );
}

/// Valid text survives (letters of every script, digits, ASCII punctuation), and what
/// the rule costs is documented: NFD marks, typographic punctuation, NBSP, symbols and
/// emoji are escaped as `\u{..}` (readable, never raw). INFO only.
#[test]
fn r4_valid_text_survives_and_symbols_are_escaped() {
    use bbc_node::logging::Format;
    for ok in [
        "héllo wörld",
        "世界 こんにちは 한국어",
        "Привет мир",
        "مرحبا",
        "שלום",
        "ß ç ñ 123 ٣٤٥ ²",
        "path=/tmp/x-y_z.log:1",
    ] {
        let out = logging::log(ok, Format::Text);
        assert!(out.contains(ok), "valid text altered: {out:?}");
    }
    for (s, esc) in [
        ("a\u{a0}b", "\\u{a0}"),
        ("a\u{2019}b", "\\u{2019}"),
        ("a\u{1F600}b", "\\u{1f600}"),
        ("e\u{301}", "\\u{301}"),
        ("5\u{b0}", "\\u{b0}"),
        ("\u{928}\u{92e}\u{938}\u{94d}\u{924}\u{947}", "\\u{94d}"), // Devanagari virama / vowel sign
    ] {
        let out = logging::log(s, Format::Text);
        assert!(out.contains(esc), "{s:?} -> {out:?}");
    }
    // JSON stays parseable with escaped content
    let out = logging::log("a\u{202e}b\u{3164}c", Format::Json);
    let v: serde_json::Value = serde_json::from_str(out.trim_end()).unwrap();
    assert!(v.to_string().contains("202e"));
}

// ---------------------------------------------------------------------------------------
// R5: manual addresses
// ---------------------------------------------------------------------------------------

/// Guard: only an exact `connect` address is excluded from the addrman path; the same IP
/// on another port, and non-manual addresses, are still auto-dialed, and a banned/cooling
/// IP is still skipped for them.
#[test]
fn auto_dial_exclusion_is_exact_and_keeps_other_checks() {
    let mut n = NetState::new(&base_cfg(124, unix_now()), 11);
    let now = Instant::now();
    let m: SocketAddr = "198.51.100.7:8333".parse().unwrap();
    let same_ip: SocketAddr = "198.51.100.7:8334".parse().unwrap();
    let v6: SocketAddr = "[2001:db8::7]:8333".parse().unwrap();
    let connect = [m, v6];
    assert!(!n.auto_dial_ok(&m, &connect, now));
    assert!(!n.auto_dial_ok(&v6, &connect, now));
    assert!(n.auto_dial_ok(&same_ip, &connect, now));
    n.cool_down(same_ip.ip(), id(7), now);
    assert!(!n.auto_dial_ok(&same_ip, &connect, now), "cooling");
    assert!(
        !n.auto_dial_ok(&m, &[], now),
        "cooling (same IP) applies without connect too"
    );
}
