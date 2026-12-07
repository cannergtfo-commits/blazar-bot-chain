//! Review of e2e-r4 @ dc11b5d (E3-a WARN, E3-b `rpc_proxy_client_header`, E3-c LRU /
//! /48 client table, docs). E4-a/b/c/d/f findings flipped after the r5 fixes;
//! `finding_*` names kept.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use bbc_node::NodeConfig;
use bbc_rpc::mock::MockBackend;
use bbc_rpc::ratelimit::{RateConfig, RateLimiter};
use bbc_rpc::server::{ServerConfig, router};
use bbc_types::params::ChainParams;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

async fn listener(cfg: ServerConfig) -> SocketAddr {
    let b = Arc::new(MockBackend::new(ChainParams::regtest()).unwrap());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let app = router(b, &cfg, addr);
    tokio::spawn(async move {
        axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap();
    });
    addr
}

fn raw(addr: SocketAddr, extra: &[u8]) -> String {
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"bbc_chainInfo","params":[]}"#;
    let mut req = b"POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\n".to_vec();
    req.extend_from_slice(extra);
    req.extend_from_slice(
        format!(
            "Content-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    );
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(&req).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out)
        .lines()
        .next()
        .unwrap_or("")
        .to_string()
}

async fn status(a: SocketAddr, extra: &[u8]) -> String {
    let e = extra.to_vec();
    tokio::task::spawn_blocking(move || raw(a, &e))
        .await
        .unwrap()
}

fn limited(s: &str) -> bool {
    s.contains(" 429")
}

fn proxied_cfg(header: &str) -> ServerConfig {
    ServerConfig {
        rate: RateConfig {
            burst: 3,
            per_sec: 1,
            ..RateConfig::default()
        },
        trust_loopback: false,
        proxy_client_header: header.into(),
        ..ServerConfig::default()
    }
}

// ---------------------------------------------------------------------------------------
// E3-a: WARN on a trust-loopback listener that sees forwarding headers
// ---------------------------------------------------------------------------------------

static WARNS: OnceLock<(Arc<AtomicUsize>, Arc<AtomicUsize>)> = OnceLock::new();

fn warn_counts() -> &'static (Arc<AtomicUsize>, Arc<AtomicUsize>) {
    WARNS.get_or_init(|| {
        let trust = Arc::new(AtomicUsize::new(0));
        let missing = Arc::new(AtomicUsize::new(0));
        tracing::subscriber::set_global_default(Counter {
            trust: trust.clone(),
            missing: missing.clone(),
        })
        .unwrap();
        (trust, missing)
    })
}

struct Msg(String);
impl tracing::field::Visit for Msg {
    fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
        if f.name() == "message" {
            self.0 = format!("{v:?}");
        }
    }
}

struct Counter {
    trust: Arc<AtomicUsize>,
    missing: Arc<AtomicUsize>,
}
impl tracing::Subscriber for Counter {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        let mut m = Msg(String::new());
        e.record(&mut m);
        if *e.metadata().level() != tracing::Level::WARN || e.metadata().target() != "bbc_rpc" {
            return;
        }
        if m.0.contains("trust-loopback") {
            self.trust.fetch_add(1, Ordering::SeqCst);
        }
        if m.0.contains("rpc_proxy_client_header") {
            self.missing.fetch_add(1, Ordering::SeqCst);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// E3-a verified: the WARN fires on the first forwarded request, at most once per 10 s
/// however hard it is hammered (1,000 requests: exactly one), fires again after the
/// window, does not fire for header-less requests (documented residual) or on a proxied
/// listener. Rate-limited (429) requests still count, so a drained bucket cannot hide it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn warn_fires_once_per_window_and_cannot_be_spammed_or_suppressed() {
    let n = &warn_counts().0;
    // Trust-loopback listener (default) with a tiny bucket so most requests are 429.
    let t = listener(ServerConfig {
        rate: RateConfig {
            burst: 2,
            per_sec: 1,
            ..RateConfig::default()
        },
        ..ServerConfig::default()
    })
    .await;
    // Header-less requests (a stream proxy, tunnel): nothing to warn about (residual).
    for _ in 0..30 {
        status(t, b"").await;
    }
    assert_eq!(n.load(Ordering::SeqCst), 0, "header-less stays silent");
    // A proxied listener never warns (it is the recommended mode).
    let p = listener(proxied_cfg("x-forwarded-for")).await;
    for _ in 0..30 {
        status(p, b"X-Forwarded-For: 203.0.113.5\r\n").await;
    }
    assert_eq!(n.load(Ordering::SeqCst), 0, "proxied listener is silent");
    // Hammer the trust-loopback listener with relayed requests, mixing header kinds.
    let hs: [&[u8]; 4] = [
        b"X-Forwarded-For: 203.0.113.5\r\n",
        b"X-Real-IP: 203.0.113.5\r\n",
        b"Via: 1.1 proxy\r\n",
        b"Forwarded: for=203.0.113.5\r\n",
    ];
    let t0 = Instant::now();
    let mut limited_seen = 0;
    for i in 0..1000 {
        let s = status(t, hs[i % 4]).await;
        limited_seen += usize::from(limited(&s));
    }
    assert!(t0.elapsed() < Duration::from_secs(9), "test needs < 10 s");
    assert!(limited_seen > 500, "bucket was drained: {limited_seen}");
    assert_eq!(
        n.load(Ordering::SeqCst),
        1,
        "1000 relayed requests (incl. 429s) log exactly one WARN"
    );
    tokio::time::sleep(Duration::from_millis(
        10_300 - t0.elapsed().as_millis().min(10_000) as u64,
    ))
    .await;
    status(t, hs[0]).await;
    assert_eq!(
        n.load(Ordering::SeqCst),
        2,
        "next WARN after the 10 s window"
    );
    for _ in 0..200 {
        status(t, hs[1]).await;
    }
    assert_eq!(n.load(Ordering::SeqCst), 2, "still one per window");
}

// ---------------------------------------------------------------------------------------
// E3-b: configured header resolves to the right-most hop
// ---------------------------------------------------------------------------------------

/// For each vector: drain the bucket with it, then the *expected* key (a plain header
/// carrying only that address) must be limited too (same bucket), while every spoofable
/// left-hand key (and a header-less caller when the key is expected to be a real address)
/// must be untouched. `expected = None` means the vector must fall to the shared
/// (peer) bucket: probed with a header-less request on the proxied listener.
async fn check_vector(cfg_header: &str, vec_bytes: &[u8], expected: Option<&str>, spoofs: &[&str]) {
    let p = listener(proxied_cfg(cfg_header)).await;
    let name = if cfg_header == "forwarded" {
        "Forwarded"
    } else if cfg_header == "x-real-ip" {
        "X-Real-IP"
    } else {
        "X-Forwarded-For"
    };
    let plain = |ip: &str| -> Vec<u8> {
        if cfg_header == "forwarded" {
            format!("{name}: for={ip}\r\n").into_bytes()
        } else {
            format!("{name}: {ip}\r\n").into_bytes()
        }
    };
    let mut drained = false;
    for _ in 0..12 {
        if limited(&status(p, vec_bytes).await) {
            drained = true;
            break;
        }
    }
    let shown = String::from_utf8_lossy(vec_bytes).replace("\r\n", " | ");
    assert!(drained, "never limited: {shown}");
    match expected {
        Some(ip) => assert!(
            limited(&status(p, &plain(ip)).await),
            "{shown}: expected key {ip} not the drained bucket"
        ),
        None => assert!(
            limited(&status(p, b"").await),
            "{shown}: expected the shared peer bucket"
        ),
    }
    for s in spoofs {
        assert!(
            !limited(&status(p, &plain(s)).await),
            "{shown}: spoofable key {s} was drained"
        );
    }
    if expected.is_some() {
        assert!(
            !limited(&status(p, b"").await),
            "{shown}: shared bucket was drained"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_xff_resolves_to_the_rightmost_hop_for_hostile_spellings() {
    let r = "203.0.113.5";
    let sp = ["9.9.9.9", "198.51.100.99"];
    let x = "x-forwarded-for";
    let cases: Vec<(&[u8], Option<&str>)> = vec![
        (b"X-Forwarded-For: 9.9.9.9, 198.51.100.99, 203.0.113.5\r\n", Some(r)),
        (b"X-Forwarded-For: 9.9.9.9,198.51.100.99,203.0.113.5\r\n", Some(r)),
        (b"X-Forwarded-For: 9.9.9.9 ,\t 198.51.100.99 ,\t 203.0.113.5 \t\r\n", Some(r)),
        // Two instances: the proxy's own (HAProxy-style new line) is last.
        (b"X-Forwarded-For: 9.9.9.9\r\nX-Forwarded-For: 198.51.100.99\r\nX-Forwarded-For: 203.0.113.5\r\n", Some(r)),
        (b"X-Forwarded-For: 198.51.100.99\r\nX-Forwarded-For: 9.9.9.9, 203.0.113.5\r\n", Some(r)),
        (b"x-FoRwArDeD-fOr: 9.9.9.9, 198.51.100.99, 203.0.113.5\r\n", Some(r)),
        (b"X-Forwarded-For: 9.9.9.9, 198.51.100.99, 203.0.113.5:4711\r\n", Some(r)),
        (b"X-Forwarded-For: \"9.9.9.9\", \"198.51.100.99\", \"203.0.113.5\"\r\n", Some(r)),
        // Other forwarding headers are ignored for the key (E3-b).
        (b"X-Real-IP: 9.9.9.9\r\nX-Forwarded-For: 198.51.100.99, 203.0.113.5\r\n", Some(r)),
        (b"Forwarded: for=9.9.9.9\r\nCF-Connecting-IP: 198.51.100.99\r\nX-Forwarded-For: 203.0.113.5\r\n", Some(r)),
        // IPv6 right-most keys by /64: a sibling address is the same bucket.
        (b"X-Forwarded-For: 9.9.9.9, 198.51.100.99, 2001:db8:1:2::7\r\n", Some("2001:db8:1:2::9")),
        (b"X-Forwarded-For: 9.9.9.9, 198.51.100.99, [2001:db8:1:2::7]:443\r\n", Some("2001:db8:1:2::9")),
        // Unparsable right-most (trailing comma, empty, garbage, obs-text byte): shared
        // bucket, never a left-hand entry (fail closed).
        (b"X-Forwarded-For: 9.9.9.9, 198.51.100.99, 203.0.113.5,\r\n", None),
        (b"X-Forwarded-For: 9.9.9.9, 198.51.100.99,\r\n", None),
        (b"X-Forwarded-For: 9.9.9.9, 198.51.100.99, unknown\r\n", None),
        (b"X-Forwarded-For: 9.9.9.9\x80, 198.51.100.99, 203.0.113.5\r\n", None),
    ];
    for (v, e) in cases {
        check_vector(x, v, e, &sp).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_forwarded_and_x_real_ip_resolve_to_the_last_hop() {
    let sp = ["9.9.9.9", "198.51.100.99"];
    check_vector(
        "forwarded",
        b"Forwarded: for=9.9.9.9, for=198.51.100.99;proto=https, For=\"203.0.113.5\";by=10.0.0.1\r\n",
        Some("203.0.113.5"),
        &sp,
    )
    .await;
    check_vector(
        "forwarded",
        b"Forwarded: for=9.9.9.9\r\nForwarded: for=198.51.100.99, for=203.0.113.5\r\nX-Forwarded-For: 9.9.9.9\r\n",
        Some("203.0.113.5"),
        &sp,
    )
    .await;
    // X-Real-IP: the last instance wins; XFF is ignored (E3-b flip); a comma list is not
    // one address, so it falls to the shared bucket instead of a chosen key.
    check_vector(
        "x-real-ip",
        b"X-Real-IP: 9.9.9.9\r\nX-Real-IP: 203.0.113.5\r\nX-Forwarded-For: 198.51.100.99\r\n",
        Some("203.0.113.5"),
        &sp,
    )
    .await;
    check_vector(
        "x-real-ip",
        b"X-Real-IP: 9.9.9.9, 203.0.113.5\r\n",
        None,
        &sp,
    )
    .await;
}

/// Config: only client-address headers are accepted; case and whitespace are normalized;
/// a header that is not forwarding-related is refused at validation.
#[test]
fn proxy_client_header_config_is_validated() {
    for ok in [
        "x-forwarded-for",
        "X-Real-IP",
        " Forwarded ",
        "CF-Connecting-IP",
    ] {
        NodeConfig::from_toml(&format!("rpc_proxy_client_header = \"{ok}\"\n")).unwrap();
    }
    for bad in [
        "via",
        "host",
        "x-forwarded-proto",
        "",
        "authorization",
        "x-forwarded-for, x-real-ip",
    ] {
        assert!(
            NodeConfig::from_toml(&format!("rpc_proxy_client_header = \"{bad}\"\n")).is_err(),
            "{bad:?} accepted"
        );
    }
}

// ---------------------------------------------------------------------------------------
// E3-c: LRU eviction, /48 coarsening, cost under the mutex
// ---------------------------------------------------------------------------------------

fn v4(i: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(0x0b00_0000u32.wrapping_add(i)))
}

fn small(cap: usize) -> RateLimiter {
    RateLimiter::new(RateConfig {
        burst: 10,
        per_sec: 5,
        max_clients: cap,
    })
}

/// FINDING E4-a (LOW-MED): "evict the least-recently-used entry" is not LRU. The prune scan
/// (`refill` on every bucket when a new key meets a full table) rewrites `Bucket::last` of
/// *every* entry to `now`, so all entries tie and `min_by_key(last)` returns whichever is
/// first in HashMap iteration order. Fixed (E4-a/b): live keys are not evicted; a new
/// key on a full table goes to a shared overflow bucket. `seen` is written only by
/// check, so a future eviction would be real LRU. Control: 4 slots, A (oldest) .. D
/// (newest, drained). Neither D nor A may come back with a fresh 10-token bucket.
#[test]
fn finding_eviction_is_not_lru_because_the_prune_scan_refreshes_every_last() {
    let t0 = Instant::now();
    let (mut mru_evicted, mut oldest_evicted) = (0u32, 0u32);
    for trial in 0..400u32 {
        let l = small(4);
        let k = |i: u32| v4(trial * 16 + i);
        l.check_at(k(0), 1, t0).unwrap(); // A: oldest, 9 tokens
        l.check_at(k(1), 1, t0 + Duration::from_millis(1)).unwrap();
        l.check_at(k(2), 1, t0 + Duration::from_millis(2)).unwrap();
        l.check_at(k(3), 10, t0 + Duration::from_millis(3)).unwrap(); // D: newest, drained
        let now = t0 + Duration::from_millis(4);
        l.check_at(k(4), 1, now).unwrap(); // E: new key, table full -> one victim
        // A fresh bucket for the victim shows as an admitted 10-token request.
        mru_evicted += u32::from(l.check_at(k(3), 10, now).is_ok());
        let l2 = small(4); // same sequence, probe the oldest instead
        l2.check_at(k(0), 10, t0).unwrap(); // A drained
        l2.check_at(k(1), 1, t0 + Duration::from_millis(1)).unwrap();
        l2.check_at(k(2), 1, t0 + Duration::from_millis(2)).unwrap();
        l2.check_at(k(3), 1, t0 + Duration::from_millis(3)).unwrap();
        l2.check_at(k(4), 1, now).unwrap();
        oldest_evicted += u32::from(l2.check_at(k(0), 10, now).is_ok());
    }
    eprintln!(
        "E4-a most-recent drained key evicted in {mru_evicted}/400 trials; oldest in {oldest_evicted}/400 (overflow, no live eviction: 0 and 0)"
    );
    assert_eq!(mru_evicted, 0, "MRU must not be evicted ({mru_evicted})");
    assert_eq!(
        oldest_evicted, 0,
        "live keys must not be evicted; new keys go to overflow ({oldest_evicted})"
    );
}

/// A *hot* key (requesting every millisecond, never idle) under churn: new keys keep
/// the table full and go to overflow (E4-b). The hot key must stay within burst + rate*T.
fn hot_key_admitted(cap: usize, secs: u64) -> u64 {
    let l = small(cap);
    let t0 = Instant::now();
    for i in 0..cap as u32 {
        let _ = l.check_at(v4(i), 1, t0);
    }
    let attacker = v4(4_000_000);
    let per_ms = 8.0 * cap as f64 / 1000.0; // 8*cap new keys/s keeps the table full (idle buckets refill in 0.2 s)
    let (mut ok, mut owed, mut next) = (0u64, 0.0f64, cap as u32);
    for ms in 0..secs * 1000 {
        let now = t0 + Duration::from_millis(ms);
        ok += u64::from(l.check_at(attacker, 1, now).is_ok());
        owed += per_ms;
        while owed >= 1.0 {
            let _ = l.check_at(v4(next), 1, now);
            next += 1;
            owed -= 1.0;
        }
    }
    ok
}

/// Outcome depends on where the hash seed puts the hot key relative to the first slot in
/// iteration order, so run several independent limiters per size and report the spread.
#[test]
fn finding_hot_key_is_evicted_under_churn_and_gets_fresh_buckets() {
    let secs = 4;
    let allowance = 10 + 5 * secs + 1;
    let mut any_over = false;
    for (cap, trials) in [(64usize, 20u32), (256, 12), (1024, 6)] {
        let runs: Vec<u64> = (0..trials).map(|_| hot_key_admitted(cap, secs)).collect();
        let over = runs.iter().filter(|&&r| r > 2 * allowance).count();
        let max = runs.iter().max().unwrap();
        eprintln!(
            "E4-a hot key cap={cap:5} churn={}/s over {secs} s: {over}/{trials} runs above 2x the allowance ({allowance}); max admitted {max} = {:.0}/s (limit 5/s)",
            8 * cap,
            *max as f64 / secs as f64
        );
        any_over |= over > 0;
    }
    assert!(
        !any_over,
        "a hot key must stay within 2x its allowance under churn; eviction/overflow must not refill it"
    );
}

/// Admitted requests when `keys` distinct clients are cycled round-robin at `rps`.
fn cycle(keys: u32, cap: usize, rps: u32, secs: u32) -> (u64, u64) {
    let l = small(cap);
    let t0 = Instant::now();
    let (mut ok, mut all) = (0u64, 0u64);
    for i in 0..u64::from(rps) * u64::from(secs) {
        let now = t0 + Duration::from_micros(i * 1_000_000 / u64::from(rps));
        all += 1;
        ok += u64::from(l.check_at(v4((i % u64::from(keys)) as u32), 1, now).is_ok());
    }
    (ok, all)
}

/// With at most `cap` keys an attacker's aggregate is bounded by keys*(burst+rate*T).
/// Above capacity, extra keys share one overflow bucket (E4-b) and cannot exceed
/// (cap+1)*(burst+rate*T).
#[test]
fn finding_above_capacity_keys_exceed_the_per_key_allowance() {
    let (cap, rps, secs) = (64usize, 4000u32, 10u32);
    let bound = |k: u32| u64::from(k) * (10 + 5 * u64::from(secs));
    for k in [8u32, 32, 64, 65, 128] {
        let (ok, all) = cycle(k, cap, rps, secs);
        eprintln!(
            "E4-a cycle keys={k:3} cap={cap}: admitted {ok}/{all} ({:.1}%), allowance k*(burst+rate*T)={} ({:.2}x)",
            100.0 * ok as f64 / all as f64,
            bound(k),
            ok as f64 / bound(k) as f64
        );
        if k as usize <= cap {
            assert!(ok <= bound(k) + u64::from(k), "k={k}: {ok} > bound");
        } else {
            // Overflow is one shared bucket, so the extra keys cannot exceed
            // (cap + 1) * (burst + rate*T).
            let cap_bound = bound(cap as u32) + bound(1);
            assert!(
                ok <= cap_bound + u64::from(cap as u32),
                "k={k}: {ok} exceeded cap+overflow allowance {cap_bound}"
            );
        }
    }
}

/// HoS E4-b: a full, non-prunable table maps new keys to a shared overflow bucket
/// (O(1)); prune runs at most once per 100 ms. An honest existing key must not stall
/// for milliseconds under a new-key hammer.
#[test]
fn finding_full_table_new_key_cost_and_honest_latency_measured() {
    let l = Arc::new(RateLimiter::new(RateConfig::default()));
    let t_fill = Instant::now();
    for i in 0..65_536u32 {
        // cost = burst: every bucket is drained, so nothing is prunable for 5 s.
        l.check(v4(i), 100).unwrap();
    }
    assert_eq!(l.clients(), 65_536);
    let fill = t_fill.elapsed();
    let honest = v4(5);
    let lat = |l: &RateLimiter, n: u32| -> (Duration, Duration) {
        let (mut sum, mut max) = (Duration::ZERO, Duration::ZERO);
        for _ in 0..n {
            let t = Instant::now();
            let _ = l.check(honest, 0);
            let d = t.elapsed();
            sum += d;
            max = max.max(d);
        }
        (sum / n, max)
    };
    let (base_avg, base_max) = lat(&l, 2000);
    let t = Instant::now();
    let n_new = 200u32;
    let mut worst = Duration::ZERO;
    for i in 0..n_new {
        let s = Instant::now();
        let _ = l.check(v4(1_000_000 + i), 1);
        worst = worst.max(s.elapsed());
    }
    let new_avg = t.elapsed() / n_new;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hammered = Arc::new(AtomicUsize::new(0));
    let (l2, s2, h2) = (l.clone(), stop.clone(), hammered.clone());
    let th = std::thread::spawn(move || {
        let mut i = 2_000_000u32;
        while !s2.load(Ordering::Relaxed) {
            let _ = l2.check(v4(i), 1);
            i += 1;
            h2.fetch_add(1, Ordering::Relaxed);
        }
    });
    std::thread::sleep(Duration::from_millis(100));
    let w = Instant::now();
    let (att_avg, att_max) = lat(&l, 200);
    let span = w.elapsed();
    stop.store(true, Ordering::Relaxed);
    th.join().unwrap();
    eprintln!(
        "E4-b fill 65,536 keys {fill:?}; new key on a full table avg {new_avg:?} worst {worst:?}; \
         honest existing key: idle avg {base_avg:?} max {base_max:?}, under a new-key hammer \
         avg {att_avg:?} max {att_max:?} (200 honest calls took {span:?}); hammer inserted {} keys",
        hammered.load(Ordering::Relaxed)
    );
    assert!(worst < Duration::from_millis(250), "single call {worst:?}");
    assert!(
        new_avg < Duration::from_millis(1),
        "new key on a full table must be O(1) after a rate-limited prune, got {new_avg:?} (hit {base_avg:?})"
    );
    assert!(
        att_max < Duration::from_millis(50),
        "honest existing key stalled {att_max:?} under a new-key hammer"
    );
}

/// Sustaining the stall needs a sustained supply of *distinct live* keys: a bucket is pruned
/// once it has refilled, i.e. cost/per_sec seconds after its last request (0.05 s for a cost-1
/// call, 0.5 s for the most expensive cost-10 call, 5 s only if drained). Keeping a table of
/// `cap` keys full needs about cap*per_sec/cost new keys/s: 1.3 M/s of cost-1 or 131 k/s of
/// cost-10 requests at the default 65,536 slots / 20 per s. Simulated clock on a 4,096-slot
/// table (same law, tractable): CPU spent per simulated second, cost-10 requests, at 1/4x,
/// 1x and 4x the threshold of 4096*5/10 = 2,048 keys/s (burst 10 per_sec 5).
#[test]
fn sustained_new_key_rate_needed_to_keep_the_table_full_is_measured() {
    let secs = 4u64;
    let mut cost = Vec::new();
    for rate in [512u64, 2_048, 8_192, 32_768] {
        let l = small(4096);
        let t0 = Instant::now();
        let real = Instant::now();
        let mut next = 0u32;
        for ms in 0..secs * 1000 {
            let now = t0 + Duration::from_millis(ms);
            for _ in 0..rate.div_ceil(1000) {
                let _ = l.check_at(v4(next), 10, now);
                next += 1;
            }
        }
        let per_sim_sec = real.elapsed().as_secs_f64() / secs as f64;
        eprintln!(
            "E4-b sustained {rate:6} new keys/s (cost 10, cap 4096, threshold ~2048/s): {per_sim_sec:.3} CPU s per sim s, table {}",
            l.clients()
        );
        cost.push(per_sim_sec);
    }
    assert!(
        cost[3] < 1.0,
        "overflow + rate-limited prune must not burn a core at 32k new keys/s: {cost:?}"
    );
}

/// HoS E4-f: a proxied listener whose proxy does not set the configured header still
/// collapses all such clients into one shared (peer) bucket, fail-closed, but now logs
/// a rate-limited WARN so the misconfiguration is not silent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_missing_configured_header_collapses_all_clients_silently() {
    let missing = &warn_counts().1;
    let before = missing.load(Ordering::SeqCst);
    let p = listener(proxied_cfg("x-forwarded-for")).await;
    for _ in 0..12 {
        status(p, b"X-Real-IP: 203.0.113.66\r\n").await;
    }
    let st = status(p, b"X-Real-IP: 198.51.100.9\r\n").await;
    assert!(
        limited(&st),
        "innocent client (other X-Real-IP) starved: {st}"
    );
    let after = missing.load(Ordering::SeqCst);
    assert!(
        after > before,
        "missing configured header must WARN, not stay silent (before={before} after={after})"
    );
    // The 10 s window is the same limiter as E3-a (proven there). Other tests in this
    // file also send header-less requests on a proxied listener, so a global count
    // can go up by more than one when tests run in parallel.

    // Present-but-empty and unparsable values also share the peer bucket and WARN (E4-f).
    let mid = missing.load(Ordering::SeqCst);
    let p2 = listener(proxied_cfg("x-forwarded-for")).await;
    status(p2, b"X-Forwarded-For: \r\n").await;
    status(p2, b"X-Forwarded-For: unknown\r\n").await;
    status(p2, b"X-Forwarded-For: 198.51.100.9,\r\n").await;
    assert!(
        missing.load(Ordering::SeqCst) > mid,
        "empty or unparsable configured header must WARN"
    );
    for _ in 0..8 {
        let st = status(p2, b"X-Forwarded-For: unknown\r\n").await;
        if limited(&st) {
            let st = status(p2, b"").await;
            assert!(
                limited(&st),
                "unparsable XFF must share the peer bucket: {st}"
            );
            break;
        }
    }
}

/// HoS E4-c: /48 coarsening was dropped. Honest users who share a /48 keep their own
/// /64 buckets even when the table is crowded, and a drained /64 cannot flip to a
/// fresh /48 bucket.
#[test]
fn finding_crowded_table_shares_one_bucket_per_48_and_flips_keys() {
    let mk = || small(1000);
    let t0 = Instant::now();
    let users: Vec<IpAddr> = (0..20u16)
        .map(|i| format!("2001:db8:77:{i:x}::1").parse().unwrap())
        .collect();
    let run = |l: &RateLimiter| -> usize {
        let mut denied = 0;
        for u in &users {
            for _ in 0..5 {
                denied += usize::from(l.check_at(*u, 1, t0).is_err());
            }
        }
        denied
    };
    let calm = mk();
    assert_eq!(
        run(&calm),
        0,
        "calm table: every user has its own /64 bucket"
    );
    let crowded = mk();
    for i in 0..760u32 {
        let _ = crowded.check_at(v4(i), 1, t0);
    }
    let denied = run(&crowded);
    eprintln!("E4-c crowded table: {denied}/100 honest requests of one /48 denied (calm: 0)");
    assert_eq!(
        denied, 0,
        "20 users must keep their own /64 buckets when crowded: denied {denied}"
    );

    let l = mk();
    let c: IpAddr = "2001:db8:99:1::1".parse().unwrap();
    for _ in 0..10 {
        l.check_at(c, 1, t0).unwrap();
    }
    assert!(l.check_at(c, 1, t0).is_err(), "drained on its /64");
    for i in 0..760u32 {
        let _ = l.check_at(v4(i), 1, t0);
    }
    assert!(
        l.check_at(c, 1, t0).is_err(),
        "a drained /64 must not flip to a fresh /48 bucket when the table crowds"
    );
}

// ---------------------------------------------------------------------------------------
// Docs: the nginx example
// ---------------------------------------------------------------------------------------

/// The shipped example appends XFF (does not reintroduce E3-b), keys IPv6 per /64
/// rather than /128, returns 429, has a global ~200 r/s zone, and notes `real_ip`
/// when nginx itself sits behind a CDN (HoS E4-d).
#[test]
fn finding_nginx_example_is_correct_but_limits_ipv6_per_address() {
    let doc = include_str!("../../../docs/NODE.md");
    let sec = &doc[doc.find("## Public RPC").expect("Public RPC section")..];
    assert!(sec.contains("proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;"));
    assert!(sec.contains("rpc_allow_writes = false"));
    assert!(
        sec.contains("never proxy"),
        "must say not to proxy /mcp or the operator bind"
    );
    assert!(
        !sec.contains("proxy_set_header X-Real-IP"),
        "example must not rely on X-Real-IP"
    );
    assert!(sec.contains("limit_req_status 429"));
    assert!(sec.contains("/64 aggregation"));
    assert!(
        sec.contains("js_set $bbc_client") && sec.contains("bbc-proxy-client-key"),
        "example must use njs / the reference script, not a compressed-IPv6-blind map"
    );
    assert!(
        !sec.contains("~*^((?:[0-9a-fA-F]{1,4}:){3}[0-9a-fA-F]{1,4}):"),
        "the broken four-group regex must not stay as the live map (E5-a)"
    );
    assert!(sec.contains("rate=200r/s"));
    assert!(sec.contains("real_ip_header") && sec.contains("set_real_ip_from"));
    assert!(sec.contains("Do not lower") || sec.contains("do not lower"));
    assert!(
        sec.contains("voids the global-cap guarantee"),
        "lowering max_clients must be documented as voiding the 200 r/s guarantee (E5-b)"
    );
}
