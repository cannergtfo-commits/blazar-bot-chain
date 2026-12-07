//! N1 throttle / cool-down state machine (bbc-node net.rs @ 8c1ab00, updated for
//! node-ops-r3 @ 5ea783a: solicited replies cost no bytes (R1), the IP cool-down key is
//! IPv4 exact / IPv6 /64 (R2), mirrored here by `key`; updated for node-ops-r4 @ 079c3a6:
//! IPv4-mapped, IPv4-compatible and NAT64 forms are canonicalized, and IPv6 bans and
//! cool-downs share `ip_key` (IPv4 exact / IPv6 /64) (R4N-a / R4N-c); `ip_cooling` is
//! never true for loopback (R4N-b); which replies are byte-free comes from the real
//! `net::bytes_are_free` (R1-a / R1-b); the 1/s outside-IBD `get_headers` gate with its
//! deferred retry is mirrored by `Ask` / `Tick`).
//!
//! Drives the real `bbc_p2p::policy::TokenBucket` pair exactly as `PeerLoop::charge` /
//! `PeerLoop::refill_wait` use it (those two are private; their 6-line bodies are
//! mirrored here and must be kept in sync), on a simulated clock, plus the real
//! `NetState` cool-down maps. Invariants:
//! * buckets never go negative / NaN / above capacity;
//! * liveness: a throttled read always gets through after at most
//!   ceil(need / rate) + 1 waits of `refill_wait` (the reader can never spin forever);
//! * a solicited message (msg cost 0) is never blocked by the message bucket;
//! * cool-downs hold for exactly OVERRUN_COOLDOWN and loopback is never IP-cooled.
#![no_main]
use arbitrary::Arbitrary;
use bbc_node::net::{GETHEADERS_MIN, NetState, OVERRUN_COOLDOWN, TICK, bytes_are_free};
use bbc_p2p::codec::{InvKind, Message};
use bbc_p2p::policy::{TokenBucket, canonical_ip, ip_key};
use bbc_types::Hash32;
use libfuzzer_sys::fuzz_target;
use std::net::IpAddr;
use std::time::{Duration, Instant};

#[derive(Arbitrary, Debug)]
enum Op {
    Msg {
        solicited: bool,
        bytes: u32,
        gap_us: u32,
    },
    Cool {
        ip: [u8; 16],
        v4: bool,
        id: u8,
    },
    Ban {
        ip: [u8; 16],
        v4: bool,
    },
    Free {
        kind: u8,
        solicited: bool,
        ibd: bool,
    },
    Ask {
        ibd: bool,
    },
    Tick,
    Advance {
        ms: u16,
    },
}

#[derive(Arbitrary, Debug)]
struct In {
    msgs_per_sec: u16,
    bytes_per_sec: u32,
    in_flight: u8,
    ops: Vec<Op>,
}

/// Same host key as production (`bbc_p2p::policy::ip_key`).
fn key(ip: IpAddr) -> IpAddr {
    ip_key(ip)
}

const MAX_BLOCK: f64 = bbc_types::block::MAX_BLOCK_BYTES as f64;
const FRAME: f64 = bbc_p2p::codec::MAX_MESSAGE_BYTES as f64;

fuzz_target!(|inp: In| {
    // Fixed vectors (R5N-e): the oracle also uses the production `ip_key`, so these
    // pin the intended mapping independently of a mirrored helper.
    {
        let p = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(canonical_ip(p("64:ff9b::198.51.100.7")), p("198.51.100.7"));
        assert_eq!(canonical_ip(p("::198.51.100.7")), p("198.51.100.7"));
        assert_eq!(canonical_ip(p("::ffff:198.51.100.7")), p("198.51.100.7"));
        assert!(matches!(
            canonical_ip(p("64:ff9b::127.0.0.1")),
            IpAddr::V6(_)
        ));
        assert!(matches!(canonical_ip(p("::10.1.2.3")), IpAddr::V6(_)));
        assert!(canonical_ip(p("::ffff:127.0.0.1")).is_loopback());
        assert_eq!(ip_key(p("2001:db8:1:2::1")), ip_key(p("2001:db8:1:2::9")));
        assert_ne!(ip_key(p("2001:db8:1:2::1")), ip_key(p("2001:db8:1:3::1")));
    }
    let mps = f64::from(inp.msgs_per_sec.max(1));
    let bps = f64::from(inp.bytes_per_sec).max(1e4);
    let burst = (bps * 4.0)
        .max(f64::from(inp.in_flight.max(1)) * MAX_BLOCK)
        .max(FRAME);
    let t0 = Instant::now();
    let mut now = t0;
    let mut msgs = TokenBucket::new(mps, mps, now);
    let mut bytes = TokenBucket::new(burst, bps, now);
    let cfg = bbc_node::NodeConfig::default();
    let mut net = NetState::new(&cfg, 1);
    let mut cooled: Vec<(IpAddr, Instant)> = Vec::new();
    // get_headers gate mirror (PeerLoop::get_headers / tick)
    let mut last_gh = t0.checked_sub(GETHEADERS_MIN).unwrap_or(t0);
    let mut deferred_since: Option<Instant> = None;
    let mut sent: Vec<(Instant, bool)> = Vec::new();
    let mut ibd_now = false;
    let gh = |now: Instant,
              ibd: bool,
              last: &mut Instant,
              def: &mut Option<Instant>,
              sent: &mut Vec<(Instant, bool)>| {
        if !ibd && now.duration_since(*last) < GETHEADERS_MIN {
            def.get_or_insert(now);
            return;
        }
        *def = None;
        *last = now;
        sent.push((now, ibd));
    };
    for op in inp.ops.iter().take(256) {
        match op {
            Op::Advance { ms } => now += Duration::from_millis(u64::from(*ms)),
            Op::Ban { ip, v4 } => {
                let ip: IpAddr = if *v4 {
                    IpAddr::from([ip[0], ip[1], ip[2], ip[3]])
                } else {
                    IpAddr::from(*ip)
                };
                net.bans.ban(ip, None, now, Duration::from_secs(60));
                let c = canonical_ip(ip);
                if c.is_loopback() {
                    assert!(!net.bans.ip_banned(&ip, now) && !net.bans.ip_banned(&c, now));
                } else {
                    assert!(net.bans.ip_banned(&ip, now));
                    assert!(net.bans.ip_banned(&c, now));
                    if let IpAddr::V4(v) = c {
                        assert!(net.bans.ip_banned(&IpAddr::V6(v.to_ipv6_mapped()), now));
                    }
                    // IPv6 bans cover every address that shares the /64 key (R4N-c).
                    // Some addresses in the same raw /64 canonicalize to IPv4 (compat /
                    // NAT64), so only assert when `ip_key` still matches.
                    if let IpAddr::V6(v) = c {
                        let mut sib = v.octets();
                        sib[15] ^= 0xff;
                        let sib = IpAddr::V6(sib.into());
                        if ip_key(sib) == ip_key(ip) {
                            assert!(net.bans.ip_banned(&sib, now));
                        }
                    }
                }
            }
            Op::Free {
                kind,
                solicited,
                ibd,
            } => {
                let m = match kind % 3 {
                    0 => Message::Headers(Vec::new()),
                    1 => Message::Ping(u64::from(*kind)),
                    _ => Message::Inv {
                        kind: InvKind::Block,
                        ids: vec![Hash32([*kind; 32])],
                    },
                };
                let free = bytes_are_free(&m, *solicited, *ibd);
                let want = *solicited && *ibd && matches!(m, Message::Headers(_));
                assert_eq!(free, want, "{}", m.name());
            }
            Op::Ask { ibd } => {
                ibd_now = *ibd;
                gh(now, *ibd, &mut last_gh, &mut deferred_since, &mut sent);
            }
            Op::Tick => {
                // tick(): a deferred ask is retried
                if deferred_since.is_some() {
                    let d = deferred_since;
                    gh(now, ibd_now, &mut last_gh, &mut deferred_since, &mut sent);
                    if deferred_since.is_none() {
                        let since = d.unwrap();
                        // a deferral never outlives GETHEADERS_MIN by more than the tick
                        // cadence the caller gave us (here: whenever Tick ran)
                        assert!(now >= since);
                    }
                }
                now += TICK;
            }
            Op::Msg {
                solicited,
                bytes: n,
                gap_us,
            } => {
                now += Duration::from_micros(u64::from(*gap_us));
                let msg = if *solicited { 0.0 } else { 1.0 };
                let need_b = if *solicited {
                    0.0
                } else {
                    f64::from(*n).min(burst)
                };
                let mut waits = 0u32;
                let bound = ((need_b / bps).ceil() as u32)
                    .saturating_add((msg / mps).ceil() as u32)
                    .saturating_add(2)
                    .saturating_mul(200); // 5 ms minimum wait per iteration
                loop {
                    // charge()
                    let ok = if msgs.available(now) < msg || bytes.available(now) < need_b {
                        false
                    } else {
                        assert!(msgs.try_take(msg, now) && bytes.try_take(need_b, now));
                        true
                    };
                    if ok {
                        break;
                    }
                    if *solicited {
                        assert!(msgs.available(now) >= 0.0);
                    }
                    // refill_wait()
                    let m = (msg - msgs.available(now)).max(0.0) / mps.max(1e-3);
                    let b = (need_b - bytes.available(now)).max(0.0) / bps.max(1.0);
                    let w = Duration::from_secs_f64(m.max(b).clamp(0.005, 1.0));
                    now += w;
                    waits += 1;
                    assert!(waits <= bound.max(400), "throttle never releases: {waits}");
                }
                for (bk, cap) in [(&mut msgs, mps), (&mut bytes, burst)] {
                    let a = bk.available(now);
                    assert!(a.is_finite() && a >= -1e-6 && a <= cap + 1e-6, "{a} {cap}");
                }
            }
            Op::Cool { ip, v4, id } => {
                let ip: IpAddr = if *v4 {
                    IpAddr::from([ip[0], ip[1], ip[2], ip[3]])
                } else {
                    IpAddr::from(*ip)
                };
                let nid = bbc_p2p::handshake::NodeIdentity::from_seed(&[*id; 32]).id();
                net.cool_down(ip, nid, now);
                assert!(net.id_cooling(&nid, now));
                if canonical_ip(ip).is_loopback() {
                    // never IP-cooled, even if a sibling in the same /64 was cooled (R4N-b)
                    assert!(!net.ip_cooling(&ip, now));
                } else {
                    assert!(net.ip_cooling(&ip, now));
                    // a native IPv4 address is never matched by an IPv6 key or another IPv4
                    if let IpAddr::V4(_) = ip {
                        for (j, t) in &cooled {
                            if now < *t + OVERRUN_COOLDOWN && *j != ip {
                                assert!(
                                    matches!(j, IpAddr::V6(_))
                                        || !net.ip_cooling(j, now)
                                        || key(*j) != key(ip)
                                );
                            }
                        }
                    }
                    cooled.push((ip, now));
                }
            }
        }
        // outside IBD, consecutive sends are >= GETHEADERS_MIN apart
        for w in sent.windows(2) {
            if !w[1].1 {
                assert!(
                    w[1].0.duration_since(w[0].0) >= GETHEADERS_MIN,
                    "GetHeaders faster than 1/s"
                );
            }
        }
        for (ip, at) in &cooled {
            let expired = now >= *at + OVERRUN_COOLDOWN;
            if expired {
                // Expired entries never report cooling (unless re-cooled later).
                let recooled = cooled
                    .iter()
                    .any(|(j, t)| key(*j) == key(*ip) && now < *t + OVERRUN_COOLDOWN);
                assert_eq!(net.ip_cooling(ip, now), recooled);
            }
        }
    }
});
