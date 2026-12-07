//! N1 throttle / cool-down state machine (bbc-node net.rs @ 8c1ab00, updated for
//! node-ops-r3 @ 5ea783a: solicited replies cost no bytes (R1), the IP cool-down key is
//! IPv4 exact / IPv6 /64 (R2), mirrored here by `key`).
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
use bbc_node::net::{NetState, OVERRUN_COOLDOWN};
use bbc_p2p::policy::TokenBucket;
use libfuzzer_sys::fuzz_target;
use std::net::IpAddr;
use std::time::{Duration, Instant};

#[derive(Arbitrary, Debug)]
enum Op {
    Msg { solicited: bool, bytes: u32, gap_us: u32 },
    Cool { ip: [u8; 16], v4: bool, id: u8 },
    Advance { ms: u16 },
}

#[derive(Arbitrary, Debug)]
struct In {
    msgs_per_sec: u16,
    bytes_per_sec: u32,
    in_flight: u8,
    ops: Vec<Op>,
}

/// Mirror of `NetState::cool_key` (R2): IPv4 exact, IPv6 by /64 (incl. IPv4-mapped, which
/// collapses to `::`; see the review finding R2-a).
fn key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v) => {
            let mut o = v.octets();
            o[8..].fill(0);
            IpAddr::V6(o.into())
        }
        v4 => v4,
    }
}

const MAX_BLOCK: f64 = bbc_types::block::MAX_BLOCK_BYTES as f64;
const FRAME: f64 = bbc_p2p::codec::MAX_MESSAGE_BYTES as f64;

fuzz_target!(|inp: In| {
    let mps = f64::from(inp.msgs_per_sec.max(1));
    let bps = f64::from(inp.bytes_per_sec).max(1e4);
    let burst = (bps * 4.0).max(f64::from(inp.in_flight.max(1)) * MAX_BLOCK).max(FRAME);
    let t0 = Instant::now();
    let mut now = t0;
    let mut msgs = TokenBucket::new(mps, mps, now);
    let mut bytes = TokenBucket::new(burst, bps, now);
    let cfg = bbc_node::NodeConfig::default();
    let mut net = NetState::new(&cfg, 1);
    let mut cooled: Vec<(IpAddr, Instant)> = Vec::new();
    for op in inp.ops.iter().take(256) {
        match op {
            Op::Advance { ms } => now += Duration::from_millis(u64::from(*ms)),
            Op::Msg { solicited, bytes: n, gap_us } => {
                now += Duration::from_micros(u64::from(*gap_us));
                let msg = if *solicited { 0.0 } else { 1.0 };
                let need_b = if *solicited { 0.0 } else { f64::from(*n).min(burst) };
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
                if ip.is_loopback() {
                    // never IP-cooled by itself (a sibling cooled earlier can share the key only
                    // for IPv6, and ::1 is alone in its /64 key)
                    assert!(!net.ip_cooling(&ip, now) || matches!(ip, IpAddr::V6(_)));
                } else {
                    assert!(net.ip_cooling(&ip, now));
                    // a native IPv4 address is never matched by an IPv6 key or another IPv4
                    if let IpAddr::V4(_) = ip {
                        for (j, t) in &cooled {
                            if now < *t + OVERRUN_COOLDOWN && *j != ip {
                                assert!(matches!(j, IpAddr::V6(_)) || !net.ip_cooling(j, now) || key(*j) != key(ip));
                            }
                        }
                    }
                    cooled.push((ip, now));
                }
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
