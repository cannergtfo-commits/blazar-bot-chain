//! Review of node-ops-r6 @ 38dc634 (R5N-a..e follow-up of review-52a6a0c).
//! Defense-in-depth only: no exploit payloads.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use bbc_node::NodeConfig;
use bbc_node::net::NetState;
use bbc_p2p::handshake::NodeIdentity;
use bbc_p2p::policy::{canonical_ip, ip_key};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

fn id(n: u8) -> bbc_p2p::handshake::NodeId {
    NodeIdentity::from_seed(&[n; 32]).id()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn v4(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn nat64(v4: &str) -> String {
    format!("64:ff9b::{v4}")
}

fn compat(v4: &str) -> String {
    format!("::{v4}")
}

fn mapped(v4: &str) -> String {
    format!("::ffff:{v4}")
}

/// IANA special-purpose IPv4 (RFC 6890 / updates) that `is_global_v4` already refuses
/// to map out of NAT64 / IPv4-compatible forms (R5N-a as implemented).
const STAY_IPV6: &[&str] = &[
    "0.0.0.0",         // unspecified (not the rest of 0/8)
    "10.0.0.1",        // private
    "10.255.255.255",  // private
    "127.0.0.1",       // loopback
    "127.255.255.255", // loopback
    "169.254.0.1",     // link-local
    "169.254.255.255", // link-local
    "172.16.0.1",      // private
    "172.31.255.255",  // private
    "192.168.0.1",     // private
    "192.168.255.255", // private
    "255.255.255.255", // limited broadcast
];

/// IANA special-purpose IPv4 that still maps to IPv4 from NAT64 / compat (R6N-a).
/// Documentation and benchmarking are a documented choice (tests in this tree use
/// 198.51.100.0/24 as a stand-in for a public host). The others are residuals.
const STILL_MAPS: &[(&str, &str)] = &[
    ("0.0.0.1", "0/8 excluding 0.0.0.0"),
    ("0.255.255.255", "0/8 excluding 0.0.0.0"),
    ("100.64.0.1", "CGNAT 100.64/10 (RFC 6598)"),
    ("100.127.255.254", "CGNAT 100.64/10 (RFC 6598)"),
    ("192.0.0.1", "192.0.0.0/24 IETF protocol assignments"),
    ("192.0.0.8", "192.0.0.0/24 IETF protocol assignments"),
    ("192.0.2.1", "TEST-NET-1 documentation 192.0.2.0/24"),
    ("192.88.99.1", "6to4 anycast 192.88.99.0/24 (deprecated)"),
    ("198.18.0.1", "benchmarking 198.18.0.0/15"),
    ("198.19.255.254", "benchmarking 198.18.0.0/15"),
    ("198.51.100.7", "TEST-NET-2 documentation 198.51.100.0/24"),
    ("203.0.113.9", "TEST-NET-3 documentation 203.0.113.0/24"),
    ("224.0.0.1", "multicast 224.0.0.0/4"),
    ("239.255.255.255", "multicast 224.0.0.0/4"),
    ("240.0.0.1", "reserved 240.0.0.0/4"),
    ("255.255.255.254", "reserved 240.0.0.0/4"),
];

/// Ordinary globally routed unicast still maps (negative control for the stay-IPv6 set).
const GLOBAL_UNICAST: &[&str] = &[
    "1.1.1.1",
    "8.8.8.8",
    "93.184.216.34",
    "192.0.0.9",
    "192.0.0.10",
];

/// FIXED (R5N-a): NAT64 / compat of loopback, private, link-local, unspecified and
/// broadcast stay IPv6 and do not get loopback treatment. IPv4-mapped still folds.
/// Global unicast still maps. Negative: a stay-IPv6 NAT64 form must not share the
/// embedded IPv4's key or cool it.
#[test]
fn nat64_compat_stay_ipv6_for_implemented_non_global_and_still_map_global() {
    for s in STAY_IPV6 {
        for form in [nat64(s), compat(s)] {
            let c = canonical_ip(ip(&form));
            assert!(matches!(c, IpAddr::V6(_)), "{form} -> {c}");
            assert!(!c.is_loopback(), "{form} must not be loopback");
            assert_ne!(
                ip_key(ip(&form)),
                ip_key(ip(s)),
                "{form} must not share the v4 key"
            );
        }
        // IPv4-mapped always folds, including these ranges, because a dual-stack
        // socket reports a real IPv4 peer that way.
        let m = mapped(s);
        assert_eq!(canonical_ip(ip(&m)), IpAddr::V4(v4(s)), "{m}");
    }
    for s in GLOBAL_UNICAST {
        assert_eq!(canonical_ip(ip(&nat64(s))), ip(s), "nat64 {s}");
        assert_eq!(canonical_ip(ip(&compat(s))), ip(s), "compat {s}");
        assert_eq!(canonical_ip(ip(&mapped(s))), ip(s), "mapped {s}");
    }
}

/// FINDING R6N-a (INFO): `is_global_v4` is narrower than the IANA special-purpose
/// registry. CGNAT 100.64/10, 0/8 except 0.0.0.0, 192.0.0/24, documentation,
/// benchmarking, 6to4 anycast, multicast and 240/4 still map out of NAT64 / compat.
/// Documentation / benchmarking is a documented choice. The rest is residual.
/// This test passes while those embeddings still become IPv4.
#[test]
fn finding_nat64_compat_still_map_iana_special_ranges() {
    for (s, why) in STILL_MAPS {
        let n64 = nat64(s);
        assert_eq!(canonical_ip(ip(&n64)), ip(s), "{n64} still maps ({why})");
        assert_eq!(ip_key(ip(&n64)), ip_key(ip(s)));
        // IPv4-compatible `::0.0.0.1` is the same address as `::1` (last 32 bits),
        // and `::0.0.0.0` is `::`. Those spellings are not a distinct 0/8 embedding.
        let co = compat(s);
        if ip(&co).is_loopback() || ip(&co).is_unspecified() {
            assert!(
                matches!(canonical_ip(ip(&co)), IpAddr::V6(_)),
                "{co} is ::/::1, not a mapped 0/8 host"
            );
            continue;
        }
        assert_eq!(canonical_ip(ip(&co)), ip(s), "{co} still maps ({why})");
    }
}

/// FIXED (R5N-a/b): a NAT64 or IPv4-compatible loopback embedding is not loopback,
/// is IP-coolable and IP-bannable as IPv6, and cannot use the loopback `ip_banned`
/// exemption. IPv4-mapped `::ffff:127.x` is loopback (dual-stack representation of
/// a real IPv4 loopback source) and is exempt. Negative controls: a remote-like
/// global mapped address is not exempt; a ::/64 sibling ban does not ban ::1 or
/// 127.0.0.1 or ::ffff:127.0.0.1.
#[test]
fn ipv4_mapped_loopback_exemption_is_not_reachable_from_nat64_or_compat() {
    let now = Instant::now();
    let mut n = NetState::new(&NodeConfig::default(), 1);
    for s in [
        "64:ff9b::127.0.0.1",
        "::127.0.0.1",
        "64:ff9b::127.9.9.9",
        "::127.9.9.9",
    ] {
        let c = canonical_ip(ip(s));
        assert!(matches!(c, IpAddr::V6(_)), "{s}");
        assert!(!c.is_loopback(), "{s}");
        n.bans.ban(ip(s), None, now, Duration::from_secs(60));
        assert!(n.bans.ip_banned(&ip(s), now), "{s} is IP-banned as IPv6");
        assert!(!n.bans.ip_banned(&ip("::1"), now), "{s} must not ban ::1");
        assert!(
            !n.bans.ip_banned(&ip("127.0.0.1"), now),
            "{s} must not ban 127.0.0.1"
        );
        assert!(
            !n.bans.ip_banned(&ip("::ffff:127.0.0.1"), now),
            "{s} must not ban mapped loopback"
        );
        n.cool_down(ip(s), id(1), now);
        assert!(n.ip_cooling(&ip(s), now), "{s} is cooled as IPv6");
        assert!(!n.ip_cooling(&ip("127.0.0.1"), now));
        assert!(!n.ip_cooling(&ip("::ffff:127.0.0.1"), now));
        assert!(!n.ip_cooling(&ip("::1"), now));
    }

    assert!(canonical_ip(ip("::ffff:127.0.0.1")).is_loopback());
    assert!(canonical_ip(ip("::ffff:127.9.9.9")).is_loopback());
    n.bans
        .ban(ip("::1:0:0:1"), None, now, Duration::from_secs(60));
    assert!(n.bans.ip_banned(&ip("::1:0:0:1"), now));
    assert!(!n.bans.ip_banned(&ip("::1"), now));
    assert!(!n.bans.ip_banned(&ip("127.0.0.1"), now));
    assert!(!n.bans.ip_banned(&ip("::ffff:127.0.0.1"), now));
    // A real (global) IPv4-mapped source is not exempt: a ban of the IPv4 host
    // covers the mapped form, as a dual-stack socket would report it.
    n.bans
        .ban(ip("198.51.100.7"), None, now, Duration::from_secs(60));
    assert!(n.bans.ip_banned(&ip("::ffff:198.51.100.7"), now));
    assert!(!canonical_ip(ip("::ffff:198.51.100.7")).is_loopback());
}

/// INFO residual: `BanList::ban(::1)` still inserts the `::/64` key, even though
/// `ip_banned(::1)` is false. Production `misbehave` uses `ban_id` for loopback, so
/// this is an API footgun, not a live path. This test passes while `ban(::1)` still
/// collateral-bans other `::/64` addresses.
#[test]
fn finding_ban_of_ipv6_loopback_still_inserts_the_zero_64_key() {
    let now = Instant::now();
    let mut n = NetState::new(&NodeConfig::default(), 1);
    n.bans.ban(ip("::1"), None, now, Duration::from_secs(60));
    assert!(!n.bans.ip_banned(&ip("::1"), now));
    assert!(
        n.bans.ip_banned(&ip("::1:0:0:1"), now),
        "ban(::1) still writes ::/64 and covers non-loopback siblings"
    );
}

/// Handshake per-key cap: `PendingGuard::take` is crate-private, so this pins the
/// keying it uses (`ip_key`) and the default limits (8 per key, 64 global) that
/// keep one /64 from filling the table. Addresses in one /64 share a key; an
/// adjacent /64 does not; a mapped/NAT64 global IPv4 uses the IPv4 key, not a /64.
#[test]
fn handshake_ip_key_groups_a_64_and_defaults_leave_room_for_others() {
    let cfg = NodeConfig::default();
    assert_eq!(cfg.limits.max_pending_handshakes, 64);
    assert_eq!(cfg.limits.max_pending_handshakes_per_ip, 8);
    assert!(
        cfg.limits.max_pending_handshakes_per_ip < cfg.limits.max_pending_handshakes,
        "one /64 cannot take every global pending slot"
    );
    let a = ip("2001:db8:1:2::1");
    let sib = ip("2001:db8:1:2:ffff::9");
    let other = ip("2001:db8:1:3::1");
    assert_eq!(ip_key(a), ip_key(sib));
    assert_ne!(ip_key(a), ip_key(other));
    // Many addresses in the same /64 collapse to one key (the cap is per key).
    let keys: std::collections::BTreeSet<_> = (0u16..=255)
        .map(|i| ip_key(format!("2001:db8:1:2::{i:x}").parse().unwrap()))
        .collect();
    assert_eq!(keys.len(), 1);
    assert_eq!(
        ip_key(ip("::ffff:198.51.100.7")),
        ip_key(ip("198.51.100.7"))
    );
    assert_eq!(
        ip_key(ip("64:ff9b::198.51.100.7")),
        ip_key(ip("198.51.100.7"))
    );
    // NAT64 loopback stays IPv6, so it is keyed by 64:ff9b::/64, not 127.0.0.1.
    assert_ne!(ip_key(ip("64:ff9b::127.0.0.1")), ip_key(ip("127.0.0.1")));
    assert_eq!(
        ip_key(ip("64:ff9b::127.0.0.1")),
        ip_key(ip("64:ff9b::10.1.2.3"))
    );
}

/// Manual `connect` is not filtered by `auto_dial_ok` (that helper returns false for
/// a `connect` entry, which is why the dial loop special-cases them). The manual
/// path withholds only for a node-id ban or cool-down (R5N-d). A /64 IP ban still
/// blocks auto-dial of the same address when it is not in `connect`.
#[test]
fn manual_connect_escape_hatch_is_not_an_auto_dial() {
    let now = Instant::now();
    let mut n = NetState::new(&NodeConfig::default(), 1);
    let banned = SocketAddr::new(ip("2001:db8:aa:bb::99"), 8333);
    let other = SocketAddr::new(ip("2001:db8:aa:bc::1"), 8333);
    n.bans.ban(banned.ip(), None, now, Duration::from_secs(60));
    assert!(!n.auto_dial_ok(&banned, &[], now));
    assert!(n.auto_dial_ok(&other, &[], now));
    // In the connect list: auto_dial_ok is false because it is a manual address,
    // not because of the ban. The dial loop still picks it via the connect path.
    assert!(!n.auto_dial_ok(&banned, &[banned], now));
    assert!(n.auto_dial_ok(&other, &[banned], now));
}
