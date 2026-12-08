//! Review of node-ops-r5 @ 52a6a0c (`canonical_ip` / `ip_key`): NAT64 / IPv4-compatible
//! mapping scope, the `::` / `::1` key collision, /64 ban reach. Defense-in-depth only.
//! Flipped `finding_*` names were renamed after the node-ops-r6 fixes (R5N-e).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use bbc_node::NodeConfig;
use bbc_node::net::NetState;
use bbc_p2p::handshake::NodeIdentity;
use bbc_p2p::policy::{canonical_ip, ip_key, netgroup};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

fn id(n: u8) -> bbc_p2p::handshake::NodeId {
    NodeIdentity::from_seed(&[n; 32]).id()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// Only the RFC 6052 well-known prefix `64:ff9b::/96` is mapped. The local-use prefix
/// `64:ff9b:1::/48` and anything with non-zero bytes 8..12 stay IPv6 (keyed by /64), so
/// no IPv6 source outside the WKP can take an arbitrary IPv4 host's key.
#[test]
fn only_the_nat64_well_known_prefix_maps_to_ipv4() {
    let v4 = ip("198.51.100.7");
    assert_eq!(canonical_ip(ip("64:ff9b::198.51.100.7")), v4);
    for s in [
        "64:ff9b:1::c633:6407",
        "64:ff9b:1:0:0:0:c633:6407",
        "64:ff9b::1:c633:6407", // bytes 8..12 non-zero
        "64:ff9b:0:0:100::c633:6407",
        "64:ff9a::c633:6407",
        "2001:db8::c633:6407",
        "::1:c633:6407",
    ] {
        let a = ip(s);
        assert!(matches!(canonical_ip(a), IpAddr::V6(_)), "{s}");
        assert_ne!(ip_key(a), v4, "{s}");
        assert_ne!(netgroup(&a), netgroup(&v4), "{s}");
    }
}

/// FIXED (node-ops-r6, R5N-a): NAT64 / compat forms map to IPv4 only when the embedded
/// address is global. Loopback and private stay IPv6, so they do not get loopback/private
/// treatment. IPv4-mapped (`::ffff:…`) is unchanged (`to_canonical`).
#[test]
fn nat64_and_compat_non_global_ipv4_stay_ipv6() {
    for s in ["64:ff9b::127.0.0.1", "::127.0.0.1", "64:ff9b::127.9.9.9"] {
        let c = canonical_ip(ip(s));
        assert!(matches!(c, IpAddr::V6(_)), "{s} -> {c}");
        assert!(!c.is_loopback(), "{s}");
        let now = Instant::now();
        let mut n = NetState::new(&NodeConfig::default(), 1);
        n.cool_down(ip(s), id(1), now);
        assert!(n.ip_cooling(&ip(s), now), "{s}: keyed as IPv6, is cooled");
        assert!(
            !n.ip_cooling(&ip("127.0.0.1"), now),
            "{s} must not cool loopback"
        );
    }
    assert!(matches!(
        canonical_ip(ip("64:ff9b::10.1.2.3")),
        IpAddr::V6(_)
    ));
    assert!(matches!(canonical_ip(ip("::192.168.0.1")), IpAddr::V6(_)));
    assert_eq!(
        canonical_ip(ip("64:ff9b::198.51.100.7")),
        ip("198.51.100.7")
    );
    assert!(canonical_ip(ip("::ffff:127.0.0.1")).is_loopback());
}

/// FIXED (node-ops-r6, R5N-b): `ip_banned` is false for loopback, so a ban in `::/64`
/// (`::1:0:0:1`) does not refuse `::1`. The keys still collide; the exemption is on
/// lookup. `ip_cooling` was already exempt (R4N-b).
#[test]
fn loopback_is_never_ip_banned() {
    assert_eq!(ip_key(ip("::")), ip_key(ip("::1")));
    assert_eq!(ip_key(ip("::1:0:0:1")), ip_key(ip("::1")));
    let now = Instant::now();
    let mut n = NetState::new(&NodeConfig::default(), 1);
    n.bans
        .ban(ip("::1:0:0:1"), None, now, Duration::from_secs(60));
    assert!(n.bans.ip_banned(&ip("::1:0:0:1"), now));
    assert!(
        !n.bans.ip_banned(&ip("::1"), now),
        "::1 is not IP-banned via its /64 key"
    );
    assert!(!n.bans.ip_banned(&ip("127.0.0.1"), now));
    n.cool_down(ip("::1:0:0:1"), id(2), now);
    assert!(!n.ip_cooling(&ip("::1"), now));
}

/// /64 ban reach (by design, R4N-c fix): one ban covers the whole /64 for inbound *and*
/// for auto-dial, so honest peers sharing a provider /64 with an offender are refused
/// and not dialed for `ban_secs`; other /64s (even the adjacent one) are unaffected; an
/// IPv4 ban never spills over into neighbours.
#[test]
fn ipv6_ban_reach_is_exactly_the_64() {
    let now = Instant::now();
    let mut n = NetState::new(&NodeConfig::default(), 1);
    n.bans
        .ban(ip("2001:db8:aa:bb::1"), None, now, Duration::from_secs(60));
    let sa = |s: &str| SocketAddr::new(ip(s), 8333);
    assert!(
        n.bans
            .ip_banned(&ip("2001:db8:aa:bb:ffff:ffff:ffff:ffff"), now)
    );
    assert!(!n.auto_dial_ok(&sa("2001:db8:aa:bb::99"), &[], now));
    assert!(n.auto_dial_ok(&sa("2001:db8:aa:bc::1"), &[], now));
    assert!(!n.bans.ip_banned(&ip("2001:db8:aa:ba::1"), now));
    // A manual `connect` entry is not blocked by the auto-dial filter.
    assert!(!n.auto_dial_ok(&sa("2001:db8:aa:bb::99"), &[sa("2001:db8:aa:bb::99")], now));
    n.bans
        .ban(ip("198.51.100.7"), None, now, Duration::from_secs(60));
    assert!(!n.bans.ip_banned(&ip("198.51.100.8"), now));
    assert!(n.bans.ip_banned(&ip("::ffff:198.51.100.7"), now));
    assert!(n.bans.ip_banned(&ip("64:ff9b::198.51.100.7"), now));
    assert!(n.bans.ip_banned(&ip("::198.51.100.7"), now));
}
