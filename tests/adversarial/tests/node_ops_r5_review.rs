//! Review of node-ops-r5 @ 52a6a0c (`canonical_ip` / `ip_key`): NAT64 / IPv4-compatible
//! mapping scope, the `::` / `::1` key collision, /64 ban reach. Defense-in-depth only.
//! `finding_*` tests pass while the gap exists.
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

/// FINDING R5N-a (LOW, new in r5): the embedded IPv4 is mapped whatever it is, so the
/// NAT64 / compat forms of loopback (and of private ranges) become 127.0.0.1 / 10.x.
/// RFC 6052 §3.1 forbids the WKP for non-global IPv4. A peer sourcing
/// `64:ff9b::127.0.0.1` or `::127.0.0.1` gets loopback treatment: never IP-cooled, and
/// banned by node id only (rotatable). Before r5 these stayed IPv6 and were keyed by /64.
/// Reaching a node from such a source needs a local translator or a misrouted link, so
/// this is defense-in-depth. Fix: map only when the IPv4 is global (else keep IPv6).
#[test]
fn finding_nat64_and_compat_forms_of_loopback_get_loopback_treatment() {
    for s in ["64:ff9b::127.0.0.1", "::127.0.0.1", "64:ff9b::127.9.9.9"] {
        assert!(canonical_ip(ip(s)).is_loopback(), "{s}");
        let now = Instant::now();
        let mut n = NetState::new(&NodeConfig::default(), 1);
        n.cool_down(ip(s), id(1), now);
        assert!(
            !n.ip_cooling(&ip(s), now),
            "{s}: loopback is never IP-cooled"
        );
    }
    assert_eq!(canonical_ip(ip("64:ff9b::10.1.2.3")), ip("10.1.2.3"));
    assert_eq!(canonical_ip(ip("::192.168.0.1")), ip("192.168.0.1"));
}

/// Known residual (confirmed) extended to bans: `ip_key(::) == ip_key(::1) == ::/64`, and
/// `ip_banned` (unlike `ip_cooling`) has no loopback exemption. An IP ban on any
/// non-loopback `::/64` address that does not canonicalize to IPv4 (e.g. `::1:0:0:1`)
/// makes `::1` inbound banned (the accept loop checks `ip_banned` first). Unspecified
/// `::` never completes a QUIC handshake (no return path), and `::/64` is not routed, so
/// only a local process can trigger it. INFO.
#[test]
fn finding_ban_in_zero_64_covers_ipv6_loopback() {
    assert_eq!(ip_key(ip("::")), ip_key(ip("::1")));
    assert_eq!(ip_key(ip("::1:0:0:1")), ip_key(ip("::1")));
    let now = Instant::now();
    let mut n = NetState::new(&NodeConfig::default(), 1);
    n.bans
        .ban(ip("::1:0:0:1"), None, now, Duration::from_secs(60));
    assert!(
        n.bans.ip_banned(&ip("::1"), now),
        "::1 banned via its /64 key"
    );
    assert!(!n.bans.ip_banned(&ip("127.0.0.1"), now));
    // `ip_cooling` is exempt (R4N-b fixed).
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
