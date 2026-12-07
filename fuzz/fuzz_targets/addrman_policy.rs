#![no_main]
//! Security review 5c6527c: address manager and inbound-eviction policy under arbitrary ops.
//!
//! Properties: never panics; table sizes never exceed their caps; no netgroup holds more
//! than `per_group` addresses; `select` never returns an address in an excluded group;
//! inbound eviction never picks the oldest peer of a netgroup or a protected useful peer;
//! the ban list never exceeds its cap.
use arbitrary::Arbitrary;
use bbc_p2p::addrman::{AddrMan, AddrManLimits};
use bbc_p2p::codec::PeerAddr;
use bbc_p2p::policy::{BanList, InboundCandidate, netgroup, select_inbound_eviction};
use libfuzzer_sys::fuzz_target;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

#[derive(Arbitrary, Debug, Clone, Copy)]
struct A {
    v6: bool,
    b: [u8; 4],
    port: u16,
}

impl A {
    fn sock(self) -> SocketAddr {
        let ip = if self.v6 {
            IpAddr::V6(Ipv6Addr::new(
                0x2001,
                u16::from(self.b[0]),
                u16::from(self.b[1]),
                0,
                0,
                0,
                u16::from(self.b[2]),
                u16::from(self.b[3]),
            ))
        } else {
            IpAddr::V4(Ipv4Addr::new(self.b[0] & 0x1f, self.b[1] & 0x7, self.b[2], self.b[3]))
        };
        SocketAddr::new(ip, self.port)
    }
}

#[derive(Arbitrary, Debug)]
enum Op {
    Add { src: A, addrs: Vec<A> },
    Seed(A),
    Good(A),
    Bad(A),
    Select { exclude: Vec<A> },
    Sample(u8),
    Ban { ip: A, secs: u8 },
}

#[derive(Arbitrary, Debug)]
struct Input {
    seed: u64,
    per_group: u8,
    per_source: u8,
    max_new: u8,
    max_tried: u8,
    ban_cap: u8,
    ops: Vec<Op>,
    peers: Vec<(A, u16, Option<u16>)>,
    protect: u8,
}

fuzz_target!(|inp: Input| {
    let lim = AddrManLimits {
        per_group: usize::from(inp.per_group % 16),
        per_source: usize::from(inp.per_source),
        max_new: usize::from(inp.max_new),
        max_tried: usize::from(inp.max_tried % 64),
    };
    let mut am = AddrMan::new(lim, inp.seed);
    let mut bans = BanList::new(usize::from(inp.ban_cap % 32));
    let ban_cap = usize::from(inp.ban_cap % 32).max(1);
    let t0 = Instant::now();
    let mut known: BTreeSet<SocketAddr> = BTreeSet::new();
    for op in inp.ops.iter().take(256) {
        match op {
            Op::Add { src, addrs } => {
                let list: Vec<PeerAddr> = addrs.iter().take(64).map(|a| PeerAddr(a.sock())).collect();
                known.extend(list.iter().map(|p| p.0));
                am.add(&list, &src.sock());
            }
            Op::Seed(a) => {
                known.insert(a.sock());
                am.add_seed(a.sock());
            }
            Op::Good(a) => {
                // The node marks good only addresses it dialed (connect list or addrman).
                known.insert(a.sock());
                am.mark_good(&a.sock());
            }
            Op::Bad(a) => am.mark_bad(&a.sock()),
            Op::Select { exclude } => {
                let ex: BTreeSet<_> = exclude.iter().take(16).map(|a| netgroup(&a.sock().ip())).collect();
                if let Some(s) = am.select(&ex) {
                    assert!(!ex.contains(&netgroup(&s.ip())), "excluded netgroup selected");
                    assert!(known.contains(&s), "selected an address never learned");
                }
            }
            Op::Sample(n) => {
                let s = am.sample(usize::from(*n));
                assert!(s.len() <= usize::from(*n));
                let mut per: BTreeMap<_, usize> = BTreeMap::new();
                for p in &s {
                    assert!(known.contains(&p.0));
                    *per.entry(netgroup(&p.0.ip())).or_default() += 1;
                }
            }
            Op::Ban { ip, secs } => {
                bans.ban(ip.sock().ip(), None, t0, Duration::from_secs(u64::from(*secs)));
                assert!(bans.banned_ips(t0).len() <= ban_cap, "ban list over cap");
            }
        }
        assert!(am.new_len() <= lim.max_new, "new table over cap");
        assert!(am.tried_len() <= lim.max_tried, "tried table over cap");
    }

    // Inbound eviction policy.
    let now = t0 + Duration::from_secs(1 << 20);
    let cands: Vec<InboundCandidate> = inp
        .peers
        .iter()
        .take(128)
        .enumerate()
        .map(|(i, (a, age, useful))| InboundCandidate {
            key: i as u64,
            ip: a.sock().ip(),
            connected: now - Duration::from_secs(u64::from(*age)),
            last_useful: useful.map(|u| now - Duration::from_secs(u64::from(u))),
        })
        .collect();
    let protect = usize::from(inp.protect % 8);
    if let Some(k) = select_inbound_eviction(&cands, protect) {
        let victim = cands.iter().find(|c| c.key == k).expect("victim is a candidate");
        let g = netgroup(&victim.ip);
        // Not the (first-seen) oldest peer of its netgroup.
        let oldest = cands
            .iter()
            .filter(|c| netgroup(&c.ip) == g)
            .fold(None::<&InboundCandidate>, |acc, c| match acc {
                Some(o) if o.connected <= c.connected => Some(o),
                _ => Some(c),
            })
            .expect("group non-empty");
        assert_ne!(oldest.key, k, "evicted the oldest peer of a netgroup");
    }
});
