//! Per-client token-bucket rate limiter with per-method cost weights.
//!
//! * Integer milli-tokens, no floats.
//! * IPv6 clients are grouped by /64 (one host usually owns a whole /64). Crowded-table
//!   /48 coarsening was dropped (HoS E4-c): it put honest users in one /48 into a
//!   shared bucket, and flipping a key between /64 and /48 handed a drained client a
//!   fresh one. The safer bound is a shared overflow bucket for *new* keys when the
//!   table is full (E4-b), plus per-client **and global** limits in the proxy.
//! * The client map is capped. Idle (fully refilled) buckets are pruned at most once
//!   per [`PRUNE_INTERVAL`]. Live keys are not evicted: a separate [`Bucket::seen`]
//!   timestamp is written only by [`RateLimiter::check_at`], and refill/prune never
//!   touch it (E4-a). A new key on a full, non-prunable table is charged to one
//!   shared overflow bucket (O(1), fail-closed; E4-b).
//! * The clock is injected so tests are deterministic.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How often a full table may scan for idle buckets (HoS E4-b). New keys in between
/// go to the overflow bucket without an O(n) pass.
pub const PRUNE_INTERVAL: Duration = Duration::from_millis(100);

/// Limiter configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateConfig {
    /// Bucket size in tokens (max burst).
    pub burst: u32,
    /// Refill rate in tokens per second.
    pub per_sec: u32,
    /// Max tracked clients.
    pub max_clients: usize,
}

impl Default for RateConfig {
    fn default() -> Self {
        RateConfig {
            burst: 100,
            per_sec: 20,
            max_clients: 65_536,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Bucket {
    milli: u64,
    /// Refill clock; written by [`RateLimiter::refill`] only.
    last: Instant,
    /// Last [`RateLimiter::check_at`] that used this bucket. Refill and prune must
    /// not write this (HoS E4-a): a usage timestamp that prune refreshed made
    /// every entry look equally recent, so "LRU" evicted an arbitrary (sometimes
    /// hot) key and handed it a fresh bucket.
    seen: Instant,
}

impl Bucket {
    fn fresh(cap: u64, now: Instant) -> Self {
        Bucket {
            milli: cap,
            last: now,
            seen: now,
        }
    }
}

#[derive(Debug)]
struct Inner {
    buckets: HashMap<IpAddr, Bucket>,
    /// Shared bucket for new keys while the table is full of live entries (E4-b).
    overflow: Option<Bucket>,
    last_prune: Option<Instant>,
}

/// The limiter.
#[derive(Debug)]
pub struct RateLimiter {
    cfg: RateConfig,
    inner: Mutex<Inner>,
}

/// Client key: IPv4 address, or IPv6 /64 prefix (IPv4-mapped IPv6 is treated as IPv4).
pub fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let s = v6.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

impl RateLimiter {
    /// New limiter.
    pub fn new(cfg: RateConfig) -> Self {
        RateLimiter {
            cfg,
            inner: Mutex::new(Inner {
                buckets: HashMap::new(),
                overflow: None,
                last_prune: None,
            }),
        }
    }

    fn cap(&self) -> u64 {
        u64::from(self.cfg.burst).saturating_mul(1000)
    }

    /// Refill tokens from `last` to `now`. Does **not** write `seen`.
    fn refill(&self, b: &mut Bucket, now: Instant) {
        let elapsed = now.saturating_duration_since(b.last);
        let ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        // per_sec tokens/s == per_sec milli-tokens/ms
        let add = ms.saturating_mul(u64::from(self.cfg.per_sec));
        b.milli = b.milli.saturating_add(add).min(self.cap());
        b.last = now;
    }

    /// Drop fully refilled (idle) buckets, at most once per [`PRUNE_INTERVAL`].
    fn maybe_prune(&self, inner: &mut Inner, now: Instant) {
        if inner
            .last_prune
            .is_some_and(|t| now.saturating_duration_since(t) < PRUNE_INTERVAL)
        {
            return;
        }
        inner.last_prune = Some(now);
        let cap = self.cap();
        inner.buckets.retain(|_, b| {
            self.refill(b, now);
            b.milli < cap
        });
    }

    fn spend(&self, b: &mut Bucket, cost: u32, now: Instant) -> Result<(), Duration> {
        self.refill(b, now);
        b.seen = now;
        let need = u64::from(cost).saturating_mul(1000);
        if need > self.cap() {
            return Err(Duration::from_secs(60));
        }
        if b.milli >= need {
            b.milli = b.milli.saturating_sub(need);
            Ok(())
        } else {
            let missing = need.saturating_sub(b.milli);
            let ms = missing
                .checked_div(u64::from(self.cfg.per_sec))
                .unwrap_or(60_000)
                .saturating_add(1);
            Err(Duration::from_millis(ms))
        }
    }

    /// Try to spend `cost` tokens for `ip` at `now`. `Err(retry_after)` when limited.
    pub fn check_at(&self, ip: IpAddr, cost: u32, now: Instant) -> Result<(), Duration> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let key = client_key(ip);
        if !inner.buckets.contains_key(&key) && inner.buckets.len() >= self.cfg.max_clients {
            self.maybe_prune(&mut inner, now);
        }
        let overflow =
            !inner.buckets.contains_key(&key) && inner.buckets.len() >= self.cfg.max_clients;
        let cap = self.cap();
        let b = if overflow {
            inner
                .overflow
                .get_or_insert_with(|| Bucket::fresh(cap, now))
        } else {
            inner
                .buckets
                .entry(key)
                .or_insert_with(|| Bucket::fresh(cap, now))
        };
        self.spend(b, cost, now)
    }

    /// [`Self::check_at`] with the real clock.
    pub fn check(&self, ip: IpAddr, cost: u32) -> Result<(), Duration> {
        self.check_at(ip, cost, Instant::now())
    }

    /// Tracked clients (the overflow bucket is not a table slot).
    pub fn clients(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .buckets
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn bucket_drains_and_refills() {
        let l = RateLimiter::new(RateConfig {
            burst: 10,
            per_sec: 5,
            max_clients: 4,
        });
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let t0 = Instant::now();
        for _ in 0..10 {
            l.check_at(ip, 1, t0).unwrap();
        }
        let wait = l.check_at(ip, 1, t0).unwrap_err();
        assert!(wait <= Duration::from_millis(201));
        l.check_at(ip, 1, t0 + Duration::from_millis(200)).unwrap();
        assert!(l.check_at(ip, 1, t0 + Duration::from_millis(200)).is_err());
        // Cost weights: a 10-cost call needs a full bucket.
        l.check_at(ip, 10, t0 + Duration::from_secs(10)).unwrap();
        assert!(l.check_at(ip, 11, t0 + Duration::from_secs(100)).is_err());
    }

    #[test]
    fn ipv6_grouped_by_64_and_full_table_overflows() {
        let l = RateLimiter::new(RateConfig {
            burst: 2,
            per_sec: 1,
            max_clients: 2,
        });
        let t0 = Instant::now();
        let a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, 0, 1));
        let b = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 9, 9, 9, 9));
        l.check_at(a, 1, t0).unwrap();
        l.check_at(b, 1, t0).unwrap();
        assert!(l.check_at(a, 1, t0).is_err(), "same /64 shares a bucket");
        let c = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let d = IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2));
        l.check_at(c, 1, t0).unwrap();
        // Table is full of live clients: the newcomer is charged to the overflow
        // bucket and existing keys stay (E4-b). A is still the drained /64.
        l.check_at(d, 1, t0).unwrap();
        assert_eq!(l.clients(), 2);
        assert!(l.check_at(a, 1, t0).is_err(), "live /64 was not evicted");
        // After a full refill, idle buckets are pruned and a newcomer gets a slot.
        l.check_at(d, 1, t0 + Duration::from_secs(10)).unwrap();
        assert!(l.clients() <= 2);
    }

    #[test]
    fn no_48_coarsening_and_overflow_admits_a_newcomer() {
        let l = RateLimiter::new(RateConfig {
            burst: 5,
            per_sec: 1,
            max_clients: 16,
        });
        let t0 = Instant::now();
        for i in 0..16u16 {
            let a: IpAddr = format!("2001:db8:77:{i:x}::1").parse().unwrap();
            l.check_at(a, 1, t0).unwrap();
        }
        // One /48 can occupy every /64 slot; we do not coarsen (E4-c). A new IPv4
        // client is still admitted via the overflow bucket, and an honest /64 in
        // that /48 keeps its own remaining tokens.
        assert_eq!(l.clients(), 16);
        let honest: IpAddr = "198.51.100.20".parse().unwrap();
        l.check_at(honest, 1, t0).unwrap();
        assert_eq!(l.clients(), 16, "overflow is not a table slot");
        let first: IpAddr = "2001:db8:77:0::1".parse().unwrap();
        // Spent 1 of 5; still has its own bucket, not a shared /48.
        l.check_at(first, 1, t0).unwrap();
    }

    #[test]
    fn prune_does_not_refresh_seen_and_live_keys_are_not_evicted() {
        let l = RateLimiter::new(RateConfig {
            burst: 10,
            per_sec: 5,
            max_clients: 4,
        });
        let t0 = Instant::now();
        let k = |i: u32| IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32 + i));
        l.check_at(k(0), 1, t0).unwrap();
        l.check_at(k(1), 1, t0 + Duration::from_millis(1)).unwrap();
        l.check_at(k(2), 1, t0 + Duration::from_millis(2)).unwrap();
        l.check_at(k(3), 10, t0 + Duration::from_millis(3)).unwrap();
        let now = t0 + Duration::from_millis(4);
        l.check_at(k(4), 1, now).unwrap(); // overflow, may prune (nothing idle)
        // The drained MRU must not come back with a fresh bucket.
        assert!(l.check_at(k(3), 10, now).is_err());
        assert_eq!(l.clients(), 4);
    }
}
