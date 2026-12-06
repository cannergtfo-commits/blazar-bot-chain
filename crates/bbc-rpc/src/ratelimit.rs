//! Per-client token-bucket rate limiter with per-method cost weights.
//!
//! * Integer milli-tokens, no floats.
//! * IPv6 clients are grouped by /64 (one host usually owns a whole /64).
//! * The client map is capped; when full, idle buckets are pruned and if it is still full
//!   new clients are refused (fail closed) rather than growing memory without bound.
//! * The clock is injected so tests are deterministic.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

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
    last: Instant,
}

/// The limiter.
#[derive(Debug)]
pub struct RateLimiter {
    cfg: RateConfig,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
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
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn cap(&self) -> u64 {
        u64::from(self.cfg.burst).saturating_mul(1000)
    }

    fn refill(&self, b: &mut Bucket, now: Instant) {
        let elapsed = now.saturating_duration_since(b.last);
        let ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        // per_sec tokens/s == per_sec milli-tokens/ms
        let add = ms.saturating_mul(u64::from(self.cfg.per_sec));
        b.milli = b.milli.saturating_add(add).min(self.cap());
        b.last = now;
    }

    /// Try to spend `cost` tokens for `ip` at `now`. `Err(retry_after)` when limited.
    pub fn check_at(&self, ip: IpAddr, cost: u32, now: Instant) -> Result<(), Duration> {
        let key = client_key(ip);
        let need = u64::from(cost).saturating_mul(1000);
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if !map.contains_key(&key) && map.len() >= self.cfg.max_clients {
            let cap = self.cap();
            let mut pruned: Vec<IpAddr> = Vec::new();
            for (k, b) in map.iter_mut() {
                self.refill(b, now);
                if b.milli >= cap {
                    pruned.push(*k);
                }
            }
            for k in pruned {
                map.remove(&k);
            }
            if map.len() >= self.cfg.max_clients {
                return Err(Duration::from_secs(1));
            }
        }
        let b = map.entry(key).or_insert(Bucket {
            milli: self.cap(),
            last: now,
        });
        self.refill(b, now);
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

    /// [`Self::check_at`] with the real clock.
    pub fn check(&self, ip: IpAddr, cost: u32) -> Result<(), Duration> {
        self.check_at(ip, cost, Instant::now())
    }

    /// Tracked clients.
    pub fn clients(&self) -> usize {
        self.buckets.lock().unwrap_or_else(|e| e.into_inner()).len()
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
    fn ipv6_grouped_by_64_and_map_capped() {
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
        assert!(
            l.check_at(d, 1, t0).is_err(),
            "map full of active clients: fail closed"
        );
        // After refill, idle buckets are pruned and new clients admitted.
        l.check_at(d, 1, t0 + Duration::from_secs(10)).unwrap();
        assert!(l.clients() <= 2);
    }
}
