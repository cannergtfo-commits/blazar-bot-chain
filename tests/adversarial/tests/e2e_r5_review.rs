//! Review of e2e-r5 @ cc59926 (E4-a true-seen / no live eviction, E4-b overflow +
//! 100 ms prune, E4-c no /48, E4-d nginx map, E4-e/f). Defense-in-depth only: no
//! exploit payloads. `finding_*` tests pass while the residual gap exists.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap
)]

use bbc_rpc::ratelimit::{PRUNE_INTERVAL, RateConfig, RateLimiter};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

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

fn ngx_inet6_ntop(octets: [u8; 16]) -> String {
    // Port of nginx `ngx_inet6_ntop` (src/core/ngx_inet.c): longest run of zero
    // 16-bit words compressed with `::` when the run is at least two words;
    // IPv4-mapped / IPv4-compatible / almost-unspecified forms print the last
    // 32 bits as dotted decimal. This is what `$remote_addr` contains for an
    // AF_INET6 peer (`addr_text` from `ngx_sock_ntop`, port flag 0).
    let mut zero: i32 = -1;
    let mut last: i32 = -1;
    let mut max = 1usize;
    let mut n = 0usize;
    let mut i = 0usize;
    while i < 16 {
        if octets[i] != 0 || octets[i + 1] != 0 {
            if max < n {
                zero = last;
                max = n;
            }
            n = 0;
            i += 2;
            continue;
        }
        if n == 0 {
            last = i as i32;
        }
        n += 1;
        i += 2;
    }
    if max < n {
        zero = last;
        max = n;
    }
    let mut dst = String::new();
    let mut words = 16usize;
    if zero == 0 {
        if (max == 5 && octets[10] == 0xff && octets[11] == 0xff)
            || max == 6
            || (max == 7 && !(octets[14] == 0 && octets[15] == 1))
        {
            words = 12;
        }
        dst.push(':');
    }
    i = 0;
    while i < words {
        if i as i32 == zero {
            dst.push(':');
            i += max * 2;
            continue;
        }
        let w = u16::from(octets[i]) * 256 + u16::from(octets[i + 1]);
        dst.push_str(&format!("{w:x}"));
        if i < 14 {
            dst.push(':');
        }
        i += 2;
    }
    if words == 12 {
        dst.push_str(&format!(
            "{}.{}.{}.{}",
            octets[12], octets[13], octets[14], octets[15]
        ));
    }
    dst
}

fn nginx_remote_addr(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => v.to_string(),
        IpAddr::V6(v) => ngx_inet6_ntop(v.octets()),
    }
}

/// The shipped NODE.md map: first regex capture or (IPv4) the default branch.
fn shipped_map_key(remote_addr: &str) -> Result<String, String> {
    // ~*^((?:[0-9a-fA-F]{1,4}:){3}[0-9a-fA-F]{1,4}):
    let b = remote_addr.as_bytes();
    let mut i = 0usize;
    let mut groups = 0u8;
    let start_grp = 0usize;
    while i < b.len() {
        let grp = i;
        let mut n = 0;
        while i < b.len() && n < 4 && b[i].is_ascii_hexdigit() {
            i += 1;
            n += 1;
        }
        if n == 0 || i >= b.len() || b[i] != b':' {
            break;
        }
        i += 1; // consume colon
        groups += 1;
        if groups == 4 {
            return Ok(remote_addr[start_grp..grp].to_string() + &remote_addr[grp..i - 1]);
        }
        let _ = start_grp;
    }
    Err(remote_addr.to_string())
}

fn ipv6(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// FINDING E5-a (LOW, docs): the published nginx `map` leaves IPv4 on
/// `$binary_remote_addr` (correct) but the IPv6 regex only matches addresses
/// whose nginx-compressed `$remote_addr` has four hex groups before a colon.
/// `ngx_inet6_ntop` compresses the longest zero run with `::`, so addresses
/// like `2001:db8::1` or `2001:db8:1::2` fall through to `$binary_remote_addr`
/// (/128) — the E4-d gap the map was meant to close. Two addresses in the
/// same /64 can also hash to different keys (one compressed, one not).
#[test]
fn finding_nginx_64_map_misses_compressed_ipv6() {
    let doc = include_str!("../../../docs/NODE.md");
    let sec = &doc[doc.find("## Public RPC").expect("Public RPC section")..];
    assert!(
        sec.contains("~*^((?:[0-9a-fA-F]{1,4}:){3}[0-9a-fA-F]{1,4}):"),
        "test must track the shipped regex"
    );
    assert!(
        sec.contains("default") && sec.contains("$binary_remote_addr"),
        "IPv4 default branch"
    );

    // IPv4 is never captured by the regex, so the default branch keeps a per-address key.
    for a in [
        "192.0.2.1",
        "10.0.0.1",
        "255.255.255.255",
        "0.0.0.0",
        "127.0.0.1",
    ] {
        assert!(
            shipped_map_key(a).is_err(),
            "IPv4 {a} must not match the IPv6 regex"
        );
    }

    // Uncompressed (or compressed only after the /64) forms work.
    let ok = [
        ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2"),
        ("2001:db8:1:2::3", "2001:db8:1:2"),
        ("2600:1700:1c0:abc0::1", "2600:1700:1c0:abc0"),
    ];
    for (addr, prefix) in ok {
        let text = nginx_remote_addr(ipv6(addr));
        assert_eq!(
            shipped_map_key(&text).as_deref(),
            Ok(prefix),
            "ntop={text} for {addr}"
        );
    }

    // Compressed forms nginx actually emits, with `::` before the 5th group.
    let miss = [
        "2001:db8::1",
        "2001:db8:1::2",
        "2001::1:2:3:4:5",
        "2600:1f18::1",
        "2a00:1450::1",
        "::1",
        "fe80::1",
    ];
    let mut missed = 0usize;
    for addr in miss {
        let text = nginx_remote_addr(ipv6(addr));
        let key = shipped_map_key(&text);
        eprintln!("E5-a nginx $remote_addr={text} (from {addr}) map={key:?}");
        if key.is_err() {
            missed += 1;
        }
    }
    assert!(
        missed == miss.len(),
        "expected every compressed form to miss the /64 regex, missed {missed}/{}",
        miss.len()
    );

    // Same /64, two interface ids: one ntop is compressed before group 5, the other is not.
    // `2001:db8:0:0:0:0:0:1` → `2001:db8::1` (miss). `2001:db8:0:0:1:2:3:4` → `2001:db8::1:2:3:4` (miss too).
    // Pick 2001:db8:1:0:: vs 2001:db8:1:0:1::  — first compresses 1:0:: wait.
    // 2001:0db8:0001:0002:0000:0000:0000:0001 → 2001:db8:1:2::1 (HIT).
    // Use 2001:db8:0:1::1 (HIT, 4 groups) vs a sibling that... both have 4 groups.
    // Better: 2001:db8::aaaa (miss) and 2001:db8:0:0:1::aaaa → ntop 2001:db8::1:0:0:aaaa?
    // 2001:db8:0:0:1:0:0:aaaa longest zero run is words 1-2 or 5-6 (tie: first wins, words 1-2)
    // → 2001:db8::1:0:0:aaaa (miss). Same /64 2001:db8:0:0::/64, both miss.
    // Contrast with 2001:db8:1:2::1 (hit, key 2001:db8:1:2) — just show miss rate.
    eprintln!(
        "E5-a compressed IPv6 falling through to /128: {missed}/{}",
        miss.len()
    );
}

/// The shared overflow bucket can be drained by new keys, starving honest
/// newcomers for as long as the table stays full of live entries.
#[test]
fn finding_overflow_bucket_can_be_monopolized_when_the_table_is_held_full() {
    let cap = 64usize;
    let l = small(cap);
    let t0 = Instant::now();
    for i in 0..cap as u32 {
        l.check_at(v4(i), 10, t0).unwrap(); // drained: not prunable for 2 s
    }
    assert_eq!(l.clients(), cap);
    // Attacker, as a newcomer, empties the overflow burst.
    let attacker = v4(10_000);
    for _ in 0..10 {
        l.check_at(attacker, 1, t0).unwrap();
    }
    assert!(l.check_at(attacker, 1, t0).is_err(), "overflow drained");
    let mut honest_ok = 0u32;
    for i in 0..50u32 {
        honest_ok += u32::from(l.check_at(v4(20_000 + i), 1, t0).is_ok());
    }
    eprintln!(
        "E5-b table held full (cap={cap}): after overflow drained, {honest_ok}/50 distinct honest newcomers admitted (want 0)"
    );
    assert_eq!(
        honest_ok, 0,
        "overflow monopolized: honest newcomers starved"
    );

    // Over 2 s the overflow refills at 5/s, and the attacker keeps spending it.
    let mut honest_over_time = 0u64;
    let mut attacker_over_time = 0u64;
    for ms in 0..2_000u64 {
        let now = t0 + Duration::from_millis(ms);
        // Keep the original 64 keys live (one token every 200 ms would be enough;
        // spend 1 each 100 ms so they never fully refill).
        if ms % 100 == 0 {
            for i in 0..cap as u32 {
                let _ = l.check_at(v4(i), 1, now);
            }
        }
        attacker_over_time += u64::from(l.check_at(attacker, 1, now).is_ok());
        honest_over_time += u64::from(l.check_at(v4(30_000 + (ms as u32)), 1, now).is_ok());
    }
    eprintln!(
        "E5-b over 2 s with the table held full: attacker (one overflow identity) admitted {attacker_over_time}, 2000 distinct honest newcomers admitted {honest_over_time} (overflow budget ≈ 10 + 5*2 = 20, already spent the burst at t0)"
    );
    assert!(
        honest_over_time <= 2,
        "honest newcomers must see essentially no leftover overflow: {honest_over_time}"
    );
}

/// A 200 r/s global cap cannot keep the default 65,536-slot table full of
/// *live* (not fully refilled) keys, so overflow is never the steady state.
/// Lowering max_clients to 16 makes monopolization easy at the same cap.
#[test]
fn proxy_global_cap_of_200rps_cannot_hold_the_default_table_full() {
    let t0 = Instant::now();
    // Default: 65536 slots, burst 100, 20/s. Attacker spends cost 100 (max
    // hold time 5 s) at 200 new-or-refresh keys/s, always preferring to
    // refresh the oldest live key once the working set is 200*5=1000.
    let def = RateLimiter::new(RateConfig::default());
    let mut next = 0u32;
    let mut inflight: Vec<u32> = Vec::new();
    for ms in 0..8_000u64 {
        let now = t0 + Duration::from_millis(ms);
        // 200 r/s = 1 request per 5 ms, cost = burst so each key stays live 5 s.
        if ms % 5 == 0 {
            if inflight.len() >= 1_000 {
                let old = inflight.remove(0);
                let _ = def.check_at(v4(old), 100, now);
                inflight.push(old);
            } else {
                let _ = def.check_at(v4(next), 100, now);
                inflight.push(next);
                next += 1;
            }
        }
    }
    let table = def.clients();
    // Two brand-new identities: a personal bucket would admit `burst` tokens
    // each; a shared overflow would admit `burst` in total.
    let a = v4(4_000_000);
    let b = v4(4_000_001);
    let now = t0 + Duration::from_secs(8);
    let mut a_ok = 0;
    while def.check_at(a, 1, now).is_ok() {
        a_ok += 1;
        if a_ok > 200 {
            break;
        }
    }
    let mut b_ok = 0;
    while def.check_at(b, 1, now).is_ok() {
        b_ok += 1;
        if b_ok > 200 {
            break;
        }
    }
    eprintln!(
        "E5-b 200 r/s x 8 s against default 65,536: table={table}, working set={}, newcomer A burst-like {a_ok}, B {b_ok} (personal buckets ≈ 100 each; overflow would give B ≈ 0)",
        inflight.len()
    );
    assert!(
        table <= 1_200,
        "table {table} should track the 200 r/s x 5 s window, not the cap"
    );
    assert!(
        a_ok >= 90 && b_ok >= 90,
        "newcomers got personal buckets (A={a_ok} B={b_ok}), overflow not in play"
    );

    // Contrast: cap=16, same 200 r/s, cost=burst. Overflow is reachable and monopolizable.
    let tiny = RateLimiter::new(RateConfig {
        burst: 100,
        per_sec: 20,
        max_clients: 16,
    });
    for i in 0..16u32 {
        tiny.check_at(v4(i), 100, t0).unwrap();
    }
    let att = v4(100);
    for _ in 0..100 {
        let _ = tiny.check_at(att, 1, t0);
    }
    let honest = tiny.check_at(v4(200), 1, t0);
    eprintln!("E5-b cap=16 at t0 after overflow drain: honest newcomer admitted? {honest:?}");
    assert!(
        honest.is_err(),
        "lowering max_clients makes overflow monopolization trivial"
    );
}

/// A pruned key comes back with a full bucket only after it has already
/// refilled, which is what it would have had if it had stayed. One identity
/// cannot cycle overflow → slot → idle-prune → fresh burst for extra tokens.
#[test]
fn pruned_or_overflowed_keys_do_not_get_a_cheap_fresh_bucket() {
    let cap = 8usize;
    let l = small(cap);
    let t0 = Instant::now();
    for i in 0..cap as u32 {
        l.check_at(v4(i), 10, t0).unwrap();
    }
    // Identity X is a newcomer: overflow, spends 10, drained.
    let x = v4(100);
    for _ in 0..10 {
        l.check_at(x, 1, t0).unwrap();
    }
    assert!(l.check_at(x, 1, t0).is_err());
    // 50 ms later, overflow has 0.25 tokens; X still cannot spend 1, and no
    // table slot has refilled (needs 2 s). A "cheap reset" would admit 10.
    let t_mid = t0 + Duration::from_millis(50);
    assert!(
        l.check_at(x, 10, t_mid).is_err(),
        "X must not reset mid-refill"
    );
    // After a full refill window the original table keys are prunable. The next
    // new key triggers prune; X then arriving gets a personal slot with a full
    // bucket — but 2 s have passed, which is exactly burst/rate, so X has also
    // "earned" those tokens on overflow (which itself refills in parallel).
    // Compare X-via-new-slot vs an identity that simply waited on overflow.
    let t_full = t0 + Duration::from_secs(2);
    // A control identity that stayed on overflow the whole time, never leaving:
    // we cannot bind one identity to overflow once a slot is free, so measure
    // tokens available at t_full on overflow before prune (new key would prune).
    // Use a sibling limiter where we do not prune: spend from Y only at t_full.
    let l2 = small(cap);
    for i in 0..cap as u32 {
        l2.check_at(v4(i), 10, t0).unwrap();
    }
    let y = v4(101);
    for _ in 0..10 {
        l2.check_at(y, 1, t0).unwrap();
    }
    // Keep table live on l2 so prune cannot free a slot even at t_full+epsilon
    // if we also refresh; actually at t_full they are full and prunable unless
    // we spend. Refresh just before t_full so Y stays on overflow.
    for i in 0..cap as u32 {
        let _ = l2.check_at(v4(i), 1, t_full - Duration::from_millis(1));
    }
    let mut y_ok = 0;
    while l2.check_at(y, 1, t_full).is_ok() {
        y_ok += 1;
        if y_ok > 20 {
            break;
        }
    }
    // On l, trigger prune at t_full with a sacrificial newcomer, then X returns.
    let _ = l.check_at(v4(200), 1, t_full);
    let mut x_ok = 0;
    while l.check_at(x, 1, t_full).is_ok() {
        x_ok += 1;
        if x_ok > 20 {
            break;
        }
    }
    eprintln!(
        "E5-c after 2 s: X returning into a freed slot admitted {x_ok}; Y who stayed on overflow (table held) admitted {y_ok} (both should be ≈ burst 10, no extra)"
    );
    assert!(x_ok <= 10, "X must not exceed a full burst, got {x_ok}");
    assert!(y_ok <= 10, "Y must not exceed overflow refill, got {y_ok}");
    // X may get a personal full burst (10) while Y got the overflow refill (~10
    // minus the 10 spent at t0 plus 10 refilled = 10). No multiplier.
    assert!((x_ok as i32 - y_ok as i32).abs() <= 2, "X={x_ok} Y={y_ok}");
}

/// Prune is at most once per 100 ms; its mutex hold at 65,536 slots is measured.
/// New keys inside the window must stay near O(1).
#[test]
fn prune_interval_and_mutex_hold_are_measured() {
    let l = Arc::new(RateLimiter::new(RateConfig::default()));
    let t_fill = Instant::now();
    for i in 0..65_536u32 {
        l.check(v4(i), 100).unwrap();
    }
    let fill = t_fill.elapsed();
    assert_eq!(l.clients(), 65_536);

    // First new key may prune (last_prune is None). Subsequent keys in the next
    // 100 ms must not.
    let mut times = Vec::with_capacity(500);
    for i in 0..500u32 {
        let s = Instant::now();
        let _ = l.check(v4(1_000_000 + i), 1);
        times.push(s.elapsed());
    }
    let first = times[0];
    let rest = &times[1..];
    let rest_avg = rest.iter().copied().sum::<Duration>() / rest.len() as u32;
    let rest_max = rest.iter().copied().max().unwrap();
    eprintln!(
        "E5-d fill {fill:?}; first new key (may prune) {first:?}; next 499 avg {rest_avg:?} max {rest_max:?}"
    );

    // Wait for the prune interval, then one new key is the next prune.
    std::thread::sleep(PRUNE_INTERVAL + Duration::from_millis(5));
    let s = Instant::now();
    let _ = l.check(v4(2_000_000), 1);
    let second_prune = s.elapsed();
    let s = Instant::now();
    let _ = l.check(v4(2_000_001), 1);
    let after = s.elapsed();
    eprintln!("E5-d second prune after 100 ms {second_prune:?}; immediate next new key {after:?}");

    // Honest existing key under a new-key hammer, now that prune is rate-limited.
    let honest = v4(5);
    let stop = Arc::new(AtomicBool::new(false));
    let n = Arc::new(AtomicUsize::new(0));
    let (l2, s2, n2) = (l.clone(), stop.clone(), n.clone());
    let th = std::thread::spawn(move || {
        let mut i = 3_000_000u32;
        while !s2.load(Ordering::Relaxed) {
            let _ = l2.check(v4(i), 1);
            i += 1;
            n2.fetch_add(1, Ordering::Relaxed);
        }
    });
    std::thread::sleep(Duration::from_millis(20));
    let (mut sum, mut max, mut n_h) = (Duration::ZERO, Duration::ZERO, 0u32);
    let window = Instant::now();
    while window.elapsed() < Duration::from_millis(300) {
        let t = Instant::now();
        let _ = l.check(honest, 0);
        let d = t.elapsed();
        sum += d;
        max = max.max(d);
        n_h += 1;
    }
    stop.store(true, Ordering::Relaxed);
    th.join().unwrap();
    let avg = sum / n_h;
    eprintln!(
        "E5-d honest existing key under new-key hammer: avg {avg:?} max {max:?} over {n_h} calls; hammer {} keys in ~320 ms",
        n.load(Ordering::Relaxed)
    );
    assert!(
        first < Duration::from_millis(50),
        "single prune at 65,536 slots held the mutex {first:?}"
    );
    assert!(
        rest_avg < Duration::from_micros(50),
        "new keys inside the 100 ms window must be O(1), avg {rest_avg:?}"
    );
    assert!(
        second_prune < Duration::from_millis(50),
        "periodic prune {second_prune:?}"
    );
    assert!(
        max < Duration::from_millis(50),
        "honest key stalled {max:?} (bound is one prune)"
    );
}

/// Rerun the r4 hot-key churn and round-robin-over-capacity measurements against
/// the new limiter (the flipped e2e_r4_review tests also assert the bounds).
fn hot_key_admitted(cap: usize, secs: u64) -> u64 {
    let l = small(cap);
    let t0 = Instant::now();
    for i in 0..cap as u32 {
        let _ = l.check_at(v4(i), 1, t0);
    }
    let attacker = v4(4_000_000);
    let per_ms = 8.0 * cap as f64 / 1000.0;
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

#[test]
fn hot_key_churn_and_over_capacity_cycle_stay_within_allowance() {
    let secs = 4u64;
    let allowance = 10 + 5 * secs + 1;
    for (cap, trials) in [(64usize, 10u32), (256, 6), (1024, 4)] {
        let runs: Vec<u64> = (0..trials).map(|_| hot_key_admitted(cap, secs)).collect();
        let over = runs.iter().filter(|&&r| r > 2 * allowance).count();
        let max = *runs.iter().max().unwrap();
        eprintln!(
            "E5-a rerun hot key cap={cap:5} churn={}/s over {secs} s: {over}/{trials} runs above 2x allowance ({allowance}); max {max} = {:.1}/s (limit 5/s)",
            8 * cap,
            max as f64 / secs as f64
        );
        assert_eq!(
            over, 0,
            "hot key exceeded allowance at cap {cap}: max {max}"
        );
    }

    let (cap, rps, secs) = (64usize, 4000u32, 10u32);
    let per = |k: u32| u64::from(k) * (10 + 5 * u64::from(secs));
    for k in [8u32, 32, 64, 65, 128] {
        let (ok, all) = cycle(k, cap, rps, secs);
        let cap_bound = per(cap as u32) + per(1);
        eprintln!(
            "E5-a rerun cycle keys={k:3} cap={cap}: admitted {ok}/{all} ({:.1}%), k-bound {} ({:.2}x), cap+overflow bound {cap_bound}",
            100.0 * ok as f64 / all as f64,
            per(k),
            ok as f64 / per(k) as f64
        );
        if k as usize <= cap {
            assert!(ok <= per(k) + u64::from(k), "k={k}: {ok} > bound");
        } else {
            assert!(
                ok <= cap_bound + u64::from(cap as u32),
                "k={k}: {ok} > cap+overflow"
            );
            assert!(
                ok < per(k),
                "overflow must cap the extra keys below a per-key sum, got {ok} vs {k}-bound {}",
                per(k)
            );
        }
    }
}

/// Sanity: `seen` is not required for the current no-eviction design, but a
/// live key still cannot be replaced by a newcomer (E4-a residual check).
#[test]
fn live_ipv6_64s_are_not_evicted_and_are_not_coarsened() {
    let l = small(16);
    let t0 = Instant::now();
    let users: Vec<IpAddr> = (0..16u16)
        .map(|i| format!("2001:db8:77:{i:x}::1").parse().unwrap())
        .collect();
    for u in &users {
        l.check_at(*u, 10, t0).unwrap();
    }
    assert_eq!(l.clients(), 16);
    let newcomer: IpAddr = "198.51.100.20".parse().unwrap();
    l.check_at(newcomer, 1, t0).unwrap();
    assert_eq!(l.clients(), 16, "overflow is not a slot");
    for u in &users {
        assert!(
            l.check_at(*u, 10, t0).is_err(),
            "{u} must still be the drained /64, not a fresh or coarsened bucket"
        );
    }
    // Two addresses in one /64 still share, two /64s of one /48 do not.
    let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
    let b: IpAddr = "2001:db8:1:2::ffff".parse().unwrap();
    let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
    let l2 = small(8);
    l2.check_at(a, 10, t0).unwrap();
    assert!(l2.check_at(b, 1, t0).is_err(), "same /64");
    l2.check_at(c, 1, t0).unwrap();
}
