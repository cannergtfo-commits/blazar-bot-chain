//! Review of e2e-r3 @ 9e19ad6 (proxied-listener mode, proxied rate buckets, reorg
//! re-admission budget, max_cost scope). Defense-in-depth only. `finding_*` tests pass
//! while the gap exists.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use bbc_rpc::api::ApiConfig;
use bbc_rpc::mock::MockBackend;
use bbc_rpc::ratelimit::{RateConfig, RateLimiter};
use bbc_rpc::server::{ServerConfig, router};
use bbc_types::params::ChainParams;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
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

fn raw(addr: SocketAddr, extra: &str) -> String {
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"bbc_chainInfo","params":[]}"#;
    let req = format!(
        "POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\n{extra}Content-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out)
        .lines()
        .next()
        .unwrap_or("")
        .to_string()
}

async fn status(a: SocketAddr, extra: &'static str) -> String {
    tokio::task::spawn_blocking(move || raw(a, extra))
        .await
        .unwrap()
}

async fn proxied() -> SocketAddr {
    listener(ServerConfig {
        rate: RateConfig {
            burst: 5,
            per_sec: 1,
            ..RateConfig::default()
        },
        trust_loopback: false,
        api: ApiConfig::default(),
        ..ServerConfig::default()
    })
    .await
}

/// Documented topology (proxy appends the TCP peer to X-Forwarded-For): a client that
/// sends its own `X-Forwarded-For: <victim>` only lengthens the list; the right-most entry
/// is still its own address, so it cannot drain the victim's bucket.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn appended_xff_rightmost_cannot_be_spoofed() {
    let p = proxied().await;
    for _ in 0..12 {
        status(p, "X-Forwarded-For: 198.51.100.9, 203.0.113.66\r\n").await;
    }
    let st = status(p, "X-Forwarded-For: 198.51.100.9\r\n").await;
    assert!(!st.contains(" 429"), "victim still served: {st}");
    let st = status(p, "X-Forwarded-For: 198.51.100.9, 203.0.113.66\r\n").await;
    assert!(
        st.contains(" 429"),
        "the spoofer is limited on its own key: {st}"
    );
}

/// FINDING E3-b (LOW-MED, misconfiguration-dependent): the key prefers *any*
/// `X-Forwarded-For` over `X-Real-IP`. Behind a proxy that sets only `X-Real-IP` (a very
/// common nginx snippet) and passes the client's own XFF through, the client picks its
/// bucket: it can drain a chosen victim's bucket (targeted starvation) or rotate keys.
/// Fix: make the trusted header an explicit setting (`rpc_proxy_client_header`) and
/// ignore the others, or refuse requests whose key header is missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_x_real_ip_proxy_lets_client_choose_its_bucket() {
    let p = proxied().await;
    for _ in 0..12 {
        // attacker 203.0.113.66 (X-Real-IP set by the proxy) adds XFF = victim
        status(
            p,
            "X-Real-IP: 203.0.113.66\r\nX-Forwarded-For: 198.51.100.9\r\n",
        )
        .await;
    }
    let st = status(p, "X-Real-IP: 198.51.100.9\r\n").await;
    assert!(st.contains(" 429"), "victim starved by a spoofed key: {st}");
    let st = status(p, "X-Real-IP: 203.0.113.66\r\n").await;
    assert!(!st.contains(" 429"), "attacker's real key untouched: {st}");
}

/// FINDING E3-c (LOW-MED, newly public in proxied mode): the per-client table refuses
/// every *new* key once `max_clients` keys hold non-full buckets, and each refused new
/// key first scans the whole table under its mutex. Keys are /64 for IPv6, so one /48
/// supplies 65,536 keys = the default `max_clients`. Holding the table full needs a
/// request per key per refill period (`burst / per_sec`, 5 s by default). The
/// operator's proxy limits are then the only bound. Fix: evict the least-recently-used
/// entry instead of refusing (or key IPv6 by /48 once a /64 table is crowded), and add a
/// global proxied-request budget.
#[test]
fn finding_full_client_table_refuses_new_clients() {
    let l = RateLimiter::new(RateConfig {
        burst: 5,
        per_sec: 1,
        max_clients: 64,
    });
    let now = Instant::now();
    for i in 0..64u16 {
        let a: IpAddr = format!("2001:db8:77:{i:x}::1").parse().unwrap();
        assert!(l.check_at(a, 1, now).is_ok());
    }
    let honest: IpAddr = "198.51.100.20".parse().unwrap();
    assert!(
        l.check_at(honest, 1, now).is_err(),
        "a new honest client is refused while one /48 holds the table"
    );
    // After a full refill the stale entries are pruned and the honest client gets in.
    assert!(l.check_at(honest, 1, now + Duration::from_secs(6)).is_ok());
}

mod cost {
    use bbc_adversarial::*;
    use bbc_node::chain::max_cost;
    use bbc_runtime::{modules, session};
    use bbc_state::MemoryState;
    use bbc_types::encode::Canonical;
    use bbc_types::{Action, Address, TxBody};

    /// 8c2d428 guard: the maturity helper now signs `max_storage_deposit = 0` for plain
    /// transfers. That is only harmless if `max_cost` is exactly fee cap + value + deposit
    /// cap (so the change removes a term the helper never meant to test). Pin the formula,
    /// including a session EXECUTE whose inner transfer counts.
    #[test]
    fn max_cost_is_fee_cap_plus_outflow_plus_deposit_cap() {
        let s = MemoryState::default();
        let u = user(1);
        for dep in [0u128, 1, 10u128.pow(22)] {
            let b = TxBody {
                max_storage_deposit: dep,
                ..body(u.addr, 0, transfer(Address([9; 32]), 777))
            };
            let t = sign(&u, &b, true);
            let fee = u128::from(b.gas_limit) * b.max_fee_per_gas;
            assert_eq!(max_cost(&s, &t), Some(fee + 777 + dep));
        }
        let inner = transfer(Address([9; 32]), 5_000);
        let mut p = [3u8; 32].to_vec();
        p.extend(inner.to_canonical_bytes());
        let b = TxBody {
            max_storage_deposit: 11,
            ..body(
                u.addr,
                0,
                Action::Native {
                    module: modules::AUTH,
                    method: session::methods::EXECUTE,
                    args: p,
                },
            )
        };
        let t = sign(&u, &b, true);
        let fee = u128::from(b.gas_limit) * b.max_fee_per_gas;
        assert_eq!(max_cost(&s, &t), Some(fee + 5_000 + 11));
        // Overflow is None, never a wrap.
        let b = TxBody {
            max_storage_deposit: u128::MAX,
            ..body(u.addr, 0, transfer(Address([9; 32]), 1))
        };
        assert_eq!(max_cost(&s, &sign(&u, &b, true)), None);
    }
}
