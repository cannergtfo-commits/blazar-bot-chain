//! HTTP server: JSON-RPC at `POST /rpc`, REST under `/v1`, SSE at `/v1/events`, generated
//! docs at `/openrpc.json`, `/openapi.json`, `/llms.txt`, `/agent.md`.
//!
//! Hardening:
//! * binds `127.0.0.1:8645` by default and refuses a non-loopback address unless
//!   `allow_public_bind` is set; `bbc-node` does not set it (docs/NODE.md "Public RPC":
//!   proxied-listener mode behind a same-host proxy).
//!   Loopback privileges (admin, peer list, mining methods and budget) are keyed on the
//!   TCP peer address, so a same-host proxy makes every remote client loopback. Two
//!   layers: a request carrying any [`FORWARDING_HEADERS`] entry is never local (HoS F2,
//!   E2R-c; a safety net, since a header-less path is local again; the first such
//!   request also latches the listener's loopback privileges off until restart), and
//!   [`ServerConfig::trust_loopback`] `= false` turns loopback privileges off for the
//!   whole listener (proxied-listener mode, HoS E2R-a; fail-closed). Relayed requests use
//!   their own rate buckets, never the operator's (E2R-b);
//! * body limit (413), JSON content type required on POST (forces a CORS preflight, which
//!   fails because no CORS headers are sent: blocks browser CSRF against localhost);
//! * global concurrency limit, per-request timeout, backend work on the blocking pool;
//! * per-client rate limit charged with the full request cost before any work;
//! * admin only when the listener is loopback AND the peer is loopback AND the
//!   `x-bbc-admin-token` header matches (constant-time); otherwise admin methods look like
//!   unknown methods;
//! * the `Host` header must be `localhost`, `127.0.0.1`, `[::1]`, or an operator-configured
//!   name (DNS-rebinding guard), on loopback AND public listeners; a public bind is refused
//!   unless at least one host name is configured (`allowed_hosts`).

use crate::api::{Api, ApiConfig, Caller, RpcError};
use crate::backend::StateBackend;
use crate::ratelimit::{RateConfig, RateLimiter};
use crate::{docs, errors, jsonrpc, method, rest};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method as HttpMethod, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Header carrying the admin token.
pub const ADMIN_HEADER: &str = "x-bbc-admin-token";

/// Server configuration.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// Listen address.
    pub bind: SocketAddr,
    /// Permit a non-loopback bind.
    pub allow_public_bind: bool,
    /// Max request body bytes.
    pub max_body: usize,
    /// Max in-flight requests.
    pub max_concurrency: usize,
    /// Per-request timeout.
    pub timeout: Duration,
    /// Rate limiter (every caller, every method).
    pub rate: RateConfig,
    /// Separate budget for requests made up only of `bbc_getWork` / `bbc_submitWork` from a
    /// loopback peer on a loopback listener (a local miner). `None` (default): those
    /// requests use `rate` like everything else. Remote callers always use `rate`.
    pub mining_rate: Option<RateConfig>,
    /// Dispatcher config (writes on/off).
    pub api: ApiConfig,
    /// Admin token; `None` disables admin methods entirely. Never logged.
    pub admin_token: Option<String>,
    /// Max concurrent SSE streams.
    pub max_sse: usize,
    /// Max SSE stream lifetime.
    pub sse_max_lifetime: Duration,
    /// SSE head poll interval.
    pub sse_poll: Duration,
    /// Extra hostnames accepted in addition to localhost / 127.0.0.1 / [::1] (DNS-rebinding
    /// allowlist). Compared as hostnames, without a port. **Required (non-empty) for a
    /// public bind**: the node refuses to start without it.
    pub allowed_hosts: Vec<String>,
    /// Grant loopback privileges (admin with the token, `rpc_peer_list`, mining methods,
    /// the mining budget) to header-less loopback callers on a loopback listener. `false`
    /// (proxied-listener mode, HoS E2R-a): **no caller on this listener is ever local**,
    /// whatever its headers; the operator uses a second loopback listener with this on.
    /// Requests from loopback are then keyed by the forwarded client address for rate
    /// limiting (E2R-b).
    pub trust_loopback: bool,
    /// Header whose value keys the proxied rate bucket (HoS E3-b). Lower-case HTTP name.
    /// Default `x-forwarded-for` (right-most entry, the one a correctly configured proxy
    /// appends). Other forwarding headers are ignored for the key. An `X-Real-IP`-only
    /// proxy must set this to `x-real-ip`; leaving the default lets a client-supplied
    /// `X-Forwarded-For` choose the bucket.
    pub proxy_client_header: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 8645)),
            allow_public_bind: false,
            max_body: 512 * 1024,
            max_concurrency: 256,
            timeout: Duration::from_secs(10),
            rate: RateConfig::default(),
            mining_rate: None,
            api: ApiConfig::default(),
            admin_token: None,
            max_sse: 64,
            sse_max_lifetime: Duration::from_secs(3600),
            sse_poll: Duration::from_secs(1),
            allowed_hosts: Vec::new(),
            trust_loopback: true,
            proxy_client_header: DEFAULT_PROXY_CLIENT_HEADER.into(),
        }
    }
}

/// Startup errors.
#[derive(Debug)]
pub enum ServerError {
    /// Non-loopback bind without `allow_public_bind`.
    PublicBindRefused,
    /// Non-loopback bind without a configured `Host` allowlist.
    PublicBindNeedsAllowedHosts,
    /// Admin token shorter than 32 bytes.
    WeakAdminToken,
    /// I/O.
    Io(std::io::Error),
}

impl std::fmt::Display for ServerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServerError::PublicBindRefused => {
                f.write_str("refusing non-loopback bind (set allow_public_bind)")
            }
            ServerError::PublicBindNeedsAllowedHosts => f.write_str(
                "a public bind needs at least one allowed Host name (set allowed_hosts)",
            ),
            ServerError::WeakAdminToken => f.write_str("admin token must be at least 32 bytes"),
            ServerError::Io(e) => write!(f, "io: {e}"),
        }
    }
}

impl std::error::Error for ServerError {}

/// Hostname of a `Host` header value (`name`, `name:port`, `[::1]`, `[::1]:port`).
fn hostname_of(host: &str) -> Option<&str> {
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'/' || b == b'@' || b == b'\\')
    {
        return None;
    }
    if let Some(rest) = host.strip_prefix('[') {
        let (addr, tail) = rest.split_once(']')?;
        if addr.is_empty() {
            return None;
        }
        if tail.is_empty() {
            return Some(addr);
        }
        let port = tail.strip_prefix(':')?;
        port.parse::<u16>().ok()?;
        return Some(addr);
    }
    match host.rsplit_once(':') {
        Some((name, port))
            if !name.is_empty() && !name.contains(':') && port.parse::<u16>().is_ok() =>
        {
            Some(name)
        }
        None if !host.contains(':') => Some(host),
        _ => None,
    }
}

/// Whether `Host` is a loopback name or in `extra` (hostnames, no port, case-insensitive).
/// A missing or malformed header is rejected.
pub fn host_allowed(host: Option<&HeaderValue>, extra: &[String]) -> bool {
    let Some(raw) = host.and_then(|v| v.to_str().ok()).and_then(hostname_of) else {
        return false;
    };
    let name = raw.trim_end_matches('.').to_ascii_lowercase();
    if name == "localhost" || name == "127.0.0.1" || name == "::1" {
        return true;
    }
    extra.iter().any(|e| {
        let e = e
            .trim()
            .trim_end_matches('.')
            .trim_matches(['[', ']'])
            .to_ascii_lowercase();
        !e.is_empty() && e == name
    })
}

async fn dns_rebind_guard(State(s): State<AppState>, req: Request, next: Next) -> Response {
    if !host_allowed(req.headers().get(header::HOST), &s.allowed_hosts) {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(req).await
}

/// Validate a configuration before binding.
pub fn check_config(cfg: &ServerConfig) -> Result<(), ServerError> {
    if !cfg.bind.ip().is_loopback() && !cfg.allow_public_bind {
        return Err(ServerError::PublicBindRefused);
    }
    if !cfg.bind.ip().is_loopback() && !cfg.allowed_hosts.iter().any(|h| !h.trim().is_empty()) {
        return Err(ServerError::PublicBindNeedsAllowedHosts);
    }
    if cfg.admin_token.as_ref().is_some_and(|t| t.len() < 32) {
        return Err(ServerError::WeakAdminToken);
    }
    Ok(())
}

/// Refusals since the last rate-limit log line (at most one line per 10 s).
#[derive(Debug, Default)]
struct LimitLog {
    last: Option<std::time::Instant>,
    general: u64,
    mining: u64,
}

#[derive(Clone)]
struct AppState {
    api: Api,
    limiter: Arc<RateLimiter>,
    mining_limiter: Option<Arc<RateLimiter>>,
    /// Requests relayed by a proxy (forwarding header, or any loopback request on a
    /// proxied listener) never share the operator's general bucket (E2R-b).
    proxied_limiter: Arc<RateLimiter>,
    limit_log: Arc<std::sync::Mutex<LimitLog>>,
    admin_token: Option<Arc<[u8]>>,
    loopback_listener: bool,
    trust_loopback: bool,
    proxy_client_header: String,
    /// WARN when forwarding headers arrive on a trust-loopback listener (E3-a): last
    /// log time and count since then.
    proxy_on_trusted: Arc<std::sync::Mutex<(Option<std::time::Instant>, u64)>>,
    /// Fail-closed latch (pre-beta, HoS E2R-a/E3-a residual): set the first time a
    /// request with a forwarding header reaches this trust-loopback listener. A proxy is
    /// then known to be in front of it, and header-less requests through that proxy are
    /// indistinguishable from the operator's own, so from then on (until restart) no
    /// request on this listener gets loopback privileges.
    proxy_latched: Arc<std::sync::atomic::AtomicBool>,
    /// WARN when a proxied listener never sees the configured client-address header
    /// (E4-f): last log time and count since then.
    missing_proxy_header: Arc<std::sync::Mutex<(Option<std::time::Instant>, u64)>>,
    sse: Arc<Semaphore>,
    timeout: Duration,
    sse_max_lifetime: Duration,
    sse_poll: Duration,
    docs: Arc<Docs>,
    allowed_hosts: Arc<[String]>,
}

struct Docs {
    openrpc: String,
    openapi: String,
    llms: String,
    agent: String,
}

/// Proxy / CDN forwarding headers: the presence of any (any value) marks a relayed
/// request (HoS F2, E2R-c). A safety net only: a proxy path that adds none of them is
/// indistinguishable from a local call, which is why a proxied listener runs with
/// [`ServerConfig::trust_loopback`] off.
pub const FORWARDING_HEADERS: &[&str] = &[
    "forwarded",
    "x-forwarded-for",
    "x-real-ip",
    "via",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-forwarded-server",
    "x-original-forwarded-for",
    "cf-connecting-ip",
    "true-client-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    "fastly-client-ip",
];

fn forwarded(headers: &HeaderMap) -> bool {
    FORWARDING_HEADERS.iter().any(|h| headers.contains_key(*h))
}

/// Headers that can carry a client address for the proxied rate-limit key (E3-b).
pub const PROXY_CLIENT_HEADERS: &[&str] = &[
    "x-forwarded-for",
    "x-real-ip",
    "forwarded",
    "x-original-forwarded-for",
    "cf-connecting-ip",
    "true-client-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    "fastly-client-ip",
];

/// Default [`ServerConfig::proxy_client_header`].
pub const DEFAULT_PROXY_CLIENT_HEADER: &str = "x-forwarded-for";

/// Canonical lower-case name, or `None` if `name` is not a client-address header.
pub fn parse_proxy_client_header(name: &str) -> Option<&'static str> {
    let s = name.trim().to_ascii_lowercase();
    PROXY_CLIENT_HEADERS.iter().copied().find(|h| *h == s)
}

fn header_ip(s: &str) -> Option<std::net::IpAddr> {
    let s = s.trim().trim_matches('"');
    if let Ok(a) = s.parse::<std::net::IpAddr>() {
        return Some(a);
    }
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Some(sa.ip());
    }
    s.trim_start_matches('[')
        .split(']')
        .next()
        .and_then(|x| x.parse().ok())
}

fn last_header(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .next_back()
        .map(str::to_string)
}

/// The client address from the *configured* proxy header only (E3-b). For
/// `x-forwarded-for` / `x-original-forwarded-for` this is the right-most entry (the one
/// a correctly configured proxy appends). For `Forwarded` it is the last `for=`. Other
/// headers are taken as a single IP. Only used as a rate-limit key; never for privileges.
fn forwarded_client(headers: &HeaderMap, which: &str) -> Option<std::net::IpAddr> {
    let which = parse_proxy_client_header(which).unwrap_or(DEFAULT_PROXY_CLIENT_HEADER);
    let v = last_header(headers, which)?;
    if which == "x-forwarded-for" || which == "x-original-forwarded-for" {
        return v.rsplit(',').next().and_then(header_ip);
    }
    if which == "forwarded" {
        let elem = v.rsplit(',').next()?;
        return elem.split(';').find_map(|kv| {
            let (k, val) = kv.split_once('=')?;
            k.trim()
                .eq_ignore_ascii_case("for")
                .then(|| header_ip(val))
                .flatten()
        });
    }
    header_ip(&v)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl AppState {
    /// Charge `cost` to the right budget: the mining budget only for a mining-only request
    /// from a loopback peer on a loopback listener (when configured); else the general one.
    fn charge(
        &self,
        peer: SocketAddr,
        headers: &HeaderMap,
        cost: u32,
        mining_only: bool,
    ) -> Result<(), Duration> {
        let local = self.is_local(peer, headers);
        if self.trust_loopback && forwarded(headers) {
            self.note_proxy_on_trusted();
        }
        let forwarded_ip = if self.trust_loopback {
            None
        } else {
            let ip = forwarded_client(headers, &self.proxy_client_header);
            if ip.is_none() {
                // Missing, present-but-empty, or unparsable: shared peer bucket (E4-e)
                // and a rate-limited WARN (E4-f).
                self.note_missing_proxy_header();
            }
            ip
        };
        let proxied = peer.ip().is_loopback() && (forwarded(headers) || !self.trust_loopback);
        let (lim, mining, key) = match &self.mining_limiter {
            Some(m) if local && mining_only => (m, true, peer.ip()),
            _ if proxied => {
                // Proxied listener: the configured header keys the bucket (E3-b);
                // unparsable / missing: one shared bucket. Default (trust-loopback)
                // listener: one "proxied" bucket, apart from the operator's.
                let key = if self.trust_loopback {
                    peer.ip()
                } else {
                    forwarded_ip.unwrap_or(peer.ip())
                };
                (&self.proxied_limiter, false, key)
            }
            _ => (&self.limiter, false, peer.ip()),
        };
        let r = lim.check(key, cost);
        if r.is_err() {
            self.note_limited(mining);
        }
        r
    }

    fn note_limited(&self, mining: bool) {
        let mut l = self.limit_log.lock().unwrap_or_else(|e| e.into_inner());
        if mining {
            l.mining = l.mining.saturating_add(1);
        } else {
            l.general = l.general.saturating_add(1);
        }
        let now = std::time::Instant::now();
        if l.last
            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(10))
        {
            tracing::warn!(
                target: "bbc_rpc",
                refused_general = l.general,
                refused_mining = l.mining,
                "RPC rate limit hit (counts since the last report)"
            );
            l.last = Some(now);
            l.general = 0;
            l.mining = 0;
        }
    }

    /// Rate-limited WARN (first time, then at most once per 10 s) when a forwarding
    /// header arrives on a `trust_loopback` listener: a proxy is in front of a listener
    /// that still grants loopback privileges to header-less requests (HoS E3-a).
    fn note_proxy_on_trusted(&self) {
        let mut g = self
            .proxy_on_trusted
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.1 = g.1.saturating_add(1);
        let now = std::time::Instant::now();
        if g.0
            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(10))
        {
            tracing::warn!(
                target: "bbc_rpc",
                seen = g.1,
                "a proxy is in front of a trust-loopback listener; set rpc_trust_loopback = false and use rpc_operator_bind"
            );
            g.0 = Some(now);
            g.1 = 0;
        }
    }

    /// Rate-limited WARN (first time, then at most once per 10 s) when a proxied
    /// listener receives a request with a missing, empty, or unparsable
    /// `rpc_proxy_client_header`. Those requests share one bucket (the TCP peer)
    /// (HoS E4-f / E4-e).
    fn note_missing_proxy_header(&self) {
        let mut g = self
            .missing_proxy_header
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.1 = g.1.saturating_add(1);
        let now = std::time::Instant::now();
        if g.0
            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(10))
        {
            tracing::warn!(
                target: "bbc_rpc",
                seen = g.1,
                header = self.proxy_client_header.as_str(),
                "proxied listener saw no usable rpc_proxy_client_header; all such clients share one bucket"
            );
            g.0 = Some(now);
            g.1 = 0;
        }
    }

    /// Loopback privileges: only with `trust_loopback` on (never on a proxied listener,
    /// HoS E2R-a), on a loopback listener, from a loopback peer, without any proxy
    /// forwarding header ([`FORWARDING_HEADERS`]; HoS F2 / E2R-c). Mining, admin,
    /// `rpc_peer_list` and the mining rate budget are refused otherwise, whatever the
    /// header values say (they are never trusted as a client address for privileges).
    ///
    /// Fail-closed latch: once any forwarding-header request has reached this
    /// trust-loopback listener, a proxy is known to be in front of it and nothing on it is
    /// local again until restart (an ERROR is logged once). The operator then moves to
    /// `rpc_trust_loopback = false` + `rpc_operator_bind`.
    fn is_local(&self, peer: SocketAddr, headers: &HeaderMap) -> bool {
        use std::sync::atomic::Ordering;
        if !self.trust_loopback {
            return false;
        }
        if forwarded(headers) {
            if !self.proxy_latched.swap(true, Ordering::SeqCst) {
                tracing::error!(
                    target: "bbc_rpc",
                    "a proxy is in front of this trust-loopback RPC listener: loopback privileges (mining, peer list, admin) are now OFF on it until restart; set rpc_trust_loopback = false and use rpc_operator_bind"
                );
            }
            return false;
        }
        !self.proxy_latched.load(Ordering::SeqCst)
            && self.loopback_listener
            && peer.ip().is_loopback()
    }

    fn caller(&self, peer: SocketAddr, headers: &HeaderMap) -> Caller {
        let admin = self.is_local(peer, headers)
            && match (&self.admin_token, headers.get(ADMIN_HEADER)) {
                (Some(t), Some(h)) => ct_eq(t, h.as_bytes()),
                _ => false,
            };
        Caller {
            admin,
            loopback: self.is_local(peer, headers),
            forwarded: forwarded(headers),
        }
    }
}

/// Build the router. `listener` is the address actually bound (decides admin eligibility).
pub fn router(backend: Arc<dyn StateBackend>, cfg: &ServerConfig, listener: SocketAddr) -> Router {
    let state = AppState {
        api: Api::new(backend, cfg.api),
        limiter: Arc::new(RateLimiter::new(cfg.rate)),
        mining_limiter: cfg.mining_rate.map(|r| Arc::new(RateLimiter::new(r))),
        proxied_limiter: Arc::new(RateLimiter::new(cfg.rate)),
        limit_log: Arc::new(std::sync::Mutex::new(LimitLog::default())),
        admin_token: cfg.admin_token.as_ref().map(|t| Arc::from(t.as_bytes())),
        loopback_listener: listener.ip().is_loopback(),
        trust_loopback: cfg.trust_loopback,
        proxy_client_header: parse_proxy_client_header(&cfg.proxy_client_header)
            .unwrap_or(DEFAULT_PROXY_CLIENT_HEADER)
            .to_string(),
        proxy_on_trusted: Arc::new(std::sync::Mutex::new((None, 0))),
        proxy_latched: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        missing_proxy_header: Arc::new(std::sync::Mutex::new((None, 0))),
        sse: Arc::new(Semaphore::new(cfg.max_sse)),
        timeout: cfg.timeout,
        sse_max_lifetime: cfg.sse_max_lifetime,
        sse_poll: cfg.sse_poll,
        allowed_hosts: Arc::from(cfg.allowed_hosts.clone()),
        docs: Arc::new(Docs {
            openrpc: docs::openrpc().to_string(),
            openapi: docs::openapi().to_string(),
            llms: docs::llms_txt(),
            agent: docs::agent_md(),
        }),
    };
    Router::new()
        .route("/rpc", post(rpc_handler))
        .route("/v1/events", get(sse_handler))
        .route("/health", get(|| async { "ok" }))
        .route(
            "/openrpc.json",
            get(
                |State(s): State<AppState>| async move { doc(&s.docs.openrpc, "application/json") },
            ),
        )
        .route(
            "/openapi.json",
            get(
                |State(s): State<AppState>| async move { doc(&s.docs.openapi, "application/json") },
            ),
        )
        .route(
            "/llms.txt",
            get(|State(s): State<AppState>| async move {
                doc(&s.docs.llms, "text/plain; charset=utf-8")
            }),
        )
        .route(
            "/agent.md",
            get(|State(s): State<AppState>| async move {
                doc(&s.docs.agent, "text/markdown; charset=utf-8")
            }),
        )
        .fallback(rest_handler)
        .with_state(state.clone())
        .layer(DefaultBodyLimit::max(cfg.max_body))
        .layer(tower::limit::ConcurrencyLimitLayer::new(
            cfg.max_concurrency,
        ))
        // Outermost: reject rebound Host headers before doing any work.
        .layer(middleware::from_fn_with_state(state, dns_rebind_guard))
}

fn doc(body: &str, ct: &'static str) -> Response {
    (
        [(header::CONTENT_TYPE, HeaderValue::from_static(ct))],
        body.to_string(),
    )
        .into_response()
}

fn json_response(status: StatusCode, v: &Value) -> Response {
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        v.to_string(),
    )
        .into_response()
}

fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
}

fn rate_limited(retry: Duration) -> RpcError {
    RpcError {
        code: errors::RATE_LIMITED,
        message: "rate limited",
        data: Some(
            json!({ "retry_after_ms": u64::try_from(retry.as_millis()).unwrap_or(u64::MAX) }),
        ),
    }
}

fn retry_header(retry: Duration) -> (header::HeaderName, HeaderValue) {
    let secs = retry.as_secs().saturating_add(1);
    (header::RETRY_AFTER, HeaderValue::from(secs))
}

async fn blocking<T: Send + 'static>(
    timeout: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, RpcError> {
    match tokio::time::timeout(timeout, tokio::task::spawn_blocking(f)).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(_)) => Err(RpcError::new(errors::INTERNAL, "internal error")),
        Err(_) => Err(RpcError::new(errors::UNAVAILABLE, "timeout")),
    }
}

async fn rpc_handler(
    State(s): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_json(&headers) {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let req = match jsonrpc::parse(&body) {
        Ok(r) => r,
        Err(e) => {
            // Still charge one token so malformed floods are limited too.
            if let Err(retry) = s.charge(peer, &headers, 1, false) {
                let e =
                    json!({ "jsonrpc": "2.0", "id": null, "error": rate_limited(retry).to_json() });
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    [retry_header(retry)],
                    e.to_string(),
                )
                    .into_response();
            }
            return json_response(StatusCode::OK, &e);
        }
    };
    if let Err(retry) = s.charge(
        peer,
        &headers,
        jsonrpc::cost(&req),
        jsonrpc::mining_only(&req),
    ) {
        let e = json!({ "jsonrpc": "2.0", "id": null, "error": rate_limited(retry).to_json() });
        let mut r = json_response(StatusCode::TOO_MANY_REQUESTS, &e);
        let (k, v) = retry_header(retry);
        r.headers_mut().insert(k, v);
        return r;
    }
    let caller = s.caller(peer, &headers);
    let api = s.api.clone();
    match blocking(s.timeout, move || jsonrpc::execute(&api, req, caller)).await {
        Ok(Some(v)) => json_response(StatusCode::OK, &v),
        Ok(None) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => json_response(
            StatusCode::OK,
            &json!({ "jsonrpc": "2.0", "id": null, "error": e.to_json() }),
        ),
    }
}

/// HTTP status for an API error on the REST surface.
pub fn http_status(e: &RpcError) -> StatusCode {
    match e.code {
        errors::INVALID_PARAMS | errors::INVALID_REQUEST | errors::PARSE_ERROR => {
            StatusCode::BAD_REQUEST
        }
        errors::NOT_FOUND | errors::METHOD_NOT_FOUND => StatusCode::NOT_FOUND,
        errors::RATE_LIMITED => StatusCode::TOO_MANY_REQUESTS,
        errors::WRITES_DISABLED => StatusCode::FORBIDDEN,
        errors::UNAVAILABLE | errors::BUSY => StatusCode::SERVICE_UNAVAILABLE,
        errors::TX_REJECTED => StatusCode::UNPROCESSABLE_ENTITY,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn rest_error(e: &RpcError) -> Response {
    json_response(http_status(e), &json!({ "error": e.to_json() }))
}

/// Review W3R5-a: charge one token on REST request-shape errors, matching
/// JSON-RPC's parse-error charge, so a flood of 400/415s is still limited.
/// Returns `None` if the charge succeeded (caller then returns the 400/415);
/// `Some` is the 429 response when the bucket is empty.
fn rest_charge_one(s: &AppState, peer: SocketAddr, headers: &HeaderMap) -> Option<Response> {
    if let Err(retry) = s.charge(peer, headers, 1, false) {
        let mut r = rest_error(&rate_limited(retry));
        let (k, v) = retry_header(retry);
        r.headers_mut().insert(k, v);
        return Some(r);
    }
    None
}

fn rest_reject(s: &AppState, peer: SocketAddr, headers: &HeaderMap, e: RpcError) -> Response {
    if let Some(r) = rest_charge_one(s, peer, headers) {
        return r;
    }
    rest_error(&e)
}

async fn rest_handler(
    State(s): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    verb: HttpMethod,
    uri: Uri,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(route) = rest::resolve(verb.as_str(), uri.path()) else {
        return rest_error(&RpcError::new(errors::METHOD_NOT_FOUND, "no such route"));
    };
    let m = route.method;
    let mining = crate::api::LOOPBACK_ONLY.contains(&m.name);
    let mut params: Map<String, Value> = route.path_params;
    if verb == HttpMethod::POST {
        if !query.is_empty() {
            return rest_reject(
                &s,
                peer,
                &headers,
                RpcError::new(
                    errors::INVALID_REQUEST,
                    "POST parameters go in the JSON body",
                ),
            );
        }
        if !body.is_empty() {
            if !is_json(&headers) {
                if let Some(r) = rest_charge_one(&s, peer, &headers) {
                    return r;
                }
                return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
            }
            let Ok(Value::Object(b)) = serde_json::from_slice::<Value>(&body) else {
                return rest_reject(
                    &s,
                    peer,
                    &headers,
                    RpcError::new(errors::INVALID_REQUEST, "body must be a JSON object"),
                );
            };
            for (k, v) in b {
                if params.insert(k, v).is_some() {
                    return rest_reject(
                        &s,
                        peer,
                        &headers,
                        RpcError::new(errors::INVALID_PARAMS, "parameter given twice"),
                    );
                }
            }
        }
    } else {
        if !body.is_empty() {
            return rest_reject(
                &s,
                peer,
                &headers,
                RpcError::new(errors::INVALID_REQUEST, "GET takes no body"),
            );
        }
        for (k, v) in query {
            if params.insert(k, Value::String(v)).is_some() {
                return rest_reject(
                    &s,
                    peer,
                    &headers,
                    RpcError::new(errors::INVALID_PARAMS, "parameter given twice"),
                );
            }
        }
    }
    // Review W3R4-a: charge after the query/body is assembled so `call_cost` can
    // see `tx` on `GET /v1/fees?tx=` (same 10-token weight as JSON-RPC `bbc_estimateFee`
    // with a `tx`, and as `bbc_simulate`).
    let params_val = Value::Object(params);
    let cost = crate::api::call_cost(m.name, &params_val).unwrap_or(m.cost);
    if let Err(retry) = s.charge(peer, &headers, cost, mining) {
        let mut r = rest_error(&rate_limited(retry));
        let (k, v) = retry_header(retry);
        r.headers_mut().insert(k, v);
        return r;
    }
    let caller = s.caller(peer, &headers);
    let api = s.api.clone();
    let name = m.name;
    match blocking(s.timeout, move || api.call(name, &params_val, caller)).await {
        Ok(Ok(v)) => json_response(StatusCode::OK, &v),
        Ok(Err(e)) | Err(e) => rest_error(&e),
    }
}

/// Max queued SSE events per stream before the slow client is disconnected.
const SSE_PENDING_CAP: usize = 256;
/// Max logs emitted for one head on a filtered SSE stream.
const SSE_LOGS_PER_HEAD: usize = 64;

struct SseState {
    api: Api,
    last: Option<u64>,
    last_id: Option<bbc_types::Hash32>,
    poll: Duration,
    deadline: tokio::time::Instant,
    contract: Option<bbc_types::Address>,
    topic: Option<bbc_types::Hash32>,
    pending: std::collections::VecDeque<Event>,
    overflow: bool,
    _permit: OwnedSemaphorePermit,
}

fn parse_topic(s: &str) -> Option<bbc_types::Hash32> {
    let h = s.strip_prefix("0x").unwrap_or(s);
    if h.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (slot, chunk) in out.iter_mut().zip(h.as_bytes().chunks(2)) {
        let hex = std::str::from_utf8(chunk).ok()?;
        *slot = u8::from_str_radix(hex, 16).ok()?;
    }
    Some(bbc_types::Hash32(out))
}

fn sse_push(st: &mut SseState, ev: Event) {
    if st.pending.len() >= SSE_PENDING_CAP {
        st.overflow = true;
        return;
    }
    st.pending.push_back(ev);
}

async fn sse_handler(
    State(s): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    let cost = method("bbc_subscribe").map_or(5, |m| m.cost);
    // Never the mining budget, so forwarding headers do not matter here.
    if let Err(retry) = s.charge(peer, &HeaderMap::new(), cost, false) {
        let mut r = rest_error(&rate_limited(retry));
        let (k, v) = retry_header(retry);
        r.headers_mut().insert(k, v);
        return r;
    }
    for k in query.keys() {
        if k != "contract" && k != "topic" {
            return rest_error(&RpcError::param("query", "unknown parameter"));
        }
    }
    let network = s.api.backend().params().network;
    let contract = match query.get("contract") {
        None => None,
        Some(c) => match bbc_types::Address::decode(c, network) {
            Ok(a) => Some(a),
            Err(_) => {
                return rest_error(&RpcError::param("contract", "expected a bech32m address"));
            }
        },
    };
    let topic = match query.get("topic") {
        None => None,
        Some(t) => match parse_topic(t) {
            Some(h) => Some(h),
            None => return rest_error(&RpcError::param("topic", "expected 32-byte hex")),
        },
    };
    let Ok(permit) = s.sse.clone().try_acquire_owned() else {
        return rest_error(&RpcError::new(errors::UNAVAILABLE, "too many streams"));
    };
    let st = SseState {
        api: s.api.clone(),
        last: None,
        last_id: None,
        poll: s.sse_poll,
        deadline: tokio::time::Instant::now()
            .checked_add(s.sse_max_lifetime)
            .unwrap_or_else(tokio::time::Instant::now),
        contract,
        topic,
        pending: std::collections::VecDeque::new(),
        overflow: false,
        _permit: permit,
    };
    let stream = futures_util::stream::unfold(st, |mut st| async move {
        loop {
            if st.overflow {
                return None;
            }
            if let Some(ev) = st.pending.pop_front() {
                return Some((Ok::<Event, Infallible>(ev), st));
            }
            if tokio::time::Instant::now() >= st.deadline {
                return None;
            }
            let backend = st.api.backend().clone();
            let head = tokio::task::spawn_blocking({
                let backend = backend.clone();
                move || backend.head()
            })
            .await
            .ok()?;
            let height_changed = st.last != Some(head.height);
            let id_changed = st.last_id != Some(head.id);
            if height_changed || id_changed {
                if let (Some(prev_h), Some(prev_id)) = (st.last, st.last_id)
                    && (head.height < prev_h || (head.height == prev_h && head.id != prev_id))
                {
                    let data = json!({
                        "type": "reorg",
                        "from_height": prev_h,
                        "from_id": prev_id.to_hex(),
                        "to_height": head.height,
                        "to_id": head.id.to_hex(),
                    });
                    sse_push(
                        &mut st,
                        Event::default().event("reorg").data(data.to_string()),
                    );
                }
                st.last = Some(head.height);
                st.last_id = Some(head.id);
                let data = json!({
                    "type": "head",
                    "height": head.height,
                    "id": head.id.to_hex(),
                    "base_fee": head.base_fee.to_string(),
                    "gas_used": head.gas_used,
                    "timestamp": head.timestamp,
                });
                sse_push(
                    &mut st,
                    Event::default().event("head").data(data.to_string()),
                );
                if (st.contract.is_some() || st.topic.is_some()) && head.height > 0 {
                    let q = crate::backend::LogQuery {
                        from_height: head.height,
                        to_height: head.height,
                        start: crate::backend::LogPos {
                            height: head.height,
                            tx: 0,
                            log: 0,
                        },
                        contract: st.contract,
                        topic: st.topic,
                        limit: SSE_LOGS_PER_HEAD,
                    };
                    if let Ok(page) = backend.logs(&q) {
                        for log in page.items.into_iter().take(SSE_LOGS_PER_HEAD) {
                            let data = serde_json::to_value(&log).unwrap_or(json!({}));
                            sse_push(
                                &mut st,
                                Event::default().event("log").data(data.to_string()),
                            );
                        }
                    }
                }
                continue;
            }
            tokio::time::sleep(st.poll).await;
        }
    });
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

/// Bind and serve until the process exits.
pub async fn serve(backend: Arc<dyn StateBackend>, cfg: ServerConfig) -> Result<(), ServerError> {
    check_config(&cfg)?;
    let listener = tokio::net::TcpListener::bind(cfg.bind)
        .await
        .map_err(ServerError::Io)?;
    let local = listener.local_addr().map_err(ServerError::Io)?;
    let app = router(backend, &cfg, local);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .map_err(ServerError::Io)
}

#[cfg(test)]
mod tests {
    use super::host_allowed;
    use axum::http::HeaderValue;

    fn hv(s: &str) -> HeaderValue {
        HeaderValue::from_str(s).unwrap()
    }

    #[test]
    fn host_allowlist_loopback_and_configured() {
        let extra = vec!["bbc.local".to_string()];
        assert!(!host_allowed(None, &[]));
        for ok in [
            "localhost",
            "localhost:8645",
            "LocalHost",
            "127.0.0.1",
            "127.0.0.1:80",
            "[::1]",
            "[::1]:8645",
            "localhost.",
        ] {
            assert!(host_allowed(Some(&hv(ok)), &[]), "{ok}");
        }
        assert!(host_allowed(Some(&hv("bbc.local")), &extra));
        assert!(host_allowed(Some(&hv("BBC.LOCAL:443")), &extra));
        for bad in [
            "evil.example",
            "localhost.evil.example",
            "127.0.0.1.nip.io",
            "[::1]x",
            "localhost:",
            "localhost:99999",
            "user@localhost",
            "http://localhost",
            "::1", // unbracketed IPv6 is not a valid Host
            "0.0.0.0",
        ] {
            assert!(!host_allowed(Some(&hv(bad)), &extra), "{bad}");
        }
    }
}
