//! The loopback web server: one guard in front of every request, a handful of routes.
//!
//! Security model (docs/MINER-APP.md, "What the app protects"):
//!
//! * binds `127.0.0.1` only; nothing on the LAN or internet can connect;
//! * **DNS rebinding**: every request (pages included) must carry `Host:
//!   127.0.0.1:<port>` or `localhost:<port>`;
//! * **CSRF / other web pages**: every `/api/` call needs the random per-launch token in
//!   the `X-BBC-Token` header (256 random bits, constant-time compare, never in a cookie,
//!   delivered in the URL *fragment* so it is not sent to the server or in Referer);
//!   POSTs additionally need `Content-Type: application/json` (forces a CORS preflight,
//!   which this server never grants), a matching `Origin` when one is sent, and
//!   `Sec-Fetch-Site: same-origin` when the browser sends it;
//! * a strict CSP (no inline script, no remote anything), `no-store`, `nosniff`;
//! * no wallet, signing or file endpoints exist: the API can create a wallet (the key goes
//!   to an encrypted file and is never returned) and pick an address, nothing else.
//!
//! All routing is in [`App::handle`], behind [`check_request`], so a route cannot be
//! added without the guard.

use crate::chain::{self, NodeView};
use crate::miner::{RunState, Supervisor};
use crate::settings::{self, Settings};
use crate::{VERSION, wallet};
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use bbc_crypto::Network;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const INDEX_HTML: &str = include_str!("../assets/index.html");
const APP_JS: &str = include_str!("../assets/app.js");
const APP_CSS: &str = include_str!("../assets/app.css");
const FAVICON: &str = include_str!("../assets/favicon.svg");

/// Largest request body.
const MAX_BODY: usize = 16 * 1024;
/// The node is only polled while the page is open (it polls `/api/state` every second).
const POLL_WHILE_SEEN: Duration = Duration::from_secs(20);

/// Constant-time byte comparison (length is not secret).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// Allowed `Host` values for `port`.
fn host_ok(h: &HeaderMap, port: u16) -> bool {
    let Some(v) = h.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let v = v.to_ascii_lowercase();
    v == format!("127.0.0.1:{port}") || v == format!("localhost:{port}")
}

fn origin_ok(h: &HeaderMap, port: u16) -> bool {
    match h.get(header::ORIGIN) {
        None => true,
        Some(o) => o.to_str().is_ok_and(|o| {
            o == format!("http://127.0.0.1:{port}") || o == format!("http://localhost:{port}")
        }),
    }
}

/// The request guard. `Ok` means the request may be routed.
pub fn check_request(
    port: u16,
    token: &str,
    method: &Method,
    path: &str,
    h: &HeaderMap,
) -> Result<(), StatusCode> {
    if method != Method::GET && method != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if !host_ok(h, port) {
        return Err(StatusCode::FORBIDDEN);
    }
    if !path.starts_with("/api/") {
        // Static assets are public (they hold no secret) but still Host-checked, and
        // only readable with GET.
        return if method == Method::GET {
            Ok(())
        } else {
            Err(StatusCode::METHOD_NOT_ALLOWED)
        };
    }
    let given = h
        .get("x-bbc-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if token.is_empty() || !ct_eq(given.as_bytes(), token.as_bytes()) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if !origin_ok(h, port) {
        return Err(StatusCode::FORBIDDEN);
    }
    if let Some(site) = h.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && site != "same-origin"
        && site != "none"
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if method == Method::POST {
        let ct = h
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !(ct == "application/json" || ct.starts_with("application/json;")) {
            return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
    }
    Ok(())
}

/// Shared application state.
pub struct App {
    token: String,
    port: u16,
    data: PathBuf,
    settings: Mutex<Settings>,
    sup: Supervisor,
    node: Mutex<NodeView>,
    last_seen: Mutex<Option<Instant>>,
    backends: Mutex<Option<Value>>,
}

fn lk<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct SettingsPatch {
    network: Option<String>,
    node_url: Option<String>,
    backend: Option<String>,
    threads: Option<usize>,
    device: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateWallet {
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UseAddress {
    address: String,
}

type Reply = (StatusCode, Value);

fn ok(v: Value) -> Reply {
    (StatusCode::OK, v)
}
fn err(code: StatusCode, msg: impl Into<String>) -> Reply {
    (code, json!({ "error": msg.into() }))
}
fn bad(msg: impl Into<String>) -> Reply {
    err(StatusCode::BAD_REQUEST, msg)
}

impl App {
    /// Create the app state. `exe` is the executable the miner child is started from.
    pub fn new(port: u16, token: String, data: PathBuf, exe: PathBuf) -> Arc<App> {
        let s = settings::load(&data);
        Arc::new(App {
            token,
            port,
            data,
            settings: Mutex::new(s),
            sup: Supervisor::new(exe),
            node: Mutex::new(NodeView::default()),
            last_seen: Mutex::new(None),
            backends: Mutex::new(None),
        })
    }

    /// Background node poller (only polls while the page is open).
    pub fn spawn_poller(self: &Arc<App>) {
        let me = self.clone();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(1500));
                let seen = lk(&me.last_seen).is_some_and(|t| t.elapsed() < POLL_WHILE_SEEN);
                if !seen {
                    continue;
                }
                let s = lk(&me.settings).clone();
                let Ok(net) = settings::parse_network(&s.network) else {
                    continue;
                };
                let view = chain::poll(&s.node_url, s.address.as_deref(), net);
                *lk(&me.node) = view;
            }
        });
    }

    /// Stop the miner (called when the server ends).
    pub fn shutdown(&self) {
        self.sup.stop();
    }

    /// Handle one HTTP request: guard first, then route.
    pub async fn handle(self: Arc<App>, req: Request<Body>) -> Response<Body> {
        let (parts, body) = req.into_parts();
        let path = parts.uri.path().to_string();
        if let Err(code) =
            check_request(self.port, &self.token, &parts.method, &path, &parts.headers)
        {
            return text(code, code.canonical_reason().unwrap_or("denied"));
        }
        if path.starts_with("/api/") {
            *lk(&self.last_seen) = Some(Instant::now());
            let bytes = match axum::body::to_bytes(body, MAX_BODY).await {
                Ok(b) => b,
                Err(_) => return text(StatusCode::PAYLOAD_TOO_LARGE, "request too large"),
            };
            let query = parts.uri.query().unwrap_or("").to_string();
            let me = self.clone();
            let method = parts.method.clone();
            let r = tokio::task::spawn_blocking(move || me.api(&method, &path, &query, &bytes))
                .await
                .unwrap_or_else(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "internal error"));
            return json_response(r.0, &r.1);
        }
        match path.as_str() {
            "/" | "/index.html" => page("text/html; charset=utf-8", INDEX_HTML),
            "/app.js" => page("text/javascript; charset=utf-8", APP_JS),
            "/app.css" => page("text/css; charset=utf-8", APP_CSS),
            "/favicon.svg" | "/favicon.ico" => page("image/svg+xml", FAVICON),
            _ => text(StatusCode::NOT_FOUND, "not found"),
        }
    }

    fn api(&self, method: &Method, path: &str, query: &str, body: &[u8]) -> Reply {
        let post = *method == Method::POST;
        match (post, path) {
            (false, "/api/state") => ok(self.state_json()),
            (false, "/api/devices") => self.devices(query),
            (true, "/api/settings") => self.update_settings(body),
            (true, "/api/wallet/create") => self.create_wallet(body),
            (true, "/api/address") => self.use_address(body),
            (true, "/api/mine/start") => self.start(),
            (true, "/api/mine/stop") => {
                self.sup.stop();
                ok(json!({ "ok": true }))
            }
            _ => err(StatusCode::NOT_FOUND, "no such endpoint"),
        }
    }

    // ------------------------------------------------------------------ state

    fn state_json(&self) -> Value {
        let s = lk(&self.settings).clone();
        let net = settings::parse_network(&s.network).unwrap_or(Network::Testnet);
        let snap = self.sup.snapshot();
        let node = lk(&self.node).clone();
        let params = chain::params_for(net);
        let running = snap.state == RunState::Running;
        let hashrate = if running { snap.stats.hashrate() } else { 0.0 };
        let hpb = snap
            .stats
            .target
            .as_deref()
            .and_then(chain::hashes_per_block);
        let est = hpb
            .and_then(|h| chain::estimate(hashrate, h, node.reward))
            .map(|e| {
                json!({
                    "secs_per_block": e.secs_per_block,
                    "blocks_per_day": e.blocks_per_day,
                    "bbc_per_day": e.bbc_per_day,
                })
            });
        let wallets: Vec<Value> = wallet::list(&self.data, net)
            .into_iter()
            .map(|w| json!({ "address": w.address, "file": w.file.display().to_string() }))
            .collect();
        let created = s.address.as_ref().and_then(|a| {
            wallet::list(&self.data, net)
                .into_iter()
                .find(|w| &w.address == a)
                .map(|w| w.file.display().to_string())
        });
        let balance = node.balance.map(|b| {
            json!({
                "total": chain::format_bbc(b.total),
                "immature": chain::format_bbc(b.immature),
                "mature": chain::format_bbc(b.mature),
            })
        });
        let (state, exit_code) = match &snap.state {
            RunState::Idle => ("idle", None),
            RunState::Running => ("running", None),
            RunState::Stopped(c) => ("stopped", *c),
        };
        let network_mismatch = node.reachable && node.network != s.network;
        json!({
            "version": VERSION,
            "networks": [
                { "id": "mainnet", "label": "Mainnet", "enabled": false,
                  "note": "Not launched yet: there is no mainnet genesis." },
                { "id": "testnet", "label": "Testnet", "enabled": true,
                  "note": "Test coins have no value and may be reset." },
                { "id": "regtest", "label": "Regtest", "enabled": true,
                  "note": "Private local test chain (CPU only)." },
            ],
            "settings": s,
            "address_mode": match (&s.address, &created) {
                (None, _) => "none",
                (Some(_), Some(_)) => "wallet",
                (Some(_), None) => "receive_only",
            },
            "wallet_file": created,
            "wallets": wallets,
            "cpu_cores": std::thread::available_parallelism().map_or(1, usize::from),
            "miner": {
                "state": state,
                "exit_code": exit_code,
                "message": snap.message,
                "uptime_secs": snap.uptime_secs,
                "hashrate": hashrate,
                "hashes": snap.stats.hashes,
                "found": snap.stats.found,
                "accepted": snap.stats.accepted,
                "stale": snap.stats.stale,
                "invalid": snap.stats.invalid,
                "rejected": snap.stats.stale.saturating_add(snap.stats.invalid),
                "job_height": snap.stats.height,
                "difficulty": hpb,
                "retrying": snap.stats.retrying,
                "last_error": snap.stats.last_error,
                "backend": snap.stats.backend,
                "threads": snap.stats.threads,
            },
            "node": {
                "reachable": node.reachable,
                "error": node.error,
                "network": node.network,
                "network_mismatch": network_mismatch,
                "chain_id": node.chain_id,
                "height": node.height,
                "block_time": node.block_time,
                "reward": chain::format_bbc(node.reward),
                "maturity": params.coinbase_maturity,
            },
            "balance": balance,
            "estimate": est,
            "logs": snap.logs.iter().map(|l| json!({
                "seq": l.seq, "ts": l.ts, "level": l.level, "msg": l.msg,
            })).collect::<Vec<_>>(),
        })
    }

    // --------------------------------------------------------------- settings

    fn update_settings(&self, body: &[u8]) -> Reply {
        let patch: SettingsPatch = match serde_json::from_slice(body) {
            Ok(p) => p,
            Err(_) => return bad("could not read the settings"),
        };
        if self.sup.is_running() {
            return err(StatusCode::CONFLICT, "stop mining before changing settings");
        }
        let mut s = lk(&self.settings).clone();
        let before = s.clone();
        if let Some(n) = patch.network {
            if let Err(e) = settings::parse_network(&n) {
                return bad(e);
            }
            s.network = n;
        }
        if let Some(u) = patch.node_url {
            let u = u.trim().to_string();
            if let Err(e) = settings::check_node_url(&u) {
                return bad(e);
            }
            s.node_url = u;
        }
        if let Some(b) = patch.backend {
            s.backend = b;
        }
        if let Some(t) = patch.threads {
            s.threads = t;
        }
        if let Some(d) = patch.device {
            s.device = d;
        }
        // A payout address from another network cannot follow a network switch, and
        // regtest (test proof-of-work) is CPU only.
        if s.network != before.network {
            s.address = None;
            if s.network == "regtest" {
                s.backend = "cpu".into();
            }
        }
        if let Err(e) = s.validate() {
            return bad(e);
        }
        if let Err(e) = settings::save(&self.data, &s) {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("could not save settings: {e}"),
            );
        }
        if s != before {
            *lk(&self.node) = NodeView::default();
        }
        *lk(&self.settings) = s;
        ok(self.state_json())
    }

    fn set_address(&self, address: String) -> Reply {
        let mut s = lk(&self.settings).clone();
        s.address = Some(address);
        if let Err(e) = settings::save(&self.data, &s) {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("could not save settings: {e}"),
            );
        }
        *lk(&self.settings) = s;
        *lk(&self.node) = NodeView::default();
        ok(self.state_json())
    }

    fn use_address(&self, body: &[u8]) -> Reply {
        let req: UseAddress = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(_) => return bad("could not read the address"),
        };
        if self.sup.is_running() {
            return err(
                StatusCode::CONFLICT,
                "stop mining before changing the address",
            );
        }
        let net = match settings::parse_network(&lk(&self.settings).network) {
            Ok(n) => n,
            Err(e) => return bad(e),
        };
        if let Err(e) = settings::parse_address(&req.address, net) {
            return bad(e);
        }
        self.set_address(req.address.trim().to_string())
    }

    fn create_wallet(&self, body: &[u8]) -> Reply {
        let req: CreateWallet = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(_) => return bad("could not read the request"),
        };
        if self.sup.is_running() {
            return err(StatusCode::CONFLICT, "stop mining before creating a wallet");
        }
        let net = match settings::parse_network(&lk(&self.settings).network) {
            Ok(n) => n,
            Err(e) => return bad(e),
        };
        match wallet::create(&self.data, net, &req.password) {
            Ok(w) => {
                self.sup.log(
                    "info",
                    &format!(
                        "Created wallet {} (encrypted key file saved on this PC).",
                        w.address
                    ),
                );
                self.set_address(w.address)
            }
            Err(e) => bad(e),
        }
    }

    // ------------------------------------------------------------------ miner

    fn start(&self) -> Reply {
        let s = lk(&self.settings).clone();
        if let Err(e) = s.validate() {
            return bad(e);
        }
        if let Err(e) = settings::check_node_url(&s.node_url) {
            return bad(e);
        }
        match self.sup.start(&s) {
            Ok(()) => ok(self.state_json()),
            Err(e) => err(StatusCode::CONFLICT, e),
        }
    }

    // ---------------------------------------------------------------- devices

    /// `info --json` of the embedded miner (which backends are built in).
    fn capabilities(&self) -> Value {
        if let Some(v) = lk(&self.backends).clone() {
            return v;
        }
        let v = run_miner_json(&["info", "--json"], Duration::from_secs(10))
            .and_then(|v| v.get("backends").cloned())
            .unwrap_or_else(|| json!({ "cpu": true, "cuda": false, "opencl": false }));
        *lk(&self.backends) = Some(v.clone());
        v
    }

    fn devices(&self, query: &str) -> Reply {
        let caps = self.capabilities();
        let backend = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("backend="))
            .unwrap_or("");
        if backend.is_empty() {
            return ok(json!({ "backends": caps }));
        }
        if backend != "cuda" && backend != "opencl" {
            return bad("backend must be cuda or opencl");
        }
        if caps.get(backend).and_then(Value::as_bool) != Some(true) {
            return ok(json!({
                "backends": caps, "backend": backend, "devices": [],
                "error": format!("This build of the app does not include {backend} support."),
            }));
        }
        match run_miner_json(
            &["devices", "--backend", backend, "--json"],
            Duration::from_secs(25),
        ) {
            Some(v) => ok(json!({
                "backends": caps, "backend": backend,
                "devices": v.get("devices").cloned().unwrap_or(json!([])),
            })),
            None => ok(json!({
                "backends": caps, "backend": backend, "devices": [],
                "error": "No usable device found (driver missing, or the GPU is not supported).",
            })),
        }
    }
}

/// Run `bbc-miner-ui __miner <args>` and parse its single JSON stdout line. `None` on a
/// non-zero exit, a timeout or unparsable output.
fn run_miner_json(args: &[&str], timeout: Duration) -> Option<Value> {
    let exe = std::env::current_exe().ok()?;
    let mut child = std::process::Command::new(exe)
        .arg("__miner")
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let mut out = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = std::io::Read::read_to_string(&mut std::io::Read::take(&mut out, 1 << 20), &mut s);
        s
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if start.elapsed() < timeout => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let text = reader.join().ok()?;
    if !status?.success() {
        return None;
    }
    serde_json::from_str(text.lines().next()?).ok()
}

fn secure(mut b: axum::http::response::Builder) -> axum::http::response::Builder {
    b = b
        .header(
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
             connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        )
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .header("referrer-policy", "no-referrer")
        .header("cross-origin-resource-policy", "same-origin")
        .header(header::CACHE_CONTROL, "no-store");
    b
}

fn page(content_type: &'static str, body: &'static str) -> Response<Body> {
    secure(Response::builder())
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, HeaderValue::from_static(content_type))
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn text(code: StatusCode, msg: &str) -> Response<Body> {
    secure(Response::builder())
        .status(code)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(msg.to_string()))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn json_response(code: StatusCode, v: &Value) -> Response<Body> {
    secure(Response::builder())
        .status(code)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(v.to_string()))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// Random per-launch token: 256 bits from the OS, hex.
pub fn new_token() -> Result<String, String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|_| "the system random generator failed".to_string())?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// Server options.
pub struct ServeConfig {
    /// Port (0 = pick a free one).
    pub port: u16,
    /// Data directory.
    pub data: PathBuf,
    /// Open the default browser.
    pub open_browser: bool,
}

/// Open `url` with the system's default handler. No shell is involved, so the URL cannot be
/// interpreted as a command.
pub fn open_browser(url: &str) {
    let r = if cfg!(windows) {
        std::process::Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn()
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(url).spawn()
    } else {
        std::process::Command::new("xdg-open").arg(url).spawn()
    };
    if r.is_err() {
        eprintln!("Could not open a browser. Open the address above yourself.");
    }
}

/// Bind, print the URL (with the token in the fragment) and serve until the process ends.
pub async fn serve(cfg: ServeConfig) -> Result<(), String> {
    settings::ensure_private_dir(&cfg.data)
        .map_err(|e| format!("cannot use the data folder {}: {e}", cfg.data.display()))?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", cfg.port))
        .await
        .map_err(|e| format!("cannot listen on 127.0.0.1:{}: {e}", cfg.port))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let token = new_token()?;
    let exe = std::env::current_exe().map_err(|e| format!("cannot find myself: {e}"))?;
    let app = App::new(port, token.clone(), cfg.data.clone(), exe);
    app.spawn_poller();
    let url = format!("http://127.0.0.1:{port}/#{token}");
    println!("BBC Miner is running. Open this address (it contains your private session key):");
    println!("{url}");
    println!("Data folder: {}", cfg.data.display());
    println!("Close this window or press Ctrl+C to quit (mining stops with it).");
    if cfg.open_browser {
        open_browser(&url);
    }
    let handler = app.clone();
    let router = axum::Router::new().fallback(move |req: Request<Body>| {
        let a = handler.clone();
        async move { a.handle(req).await }
    });
    let r = axum::serve(listener, router)
        .await
        .map_err(|e| e.to_string());
    app.shutdown();
    r
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    const T: &str = "tok-0123456789";
    const P: u16 = 4321;

    fn api_get(extra: &[(&str, &str)]) -> Result<(), StatusCode> {
        let mut v = vec![("host", "127.0.0.1:4321")];
        v.extend_from_slice(extra);
        check_request(P, T, &Method::GET, "/api/state", &hm(&v))
    }

    fn api_post(extra: &[(&str, &str)]) -> Result<(), StatusCode> {
        let mut v = vec![("host", "127.0.0.1:4321")];
        v.extend_from_slice(extra);
        check_request(P, T, &Method::POST, "/api/mine/start", &hm(&v))
    }

    #[test]
    fn host_header_blocks_dns_rebinding() {
        for host in [
            "evil.example",
            "evil.example:4321",
            "127.0.0.1.nip.io:4321",
            "localhost.evil.com:4321",
            "127.0.0.1",
            "127.0.0.1:80",
            "0.0.0.0:4321",
            "[::1]:4321",
            "user@127.0.0.1:4321",
        ] {
            let h = hm(&[("host", host), ("x-bbc-token", T)]);
            assert_eq!(
                check_request(P, T, &Method::GET, "/api/state", &h),
                Err(StatusCode::FORBIDDEN),
                "{host}"
            );
            // pages too: a rebinding page must not even load the UI
            assert_eq!(
                check_request(P, T, &Method::GET, "/", &hm(&[("host", host)])),
                Err(StatusCode::FORBIDDEN),
                "{host} /"
            );
        }
        assert!(
            check_request(P, T, &Method::GET, "/", &hm(&[])).is_err(),
            "no Host"
        );
        for ok in ["127.0.0.1:4321", "localhost:4321", "LocalHost:4321"] {
            assert!(check_request(P, T, &Method::GET, "/", &hm(&[("host", ok)])).is_ok());
        }
    }

    #[test]
    fn api_needs_the_exact_token() {
        assert_eq!(api_get(&[]), Err(StatusCode::UNAUTHORIZED));
        assert_eq!(
            api_get(&[("x-bbc-token", "")]),
            Err(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            api_get(&[("x-bbc-token", "tok-0123456780")]),
            Err(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            api_get(&[("x-bbc-token", "tok-0123456789 ")]),
            Err(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            api_get(&[("x-bbc-token", "TOK-0123456789")]),
            Err(StatusCode::UNAUTHORIZED)
        );
        assert!(api_get(&[("x-bbc-token", T)]).is_ok());
        // an empty server token never authenticates anything
        let h = hm(&[("host", "127.0.0.1:4321"), ("x-bbc-token", "")]);
        assert!(check_request(P, "", &Method::GET, "/api/state", &h).is_err());
        // the token in a cookie is not a credential
        assert!(api_get(&[("cookie", "x-bbc-token=tok-0123456789")]).is_err());
    }

    #[test]
    fn post_needs_json_and_same_origin() {
        let tok = ("x-bbc-token", T);
        assert_eq!(api_post(&[tok]), Err(StatusCode::UNSUPPORTED_MEDIA_TYPE));
        for ct in [
            "text/plain",
            "application/x-www-form-urlencoded",
            "multipart/form-data",
        ] {
            assert_eq!(
                api_post(&[tok, ("content-type", ct)]),
                Err(StatusCode::UNSUPPORTED_MEDIA_TYPE),
                "{ct}"
            );
        }
        let json = ("content-type", "application/json");
        assert!(api_post(&[tok, json]).is_ok());
        assert!(api_post(&[tok, ("content-type", "application/json; charset=utf-8")]).is_ok());
        assert!(api_post(&[tok, json, ("origin", "http://127.0.0.1:4321")]).is_ok());
        assert!(api_post(&[tok, json, ("origin", "http://localhost:4321")]).is_ok());
        for o in [
            "http://evil.example",
            "null",
            "http://127.0.0.1:9999",
            "https://127.0.0.1:4321",
        ] {
            assert_eq!(
                api_post(&[tok, json, ("origin", o)]),
                Err(StatusCode::FORBIDDEN),
                "{o}"
            );
            assert_eq!(
                api_get(&[tok, ("origin", o)]),
                Err(StatusCode::FORBIDDEN),
                "{o}"
            );
        }
        assert_eq!(
            api_post(&[tok, json, ("sec-fetch-site", "cross-site")]),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            api_post(&[tok, json, ("sec-fetch-site", "same-site")]),
            Err(StatusCode::FORBIDDEN)
        );
        assert!(api_post(&[tok, json, ("sec-fetch-site", "same-origin")]).is_ok());
    }

    #[test]
    fn only_get_and_post_and_pages_are_get_only() {
        let h = hm(&[("host", "127.0.0.1:4321"), ("x-bbc-token", T)]);
        for m in [
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
            Method::PATCH,
            Method::HEAD,
        ] {
            assert_eq!(
                check_request(P, T, &m, "/api/state", &h),
                Err(StatusCode::METHOD_NOT_ALLOWED)
            );
        }
        assert_eq!(
            check_request(P, T, &Method::POST, "/", &hm(&[("host", "127.0.0.1:4321")])),
            Err(StatusCode::METHOD_NOT_ALLOWED)
        );
    }

    #[test]
    fn token_is_random_hex_and_ct_eq_works() {
        let a = new_token().unwrap();
        let b = new_token().unwrap();
        assert_eq!(a.len(), 64);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
    }

    #[test]
    fn assets_are_embedded_and_do_not_use_inline_script_or_remote_urls() {
        for (name, s) in [("html", INDEX_HTML), ("js", APP_JS), ("css", APP_CSS)] {
            assert!(!s.is_empty(), "{name}");
            assert!(!s.contains("https://"), "{name}: remote url");
        }
        // CSP forbids inline script/style: none may be present.
        assert!(!INDEX_HTML.contains("<script>") && !INDEX_HTML.contains(" style="));
        assert!(!INDEX_HTML.contains(" onclick="));
        assert!(!APP_JS.contains("innerHTML") && !APP_JS.contains("eval("));
        // the only absolute URL anywhere is the default loopback node
        for (i, _) in APP_JS.match_indices("http://") {
            assert!(APP_JS[i..].starts_with("http://127.0.0.1:8645/rpc"));
        }
        assert!(
            !INDEX_HTML
                .replace("http://127.0.0.1:8645/rpc", "")
                .contains("http://")
        );
        assert!(!APP_CSS.contains("url(http"));
    }
}
