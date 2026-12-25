//! The loopback web server: one guard in front of every request, a handful of routes.
//!
//! Security model (docs/MINER-APP.md, "What the app protects"):
//!
//! * binds `127.0.0.1` only; nothing on the LAN or internet can connect;
//! * **DNS rebinding**: every request (pages included) must carry `Host:
//!   127.0.0.1:<port>` or `localhost:<port>`;
//! * **CSRF / other web pages**: the launch URL carries a single-use 128-bit nonce in the
//!   fragment (`#n=…`, ~60 s). The page POSTs it to `/api/session` (Host, Origin,
//!   Content-Type checked; no session token yet) and receives the 256-bit session token,
//!   kept only in memory. Every other `/api/` call needs that token in `X-BBC-Token`
//!   (constant-time compare, never in a cookie, never printed or put on a command line).
//!   The nonce can still appear on the `xdg-open` / `rundll32` command line and in
//!   console scrollback until the page redeems it (usually well under a second, at
//!   most 60 s). On a shared host another local user who reads argv before redeem
//!   could steal the session; after redeem or expiry those copies are dead, and a
//!   nonce is never reminted without a restart.
//!   POSTs additionally need `Content-Type: application/json` (forces a CORS preflight,
//!   which this server never grants), a matching `Origin` when one is sent, and
//!   `Sec-Fetch-Site: same-origin` when the browser sends it;
//! * a strict CSP (no inline script, no remote anything), `no-store`, `nosniff`;
//!   connections use a 10 s header-read timeout, a 10 s body-read timeout, a
//!   16 KiB HTTP/1 header buffer, and a cap of 32 concurrent connections.
//!   There is no graceful-shutdown hook. Release builds use `panic = "abort"`,
//!   which does not run `Drop`, so a panic during wallet create would skip the
//!   password wipe (MU3-c; clippy denies `panic!`).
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
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};
use tower::ServiceExt;
use zeroize::Zeroizing;

const INDEX_HTML: &str = include_str!("../assets/index.html");
const APP_JS: &str = include_str!("../assets/app.js");
const APP_CSS: &str = include_str!("../assets/app.css");
const FAVICON: &str = include_str!("../assets/favicon.svg");

/// Largest request body.
const MAX_BODY: usize = 16 * 1024;
/// Slowloris: drop a client that has not finished its headers in this time.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// HTTP/1 header buffer cap (hyper's default is ~400 KiB; this app's headers are tiny).
const MAX_HEADER_BUF: usize = 16 * 1024;
/// Body-read deadline after the headers are in (MU3-b). Does not cover handler work
/// (wallet Argon2, device enumeration), only collecting the request body.
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Concurrent accepted connections. Extra connections are closed (MU3-b).
const MAX_CONNECTIONS: usize = 32;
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
    // `/api/session` is the one-time nonce exchange: Host / Origin / Content-Type
    // still apply, but the session token is the *result* of the call.
    let is_session = *method == Method::POST && path == "/api/session";
    if !is_session {
        let given = h
            .get("x-bbc-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if token.is_empty() || !ct_eq(given.as_bytes(), token.as_bytes()) {
            return Err(StatusCode::UNAUTHORIZED);
        }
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

struct LaunchNonce {
    value: String,
    expires: Instant,
    used: bool,
}

/// Shared application state.
pub struct App {
    token: String,
    port: u16,
    data: PathBuf,
    exe: PathBuf,
    launch_nonce: Mutex<LaunchNonce>,
    settings: Mutex<Settings>,
    sup: Supervisor,
    node: Mutex<NodeView>,
    last_seen: Mutex<Option<Instant>>,
    backends: Mutex<Option<Value>>,
    device_cache: Mutex<HashMap<String, Value>>,
    device_gate: Mutex<()>,
    wallet_gate: Mutex<()>,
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
    gpu_usage: Option<u8>,
    paused: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateWallet {
    /// `Zeroizing` so a failed struct parse (truncated JSON, unknown field) still
    /// zeroes any password string serde already allocated (MU3-a).
    password: Zeroizing<String>,
    confirm: Zeroizing<String>,
    saved: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionReq {
    nonce: String,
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

/// Zero every occurrence of `needle` in this process's readable writable memory.
/// Used after wallet create (success and refused paths) to wipe copies the HTTP
/// stack leaves behind (it does not zero buffers on drop).
///
/// Best-effort and Linux-only: only anonymous maps are walked, the process
/// dumpable/core limit is not changed, and the wipe is skipped if
/// `/proc/self/mem` cannot be opened. Windows and other OS rely on
/// [`Zeroizing`] (explicit zero on drop) alone.
fn wipe_needles(needles: &[&[u8]]) {
    #[cfg(target_os = "linux")]
    wipe_needles_linux(needles);
    #[cfg(not(target_os = "linux"))]
    let _ = needles;
}

/// Runs [`wipe_needles`] on drop so early returns from [`App::create_wallet`]
/// cannot skip the scrub once the password has been deserialized.
struct PasswordWipe {
    needles: Vec<Zeroizing<Vec<u8>>>,
}

impl PasswordWipe {
    fn from_bytes<'a>(vals: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let mut needles = Vec::new();
        for v in vals {
            if v.is_empty() {
                continue;
            }
            if needles
                .iter()
                .any(|n: &Zeroizing<Vec<u8>>| n.as_slice() == v)
            {
                continue;
            }
            needles.push(Zeroizing::new(v.to_vec()));
        }
        Self { needles }
    }
}

/// Pull the JSON string values of `"password"` and `"confirm"` out of a raw
/// create body, even when the object is truncated or has an unknown field.
/// Used to install [`PasswordWipe`] before `serde_json` can fail (MU3-a).
fn password_needles_from_body(body: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
    let mut out = Vec::new();
    for key in [b"password".as_slice(), b"confirm".as_slice()] {
        if let Some(v) = json_string_value(body, key)
            && !v.is_empty()
            && !out
                .iter()
                .any(|n: &Zeroizing<Vec<u8>>| n.as_slice() == v.as_slice())
        {
            out.push(v);
        }
    }
    out
}

/// Find `"key"` followed by `:` and a JSON string. Returns the decoded string
/// bytes. If the string is truncated, returns the bytes seen so far.
fn json_string_value(body: &[u8], key: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut i = 0usize;
    while i < body.len() {
        let rest = body.get(i..)?;
        let rel = find_bytes(rest, b"\"")?;
        let quote = i.saturating_add(rel);
        let key_start = quote.saturating_add(1);
        let after_key = key_start.saturating_add(key.len());
        let found_key = body.get(key_start..after_key)?;
        let close = body.get(after_key).copied()?;
        if found_key == key && close == b'"' {
            let mut j = after_key.saturating_add(1);
            j = skip_json_ws(body, j);
            if body.get(j).copied() != Some(b':') {
                i = key_start;
                continue;
            }
            j = j.saturating_add(1);
            j = skip_json_ws(body, j);
            if body.get(j).copied() != Some(b'"') {
                i = key_start;
                continue;
            }
            j = j.saturating_add(1);
            return Some(decode_json_string(body, j));
        }
        i = key_start;
    }
    None
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn skip_json_ws(body: &[u8], mut i: usize) -> usize {
    while let Some(b) = body.get(i).copied() {
        if b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' {
            i = i.saturating_add(1);
        } else {
            break;
        }
    }
    i
}

fn decode_json_string(body: &[u8], mut i: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::new());
    while let Some(b) = body.get(i).copied() {
        if b == b'"' {
            break;
        }
        if b == b'\\' {
            i = i.saturating_add(1);
            let Some(esc) = body.get(i).copied() else {
                break;
            };
            match esc {
                b'"' | b'\\' | b'/' => out.push(esc),
                b'b' => out.push(0x08),
                b'f' => out.push(0x0c),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'u' => {
                    // Keep the escape text if we cannot decode; the raw body is
                    // still a needle candidate via the undecoded bytes below.
                    out.push(b'\\');
                    out.push(b'u');
                }
                other => {
                    out.push(b'\\');
                    out.push(other);
                }
            }
            i = i.saturating_add(1);
            continue;
        }
        out.push(b);
        i = i.saturating_add(1);
    }
    out
}

impl Drop for PasswordWipe {
    fn drop(&mut self) {
        let refs: Vec<&[u8]> = self.needles.iter().map(|n| n.as_slice()).collect();
        wipe_needles(&refs);
        for n in &mut self.needles {
            n.fill(0);
        }
    }
}

#[cfg(target_os = "linux")]
fn wipe_needles_linux(needles: &[&[u8]]) {
    use std::os::unix::fs::FileExt;
    let Ok(maps) = std::fs::read_to_string("/proc/self/maps") else {
        return;
    };
    let Ok(mem) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/proc/self/mem")
    else {
        return;
    };
    for needle in needles {
        if needle.is_empty() {
            continue;
        }
        let nlen = needle.len();
        let zeros = vec![0u8; nlen];
        let mut hits: Vec<u64> = Vec::new();
        let chunk = 65_536usize.saturating_add(nlen);
        for l in maps.lines() {
            let mut f = l.split_whitespace();
            let (Some(range), Some(perms)) = (f.next(), f.next()) else {
                continue;
            };
            if !perms.starts_with("rw") || l.contains("[vvar]") || l.contains("[vsyscall]") {
                continue;
            }
            // Leftover HTTP bodies live on the anonymous heap/stack, not in file-backed
            // library mappings (which would make this too slow).
            let file_backed = l.contains('/') && !l.contains("[stack") && !l.contains("[anon");
            if file_backed {
                continue;
            }
            let Some((a, b)) = range.split_once('-') else {
                continue;
            };
            let (Ok(map_start), Ok(map_end)) =
                (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16))
            else {
                continue;
            };
            if map_end <= map_start {
                continue;
            }
            let mut off = map_start;
            let mut buf = vec![0u8; chunk];
            while off < map_end {
                let room = map_end.saturating_sub(off);
                let Some(room_usize) = usize::try_from(room).ok() else {
                    break;
                };
                let want = room_usize.min(buf.len());
                let Some(read_buf) = buf.get_mut(..want) else {
                    break;
                };
                let Ok(got) = mem.read_at(read_buf, off) else {
                    break;
                };
                if got == 0 {
                    break;
                }
                let Some(view) = buf.get(..got) else {
                    break;
                };
                let Some(first) = needle.first().copied() else {
                    break;
                };
                let mut i = 0usize;
                while i.saturating_add(nlen) <= view.len() {
                    let Some(rest) = view.get(i..) else {
                        break;
                    };
                    let Some(pos) = rest.iter().position(|b| *b == first) else {
                        break;
                    };
                    let at = i.saturating_add(pos);
                    if view.get(at..).is_some_and(|r| r.starts_with(needle)) {
                        hits.push(off.saturating_add(u64::try_from(at).unwrap_or(u64::MAX)));
                    }
                    let Some(next) = at.checked_add(1) else {
                        break;
                    };
                    i = next;
                }
                let step = got.saturating_sub(nlen.saturating_sub(1)).max(1);
                let new_off = off.saturating_add(u64::try_from(step).unwrap_or(1));
                if new_off <= off {
                    break;
                }
                off = new_off;
            }
        }
        for at in hits {
            let _ = mem.write_at(&zeros, at);
        }
    }
}

impl App {
    /// Create the app state. `exe` is the executable the miner / wallet children start from.
    pub fn new(port: u16, token: String, nonce: String, data: PathBuf, exe: PathBuf) -> Arc<App> {
        let s = settings::load(&data);
        Arc::new(App {
            token,
            port,
            data,
            exe: exe.clone(),
            launch_nonce: Mutex::new(LaunchNonce {
                value: nonce,
                expires: Instant::now()
                    .checked_add(Duration::from_secs(60))
                    .unwrap_or_else(Instant::now),
                used: false,
            }),
            settings: Mutex::new(s),
            sup: Supervisor::new(exe),
            node: Mutex::new(NodeView::default()),
            last_seen: Mutex::new(None),
            backends: Mutex::new(None),
            device_cache: Mutex::new(HashMap::new()),
            device_gate: Mutex::new(()),
            wallet_gate: Mutex::new(()),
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
            // A declared body larger than the cap is refused now, not after the
            // body-read timeout (the client may never send those bytes).
            if let Some(cl) = parts.headers.get(header::CONTENT_LENGTH)
                && let Ok(cl) = cl.to_str()
                && let Ok(n) = cl.parse::<usize>()
                && n > MAX_BODY
            {
                return text(StatusCode::PAYLOAD_TOO_LARGE, "request too large");
            }
            let bytes =
                match tokio::time::timeout(BODY_READ_TIMEOUT, axum::body::to_bytes(body, MAX_BODY))
                    .await
                {
                    Ok(Ok(b)) => b,
                    Ok(Err(_)) => return text(StatusCode::PAYLOAD_TOO_LARGE, "request too large"),
                    Err(_) => return text(StatusCode::REQUEST_TIMEOUT, "request body timed out"),
                };
            let mut raw = bytes.to_vec();
            drop(bytes);
            let query = parts.uri.query().unwrap_or("").to_string();
            let me = self.clone();
            let method = parts.method.clone();
            let r = tokio::task::spawn_blocking(move || {
                let reply = me.api(&method, &path, &query, &mut raw);
                raw.fill(0);
                reply
            })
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

    fn api(&self, method: &Method, path: &str, query: &str, body: &mut [u8]) -> Reply {
        let post = *method == Method::POST;
        match (post, path) {
            (false, "/api/state") => ok(self.state_json()),
            (false, "/api/devices") => self.devices(query),
            (true, "/api/session") => self.open_session(body),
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
            .map(|w| {
                json!({
                    "address": w.address,
                    "file": w.file.display().to_string(),
                    "weak_kdf": w.weak_kdf,
                })
            })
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
            "data_dir": self.data.display().to_string(),
            "data_dir_warning": settings::data_dir_warning(&self.data),
            "networks": [
                if bbc_types::params::mainnet_launched() {
                    json!({ "id": "mainnet", "label": "Mainnet (beta)", "enabled": true,
                      "note": "Beta mainnet. Coins are kept; mined coins unlock after 120 blocks." })
                } else {
                    json!({ "id": "mainnet", "label": "Mainnet", "enabled": false,
                      "note": "Not in this build: the mainnet genesis is not pinned." })
                },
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
                "gpu_usage": snap.stats.gpu_usage.unwrap_or(s.gpu_usage),
                "paused": snap.paused || snap.stats.paused,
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
        let live_only = patch.network.is_none()
            && patch.node_url.is_none()
            && patch.backend.is_none()
            && patch.threads.is_none()
            && patch.device.is_none()
            && (patch.gpu_usage.is_some() || patch.paused.is_some());
        if self.sup.is_running() && !live_only {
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
        if let Some(u) = patch.gpu_usage {
            s.gpu_usage = bbc_miner::usage::clamp_gpu_usage(u);
        }
        let paused = patch.paused.unwrap_or_else(|| self.sup.is_paused());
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
        *lk(&self.settings) = s.clone();
        if self.sup.is_running() {
            self.sup.send_control(s.gpu_usage, paused);
        }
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

    fn open_session(&self, body: &[u8]) -> Reply {
        let req: SessionReq = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(_) => {
                return err(
                    StatusCode::UNAUTHORIZED,
                    "that start link is invalid or has expired",
                );
            }
        };
        let mut g = lk(&self.launch_nonce);
        let accepted = !g.used
            && Instant::now() <= g.expires
            && !g.value.is_empty()
            && ct_eq(g.value.as_bytes(), req.nonce.as_bytes());
        if !accepted {
            return err(
                StatusCode::UNAUTHORIZED,
                "that start link is invalid or has expired",
            );
        }
        g.used = true;
        g.value.clear();
        drop(g);
        ok(json!({ "token": self.token }))
    }

    fn create_wallet(&self, body: &mut [u8]) -> Reply {
        // MU3-a: take needles from the raw body before deserialize can fail, and
        // before the request slice is zeroed. Drop runs the memory scrub on
        // every return, including truncated JSON and unknown fields.
        let mut needles = password_needles_from_body(body);
        let parsed: Result<CreateWallet, _> = serde_json::from_slice(body);
        body.fill(0);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                let refs: Vec<&[u8]> = needles.iter().map(|n| n.as_slice()).collect();
                let _wipe = PasswordWipe::from_bytes(refs);
                return bad("could not read the request");
            }
        };
        let password = req.password;
        let confirm = req.confirm;
        if !password.is_empty() {
            needles.push(Zeroizing::new(password.as_bytes().to_vec()));
        }
        if !confirm.is_empty() {
            needles.push(Zeroizing::new(confirm.as_bytes().to_vec()));
        }
        let refs: Vec<&[u8]> = needles.iter().map(|n| n.as_slice()).collect();
        // MU2-a / MU3-a: scrub leftover HTTP / serde copies on every path after
        // the password bytes are known (mismatch, policy, 409, 429, parse error).
        let _wipe = PasswordWipe::from_bytes(refs);
        if !req.saved {
            return bad(
                "confirm that you will save a copy of the encrypted key file (there is no recovery)",
            );
        }
        if *password != *confirm {
            return bad("the two passwords do not match");
        }
        if let Err(e) = wallet::check_password(&password) {
            return bad(e);
        }
        if self.sup.is_running() {
            return err(StatusCode::CONFLICT, "stop mining before creating a wallet");
        }
        let net = match settings::parse_network(&lk(&self.settings).network) {
            Ok(n) => n,
            Err(e) => return bad(e),
        };
        let gate = match self.wallet_gate.try_lock() {
            Ok(g) => g,
            Err(TryLockError::WouldBlock) => {
                return err(
                    StatusCode::TOO_MANY_REQUESTS,
                    "a wallet is already being created; try again in a moment",
                );
            }
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
        };
        let created = create_wallet_in_helper(&self.exe, &self.data, net, &password);
        drop(gate);
        drop(password);
        drop(confirm);
        drop(_wipe);
        match created {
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
        if let Some(v) = lk(&self.device_cache).get(backend).cloned() {
            return ok(v);
        }
        let gate = match self.device_gate.try_lock() {
            Ok(g) => g,
            Err(TryLockError::WouldBlock) => {
                return err(
                    StatusCode::TOO_MANY_REQUESTS,
                    "already looking for devices; try again in a moment",
                );
            }
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
        };
        if let Some(v) = lk(&self.device_cache).get(backend).cloned() {
            drop(gate);
            return ok(v);
        }
        let reply = match run_miner_json(
            &["devices", "--backend", backend, "--json"],
            Duration::from_secs(25),
        ) {
            Some(v) => json!({
                "backends": caps, "backend": backend,
                "devices": v.get("devices").cloned().unwrap_or(json!([])),
            }),
            None => json!({
                "backends": caps, "backend": backend, "devices": [],
                "error": "No usable device found (driver missing, or the GPU is not supported).",
            }),
        };
        lk(&self.device_cache).insert(backend.to_string(), reply.clone());
        drop(gate);
        ok(reply)
    }
}

/// Spawn `bbc-miner-ui __wallet create ...` with the password on stdin only.
fn create_wallet_in_helper(
    exe: &Path,
    data: &Path,
    net: bbc_crypto::Network,
    password: &str,
) -> Result<wallet::WalletInfo, String> {
    let network = match net {
        bbc_crypto::Network::Testnet => "testnet",
        bbc_crypto::Network::Regtest => "regtest",
        bbc_crypto::Network::Mainnet if bbc_types::params::mainnet_launched() => "mainnet",
        _ => return Err("that network is not available".into()),
    };
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("__wallet")
        .args(["create", "--data-dir"])
        .arg(data)
        .args(["--network", network])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    crate::miner::apply_wallet_helper_env(&mut cmd);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("could not start the wallet helper: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(password.as_bytes());
        let _ = stdin.flush();
        drop(stdin);
    }
    let start = Instant::now();
    let timeout = Duration::from_secs(60);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if start.elapsed() < timeout => std::thread::sleep(Duration::from_millis(50)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("creating the wallet took too long".into());
            }
            Err(e) => return Err(format!("wallet helper failed: {e}")),
        }
    };
    let mut out = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        let _ = std::io::Read::read_to_string(&mut stdout, &mut out);
    }
    let v: Value = serde_json::from_str(out.lines().next().unwrap_or(""))
        .unwrap_or_else(|_| json!({ "error": "the wallet helper returned no result" }));
    if !status.success() {
        return Err(v
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("could not create the wallet")
            .to_string());
    }
    let address = v
        .get("address")
        .and_then(Value::as_str)
        .ok_or("the wallet helper returned no address")?
        .to_string();
    let file = PathBuf::from(
        v.get("file")
            .and_then(Value::as_str)
            .ok_or("the wallet helper returned no file")?,
    );
    let weak_kdf = wallet::weak_kdf(&file);
    Ok(wallet::WalletInfo {
        address,
        file,
        weak_kdf,
    })
}

/// Run `bbc-miner-ui __miner <args>` and parse its single JSON stdout line. `None` on a
/// non-zero exit, a timeout or unparsable output.
fn run_miner_json(args: &[&str], timeout: Duration) -> Option<Value> {
    let exe = std::env::current_exe().ok()?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("__miner")
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    crate::miner::apply_child_env(&mut cmd);
    let mut child = cmd.spawn().ok()?;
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
        .header("cross-origin-opener-policy", "same-origin")
        .header(
            "permissions-policy",
            "accelerometer=(), camera=(), display-capture=(), geolocation=(), gyroscope=(),              magnetometer=(), microphone=(), payment=(), usb=(), interest-cohort=()",
        )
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

/// Random hex from the OS CSPRNG (`n` bytes).
fn random_hex(n: usize) -> Result<String, String> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).map_err(|_| "the system random generator failed".to_string())?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// Random per-launch session token: 256 bits from the OS, hex.
pub fn new_token() -> Result<String, String> {
    random_hex(32)
}

/// Single-use launch nonce: 128 bits from the OS, hex.
pub fn new_nonce() -> Result<String, String> {
    random_hex(16)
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
        let rundll = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
            .join("System32")
            .join("rundll32.exe");
        std::process::Command::new(rundll)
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

/// Bind, print the one-time launch URL and serve until the process ends.
pub async fn serve(cfg: ServeConfig) -> Result<(), String> {
    settings::ensure_private_dir(&cfg.data)
        .map_err(|e| format!("cannot use the data folder {}: {e}", cfg.data.display()))?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", cfg.port))
        .await
        .map_err(|e| format!("cannot listen on 127.0.0.1:{}: {e}", cfg.port))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let token = new_token()?;
    let nonce = new_nonce()?;
    let exe = std::env::current_exe().map_err(|e| format!("cannot find myself: {e}"))?;
    let app = App::new(port, token, nonce.clone(), cfg.data.clone(), exe);
    app.spawn_poller();
    let url = format!("http://127.0.0.1:{port}/#n={nonce}");
    println!("BBC Miner is running.");
    println!("Data folder: {}", cfg.data.display());
    if let Some(w) = settings::data_dir_warning(&cfg.data) {
        eprintln!("{w}");
    }
    println!("Open this one-time address within a minute (it expires after the first use):");
    println!("{url}");
    println!("Close this window or press Ctrl+C to quit (mining stops with it).");
    if cfg.open_browser {
        open_browser(&url);
    }
    let handler = app.clone();
    let router = axum::Router::new().fallback(move |req: Request<Body>| {
        let a = handler.clone();
        async move { a.handle(req).await }
    });
    // axum::serve has no header-read timeout (a tower timeout layer starts only
    // after headers are already read). Accept ourselves and serve each connection
    // with hyper_util so slowloris clients are dropped (MU2-b / MU-m).
    let r = accept_loop(listener, router).await;
    app.shutdown();
    r
}

/// Accept loop: 10 s header-read timeout, a 16 KiB HTTP/1 header buffer, and at
/// most [`MAX_CONNECTIONS`] concurrent connections. No graceful-shutdown hook:
/// the loop ends only on accept error; process exit closes the miner stdin
/// watchdog. Release `panic = "abort"` also skips `Drop` (MU3-c).
async fn accept_loop(
    listener: tokio::net::TcpListener,
    router: axum::Router,
) -> Result<(), String> {
    // Cap concurrent connections, but evict the oldest when full so a pile of
    // idle sockets cannot lock out a new request (the 200-idle liveness check).
    let mut live: std::collections::VecDeque<tokio::task::AbortHandle> =
        std::collections::VecDeque::new();
    loop {
        let (stream, _) = listener.accept().await.map_err(|e| e.to_string())?;
        live.retain(|h| !h.is_finished());
        if live.len() >= MAX_CONNECTIONS
            && let Some(old) = live.pop_front()
        {
            old.abort();
        }
        let router = router.clone();
        let task = tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                let router = router.clone();
                async move { router.oneshot(req.map(Body::new)).await }
            });
            let mut b = Builder::new(TokioExecutor::new());
            b.http1()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .max_buf_size(MAX_HEADER_BUF);
            let _ = b.http1_only().serve_connection(io, svc).await;
        });
        live.push_back(task.abort_handle());
    }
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
        // session exchange: POST /api/session is allowed without the session token
        let h = hm(&[
            ("host", "127.0.0.1:4321"),
            ("content-type", "application/json"),
        ]);
        assert!(check_request(P, T, &Method::POST, "/api/session", &h).is_ok());
        assert_eq!(
            check_request(P, T, &Method::GET, "/api/session", &h),
            Err(StatusCode::UNAUTHORIZED)
        );
    }

    #[test]
    fn token_is_random_hex_and_ct_eq_works() {
        let a = new_token().unwrap();
        let b = new_token().unwrap();
        assert_eq!(a.len(), 64);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
        let n = new_nonce().unwrap();
        assert_eq!(n.len(), 32);
        assert!(n.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(n, new_nonce().unwrap());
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
