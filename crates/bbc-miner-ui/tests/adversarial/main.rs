//! HoS adversarial tests for bbc-miner-ui @ 52efb92 (review MU-*). Defense-in-depth only:
//! hostile *shapes* against the real binary and the public library API; no exploit payloads.
//! Everything runs on loopback with throw-away data dirs and made-up passwords/keys.
//!
//! Tests prefixed `desired_` are the properties the MU-* findings asked for; they
//! should pass on this branch after the fixes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    missing_docs
)]

use bbc_crypto::keystore::{KdfParams, decrypt_seed};
use bbc_crypto::{Address, Network};
use bbc_miner_ui::settings::{self, Settings};
use bbc_miner_ui::wallet;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const EXE: &str = env!("CARGO_BIN_EXE_bbc-miner-ui");
/// Made-up, test-only password.
const PASSWORD: &str = "adv-test-pass-NOT-A-REAL-SECRET-7731";

// ------------------------------------------------------------------ helpers

struct Resp {
    code: u16,
    head: String,
    body: String,
}

fn raw(port: u16, req: &[u8]) -> Resp {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let _ = s.write_all(req);
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let code = head
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    Resp {
        code,
        head: head.to_ascii_lowercase(),
        body: body.to_string(),
    }
}

/// Build a request from parts. `host` None = the correct Host header.
fn req(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    host: Option<&str>,
    body: Option<&str>,
) -> Vec<u8> {
    let mut r = format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n");
    match host {
        Some("") => {}
        Some(h) => r.push_str(&format!("Host: {h}\r\n")),
        None => r.push_str(&format!("Host: 127.0.0.1:{port}\r\n")),
    }
    for (k, v) in headers {
        r.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        r.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    r.push_str("\r\n");
    if let Some(b) = body {
        r.push_str(b);
    }
    r.into_bytes()
}

struct Ui {
    port: u16,
    token: String,
    child: Child,
    data: PathBuf,
}

impl Ui {
    fn start(tag: &str) -> Ui {
        Ui::start_env(tag, &[])
    }

    fn start_env(tag: &str, env: &[(&str, &str)]) -> Ui {
        let data = std::env::temp_dir().join(format!("bbc-adv-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        let mut c = Command::new(EXE);
        c.args(["--no-browser", "--port", "0", "--data-dir"])
            .arg(&data)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for (k, v) in env {
            c.env(k, v);
        }
        let mut child = c.spawn().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut url = None;
        for l in lines.by_ref() {
            let l = l.unwrap();
            if l.starts_with("http://127.0.0.1:") {
                url = Some(l);
                break;
            }
        }
        // keep draining so the program never blocks on a full pipe
        std::thread::spawn(move || for _ in lines.map_while(Result::ok) {});
        let url = url.expect("URL line");
        let rest = url.strip_prefix("http://127.0.0.1:").unwrap();
        let (port, frag) = rest.split_once("/#").unwrap();
        let port: u16 = port.parse().unwrap();
        let nonce = frag
            .strip_prefix("n=")
            .expect("launch URL must be /#n=<nonce>");
        let body = json!({ "nonce": nonce }).to_string();
        let r = raw(
            port,
            &req(
                port,
                "POST",
                "/api/session",
                &[("Content-Type", "application/json")],
                None,
                Some(&body),
            ),
        );
        assert_eq!(r.code, 200, "session exchange: {} {}", r.code, r.body);
        let v: Value = serde_json::from_str(&r.body).unwrap();
        let token = v["token"].as_str().expect("token").to_string();
        assert_eq!(token.len(), 64);
        assert!(
            !url.contains(&token),
            "session token must not appear in the launch URL or console"
        );
        let r2 = raw(
            port,
            &req(
                port,
                "POST",
                "/api/session",
                &[("Content-Type", "application/json")],
                None,
                Some(&body),
            ),
        );
        assert_eq!(r2.code, 401, "nonce must be single-use");
        Ui {
            port,
            token,
            child,
            data,
        }
    }

    fn get(&self, path: &str) -> Resp {
        raw(
            self.port,
            &req(
                self.port,
                "GET",
                path,
                &[("X-BBC-Token", &self.token)],
                None,
                None,
            ),
        )
    }

    fn post(&self, path: &str, body: &Value) -> Resp {
        raw(
            self.port,
            &req(
                self.port,
                "POST",
                path,
                &[
                    ("X-BBC-Token", &self.token),
                    ("Content-Type", "application/json"),
                ],
                None,
                Some(&body.to_string()),
            ),
        )
    }

    fn state(&self) -> Value {
        let r = self.get("/api/state");
        assert_eq!(r.code, 200);
        serde_json::from_str(&r.body).unwrap()
    }
}

impl Drop for Ui {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.data);
    }
}

fn rbbc() -> String {
    Address([5; 32]).encode(Network::Regtest)
}

// ------------------------------------------------------------------ MU: request guard

#[test]
fn guard_path_variants_never_reach_the_api_without_the_token() {
    let ui = Ui::start("paths");
    let p = ui.port;
    let paths = [
        "/api/state",
        "/API/state",
        "/Api/state",
        "/api",
        "/api/",
        "//api/state",
        "/api//state",
        "/api/state/",
        "/api/./state",
        "/api/../api/state",
        "/./api/state",
        "/%61pi/state",
        "/api%2fstate",
        "/api%2Fstate",
        "/api/state%00",
        "/api/state;x=1",
        "/api/state?x=/api/state",
        "/api/wallet/create",
        "/api/mine/start",
        "/api/settings",
        "/api/devices?backend=cuda",
        "/index.html/../api/state",
        "/%2e%2e/api/state",
        "/\\api/state",
    ];
    for m in ["GET", "POST"] {
        for path in paths {
            let hdr: &[(&str, &str)] = if m == "POST" {
                &[("Content-Type", "application/json")]
            } else {
                &[]
            };
            let r = raw(
                p,
                &req(
                    p,
                    m,
                    path,
                    hdr,
                    None,
                    if m == "POST" { Some("{}") } else { None },
                ),
            );
            assert!(
                matches!(r.code, 400 | 401 | 403 | 404 | 405 | 414),
                "{m} {path} without token -> {} {}",
                r.code,
                r.body
            );
            assert!(
                !r.body.contains("\"settings\"") && !r.body.contains("\"wallets\""),
                "{m} {path} leaked state"
            );
        }
    }
    // Static namespace: exactly four assets are 200; everything else is 404 (not a file server).
    for path in [
        "/",
        "/index.html",
        "/app.js",
        "/app.css",
        "/favicon.svg",
        "/favicon.ico",
    ] {
        assert_eq!(
            raw(p, &req(p, "GET", path, &[], None, None)).code,
            200,
            "{path}"
        );
    }
    for path in [
        "/Cargo.toml",
        "/../../etc/passwd",
        "/..%2f..%2fetc/passwd",
        "/settings.json",
        "/wallets/",
        "/wallets/x.keystore",
        "/src/server.rs",
        "/app.js/",
        "/app.js.map",
        "/index.html%00.js",
        "/APP.JS",
    ] {
        let r = raw(p, &req(p, "GET", path, &[], None, None));
        assert_eq!(r.code, 404, "{path} -> {}", r.code);
    }
    // sanity: the same server is alive and the token works
    assert_eq!(ui.get("/api/state").code, 200);
}

#[test]
fn guard_host_variants() {
    let ui = Ui::start("hosts");
    let p = ui.port;
    let t = &ui.token;
    let bad = [
        format!("127.0.0.1:{p}."),
        format!("127.0.0.1:{p}@evil.example"),
        format!("evil.example@127.0.0.1:{p}"),
        format!("127.0.0.1:{p}.evil.example"),
        format!("127.0.0.1.evil.example:{p}"),
        format!("localhost.:{p}"),
        format!("localhost:{p}.evil.example"),
        format!("[::1]:{p}"),
        format!("[::ffff:127.0.0.1]:{p}"),
        format!("0.0.0.0:{p}"),
        format!("127.1:{p}"),
        format!("2130706433:{p}"),
        format!("0x7f.0.0.1:{p}"),
        format!("127.0.0.1:0{p}"),
        "127.0.0.1".to_string(),
        "localhost".to_string(),
        format!("127.0.0.1:{}", p.wrapping_add(1)),
        "evil.example".to_string(),
        String::new(),
    ];
    for h in &bad {
        let host = Some(h.as_str());
        let r = raw(p, &req(p, "GET", "/", &[], host, None));
        assert!(
            r.code == 403 || r.code == 400,
            "page with Host {h:?} -> {}",
            r.code
        );
        let r = raw(
            p,
            &req(p, "GET", "/api/state", &[("X-BBC-Token", t)], host, None),
        );
        assert!(
            r.code == 403 || r.code == 400,
            "api with Host {h:?} + valid token -> {}",
            r.code
        );
    }
    // HTTP/1.0 without Host
    let r = raw(p, b"GET / HTTP/1.0\r\n\r\n");
    assert!(r.code == 403 || r.code == 400, "{}", r.code);
    // bad Host first, good second: the first one decides (never the good one)
    let r = raw(
        p,
        format!(
            "GET / HTTP/1.1\r\nHost: evil.example\r\nHost: 127.0.0.1:{p}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert!(
        r.code == 403 || r.code == 400,
        "dup Host bad-first: {}",
        r.code
    );
    // absolute-form request target with a foreign authority and a good Host header: still
    // only the Host header is trusted, and the page is the same public page (no secret).
    let r = raw(
        p,
        format!(
            "GET http://evil.example/ HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert!(!r.body.contains(t.as_str()));
    // the good ones
    for h in [
        format!("127.0.0.1:{p}"),
        format!("localhost:{p}"),
        format!("LOCALHOST:{p}"),
    ] {
        let r = raw(
            p,
            &req(
                p,
                "GET",
                "/api/state",
                &[("X-BBC-Token", t)],
                Some(&h),
                None,
            ),
        );
        assert_eq!(r.code, 200, "{h}");
    }
}

#[test]
fn guard_token_variants() {
    let ui = Ui::start("tokens");
    let p = ui.port;
    let t = ui.token.clone();
    let upper = t.to_ascii_uppercase();
    let mut wrong_last = t.clone();
    wrong_last.pop();
    wrong_last.push(if t.ends_with('0') { '1' } else { '0' });
    let variants: Vec<(String, String)> = vec![
        ("empty".into(), String::new()),
        ("prefix".into(), t[..t.len() - 1].to_string()),
        ("extended".into(), format!("{t}0")),
        ("uppercase".into(), upper),
        ("last char wrong".into(), wrong_last),
        ("with hash".into(), format!("#{t}")),
        ("bearer".into(), format!("Bearer {t}")),
        ("double".into(), format!("{t}{t}")),
    ];
    for (name, v) in &variants {
        let r = raw(
            p,
            &req(p, "GET", "/api/state", &[("X-BBC-Token", v)], None, None),
        );
        assert_eq!(r.code, 401, "{name}");
    }
    // the token is accepted only in the X-BBC-Token header
    for hdr in [
        "Authorization",
        "Cookie",
        "X-Token",
        "X-Forwarded-For",
        "Proxy-Authorization",
    ] {
        let r = raw(p, &req(p, "GET", "/api/state", &[(hdr, &t)], None, None));
        assert_eq!(r.code, 401, "{hdr}");
    }
    for path in [
        format!("/api/state?token={t}"),
        format!("/api/state?x-bbc-token={t}"),
        format!("/api/state#{t}"),
    ] {
        let r = raw(p, &req(p, "GET", &path, &[], None, None));
        assert_eq!(r.code, 401, "{path}");
    }
    // a wrong token is never echoed, a right one is never reflected by error pages
    let r = raw(
        p,
        &req(
            p,
            "GET",
            &format!("/nope/{t}"),
            &[("X-BBC-Token", &t)],
            None,
            None,
        ),
    );
    assert_eq!(r.code, 404);
    assert!(!r.body.contains(&t) && !r.head.contains(&t));
    // bad token first, good second: header lookup is first-wins -> denied
    let r = raw(
        p,
        format!(
            "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-BBC-Token: nope\r\nX-BBC-Token: {t}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(r.code, 401);
    // the token is never present in any static asset or in the state document
    for path in ["/", "/app.js", "/app.css", "/favicon.svg"] {
        let r = raw(p, &req(p, "GET", path, &[], None, None));
        assert!(!r.body.contains(&t) && !r.head.contains(&t), "{path}");
    }
    assert!(!ui.get("/api/state").body.contains(&t));
}

#[test]
fn guard_methods_and_no_cors_grants() {
    let ui = Ui::start("methods");
    let p = ui.port;
    let t = ui.token.clone();
    for m in [
        "HEAD", "OPTIONS", "PUT", "DELETE", "PATCH", "TRACE", "CONNECT", "FOO",
    ] {
        for path in ["/", "/api/state", "/api/mine/start"] {
            for with_token in [false, true] {
                let h: Vec<(&str, &str)> = if with_token {
                    vec![
                        ("X-BBC-Token", t.as_str()),
                        ("Origin", "http://evil.example"),
                        ("Access-Control-Request-Method", "POST"),
                        ("Access-Control-Request-Headers", "x-bbc-token,content-type"),
                    ]
                } else {
                    vec![("Origin", "http://evil.example")]
                };
                let r = raw(p, &req(p, m, path, &h, None, None));
                assert!(
                    matches!(r.code, 400 | 405 | 501) || r.code == 0,
                    "{m} {path} token={with_token} -> {}",
                    r.code
                );
                assert!(
                    !r.head.contains("access-control-allow"),
                    "{m} {path}: CORS grant"
                );
            }
        }
    }
    // no response of any kind grants CORS or sets a cookie
    for path in ["/", "/app.js", "/nope", "/api/state"] {
        let r = raw(
            p,
            &req(
                p,
                "GET",
                path,
                &[("Origin", "http://evil.example")],
                None,
                None,
            ),
        );
        assert!(!r.head.contains("access-control-allow") && !r.head.contains("set-cookie"));
    }
}

#[test]
fn guard_csrf_content_type_origin_and_fetch_site() {
    let ui = Ui::start("csrf");
    let p = ui.port;
    let t = ui.token.clone();
    let before = ui.state();
    let post = |extra: &[(&str, &str)], body: &str| {
        let mut h: Vec<(&str, &str)> = vec![("X-BBC-Token", t.as_str())];
        h.extend_from_slice(extra);
        raw(p, &req(p, "POST", "/api/settings", &h, None, Some(body)))
    };
    let body = r#"{"threads":7}"#;
    for ct in [
        "text/plain",
        "text/plain;charset=UTF-8",
        "application/x-www-form-urlencoded",
        "multipart/form-data; boundary=x",
        "application/jsonx",
        "application/json-patch+json",
        "application/jsonp",
        "text/json",
        "application/ json",
        "",
    ] {
        let h: Vec<(&str, &str)> = if ct.is_empty() {
            vec![]
        } else {
            vec![("Content-Type", ct)]
        };
        let r = post(&h, body);
        assert_eq!(r.code, 415, "Content-Type {ct:?} -> {}", r.code);
    }
    for origin in [
        "null",
        "",
        "http://evil.example",
        "https://127.0.0.1:{p}",
        "http://127.0.0.1",
        "http://127.0.0.1:{p}.evil.example",
        "http://127.0.0.1:{p}@evil.example",
        "http://localhost:{p}.evil.example",
        "http://[::1]:{p}",
        "http://127.0.0.1:{p}/",
    ] {
        let o = origin.replace("{p}", &p.to_string());
        let r = post(
            &[("Content-Type", "application/json"), ("Origin", &o)],
            body,
        );
        assert_eq!(r.code, 403, "Origin {o:?} -> {}", r.code);
    }
    for site in ["cross-site", "same-site", "", "Same-Origin ", "bogus"] {
        let r = post(
            &[
                ("Content-Type", "application/json"),
                ("Sec-Fetch-Site", site),
            ],
            body,
        );
        // "Same-Origin " (case/space) is normalised by HTTP trimming but not by the guard
        assert!(
            r.code == 403 || (site.starts_with("Same-Origin") && r.code == 403),
            "{site:?} -> {}",
            r.code
        );
    }
    // none of the refused requests changed anything
    assert_eq!(ui.state()["settings"], before["settings"]);
    // the accepted shapes work
    for ct in [
        "application/json",
        "APPLICATION/JSON",
        "application/json; charset=utf-8",
    ] {
        let r = post(&[("Content-Type", ct)], r#"{"threads":0}"#);
        assert_eq!(r.code, 200, "{ct}");
    }
    let o = format!("http://localhost:{p}");
    let r = post(
        &[
            ("Content-Type", "application/json"),
            ("Origin", &o),
            ("Sec-Fetch-Site", "same-origin"),
        ],
        r#"{"threads":0}"#,
    );
    assert_eq!(r.code, 200);
    // unknown JSON fields are refused, not ignored
    assert_eq!(ui.post("/api/settings", &json!({"nonsense": 1})).code, 400);
    assert_eq!(
        ui.post(
            "/api/wallet/create",
            &json!({"password": "0123456789", "path": "/tmp/x"})
        )
        .code,
        400
    );
}

#[test]
fn security_headers_on_every_response_class() {
    let ui = Ui::start("headers");
    let p = ui.port;
    let t = ui.token.clone();
    let big = "x".repeat(40_000);
    let cases: Vec<(Vec<u8>, u16)> = vec![
        (req(p, "GET", "/", &[], None, None), 200),
        (req(p, "GET", "/app.js", &[], None, None), 200),
        (req(p, "GET", "/nope", &[], None, None), 404),
        (req(p, "GET", "/", &[], Some("evil.example"), None), 403),
        (req(p, "GET", "/api/state", &[], None, None), 401),
        (req(p, "PUT", "/", &[], None, None), 405),
        (
            req(
                p,
                "POST",
                "/api/settings",
                &[("X-BBC-Token", &t)],
                None,
                Some("{}"),
            ),
            415,
        ),
        (
            req(p, "GET", "/api/state", &[("X-BBC-Token", &t)], None, None),
            200,
        ),
        (
            req(p, "GET", "/api/nope", &[("X-BBC-Token", &t)], None, None),
            404,
        ),
        (
            req(
                p,
                "POST",
                "/api/settings",
                &[("X-BBC-Token", &t), ("Content-Type", "application/json")],
                None,
                Some(&big),
            ),
            413,
        ),
    ];
    for (r, want) in cases {
        let resp = raw(p, &r);
        assert_eq!(
            resp.code,
            want,
            "{}",
            String::from_utf8_lossy(&r).lines().next().unwrap()
        );
        for h in [
            "content-security-policy: default-src 'none'",
            "x-frame-options: deny",
            "x-content-type-options: nosniff",
            "cache-control: no-store",
            "referrer-policy: no-referrer",
            "cross-origin-opener-policy: same-origin",
            "permissions-policy:",
        ] {
            assert!(resp.head.contains(h), "{want}: missing {h}\n{}", resp.head);
        }
        assert!(!resp.head.contains("unsafe-inline") && !resp.head.contains("unsafe-eval"));
        assert!(
            resp.head.contains("frame-ancestors 'none'") && resp.head.contains("base-uri 'none'")
        );
        assert!(
            !resp.head.contains("server:") || !resp.head.contains("axum"),
            "no banner"
        );
    }
}

#[test]
fn guard_resource_limits_and_liveness() {
    let ui = Ui::start("limits");
    let p = ui.port;
    let t = ui.token.clone();
    // 100 KiB of headers
    let mut r = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nConnection: close\r\n");
    for i in 0..2000 {
        r.push_str(&format!("X-Pad-{i}: {}\r\n", "a".repeat(48)));
    }
    r.push_str("\r\n");
    let resp = raw(p, r.as_bytes());
    // hyper's default header buffer (~400 KB) accepts this: report, only require liveness
    assert!(matches!(resp.code, 200 | 400 | 431 | 0), "{}", resp.code);
    // one 70 KiB header line
    let resp = raw(
        p,
        format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Pad: {}\r\nConnection: close\r\n\r\n",
            "a".repeat(70_000)
        )
        .as_bytes(),
    );
    assert!(matches!(resp.code, 200 | 400 | 431 | 0), "{}", resp.code);
    // chunked body over the 16 KiB cap, and a lying Content-Length
    let chunk = "a".repeat(20_000);
    let chunked = format!(
        "POST /api/settings HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-BBC-Token: {t}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{chunk}\r\n0\r\n\r\n",
        chunk.len()
    );
    assert_eq!(raw(p, chunked.as_bytes()).code, 413);
    let resp = raw(
        p,
        format!("POST /api/settings HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-BBC-Token: {t}\r\nContent-Type: application/json\r\nContent-Length: 999999999\r\nConnection: close\r\n\r\n{{}}")
            .as_bytes(),
    );
    assert!(
        resp.code == 413 || resp.code == 400 || resp.code == 0,
        "{}",
        resp.code
    );
    // request smuggling shapes (CL+TE, two CL) must not produce two answers / 200 API calls
    let resp = raw(
        p,
        format!("POST /api/mine/stop HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\nGET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n")
            .as_bytes(),
    );
    assert!(
        !resp.body.contains("\"settings\""),
        "smuggled request reached the API"
    );
    // 200 idle half-open connections do not stop the server answering
    let idle: Vec<TcpStream> = (0..200)
        .filter_map(|_| TcpStream::connect(("127.0.0.1", p)).ok())
        .collect();
    assert_eq!(ui.get("/api/state").code, 200);
    drop(idle);
    assert_eq!(ui.get("/api/state").code, 200);
}

#[test]
fn static_assets_have_no_script_sinks() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets");
    let js = std::fs::read_to_string(dir.join("app.js")).unwrap();
    let html = std::fs::read_to_string(dir.join("index.html")).unwrap();
    for sink in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "setTimeout('",
        "setTimeout(\"",
        "localStorage",
        "sessionStorage",
        "document.cookie",
        "postMessage",
        "window.open",
        "location.href",
        "location.assign",
        "importScripts",
    ] {
        assert!(!js.contains(sink), "app.js uses {sink}");
    }
    assert!(
        !js.contains("window.token") && !js.contains("console.log"),
        "token must stay in the closure"
    );
    let html_nolocal = html.replace("http://127.0.0.1:8645/rpc", "");
    for bad in [
        "<script>",
        "javascript:",
        " onclick=",
        " onload=",
        " onerror=",
        "style=\"",
        "<iframe",
        "http://",
        "https://",
    ] {
        assert!(!html_nolocal.contains(bad), "index.html contains {bad}");
    }
    assert_eq!(html.matches("<script").count(), 1);
}

// ------------------------------------------------------------------ MU: node URL

#[test]
fn node_url_bypass_matrix() {
    // (url, must the app accept it?)  Only IP literals: no DNS needed, deterministic offline.
    let cases: &[(&str, bool)] = &[
        ("http://127.0.0.1:8645/rpc", true),
        ("http://127.0.0.1/rpc", true),
        ("http://127.255.255.254:8645/rpc", true),
        ("http://[::1]:8645/rpc", true),
        ("http://[::ffff:127.0.0.1]:8645/rpc", true),
        ("http://[::ffff:7f00:1]:8645/rpc", true),
        ("http://localhost:8645/rpc", true),
        ("http://2130706433:8645/rpc", true), // decimal 127.0.0.1 (platform inet_aton)
        ("http://0x7f.0.0.1:8645/rpc", true),
        ("http://0177.0.0.1:8645/rpc", true),
        ("http://127.1:8645/rpc", true),
        // must be refused
        ("http://0.0.0.0:8645/rpc", false),
        ("http://0:8645/rpc", false),
        ("http://[::]:8645/rpc", false),
        ("http://10.0.0.1:8645/rpc", false),
        ("http://192.168.1.1/rpc", false),
        ("http://169.254.169.254/latest/meta-data", false),
        ("http://8.8.8.8/rpc", false),
        ("http://[::ffff:8.8.8.8]/rpc", false),
        ("http://[::ffff:0808:0808]/rpc", false),
        ("http://[::127.0.0.1]/rpc", false),
        ("http://[64:ff9b::7f00:1]/rpc", false),
        ("http://[2001:db8::1]/rpc", false),
        ("http://[fe80::1%25lo]/rpc", false),
        ("http://[fe80::1%lo]/rpc", false),
        ("http://127.0.0.1@8.8.8.8/rpc", false),
        ("http://8.8.8.8@127.0.0.1/rpc", false),
        ("http://user:pass@127.0.0.1/rpc", false),
        ("http://127.0.0.1:8645@8.8.8.8/rpc", false),
        ("http://127.0.0.1#@8.8.8.8/rpc", false),
        ("http://127.0.0.1\\@8.8.8.8/rpc", false),
        ("http://8.8.8.8\\.127.0.0.1/rpc", false),
        ("http://8.8.8.8#.127.0.0.1/rpc", false),
        ("http://8.8.8.8?.127.0.0.1/rpc", false),
        ("http://8.8.8.8:80:127.0.0.1/rpc", false),
        ("http://127.0.0.1:99999/rpc", false),
        ("http://127.0.0.1:-1/rpc", false),
        ("http:/127.0.0.1/rpc", false),
        ("http:127.0.0.1/rpc", false),
        ("HTTP://127.0.0.1/rpc", false),
        ("https://127.0.0.1/rpc", false),
        ("ftp://127.0.0.1/rpc", false),
        ("//127.0.0.1/rpc", false),
        ("127.0.0.1:8645", false),
        ("http://", false),
        ("http:///rpc", false),
        ("http://:8645/rpc", false),
        ("http://127.0.0.1 /rpc", false),
        ("http://127.0.0.1\t/rpc", false),
        (" http://127.0.0.1/rpc", false),
        ("http://127.0.0.1/rpc\r\nHost: evil.example", false),
        ("http://127.0.0.1/rpc\nX: y", false),
        ("http://127.0.0.1/rpc\0", false),
        ("http://127.0.0.1\r\nHost: evil/rpc", false),
        ("http://[::1/rpc", false),
        ("http://::1/rpc", false),
        ("http://１２７.０.０.１/rpc", false), // full-width digits
        ("http://127。0。0。1/rpc", false),    // ideographic full stops
        ("http://127.0.0.1.:8645/rpc", true),  // trailing-dot FQDN, still 127.0.0.1
        ("http://127.0.0.1:+8645/rpc", true),  // u16::from_str accepts a leading +; harmless
    ];
    for (url, want) in cases {
        let got = settings::check_node_url(url).is_ok();
        // Everything that is accepted must resolve only to loopback addresses.
        if got {
            let ep = bbc_miner::rpc::parse_url(url).unwrap();
            assert!(!ep.addrs.is_empty());
            for a in &ep.addrs {
                assert!(bbc_miner::rpc::is_loopback(&a.ip()), "{url} -> {a}");
            }
            assert!(
                !ep.host.chars().any(|c| c.is_control() || c == ' '),
                "{url}: host header would carry control characters"
            );
            assert!(!ep.path.chars().any(|c| c.is_control() || c == ' '));
        }
        // Accepting a URL that "must be refused" is the failure; refusing a platform-quirk
        // spelling of loopback (inet_aton forms, trailing dot) is only reported.
        if !want {
            assert!(!got, "node URL {url:?} was accepted");
        } else if !got {
            eprintln!("note: loopback spelling refused on this platform: {url}");
        }
    }
    // settings.validate() is syntactic (no DNS): host names other than localhost
    // are refused; IP literals are still re-checked by parse_url at start()/poll().
    let s = Settings {
        node_url: "http://evil.example/rpc".into(),
        ..Settings::default()
    };
    assert!(s.validate().is_err(), "host names must fail validate()");
    let s = Settings {
        node_url: "http://8.8.8.8/rpc".into(),
        ..Settings::default()
    };
    assert!(s.validate().is_ok(), "IP literals pass the syntactic check");
    assert!(settings::check_node_url(&s.node_url).is_err());
}

fn serve_once(reply: Vec<u8>, slow: bool) -> (u16, std::thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b);
            if slow {
                for chunk in reply.chunks(1) {
                    if s.write_all(chunk).is_err() {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            } else {
                let _ = s.write_all(&reply);
            }
        }
    });
    (port, h)
}

#[test]
fn node_replies_cannot_redirect_flood_or_stall_the_client() {
    use bbc_miner::rpc::{RpcClient, parse_url};
    // 302 to a non-loopback address: an error, never followed (the fake would not serve it).
    let (port, h) = serve_once(
        b"HTTP/1.1 302 Found\r\nLocation: http://8.8.8.8/rpc\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        false,
    );
    let c = RpcClient::new(
        parse_url(&format!("http://127.0.0.1:{port}/rpc")).unwrap(),
        Duration::from_secs(3),
    );
    assert!(c.call("bbc_chainInfo", json!({})).is_err());
    h.join().unwrap();
    // 48 MiB body: refused at the response cap, not buffered
    let mut big = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
    big.extend(std::iter::repeat_n(b'a', 48 << 20));
    let (port, h) = serve_once(big, false);
    let c = RpcClient::new(
        parse_url(&format!("http://127.0.0.1:{port}/rpc")).unwrap(),
        Duration::from_secs(5),
    );
    let t = Instant::now();
    assert!(c.call("bbc_chainInfo", json!({})).is_err());
    assert!(t.elapsed() < Duration::from_secs(6));
    let _ = h.join();
    // a trickling node cannot hold the poll beyond its timeout
    let (port, _h) = serve_once(
        b"HTTP/1.1 200 OK\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}".to_vec(),
        true,
    );
    let t = Instant::now();
    let r = bbc_miner_ui::chain::poll(
        &format!("http://127.0.0.1:{port}/rpc"),
        None,
        Network::Regtest,
    );
    assert!(!r.reachable);
    assert!(
        t.elapsed() < Duration::from_secs(8),
        "poll took {:?}",
        t.elapsed()
    );
    // hostile text in the node's answer is sanitised before it reaches the page
    let body = r#"{"jsonrpc":"2.0","id":1,"result":{"network":"re\u0000g\u001b[31mtest\r\nX","chain_id":1,"best_height":1,"target_block_time_secs":1}}"#;
    let (port, _h) = serve_once(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes(),
        false,
    );
    let r = bbc_miner_ui::chain::poll(
        &format!("http://127.0.0.1:{port}/rpc"),
        None,
        Network::Regtest,
    );
    assert!(
        !r.network.chars().any(char::is_control) && r.network.chars().count() <= 16,
        "{:?}",
        r.network
    );
}

#[test]
fn miner_args_hostile_fields_stay_one_argv_element_each() {
    let hostile = [
        "http://127.0.0.1:8645/rpc --allow-remote",
        "http://127.0.0.1:8645/rpc\" --allow-remote \"",
        "--allow-remote",
        "http://127.0.0.1:1/rpc' ; calc ; '",
        "http://127.0.0.1:1/rpc&calc&",
        "http://127.0.0.1:1/rpc|calc",
        "http://127.0.0.1:1/rpc%0d%0a",
        "http://127.0.0.1:1/rpc`calc`",
        "http://127.0.0.1:1/$(calc)",
    ];
    for u in hostile {
        let s = Settings {
            network: "regtest".into(),
            address: Some(rbbc()),
            node_url: u.into(),
            ..Settings::default()
        };
        // start() runs validate + check_node_url before spawning: every one must be refused.
        let refused = s.validate().is_err() || settings::check_node_url(u).is_err();
        // Shell metacharacters in the *path* are legal URL text and harmless: argv is never
        // parsed by a shell. Anything with whitespace or an option shape must be refused.
        if u.contains(' ') || u.starts_with("--") {
            assert!(refused, "hostile node URL {u:?} would reach the miner");
        }
        // and even if one slipped through, it is a single argv element after `--rpc`
        let args = s.miner_args().unwrap();
        let i = args.iter().position(|a| a == "--rpc").unwrap();
        assert_eq!(args.get(i + 1).map(String::as_str), Some(u));
        assert_eq!(args.iter().filter(|a| a.as_str() == u).count(), 1);
    }
    // hostile address strings never validate (no spaces/option-looking/long values)
    for a in [
        "--allow-remote",
        "rbbc1 --rpc http://8.8.8.8",
        "rbbc1\0",
        &"a".repeat(500),
        "rbbc1qqqq\n--json",
    ] {
        let s = Settings {
            network: "regtest".into(),
            address: Some(a.to_string()),
            ..Settings::default()
        };
        assert!(s.validate().is_err(), "{a:?}");
    }
    // the argv is: mine --address A --rpc U --json --poll-ms 1000 [--threads N | --backend B --device D]
    let s = Settings {
        network: "testnet".into(),
        address: Some(Address([1; 32]).encode(Network::Testnet)),
        backend: "cuda".into(),
        device: 3,
        ..Settings::default()
    };
    let a = s.miner_args().unwrap();
    assert!(!a.iter().any(|x| x == "--nvrtc"
        || x == "--allow-remote"
        || x == "--genesis-hash"
        || x == "--max-blocks"));
}

// ------------------------------------------------------------------ MU: wallet / data dir

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bbc-adv-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

const FAST: KdfParams = KdfParams {
    m_cost_kib: 8 * 1024,
    t_cost: 1,
    p_cost: 1,
};

#[test]
fn wallet_file_properties_and_kdf_floor() {
    let d = tmpdir("wallet");
    let w = wallet::create_with(&d, Network::Regtest, PASSWORD, FAST).unwrap();
    let blob = std::fs::read(&w.file).unwrap();
    // the file holds no plaintext seed: decrypt it (our own made-up key) and look for it
    let seed = decrypt_seed(&blob, PASSWORD.as_bytes()).unwrap();
    assert!(!blob.windows(32).any(|x| x == seed.expose().as_slice()));
    assert!(
        !blob
            .windows(PASSWORD.len())
            .any(|x| x == PASSWORD.as_bytes())
    );
    // shipped default KDF is strong, header says so
    let dflt = KdfParams::DEFAULT;
    assert!(dflt.m_cost_kib >= 64 * 1024 && dflt.t_cost >= 2, "{dflt:?}");
    // unix permissions
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(m(&w.file), 0o600);
        assert_eq!(m(&wallet::wallet_dir(&d)), 0o700);
    }
    // two creates never collide or overwrite; no .tmp left behind
    let w2 = wallet::create_with(&d, Network::Regtest, PASSWORD, FAST).unwrap();
    assert_ne!(w.file, w2.file);
    let names: Vec<String> = std::fs::read_dir(wallet::wallet_dir(&d))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().all(|n| n.ends_with(".keystore")), "{names:?}");
    // a pre-planted symlink at the temp name is not followed (create_new = O_EXCL)
    #[cfg(unix)]
    {
        let victim = d.join("victim.txt");
        std::fs::write(&victim, b"keep me").unwrap();
        let dir = wallet::wallet_dir(&d);
        for n in 0..3 {
            let link = dir.join(format!("planted{n}.keystore.tmp"));
            let _ = std::os::unix::fs::symlink(&victim, &link);
        }
        let _ = wallet::create_with(&d, Network::Regtest, PASSWORD, FAST).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep me");
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn wallet_list_ignores_hostile_file_names() {
    let d = tmpdir("list");
    let dir = wallet::wallet_dir(&d);
    std::fs::create_dir_all(&dir).unwrap();
    let good = Address([9; 32]).encode(Network::Regtest);
    let other = Address([9; 32]).encode(Network::Testnet);
    for n in [
        "..keystore".to_string(),
        ".keystore".to_string(),
        "x.keystore".to_string(),
        format!("{good}.keystore.tmp"),
        format!("{good}.keystore.bak"),
        format!("{good}x.keystore"),
        format!("{good}\n.keystore"),
        format!("{}.keystore", "a".repeat(300)),
        format!("{other}.keystore"),
        format!("..%2f{good}.keystore"),
        format!("{}.KEYSTORE", good),
    ] {
        let _ = std::fs::write(dir.join(n), b"x");
    }
    std::fs::write(dir.join(format!("{good}.keystore")), b"x").unwrap();
    let l = wallet::list(&d, Network::Regtest);
    assert_eq!(l.len(), 1, "{l:?}");
    assert_eq!(l[0].address, good);
    assert!(l[0].file.starts_with(&dir));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn wallet_create_on_an_unusable_or_odd_dir_fails_closed() {
    // data dir is a file
    let d = tmpdir("odd");
    std::fs::create_dir_all(&d).unwrap();
    let f = d.join("afile");
    std::fs::write(&f, b"x").unwrap();
    assert!(wallet::create_with(&f, Network::Regtest, PASSWORD, FAST).is_err());
    // failing creates leave nothing that `list` would offer
    assert!(wallet::list(&f, Network::Regtest).is_empty());
    // password policy edges: min 12 chars, 256-byte limit, deny-list
    assert!(wallet::check_password("0123456789").is_err());
    assert!(wallet::check_password("012345678").is_err());
    assert!(wallet::check_password("correct horse battery").is_ok());
    assert!(
        wallet::check_password(&"é".repeat(129)).is_err(),
        "bytes, not chars, are capped"
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[cfg(unix)]
#[test]
fn desired_settings_file_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let d = tmpdir("settings");
    settings::save(&d, &Settings::default()).unwrap();
    let mode = std::fs::metadata(d.join("settings.json"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "settings.json mode {mode:o}");
    let _ = std::fs::remove_dir_all(&d);
}

#[cfg(unix)]
#[test]
fn desired_settings_tmp_symlink_is_not_followed() {
    let d = tmpdir("settings-link");
    std::fs::create_dir_all(&d).unwrap();
    let victim = d.join("victim.txt");
    std::fs::write(&victim, b"keep me").unwrap();
    std::os::unix::fs::symlink(&victim, d.join("settings.json.tmp")).unwrap();
    let _ = settings::save(&d, &Settings::default());
    assert_eq!(
        std::fs::read(&victim).unwrap(),
        b"keep me",
        "save() followed the .tmp symlink"
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[cfg(unix)]
#[test]
fn desired_existing_data_dir_is_not_chmodded() {
    use std::os::unix::fs::PermissionsExt;
    let d = tmpdir("chmod");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(d.join("somebody-elses-file"), b"x").unwrap();
    settings::ensure_private_dir(&d).unwrap();
    let mode = std::fs::metadata(&d).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o755,
        "a directory the app did not create was chmodded to {mode:o}"
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn desired_trivial_passwords_are_refused() {
    for p in [
        "aaaaaaaaaa",
        "1234567890",
        "          ",
        "0000000000",
        "passwordpassword",
        "qwertyuiop",
    ] {
        assert!(wallet::check_password(p).is_err(), "{p:?} accepted");
    }
}

// ------------------------------------------------------------------ MU: child isolation (Linux)

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    fn read(p: &str) -> Vec<u8> {
        std::fs::read(p).unwrap_or_default()
    }

    /// Direct children of `pid` whose argv[1] is `__miner`.
    pub fn miner_children(pid: u32) -> Vec<u32> {
        let mut out = Vec::new();
        for e in std::fs::read_dir("/proc").unwrap().flatten() {
            let Some(c) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let stat = String::from_utf8_lossy(&read(&format!("/proc/{c}/stat"))).into_owned();
            let Some(rest) = stat.rsplit_once(')').map(|x| x.1) else {
                continue;
            };
            let mut it = rest.split_whitespace();
            let (_state, ppid) = (it.next(), it.next().and_then(|v| v.parse::<u32>().ok()));
            if ppid == Some(pid) {
                let cmd = read(&format!("/proc/{c}/cmdline"));
                if cmd.split(|b| *b == 0).nth(1) == Some(b"__miner") {
                    out.push(c);
                }
            }
        }
        out
    }

    pub fn gone(pid: u32) -> bool {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => true,
            Ok(s) => s
                .rsplit_once(')')
                .is_some_and(|x| x.1.trim_start().starts_with('Z')),
        }
    }

    fn wait_for<T>(secs: u64, mut f: impl FnMut() -> Option<T>) -> Option<T> {
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(secs) {
            if let Some(v) = f() {
                return Some(v);
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        None
    }

    /// Count occurrences of `needle` in the readable private memory of `pid`.
    pub fn mem_count(pid: u32, needle: &[u8]) -> Option<usize> {
        use std::os::unix::fs::FileExt;
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
        let mem = std::fs::File::open(format!("/proc/{pid}/mem")).ok()?;
        let mut n = 0usize;
        for l in maps.lines() {
            let mut f = l.split_whitespace();
            let (range, perms) = (f.next()?, f.next()?);
            if !perms.starts_with("rw") || l.contains("[vvar]") || l.contains("[vsyscall]") {
                continue;
            }
            let (a, b) = range.split_once('-')?;
            let (a, b) = (
                u64::from_str_radix(a, 16).ok()?,
                u64::from_str_radix(b, 16).ok()?,
            );
            let mut off = a;
            let mut buf = vec![0u8; (1 << 20) + needle.len()];
            while off < b {
                let want = usize::try_from((b - off).min(buf.len() as u64)).ok()?;
                let Ok(got) = mem.read_at(&mut buf[..want], off) else {
                    break;
                };
                if got == 0 {
                    break;
                }
                n += buf[..got]
                    .windows(needle.len())
                    .filter(|w| *w == needle)
                    .count();
                // overlap so a needle spanning two reads is still found
                off += (got as u64).saturating_sub(needle.len() as u64).max(1);
            }
        }
        Some(n)
    }

    fn start_mining(ui: &Ui) -> u32 {
        assert_eq!(
            ui.post(
                "/api/settings",
                &json!({"network": "regtest", "node_url": "http://127.0.0.1:1/rpc"})
            )
            .code,
            200
        );
        let r = ui.post(
            "/api/wallet/create",
            &json!({"password": PASSWORD, "confirm": PASSWORD, "saved": true}),
        );
        assert_eq!(r.code, 200, "{}", r.body);
        let r = ui.post("/api/mine/start", &json!({}));
        assert_eq!(r.code, 200, "{}", r.body);
        let pid = ui.child.id();
        wait_for(10, || miner_children(pid).first().copied()).expect("miner child")
    }

    #[test]
    fn child_gets_address_only_no_key_no_password_no_listener_no_files() {
        let sentinel = "ADV-SENTINEL-NOT-A-SECRET";
        let ui = Ui::start_env("child", &[("BBC_ADV_SENTINEL", sentinel)]);
        let child = start_mining(&ui);
        let state = ui.state();
        let address = state["settings"]["address"].as_str().unwrap().to_string();
        let wfile = state["wallet_file"].as_str().unwrap().to_string();
        let blob = std::fs::read(&wfile).unwrap();
        let seed = decrypt_seed(&blob, PASSWORD.as_bytes()).unwrap();

        // argv: exactly the documented flags, the address, the node URL; nothing else.
        let cmd = read(&format!("/proc/{child}/cmdline"));
        let argv: Vec<String> = cmd
            .split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        assert_eq!(argv[1], "__miner");
        assert!(argv.contains(&address));
        let joined = argv.join(" ");
        for bad in [
            PASSWORD,
            ui.token.as_str(),
            ".keystore",
            "wallets",
            ui.data.to_str().unwrap(),
        ] {
            assert!(!joined.contains(bad), "argv leaks {bad:?}: {joined}");
        }
        // stdin/stdout/stderr are pipes; no other descriptor refers to a file in the data dir,
        // a wallet file, or the UI's listening socket.
        let listener_inode = {
            let tcp = std::fs::read_to_string("/proc/net/tcp").unwrap();
            let hexport = format!(":{:04X}", ui.port);
            tcp.lines().skip(1).find_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                (f.get(1).is_some_and(|a| a.ends_with(&hexport)) && f.get(3) == Some(&"0A"))
                    .then(|| f[9].to_string())
            })
        };
        let mut fds = Vec::new();
        for e in std::fs::read_dir(format!("/proc/{child}/fd"))
            .unwrap()
            .flatten()
        {
            let t = std::fs::read_link(e.path())
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            fds.push((e.file_name().to_string_lossy().into_owned(), t));
        }
        for (fd, t) in &fds {
            assert!(
                !t.contains("keystore")
                    && !t.contains("wallets")
                    && !t.starts_with(ui.data.to_str().unwrap()),
                "fd {fd} -> {t}"
            );
            if let Some(i) = &listener_inode {
                assert!(
                    !t.contains(&format!("socket:[{i}]")),
                    "child inherited the UI listener (fd {fd})"
                );
            }
        }
        for want in ["0", "1", "2"] {
            let t = &fds.iter().find(|(f, _)| f == want).expect("std fd").1;
            assert!(
                t.starts_with("pipe:") || t == "/dev/null",
                "fd {want} -> {t}"
            );
        }
        // memory of the child: no seed, no password
        match (
            mem_count(child, seed.expose()),
            mem_count(child, PASSWORD.as_bytes()),
        ) {
            (Some(s), Some(p)) => {
                assert_eq!((s, p), (0, 0), "child memory holds key material");
            }
            _ => eprintln!("note: /proc/<pid>/mem not readable here; memory checks skipped"),
        }
        // env: nothing secret of the UI is passed (token/password never live in env)
        let env = String::from_utf8_lossy(&read(&format!("/proc/{child}/environ"))).into_owned();
        assert!(!env.contains(&ui.token) && !env.contains(PASSWORD));
        // report (not assert): the child inherits the UI's whole environment
        eprintln!(
            "MU-f evidence: child environ contains the parent's sentinel var = {}",
            env.contains(sentinel)
        );
    }

    #[test]
    fn desired_child_environment_is_scrubbed() {
        let sentinel = "ADV-SENTINEL-NOT-A-SECRET";
        let ui = Ui::start_env("childenv", &[("ADV_UNRELATED_SENTINEL", sentinel)]);
        let child = start_mining(&ui);
        let env = String::from_utf8_lossy(&read(&format!("/proc/{child}/environ"))).into_owned();
        assert!(
            !env.contains(sentinel),
            "child inherited unrelated environment variables"
        );
    }

    #[test]
    fn child_dies_when_the_ui_is_killed_or_terminated() {
        for sig in ["KILL", "TERM"] {
            let mut ui = Ui::start("orphan");
            assert_eq!(
                ui.post(
                    "/api/settings",
                    &json!({"network": "regtest", "node_url": "http://127.0.0.1:1/rpc"})
                )
                .code,
                200
            );
            assert_eq!(
                ui.post("/api/address", &json!({"address": rbbc()})).code,
                200
            );
            assert_eq!(ui.post("/api/mine/start", &json!({})).code, 200);
            let pid = ui.child.id();
            let child = wait_for(10, || miner_children(pid).first().copied()).expect("child");
            assert!(!gone(child));
            let st = Command::new("kill")
                .arg(format!("-{sig}"))
                .arg(pid.to_string())
                .status()
                .unwrap();
            assert!(st.success());
            let _ = ui.child.wait();
            assert!(
                wait_for(10, || gone(child).then_some(())).is_some(),
                "miner child {child} still alive 10 s after the UI got SIG{sig}"
            );
        }
    }

    #[test]
    fn stop_kills_the_child_and_start_stop_cycles_do_not_leak_processes() {
        let ui = Ui::start("cycle");
        assert_eq!(
            ui.post(
                "/api/settings",
                &json!({"network": "regtest", "node_url": "http://127.0.0.1:1/rpc"})
            )
            .code,
            200
        );
        assert_eq!(
            ui.post("/api/address", &json!({"address": rbbc()})).code,
            200
        );
        let pid = ui.child.id();
        let mut seen = Vec::new();
        for _ in 0..4 {
            assert_eq!(ui.post("/api/mine/start", &json!({})).code, 200);
            // second start while running is refused, no second child
            assert_eq!(ui.post("/api/mine/start", &json!({})).code, 409);
            let c = wait_for(10, || miner_children(pid).first().copied()).unwrap();
            assert_eq!(miner_children(pid).len(), 1);
            assert_eq!(ui.post("/api/mine/stop", &json!({})).code, 200);
            assert!(wait_for(5, || gone(c).then_some(())).is_some());
            seen.push(c);
        }
        assert_eq!(miner_children(pid).len(), 0);
        // settings / wallet / address changes are refused while running
        assert_eq!(ui.post("/api/mine/start", &json!({})).code, 200);
        assert_eq!(ui.post("/api/settings", &json!({"threads": 1})).code, 409);
        assert_eq!(
            ui.post(
                "/api/wallet/create",
                &json!({"password": PASSWORD, "confirm": PASSWORD, "saved": true})
            )
            .code,
            409
        );
        assert_eq!(
            ui.post("/api/address", &json!({"address": rbbc()})).code,
            409
        );
    }

    /// Evidence for MU-b (password lifetime): after the create call returned, how many
    /// copies of the (made-up) password are still in the UI process's memory? Reported, and
    /// the desired-property variant below asserts no residue after the helper lands.
    #[test]
    fn ui_memory_password_residue_report() {
        let ui = Ui::start("resid");
        assert_eq!(
            ui.post("/api/settings", &json!({"network": "regtest"}))
                .code,
            200
        );
        assert_eq!(
            ui.post(
                "/api/wallet/create",
                &json!({"password": PASSWORD, "confirm": PASSWORD, "saved": true})
            )
            .code,
            200
        );
        let st = ui.state();
        let blob = std::fs::read(st["wallet_file"].as_str().unwrap()).unwrap();
        let seed = decrypt_seed(&blob, PASSWORD.as_bytes()).unwrap();
        match (
            mem_count(ui.child.id(), PASSWORD.as_bytes()),
            mem_count(ui.child.id(), seed.expose()),
        ) {
            (Some(p), Some(s)) => {
                eprintln!(
                    "MU-b evidence: UI memory after create: password copies={p}, seed copies={s}"
                );
                let child_p = mem_count(ui.child.id(), b"__no_such_marker__").unwrap_or(0);
                assert_eq!(child_p, 0);
            }
            _ => eprintln!("note: /proc/<pid>/mem not readable here"),
        }
    }

    #[test]
    fn desired_password_is_not_retained_after_create() {
        let ui = Ui::start("resid2");
        assert_eq!(
            ui.post("/api/settings", &json!({"network": "regtest"}))
                .code,
            200
        );
        assert_eq!(
            ui.post(
                "/api/wallet/create",
                &json!({"password": PASSWORD, "confirm": PASSWORD, "saved": true})
            )
            .code,
            200
        );
        let n = mem_count(ui.child.id(), PASSWORD.as_bytes()).expect("mem readable");
        let st = ui.state();
        let blob = std::fs::read(st["wallet_file"].as_str().unwrap()).unwrap();
        let seed = decrypt_seed(&blob, PASSWORD.as_bytes()).unwrap();
        let k = mem_count(ui.child.id(), seed.expose()).expect("mem readable");
        assert_eq!(
            (n, k),
            (0, 0),
            "password copies={n}, seed copies={k} remain in the UI process"
        );
    }
}

// ------------------------------------------------------------------ MU: proposed no_private_keys extension

/// Proposed extension of `bbc-miner/tests/no_private_keys.rs` to the miner-app crate: the
/// *miner-side* modules (everything that runs in, or builds the argv of, the `__miner`
/// child) must not name key types, and the child entry points must not reference the wallet.
#[test]
fn miner_side_modules_of_the_app_have_no_key_paths() {
    const FORBIDDEN: [&str; 10] = [
        "SecretSeed",
        "MlDsa65Keypair",
        "AccountKey",
        "keystore",
        "sign_randomized",
        "private_key",
        "secret_key",
        "mnemonic",
        "seed_phrase",
        "decrypt_seed",
    ];
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for f in ["miner.rs", "chain.rs", "stats.rs", "settings.rs"] {
        let s = std::fs::read_to_string(src.join(f)).unwrap();
        for w in FORBIDDEN {
            assert!(!s.contains(w), "{f} names {w}");
        }
        assert!(
            !s.contains("wallet::") && !s.contains("crate::wallet"),
            "{f} reaches into the wallet module"
        );
    }
    // main.rs dispatches `__miner` before anything else and never touches the wallet
    let main = std::fs::read_to_string(src.join("main.rs")).unwrap();
    assert!(!main.contains("wallet::") && !main.contains("use bbc_miner_ui::wallet"));
    let miner_pos = main.find("\"__miner\"").unwrap();
    let serve_pos = main.find("serve(").unwrap();
    assert!(miner_pos < serve_pos);
    // the child is spawned with explicit argv only: no env/handle plumbing of secrets
    let m = std::fs::read_to_string(src.join("miner.rs")).unwrap();
    assert!(
        m.contains(".stdin(Stdio::piped())"),
        "stdin must stay the watchdog pipe"
    );
    // only wallet.rs and server.rs may use the wallet APIs
    for f in std::fs::read_dir(&src).unwrap().flatten() {
        let name = f.file_name().to_string_lossy().into_owned();
        let s = std::fs::read_to_string(f.path()).unwrap();
        if s.contains("encrypt_seed") || s.contains("MlDsa65Keypair") {
            assert_eq!(name, "wallet.rs", "{name} handles key material");
        }
    }
}
