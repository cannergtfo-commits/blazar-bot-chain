//! Minimal JSON-RPC 2.0 client for solo mining against your own node
//! (`bbc_getWork` / `bbc_submitWork`, docs/MINING-RPC.md).
//!
//! Plain HTTP/1.1 over `std::net`, one request per connection, bounded response size and a
//! deadline per request (connect + write + every read, R-T6-L5). No TLS yet, so getwork
//! is allowed **only to loopback** (R-T6-M3): anyone on a LAN or remote path could swap the
//! template. To mine against a node on another machine, tunnel it to localhost (for
//! example `ssh -L 8645:127.0.0.1:8645 node-host`). Stratum over TLS for pools is a later
//! T6/T11 item. Templates are still checked end to end ([`crate::job::Job::from_work`]).

use crate::MinerError;
use crate::job::{CheckedWork, Job, Solution, WorkPolicy, hex32};
use bbc_crypto::Hash32;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Largest response body accepted (work templates are a few hundred bytes).
pub const MAX_RESPONSE: usize = 256 * 1024;

/// Parsed `http://host:port/path` endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// Host as written (sent in the `Host` header).
    pub host: String,
    /// Port.
    pub port: u16,
    /// Request path.
    pub path: String,
    /// Resolved addresses (all passed the host policy).
    pub addrs: Vec<SocketAddr>,
}

/// Whether `ip` is a loopback address (127.0.0.0/8, ::1, or ::ffff:127.x).
pub fn is_loopback(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Parse and resolve `url`. Only `http://` is supported, and every resolved address must
/// be loopback (plain-HTTP getwork never leaves the machine).
pub fn parse_url(url: &str) -> Result<Endpoint, MinerError> {
    if url.len() > 2048 {
        return Err(MinerError::Config("rpc url too long".into()));
    }
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        MinerError::Config("rpc url must start with http:// (TLS is not supported yet)".into())
    })?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (rest.get(..i).unwrap_or(""), rest.get(i..).unwrap_or("/")),
        None => (rest, "/rpc"),
    };
    if authority.contains('@') {
        return Err(MinerError::Config(
            "credentials in the rpc url are not supported".into(),
        ));
    }
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let (h, p) = r
            .split_once(']')
            .ok_or_else(|| MinerError::Config("bad IPv6 host".into()))?;
        (h.to_string(), p.strip_prefix(':').unwrap_or(""))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p),
            None => (authority.to_string(), ""),
        }
    };
    if host.is_empty() {
        return Err(MinerError::Config("rpc url has no host".into()));
    }
    let port: u16 = if port.is_empty() {
        80
    } else {
        port.parse()
            .map_err(|_| MinerError::Config("bad port in rpc url".into()))?
    };
    if path.chars().any(|c| c.is_ascii_control() || c == ' ') {
        return Err(MinerError::Config("bad path in rpc url".into()));
    }
    let addrs: Vec<SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| MinerError::Transport(format!("cannot resolve {host}: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(MinerError::Transport(format!("{host} resolved to nothing")));
    }
    if addrs.iter().any(|a| !is_loopback(&a.ip())) {
        return Err(MinerError::Config(format!(
            "{host} is not a loopback address; getwork is plain HTTP, so it is only allowed \
             to a node on this machine (tunnel a remote node to localhost, e.g. \
             ssh -L 8645:127.0.0.1:8645 node-host)"
        )));
    }
    let host_header = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    Ok(Endpoint {
        host: host_header,
        port,
        path: path.to_string(),
        addrs,
    })
}

/// Blocking JSON-RPC client.
#[derive(Debug)]
pub struct RpcClient {
    ep: Endpoint,
    timeout: Duration,
    next_id: AtomicU64,
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn decode_chunked(mut b: &[u8]) -> Result<Vec<u8>, MinerError> {
    let bad = || MinerError::Transport("bad chunked encoding".into());
    let mut out = Vec::new();
    loop {
        let eol = find(b, b"\r\n").ok_or_else(bad)?;
        let line = core::str::from_utf8(b.get(..eol).ok_or_else(bad)?).map_err(|_| bad())?;
        let size_txt = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_txt, 16).map_err(|_| bad())?;
        let start = eol.checked_add(2).ok_or_else(bad)?;
        if size == 0 {
            return Ok(out);
        }
        let end = start.checked_add(size).ok_or_else(bad)?;
        out.extend_from_slice(b.get(start..end).ok_or_else(bad)?);
        if out.len() > MAX_RESPONSE {
            return Err(MinerError::Transport("response too large".into()));
        }
        b = b
            .get(end.checked_add(2).ok_or_else(bad)?..)
            .ok_or_else(bad)?;
    }
}

/// Node-supplied text made safe to print (R-T6-L8): control characters (including ANSI
/// escapes and newlines) become `?`, at most 200 characters.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .take(200)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

impl RpcClient {
    /// Client for `ep`; `timeout` bounds each whole request (connect, send, receive).
    pub fn new(ep: Endpoint, timeout: Duration) -> Self {
        Self {
            ep,
            timeout,
            next_id: AtomicU64::new(1),
        }
    }

    /// The endpoint.
    pub fn endpoint(&self) -> &Endpoint {
        &self.ep
    }

    fn post(&self, body: &[u8]) -> Result<Vec<u8>, MinerError> {
        let mut last = MinerError::Transport("no address".into());
        for addr in &self.ep.addrs {
            match self.post_to(addr, body) {
                Ok(b) => return Ok(b),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn post_to(&self, addr: &SocketAddr, body: &[u8]) -> Result<Vec<u8>, MinerError> {
        let t = |e: std::io::Error| MinerError::Transport(format!("{addr}: {e}"));
        let deadline = Instant::now().checked_add(self.timeout);
        let left = || -> Result<Duration, MinerError> {
            deadline
                .and_then(|d| d.checked_duration_since(Instant::now()))
                .filter(|d| !d.is_zero())
                .ok_or_else(|| MinerError::Transport(format!("{addr}: request timed out")))
        };
        let mut s = TcpStream::connect_timeout(addr, left()?).map_err(t)?;
        s.set_write_timeout(Some(left()?)).map_err(t)?;
        let head = format!(
            "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nAccept: application/json\r\nUser-Agent: bbc-miner/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.ep.path,
            self.ep.host,
            self.ep.port,
            env!("CARGO_PKG_VERSION"),
            body.len()
        );
        // One write for head + body: a node that answers after its first read and closes
        // would otherwise reset the connection while the body is still unread.
        let mut req = Vec::with_capacity(head.len().saturating_add(body.len()));
        req.extend_from_slice(head.as_bytes());
        req.extend_from_slice(body);
        s.write_all(&req).map_err(t)?;
        // Read until EOF under ONE deadline for the whole request (a node trickling one byte
        // per read can no longer stall the miner indefinitely).
        let cap = MAX_RESPONSE.saturating_add(16 * 1024);
        let mut raw = Vec::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            s.set_read_timeout(Some(left()?)).map_err(t)?;
            let n = match s.read(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(t(e)),
            };
            if n == 0 {
                break;
            }
            raw.extend_from_slice(buf.get(..n).unwrap_or(&[]));
            if raw.len() > cap {
                return Err(MinerError::Transport("response too large".into()));
            }
        }
        let split = find(&raw, b"\r\n\r\n")
            .ok_or_else(|| MinerError::Transport("malformed HTTP response".into()))?;
        let head = core::str::from_utf8(raw.get(..split).unwrap_or(&[]))
            .map_err(|_| MinerError::Transport("non-UTF-8 HTTP headers".into()))?
            .to_ascii_lowercase();
        let body = raw.get(split.saturating_add(4)..).unwrap_or(&[]);
        if !head.starts_with("http/1.") {
            return Err(MinerError::Transport("not an HTTP/1.x response".into()));
        }
        let body = if head.contains("transfer-encoding: chunked") {
            decode_chunked(body)?
        } else {
            body.to_vec()
        };
        if body.len() > MAX_RESPONSE {
            return Err(MinerError::Transport("response too large".into()));
        }
        Ok(body)
    }

    /// Call `method` with named `params`; returns `result` or the node's error.
    pub fn call(&self, method: &str, params: Value) -> Result<Value, MinerError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        let body = serde_json::to_vec(&req).map_err(|e| MinerError::Transport(e.to_string()))?;
        let resp = self.post(&body)?;
        let v: Value = serde_json::from_slice(&resp)
            .map_err(|_| MinerError::Transport("response is not JSON".into()))?;
        if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
            return Err(MinerError::Rpc {
                code: e.get("code").and_then(Value::as_i64).unwrap_or(0),
                message: sanitize(e.get("message").and_then(Value::as_str).unwrap_or("")),
            });
        }
        if v.get("id").and_then(Value::as_u64) != Some(id) {
            return Err(MinerError::Transport("response id mismatch".into()));
        }
        v.get("result")
            .cloned()
            .ok_or_else(|| MinerError::Transport("response has no result".into()))
    }

    /// `bbc_getWork` for `payout` (bech32m string), checked against `policy`.
    pub fn get_work(
        &self,
        payout: &str,
        policy: &WorkPolicy<'_>,
    ) -> Result<CheckedWork, MinerError> {
        let r = self.call("bbc_getWork", json!({ "address": payout }))?;
        Job::from_work(&r, policy)
    }

    /// `bbc_submitWork`; returns the node's status string (`accepted`, `stale`,
    /// `invalid`). The nonce is sent as a decimal string so JSON clients without 64-bit
    /// integers do not round it.
    pub fn submit_work(&self, template: &Hash32, sol: &Solution) -> Result<String, MinerError> {
        let r = self.call(
            "bbc_submitWork",
            json!({
                "template": hex32(&template.0),
                "nonce": sol.nonce.to_string(),
                "mix": hex32(&sol.mix.0),
            }),
        )?;
        let st = r
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| MinerError::BadWork("submit result has no status".into()))?;
        match st {
            "accepted" | "stale" | "invalid" => Ok(st.to_string()),
            _ => Err(MinerError::BadWork("unknown submit status".into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_policy() {
        let e = parse_url("http://127.0.0.1:8645/rpc").unwrap();
        assert_eq!(
            (e.port, e.path.as_str(), e.host.as_str()),
            (8645, "/rpc", "127.0.0.1")
        );
        let e = parse_url("http://[::1]:9/x").unwrap();
        assert_eq!((e.host.as_str(), e.port), ("[::1]", 9));
        assert_eq!(parse_url("http://localhost").unwrap().path, "/rpc");
        assert!(parse_url("http://127.8.9.10:1/").is_ok());
        assert!(parse_url("http://[::ffff:127.0.0.1]:1/").is_ok());
        // LAN, link-local, ULA and public addresses are all refused now (R-T6-M3).
        for host in [
            "192.168.1.20",
            "10.1.2.3",
            "172.16.0.1",
            "169.254.1.1",
            "[fd00::1]",
            "[fe80::1]",
            "[::ffff:192.168.1.1]",
            "8.8.8.8",
            "0.0.0.0",
        ] {
            assert!(
                matches!(
                    parse_url(&format!("http://{host}:8645/rpc")),
                    Err(MinerError::Config(_))
                ),
                "{host}"
            );
        }
        for bad in [
            "https://127.0.0.1/rpc",
            "ftp://x",
            "http://u:p@127.0.0.1/",
            "http://:80/",
            "http://127.0.0.1:99999/",
            "http://127.0.0.1/a b",
        ] {
            assert!(parse_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn node_text_is_sanitized() {
        assert_eq!(sanitize("ok\x1b[31mred\nx\u{7f}"), "ok?[31mred?x?");
        assert_eq!(sanitize(&"a".repeat(500)).len(), 200);
    }

    #[test]
    fn deadline_covers_the_whole_request() {
        use std::io::Write as _;
        // A server that trickles one byte every 300 ms must not hold a 1 s request open.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            if let Ok((mut c, _)) = l.accept() {
                let mut b = [0u8; 4096];
                let _ = c.read(&mut b);
                for byte in b"HTTP/1.1 200 OK\r\n\r\n{}".iter().cycle().take(40) {
                    if c.write_all(&[*byte]).is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(300));
                }
            }
        });
        let c = RpcClient::new(
            parse_url(&format!("http://127.0.0.1:{port}/rpc")).unwrap(),
            Duration::from_secs(1),
        );
        let t = Instant::now();
        let r = c.call("x", json!({}));
        assert!(matches!(r, Err(MinerError::Transport(_))), "{r:?}");
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
        drop(c);
        let _ = srv.join();
    }

    #[test]
    fn chunked_decoding() {
        assert_eq!(
            decode_chunked(b"3\r\nabc\r\n2;x=1\r\nde\r\n0\r\n\r\n").unwrap(),
            b"abcde"
        );
        assert!(decode_chunked(b"5\r\nab").is_err());
        assert!(decode_chunked(b"zz\r\n").is_err());
    }
}
