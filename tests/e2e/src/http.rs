//! Minimal blocking HTTP/1.1 client over std (no extra dependencies). Loopback or an SSH
//! tunnel only: the node's RPC is plain HTTP by design.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// A parsed response.
#[derive(Debug, Clone)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    pub fn json(&self) -> Result<serde_json::Value, String> {
        serde_json::from_slice(&self.body).map_err(|e| {
            format!(
                "bad json (status {}): {e}: {}",
                self.status,
                trunc(&self.text())
            )
        })
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub fn trunc(s: &str) -> String {
    if s.len() > 300 {
        format!("{}...", &s[..300])
    } else {
        s.to_string()
    }
}

fn resolve(base: &str) -> Result<(SocketAddr, String), String> {
    let rest = base.strip_prefix("http://").ok_or("only http:// URLs")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let addr = hostport
        .to_socket_addrs()
        .map_err(|e| format!("resolve {hostport}: {e}"))?
        .next()
        .ok_or("no address")?;
    Ok((addr, path.to_string()))
}

/// Send one raw request (`head` without the trailing blank line) to `addr`.
pub fn raw(addr: SocketAddr, head: &str, body: &[u8], timeout: Duration) -> Result<Resp, String> {
    let mut s =
        TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("connect {addr}: {e}"))?;
    s.set_read_timeout(Some(timeout)).ok();
    s.set_write_timeout(Some(timeout)).ok();
    let mut req = Vec::with_capacity(head.len() + body.len() + 4);
    req.extend_from_slice(head.as_bytes());
    req.extend_from_slice(b"\r\n\r\n");
    req.extend_from_slice(body);
    // A server may close early on an oversized body; still read what it answered.
    let _ = s.write_all(&req);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16384];
    loop {
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(r) = try_parse(&buf) {
                    return Ok(r);
                }
            }
            Err(e) => {
                if let Some(r) = try_parse(&buf) {
                    return Ok(r);
                }
                if buf.is_empty() {
                    return Err(format!("read {addr}: {e}"));
                }
                break;
            }
        }
    }
    try_parse_eof(&buf).ok_or_else(|| format!("malformed response from {addr}"))
}

type Head = (u16, Vec<(String, String)>, usize);

fn split_head(buf: &[u8]) -> Option<Head> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&buf[..end]).ok()?;
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next()?.split(' ').nth(1)?.parse().ok()?;
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Some((status, headers, end + 4))
}

fn hget<'a>(h: &'a [(String, String)], n: &str) -> Option<&'a str> {
    h.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(n))
        .map(|(_, v)| v.as_str())
}

fn dechunk(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0;
    loop {
        let rel = b[i..].windows(2).position(|w| w == b"\r\n")?;
        let line = std::str::from_utf8(&b[i..i + rel]).ok()?;
        let n = usize::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
        i += rel + 2;
        if n == 0 {
            return Some(out);
        }
        if b.len() < i + n + 2 {
            return None;
        }
        out.extend_from_slice(&b[i..i + n]);
        i += n + 2;
    }
}

fn try_parse(buf: &[u8]) -> Option<Resp> {
    let (status, headers, start) = split_head(buf)?;
    let body = &buf[start..];
    if let Some(cl) = hget(&headers, "content-length").and_then(|v| v.parse::<usize>().ok()) {
        if body.len() >= cl {
            return Some(Resp {
                status,
                headers,
                body: body[..cl].to_vec(),
            });
        }
        return None;
    }
    if hget(&headers, "transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        return dechunk(body).map(|b| Resp {
            status,
            headers,
            body: b,
        });
    }
    None
}

fn try_parse_eof(buf: &[u8]) -> Option<Resp> {
    try_parse(buf).or_else(|| {
        let (status, headers, start) = split_head(buf)?;
        Some(Resp {
            status,
            headers,
            body: buf[start..].to_vec(),
        })
    })
}

pub fn request(
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<Resp, String> {
    let (addr, path) = resolve(url)?;
    let body = body.unwrap_or(&[]);
    let mut head =
        format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAccept: */*");
    if method == "POST" {
        head.push_str(&format!(
            "\r\nContent-Type: application/json\r\nContent-Length: {}",
            body.len()
        ));
    }
    raw(addr, &head, body, timeout)
}

pub fn get(url: &str) -> Result<Resp, String> {
    request("GET", url, None, Duration::from_secs(30))
}

pub fn post_json(url: &str, v: &serde_json::Value) -> Result<Resp, String> {
    let b = serde_json::to_vec(v).map_err(|e| e.to_string())?;
    request("POST", url, Some(&b), Duration::from_secs(40))
}
