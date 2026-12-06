//! Loopback-only HTTP transport: `POST /mcp` with a JSON response (Streamable HTTP without
//! server-initiated streams). Rejects non-loopback binds, foreign `Origin` headers, and
//! (DNS-rebinding guard, same rule as the RPC server) any `Host` that is not `localhost`,
//! `127.0.0.1`, `[::1]` or an operator-configured name. A non-browser or same-origin
//! request carries no `Origin`, so `Host` is the check that closes rebinding.

use crate::McpServer;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use std::net::SocketAddr;
use std::sync::Arc;

/// Max request body.
pub const MAX_BODY: usize = 1024 * 1024;

/// `Origin` values accepted (browsers on the same machine); absent `Origin` is accepted
/// (non-browser clients).
pub fn origin_allowed(origin: Option<&HeaderValue>) -> bool {
    let Some(o) = origin else { return true };
    let Ok(o) = o.to_str() else { return false };
    let Some(rest) = o
        .strip_prefix("http://")
        .or_else(|| o.strip_prefix("https://"))
    else {
        return false;
    };
    let digits = |p: &str| !p.is_empty() && p.len() <= 5 && p.bytes().all(|c| c.is_ascii_digit());
    let (host, port) = if let Some(after) = rest.strip_prefix("[::1]") {
        (
            "[::1]",
            after
                .strip_prefix(':')
                .map(Some)
                .unwrap_or(if after.is_empty() { None } else { Some("") }),
        )
    } else {
        match rest.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (rest, None),
        }
    };
    matches!(host, "localhost" | "127.0.0.1" | "[::1]") && port.is_none_or(digits)
}

/// Router for `POST /mcp` accepting loopback `Host` names only.
pub fn router(server: McpServer) -> Router {
    router_with_hosts(server, Vec::new())
}

/// Router for `POST /mcp` accepting loopback `Host` names plus `allowed_hosts` (hostnames
/// without port, case-insensitive; e.g. a local reverse-proxy name).
pub fn router_with_hosts(server: McpServer, allowed_hosts: Vec<String>) -> Router {
    let hosts: Arc<[String]> = Arc::from(allowed_hosts);
    Router::new()
        .route("/mcp", post(handler))
        .with_state(server)
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(tower::limit::ConcurrencyLimitLayer::new(64))
        // Outermost: reject rebound Host headers before doing any work.
        .layer(middleware::from_fn_with_state(hosts, host_guard))
}

async fn host_guard(State(hosts): State<Arc<[String]>>, req: Request, next: Next) -> Response {
    if !bbc_rpc::server::host_allowed(req.headers().get(header::HOST), &hosts) {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(req).await
}

async fn handler(State(s): State<McpServer>, headers: HeaderMap, body: Bytes) -> Response {
    if !origin_allowed(headers.get(header::ORIGIN)) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let json_ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
    if !json_ct {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    match tokio::task::spawn_blocking(move || s.handle_bytes(&body)).await {
        Ok(Some(v)) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            v.to_string(),
        )
            .into_response(),
        Ok(None) => StatusCode::ACCEPTED.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Bind a loopback address and serve. Non-loopback addresses are refused.
pub async fn serve(server: McpServer, addr: SocketAddr) -> std::io::Result<()> {
    serve_with_hosts(server, addr, Vec::new()).await
}

/// [`serve`] with extra accepted `Host` names.
pub async fn serve_with_hosts(
    server: McpServer,
    addr: SocketAddr,
    allowed_hosts: Vec<String>,
) -> std::io::Result<()> {
    if !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "MCP HTTP binds loopback only",
        ));
    }
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, router_with_hosts(server, allowed_hosts)).await
}
