//! Loopback-only HTTP transport: `POST /mcp` with a JSON response (Streamable HTTP without
//! server-initiated streams). Rejects non-loopback binds and foreign `Origin` headers.

use crate::McpServer;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use std::net::SocketAddr;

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

/// Router for `POST /mcp`.
pub fn router(server: McpServer) -> Router {
    Router::new()
        .route("/mcp", post(handler))
        .with_state(server)
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(tower::limit::ConcurrencyLimitLayer::new(64))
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
    if !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "MCP HTTP binds loopback only",
        ));
    }
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, router(server)).await
}
