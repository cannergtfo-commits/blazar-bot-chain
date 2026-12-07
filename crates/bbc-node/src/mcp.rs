//! MCP on a live node (wave 3, DECISIONS W3-10): the `bbc-mcp` server over
//! [`NodeBackend`], bound to loopback only, read tools by default.
//!
//! Tools mirror the RPC read methods (same backend, same results). Admin methods are never
//! exposed; the only possible write tool relays an **already-signed** transaction and is
//! off unless both `mcp_allow_writes` and `rpc_allow_writes` are set. There are no signing,
//! key or wallet tools on any surface.

use crate::node::Node;
use crate::rpc::NodeBackend;
use bbc_mcp::McpServer;
use std::sync::Arc;

/// The MCP server for `node` under `cfg` (writes only if `cfg.mcp_allow_writes`).
pub fn server(node: Arc<Node>, cfg: &crate::NodeConfig) -> McpServer {
    let writes = cfg.mcp_allow_writes && cfg.rpc_allow_writes;
    McpServer::new(Arc::new(NodeBackend::new(node)), writes)
}

/// Serve `POST /mcp` on `cfg.mcp_bind` (loopback enforced again by `bbc-mcp`). Returns at
/// once if MCP is off.
pub async fn serve(node: Arc<Node>, cfg: &crate::NodeConfig) -> std::io::Result<()> {
    let Some(addr) = cfg.mcp_bind else {
        return Ok(());
    };
    bbc_mcp::http::serve(server(node, cfg), addr).await
}
