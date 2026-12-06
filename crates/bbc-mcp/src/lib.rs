//! # bbc-mcp
//!
//! Model Context Protocol adapter (track T7). Exposes the agent API as MCP tools so AI
//! agents can read the chain, simulate, estimate fees and mine without custom glue.
//!
//! Safety defaults:
//! * read tools are exposed by default; **write tools are off** unless the operator enables
//!   them, and even then the MCP server only relays already-signed transactions;
//! * signing happens in a separate local signer (SDK/wallet) with its own confirmation and
//!   spend caps; the MCP server never sees a private key;
//! * all chain-sourced strings (token names, NFT metadata, memos) are returned as
//!   untrusted data and must not be treated as instructions by the agent.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

use bbc_rpc::{Kind, METHODS};

/// An MCP tool derived from an RPC method.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tool {
    /// Tool name (`bbc_getBalance` -> `bbc_get_balance`).
    pub name: String,
    /// Description.
    pub description: &'static str,
    /// Whether it changes chain state.
    pub writes: bool,
}

fn snake(name: &str) -> String {
    let mut out = String::with_capacity(name.len().saturating_add(8));
    for c in name.chars() {
        if c.is_ascii_uppercase() {
            out.push('_');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// Tools to expose. Admin methods are never exposed; writes only if `allow_writes`.
pub fn tools(allow_writes: bool) -> Vec<Tool> {
    METHODS
        .iter()
        .filter(|m| m.kind != Kind::Admin && (allow_writes || m.kind == Kind::Read))
        .map(|m| Tool {
            name: snake(m.name),
            description: m.summary,
            writes: m.kind == Kind::Write,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_off_by_default_and_no_admin() {
        assert!(tools(false).iter().all(|t| !t.writes));
        assert!(tools(true).iter().any(|t| t.writes));
        assert!(tools(true).iter().all(|t| !t.name.starts_with("admin")));
        assert!(tools(false).iter().any(|t| t.name == "bbc_get_balance"));
    }
}
