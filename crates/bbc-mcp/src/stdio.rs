//! Newline-delimited JSON-RPC over stdio (the standard MCP local transport).

use crate::McpServer;
use serde_json::json;
use std::io::{BufRead, Read, Write};

/// Max bytes per incoming line.
pub const MAX_LINE: usize = 1024 * 1024;

/// Serve until EOF. Over-long lines are discarded with a parse error (never buffered
/// beyond [`MAX_LINE`]).
pub fn run<R: BufRead, W: Write>(
    server: &McpServer,
    mut input: R,
    mut output: W,
) -> std::io::Result<()> {
    let cap = u64::try_from(MAX_LINE)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = (&mut input).take(cap).read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok(());
        }
        if line.len() > MAX_LINE {
            // Drain the rest of the over-long line in bounded chunks.
            if line.last() != Some(&b'\n') {
                let mut sink = Vec::new();
                loop {
                    sink.clear();
                    let m = (&mut input).take(cap).read_until(b'\n', &mut sink)?;
                    if m == 0 || sink.last() == Some(&b'\n') {
                        break;
                    }
                }
            }
            let e = json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": "line too long" } });
            writeln!(output, "{e}")?;
            output.flush()?;
            continue;
        }
        let trimmed = line.trim_ascii();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = server.handle_bytes(trimmed) {
            writeln!(output, "{resp}")?;
            output.flush()?;
        }
    }
}
