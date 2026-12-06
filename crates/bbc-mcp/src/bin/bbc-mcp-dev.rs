//! Dev MCP server over the in-memory mock chain (regtest). Not a node.
//!
//! `bbc-mcp-dev [--allow-writes] [--http 127.0.0.1:PORT [--allow-host NAME]...]` (default: stdio).

use bbc_mcp::McpServer;
use bbc_rpc::mock::MockBackend;
use bbc_types::params::ChainParams;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

fn main() -> ExitCode {
    let mut allow_writes = false;
    let mut http: Option<SocketAddr> = None;
    let mut hosts: Vec<String> = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--allow-writes" => allow_writes = true,
            "--http" => match args.next().and_then(|s| s.parse().ok()) {
                Some(addr) => http = Some(addr),
                None => {
                    eprintln!("--http needs an address like 127.0.0.1:8646");
                    return ExitCode::from(2);
                }
            },
            "--allow-host" => match args.next() {
                Some(h) => hosts.push(h),
                None => {
                    eprintln!("--allow-host needs a hostname");
                    return ExitCode::from(2);
                }
            },
            _ => {
                eprintln!(
                    "usage: bbc-mcp-dev [--allow-writes] [--http 127.0.0.1:PORT [--allow-host NAME]...]"
                );
                return ExitCode::from(2);
            }
        }
    }
    let backend = match MockBackend::new(ChainParams::regtest()) {
        Ok(b) => Arc::new(b),
        Err(e) => {
            eprintln!("vm init failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let server = McpServer::new(backend, allow_writes);
    let result = match http {
        None => {
            let stdin = std::io::stdin();
            bbc_mcp::stdio::run(&server, stdin.lock(), std::io::stdout().lock())
        }
        Some(addr) => tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .and_then(|rt| rt.block_on(bbc_mcp::http::serve_with_hosts(server, addr, hosts))),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
