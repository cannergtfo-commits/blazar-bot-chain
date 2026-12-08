//! `bbc-miner-ui`: the BBC miner app. See docs/MINER-APP.md.

use bbc_miner_ui::server::{ServeConfig, serve};
use bbc_miner_ui::{VERSION, miner, settings};
use std::path::PathBuf;

const HELP: &str = "\
BBC Miner (Blazar Bot Chain): mining and wallet app (mainnet only in a launch build)

USAGE:
  bbc-miner-ui [--port N] [--data-dir PATH] [--no-browser]
  bbc-miner-ui send --network NAME --to ADDRESS --amount BBC [...]   (send --help)

Starts a private web page on 127.0.0.1 (this PC only) and opens it in your browser.
  --port N          listen on this port (default: a free one, chosen at random)
  --data-dir PATH   where settings and encrypted wallet files live
  --no-browser      do not open the browser; open the printed address yourself
  --version, --help

The page needs the one-time address printed at start-up (valid for about a minute,
single use). Nothing is sent anywhere except to the node you choose.";

fn main() {
    // No core dumps of password / seed / token memory (HoS MU2-d); before anything else.
    let _ = bbc_miner_ui::harden_process();
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Internal: the miner child process (same executable, bbc-miner's code).
    if args.first().map(String::as_str) == Some("__miner") {
        std::process::exit(miner::run_child(args.get(1..).unwrap_or(&[])));
    }
    if args.first().map(String::as_str) == Some("__wallet") {
        std::process::exit(bbc_miner_ui::run_wallet_helper(
            args.get(1..).unwrap_or(&[]),
        ));
    }
    if args.first().map(String::as_str) == Some("send") {
        std::process::exit(bbc_miner_ui::send::run(args.get(1..).unwrap_or(&[])));
    }
    let mut port: u16 = 0;
    let mut data: Option<PathBuf> = None;
    let mut open = true;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--help" | "-h" => {
                println!("{HELP}");
                return;
            }
            "--version" | "-V" => {
                println!("bbc-miner-ui {VERSION} {}", bbc_types::params::build_info());
                return;
            }
            "--no-browser" => open = false,
            "--port" => match it.next().and_then(|v| v.parse().ok()) {
                Some(p) => port = p,
                None => return usage("--port needs a number"),
            },
            "--data-dir" => match it.next() {
                Some(p) => data = Some(PathBuf::from(p)),
                None => return usage("--data-dir needs a path"),
            },
            other => return usage(&format!("unknown option {other}")),
        }
    }
    let Some(data) = data.or_else(settings::default_data_dir) else {
        eprintln!("Cannot find a folder for settings. Pass --data-dir PATH.");
        std::process::exit(2);
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cannot start: {e}");
            std::process::exit(1);
        }
    };
    let cfg = ServeConfig {
        port,
        data,
        open_browser: open,
    };
    if let Err(e) = rt.block_on(serve(cfg)) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn usage(msg: &str) {
    eprintln!("{msg}\n\n{HELP}");
    std::process::exit(2);
}
