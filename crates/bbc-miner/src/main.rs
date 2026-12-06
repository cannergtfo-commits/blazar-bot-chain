//! `bbc-miner`: CPU / agent miner CLI (Phase-1 skeleton).
//!
//! Agent mining = an AI agent (or any script) runs this binary, reads JSON lines from
//! stdout, and controls it with flags. The miner only needs a **payout address**; it never
//! holds a private key. GPU backends (`--backend opencl|cuda`) arrive in track T6.
//!
//! Phase 1 supports `bench` on the regtest dev PoW so agents and CI can exercise the
//! interface: `bbc-miner bench --json --nonces 200000`.

use bbc_crypto::Hash32;
use bbc_pow::{DevSha3, PowAlgorithm};
use std::time::Instant;

fn usage() -> ! {
    eprintln!(
        "usage: bbc-miner bench [--json] [--nonces N]\n       bbc-miner mine --rpc URL --address bbc1... [--backend cpu|opencl|cuda] [--threads N] [--json]   (track T6)"
    );
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json = args.iter().any(|a| a == "--json");
    let nonces: u64 = args
        .iter()
        .position(|a| a == "--nonces")
        .and_then(|i| args.get(i.saturating_add(1)))
        .and_then(|s| s.parse().ok())
        .unwrap_or(100_000);
    match args.first().map(String::as_str) {
        Some("bench") => bench(nonces, json),
        Some("mine") => {
            eprintln!("error: mining against a node lands in track T6 (needs ProgPoW + node RPC)");
            std::process::exit(3);
        }
        _ => usage(),
    }
}

fn bench(nonces: u64, json: bool) {
    let pre = Hash32([0x42; 32]);
    let start = Instant::now();
    let mut best = Hash32([0xff; 32]);
    for n in 0..nonces {
        if let Ok(out) = DevSha3.evaluate(&pre, 1, n)
            && out.mix_hash < best
        {
            best = out.mix_hash;
        }
    }
    let secs = start.elapsed().as_secs_f64().max(1e-9);
    #[allow(clippy::cast_precision_loss)]
    let rate = nonces as f64 / secs;
    if json {
        println!(
            "{{\"event\":\"bench\",\"algo\":\"dev-sha3\",\"backend\":\"cpu\",\"threads\":1,\"nonces\":{nonces},\"seconds\":{secs:.3},\"hashrate\":{rate:.0}}}"
        );
    } else {
        println!("dev-sha3 cpu x1: {nonces} nonces in {secs:.3}s = {rate:.0} H/s");
    }
}
