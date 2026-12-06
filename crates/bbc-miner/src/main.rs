//! `bbc-miner` binary: see [`bbc_miner::cli::USAGE`] and docs/MINING.md.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(bbc_miner::cli::run(&args));
}
