//! `bbc-miner` binary: see [`bbc_miner::cli::USAGE`] and docs/MINING.md.

fn main() {
    // Windows: from here on, DLLs loaded by bare name (the GPU driver, OpenCL.dll) come
    // only from System32, never the current directory or PATH (R-T6-M2).
    let _ = bbc_miner_gpu::host::harden_dll_search();
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(bbc_miner::cli::run(&args));
}
