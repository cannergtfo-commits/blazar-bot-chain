# Fuzzing

Requires nightly + cargo-fuzz: `cargo install cargo-fuzz`, then from repo root:

    cargo +nightly fuzz run decode_tx -- -max_total_time=600
    cargo +nightly fuzz run decode_header -- -max_total_time=600
    cargo +nightly fuzz run parse_address -- -max_total_time=600

Every consensus-facing decoder, the ASERT function, the runtime `apply_tx`, the WASM
validator and every p2p message parser gets a target (see docs/SECURITY-PROCESS.md).
Crashes found are committed as regression tests in the owning crate.
