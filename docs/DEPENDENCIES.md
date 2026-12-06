# Dependencies (every external crate needs a row)

| Crate | Used by | License | Why / assurance |
|---|---|---|---|
| `sha3` 0.12 (RustCrypto) | bbc-crypto | MIT/Apache-2.0 | FIPS 202; widely used; KAT-tested here |
| `ml-dsa` 0.1.2 (RustCrypto) | bbc-crypto | MIT/Apache-2.0 | FIPS 204 pure Rust. **Young crate, not known to be audited.** T1 adds ACVP vectors and differential tests vs a second implementation; exact pin |
| `bech32` 0.12 (rust-bitcoin) | bbc-crypto | MIT | BIP 350 reference-quality implementation |
| `ruint` 1.21 | bbc-types, bbc-consensus | MIT | 256/512-bit integers (alloy/reth ecosystem); only checked/explicit wrapping ops used |
| `thiserror` 2 | many | MIT/Apache-2.0 | Error derive, no runtime code |
| `proptest` 1 (dev) | tests | MIT/Apache-2.0 | Property testing |
| `libfuzzer-sys` 0.4 (fuzz only) | fuzz/, fuzz/wave1 | MIT/Apache-2.0 + NCSA | cargo-fuzz harness |
| `wasmi` =2.0.5 | bbc-vm | MIT/Apache-2.0 | Interpreter (no JIT): deterministic, fuel metering, used by Polkadot/Substrate contracts. **Exact pin: the fuel schedule is consensus-critical.** Features: `portable-dispatch` (loop dispatch; bounded native stack), floats disabled in config |
| `wasmparser` =0.228.0 | bbc-vm | Apache-2.0 WITH LLVM-exception | Bytecode Alliance validator; our structural rules (imports, limits, banned features) run on it before wasmi sees a module |
| `wat` 1 (dev) | bbc-vm tests | Apache-2.0 WITH LLVM-exception | Text-format test fixtures |
| `axum` 0.8 | bbc-rpc, bbc-mcp | MIT | HTTP server (tokio project); http1 + json + query only |
| `tokio` 1 | bbc-rpc, bbc-mcp | MIT | Async runtime |
| `tower` 0.5 | bbc-rpc, bbc-mcp | MIT | Concurrency limit layer |
| `futures-util` 0.3 | bbc-rpc | MIT/Apache-2.0 | SSE stream construction |
| `serde` 1, `serde_json` 1 | bbc-rpc, bbc-mcp | MIT/Apache-2.0 | JSON (de)serialization; recursion limit 128 by default |
| `hex` 0.4 | bbc-rpc | MIT/Apache-2.0 | Hex codec |
| `wasm-smith`, `wasm-encoder`, `wasmparser` =0.228.0, `arbitrary` 1 (fuzz only) | fuzz/wave1 | Apache-2.0 WITH LLVM-exception / MIT/Apache-2.0 | Structured wasm module generation for the VM fuzz target |

Planned (each needs a review when added):
* `quinn`, `rustls`, `aws-lc-rs` (T3; `deny.toml` license list may need the OpenSSL/ISC
  terms carried by aws-lc).
* `jmt`, `redb` or `rocksdb` (T4).
* `cudarc`, `opencl3` (T6).
* `libcrux-ml-dsa` (T1, dev-only differential).
* `argon2`, `chacha20poly1305`, `zeroize` (T1/T9).
