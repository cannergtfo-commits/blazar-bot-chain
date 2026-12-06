# Dependencies (every external crate needs a row)

| Crate | Used by | License | Why / assurance |
|---|---|---|---|
| `sha3` 0.12 (RustCrypto) | bbc-crypto | MIT/Apache-2.0 | FIPS 202; widely used; KAT-tested here |
| `ml-dsa` 0.1.2 (RustCrypto) | bbc-crypto | MIT/Apache-2.0 | FIPS 204 pure Rust. **Young crate, not known to be audited.** T1 adds ACVP vectors and differential tests vs a second implementation; exact pin |
| `bech32` 0.12 (rust-bitcoin) | bbc-crypto | MIT | BIP 350 reference-quality implementation |
| `ruint` 1.21 | bbc-types, bbc-consensus | MIT | 256/512-bit integers (alloy/reth ecosystem); only checked/explicit wrapping ops used |
| `thiserror` 2 | many | MIT/Apache-2.0 | Error derive, no runtime code |
| `proptest` 1 (dev) | tests | MIT/Apache-2.0 | Property testing |
| `libfuzzer-sys` 0.4 (fuzz only) | fuzz/ | MIT/Apache-2.0 + NCSA | cargo-fuzz harness |

Planned (each needs a review when added):
* `wasmi`, `wasmparser` (T5).
* `quinn`, `rustls`, `aws-lc-rs` (T3; `deny.toml` license list may need the OpenSSL/ISC
  terms carried by aws-lc).
* `jmt`, `redb` or `rocksdb` (T4).
* `axum`, `tower` (T7).
* `cudarc`, `opencl3` (T6).
* `libcrux-ml-dsa` (T1, dev-only differential).
* `argon2`, `chacha20poly1305`, `zeroize` (T1/T9).
