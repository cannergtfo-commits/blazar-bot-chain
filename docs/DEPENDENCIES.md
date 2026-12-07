# Dependencies (every external crate needs a row)

| Crate | Used by | License | Why / assurance |
|---|---|---|---|
| `sha3` =0.12.0 (RustCrypto) | bbc-crypto, bbc-pow | MIT/Apache-2.0 | FIPS 202; widely used; KAT-tested here |
| `keccak` =0.2.2 (RustCrypto) | bbc-pow | MIT/Apache-2.0 | Keccak-f\[800\] for ProgPoW; checked by the published ProgPoW vectors |
| `ml-dsa` =0.1.2 (RustCrypto) | bbc-crypto | MIT/Apache-2.0 | FIPS 204 pure Rust. **Not independently audited** (SPEC §3.2 audit gap). NIST ACVP keyGen/sigGen/sigVer vectors + libcrux differential tests + fuzzing; exact pin |
| `bech32` =0.12.0 (rust-bitcoin) | bbc-crypto | MIT | BIP 350 reference-quality implementation |
| `ruint` =1.21.1 | bbc-types, bbc-consensus | MIT | 256/512-bit integers (alloy/reth ecosystem); only checked/explicit wrapping ops used; ≥1.20 required (RUSTSEC-2026-0220 `checked_shl` flags; ASERT no longer relies on it) |
| `zeroize` 1.8 | bbc-crypto | MIT/Apache-2.0 | Wipes secret seeds and derived keys |
| `subtle` 2.6 | bbc-crypto | BSD-3-Clause | Constant-time seed comparison |
| `getrandom` 0.4 (optional, `signing`) | bbc-crypto | MIT/Apache-2.0 | OS CSPRNG for keygen, hedged signing, keystore salt/nonce |
| `argon2` =0.5.3 (optional, `keystore`) | bbc-crypto | MIT/Apache-2.0 | Argon2id password KDF for the wallet keystore |
| `chacha20poly1305` =0.10.1 (optional, `keystore`) | bbc-crypto | MIT/Apache-2.0 | XChaCha20-Poly1305 AEAD for the wallet keystore |
| `libcrux-ml-dsa` =0.0.12 (dev + fuzz only) | bbc-crypto tests, fuzz/ | Apache-2.0 | Differential ML-DSA oracle (portable backend). Post RUSTSEC-2026-0076/0077 (fixed 0.0.8) and 0125/0126 (AVX2, fixed 0.0.9). Pulls `hax-lib-macros` → `proc-macro-error2` (unmaintained, RUSTSEC-2026-0173, ignored with reason in `.cargo/audit.toml` and `deny.toml`; never in shipped binaries) |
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
| `cudarc` =0.19.10 (optional, `cuda`) | bbc-gpu-ffi (via bbc-miner-gpu, bbc-miner) | MIT/Apache-2.0 | CUDA driver API bindings. Features `std, driver, nvrtc, dynamic-loading, cuda-12000`: libcuda is loaded at runtime (Windows: System32 only); the `nvrtc` feature is used only for the `Ptx` type, NVRTC itself is loaded by bbc-gpu-ffi from a verified absolute path. Off by default; all unsafe use confined to `crates/bbc-gpu-ffi` (SECURITY.md) |
| `opencl3` =0.12.4 → `cl3` 0.13, `opencl-sys` 0.6 (optional, `opencl`) | bbc-gpu-ffi (via bbc-miner-gpu, bbc-miner) | Apache-2.0 | OpenCL host API; feature `dynamic` loads the ICD loader at runtime via `libloading` (Windows: System32 only). Off by default; unsafe use confined to `crates/bbc-gpu-ffi` |
| `libloading` =0.9.1 (optional, `cuda`) | bbc-gpu-ffi (direct) | ISC | Loads NVRTC by absolute path with `LoadLibraryExW` search flags (already in the tree via cudarc / opencl-sys) |
| `windows-sys` =0.61.2 (Windows only) | bbc-gpu-ffi | MIT/Apache-2.0 | `SetDefaultDllDirectories`, `LoadLibraryExW` flags and the share-locked file open for DLL-planting hardening (no WinTrust/Authenticode since T6 re-check R2-L3); already in the tree via tokio |
| `sha3` (workspace, optional `cuda`) | bbc-gpu-ffi | MIT/Apache-2.0 | SHA3-256 hash pins of NVIDIA NVRTC releases (NVIDIA ships NVRTC unsigned) |
| `libloading` 0.9, `dlopen2` 0.9 (+ `dlopen2_derive`) (`dlopen2` transitive, optional) | via cudarc / opencl-sys | ISC / MIT | Runtime shared-library loading for the GPU drivers |
| `serde` 1, `serde_json` 1 | bbc-miner | MIT/Apache-2.0 | getwork JSON + telemetry |
| `axum` 0.8, `tokio` 1 (dev) | bbc-miner tests | MIT | Mock getwork node for end-to-end miner tests |

Planned (each needs a review when added):
* `quinn`, `rustls`, `aws-lc-rs` (T3; `deny.toml` license list may need the OpenSSL/ISC
  terms carried by aws-lc).
* `jmt`, `redb` or `rocksdb` (T4).
