# Dependencies (every external crate needs a row)

| Crate | Used by | License | Why / assurance |
|---|---|---|---|
| `sha3` =0.12.0 (RustCrypto) | bbc-crypto, bbc-pow | MIT/Apache-2.0 | FIPS 202; widely used; KAT-tested here |
| `sha3` =0.12.0, `proptest` 1 (dev) | contracts/examples/htlc (guest wasm) | MIT/Apache-2.0 | Plain SHA3-256 / Keccak-256 of an HTLC preimage, which must match the other chain (the host `hash` import is domain-tagged); checked against Python `hashlib` and EVM `keccak256` vectors. proptest: escrow-conservation property test |
| `keccak` =0.2.2 (RustCrypto) | bbc-pow | MIT/Apache-2.0 | Keccak-f\[800\] for ProgPoW; checked by the published ProgPoW vectors |
| `ml-dsa` =0.1.2 (RustCrypto) | bbc-crypto | MIT/Apache-2.0 | FIPS 204 pure Rust. **Not independently audited** (SPEC §3.2 audit gap). NIST ACVP keyGen/sigGen/sigVer vectors + libcrux differential tests + fuzzing; exact pin |
| `bech32` =0.12.0 (rust-bitcoin) | bbc-crypto | MIT | BIP 350 reference-quality implementation |
| `ruint` =1.21.1 | bbc-types, bbc-consensus | MIT | 256/512-bit integers (alloy/reth ecosystem); only checked/explicit wrapping ops used; ≥1.20 required (RUSTSEC-2026-0220 `checked_shl` flags; ASERT no longer relies on it) |
| `zeroize` 1.8 | bbc-crypto | MIT/Apache-2.0 | Wipes secret seeds and derived keys |
| `subtle` 2.6 | bbc-crypto | BSD-3-Clause | Constant-time seed comparison |
| `getrandom` 0.4 (optional, `signing`) | bbc-crypto, bbc-node | MIT/Apache-2.0 | OS CSPRNG for keygen, hedged signing, keystore salt/nonce; in bbc-node only for the handshake hello nonce and the addrman bucket key (feature `sys_rng`) |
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
| `tokio` 1 | bbc-rpc, bbc-mcp, bbc-p2p, bbc-node | MIT | Async runtime |
| `tower` 0.5 | bbc-rpc, bbc-mcp | MIT | Concurrency limit layer |
| `futures-util` 0.3 | bbc-rpc | MIT/Apache-2.0 | SSE stream construction |
| `serde` 1, `serde_json` 1 | bbc-rpc, bbc-mcp, bbc-node | MIT/Apache-2.0 | JSON (de)serialization; recursion limit 128 by default |
| `hex` 0.4 | bbc-rpc, bbc-node | MIT/Apache-2.0 | Hex codec |
| `quinn` =0.11.12 (+ `quinn-proto`, `quinn-udp`) | bbc-p2p | MIT/Apache-2.0 | QUIC transport (RFC 9000), the most used Rust QUIC stack. Features: `runtime-tokio`, `rustls-aws-lc-rs`, `log`. Connection migration disabled, 1 bidi stream, 0 uni streams, 8 MiB windows (bbc-p2p `transport_params`). `quinn-proto` lists `ring` only for wasm32-unknown targets; not built for our targets |
| `rustls` =0.23.48 | bbc-p2p | MIT/Apache-2.0/ISC | TLS 1.3 (audited by Cure53 2020 and X41 2024 for the core). Only TLS 1.3, only the `X25519MLKEM768` group (draft-ietf-tls-ecdhe-mlkem); classical-only peers are refused (test `non_hybrid_groups_rejected`) |
| `aws-lc-rs` 1.19 / `aws-lc-sys` 0.47 | via rustls, quinn, rcgen | ISC/Apache-2.0 (+ OpenSSL-derived code under ISC/Apache terms) | The only rustls provider with the ML-KEM-768 hybrid; AWS-LC ML-KEM is FIPS 140-3 validated. **C library** (built from source with the system C compiler, no cmake); the one non-Rust crypto in the node, accepted per SPEC §3.4. Our own `forbid(unsafe_code)` still holds in all BBC crates |
| `rcgen` =0.14.11 | bbc-p2p | MIT/Apache-2.0 | Ephemeral self-signed TLS cert per process (TLS keys carry no identity; identity is the ML-DSA proof over the TLS exporter). Pulls `yasna` (DER writer) and `time` |
| `socket2` 0.6 | bbc-p2p | MIT/Apache-2.0 | Sets the QUIC UDP socket receive/send buffers (already in the tree via quinn). Safe API only; BBC crates still `forbid(unsafe_code)` |
| `tracing` 0.1.44 (+ `tracing-core` 0.1.36) | bbc-node, bbc-rpc | MIT | Structured-logging facade (tokio project); already in the tree via quinn. `default-features = false`, feature `std` only (no `attributes` proc macro). Note: `tracing`'s `log` feature is still enabled in the build through quinn feature unification, so `log` is in the tree (it emits nothing: no `log` logger is installed). HoS N8. No `tracing-subscriber`: bbc-node's `logging` module is the only subscriber (text / JSON lines on stderr, length-capped and escaped values, filter from `[log]` / `BBC_LOG`). Never given secrets (node key seed, admin token) |
| `sha3` (workspace) | bbc-node | MIT/Apache-2.0 | SHA3-256 integrity trailer of persistent state snapshots and the header-log record check (tagged, `BBC/node/...`) |
| `toml` 0.9 | bbc-node | MIT/Apache-2.0 | Node config file parser (toml-rs project, used by cargo). Features `parse`, `serde`, `std` only (no writer, no `preserve_order`); config structs use `deny_unknown_fields` and every limit is range-checked by `NodeConfig::validate`. Pulls `winnow` (parser), `serde_spanned`, `toml_datetime`, `toml_writer` (same project) |
| `wasm-smith`, `wasm-encoder`, `wasmparser` =0.228.0, `arbitrary` 1 (fuzz only) | fuzz/wave1 | Apache-2.0 WITH LLVM-exception / MIT/Apache-2.0 | Structured wasm module generation for the VM fuzz target |
| `cudarc` =0.19.10 (optional, `cuda`) | bbc-gpu-ffi (via bbc-miner-gpu, bbc-miner) | MIT/Apache-2.0 | CUDA driver API bindings. Features `std, driver, nvrtc, dynamic-loading, cuda-12000`: libcuda is loaded at runtime (Windows: System32 only); the `nvrtc` feature is used only for the `Ptx` type, NVRTC itself is loaded by bbc-gpu-ffi from a verified absolute path. Off by default; all unsafe use confined to `crates/bbc-gpu-ffi` (SECURITY.md) |
| `opencl3` =0.12.4 → `cl3` 0.13, `opencl-sys` 0.6 (optional, `opencl`) | bbc-gpu-ffi (via bbc-miner-gpu, bbc-miner) | Apache-2.0 | OpenCL host API; feature `dynamic` loads the ICD loader at runtime via `libloading` (Windows: System32 only). Off by default; unsafe use confined to `crates/bbc-gpu-ffi` |
| `libloading` =0.9.1 (optional, `cuda`) | bbc-gpu-ffi (direct) | ISC | Loads NVRTC by absolute path with `LoadLibraryExW` search flags (already in the tree via cudarc / opencl-sys) |
| `windows-sys` =0.61.2 (Windows only) | bbc-gpu-ffi | MIT/Apache-2.0 | `SetDefaultDllDirectories`, `LoadLibraryExW` flags and the share-locked file open for DLL-planting hardening (no WinTrust/Authenticode since T6 re-check R2-L3); already in the tree via tokio |
| `sha3` (workspace, optional `cuda`) | bbc-gpu-ffi | MIT/Apache-2.0 | SHA3-256 hash pins of NVIDIA NVRTC releases (NVIDIA ships NVRTC unsigned) |
| `libloading` 0.9, `dlopen2` 0.9 (+ `dlopen2_derive`) (`dlopen2` transitive, optional) | via cudarc / opencl-sys | ISC / MIT | Runtime shared-library loading for the GPU drivers |
| `serde` 1, `serde_json` 1 | bbc-miner | MIT/Apache-2.0 | getwork JSON + telemetry |
| `axum` 0.8, `tokio` 1 (dev) | bbc-miner tests | MIT | Mock getwork node for end-to-end miner tests |
| `axum` 0.8, `tokio` 1, `hyper` 1, `hyper-util` 0.1.21, `tower` 0.5 (workspace), `serde`/`serde_json`, `getrandom` 0.4 (workspace), `zeroize` 1.8 | bbc-miner-ui | MIT / MIT/Apache-2.0 | The miner app's loopback-only web server (127.0.0.1, one-time launch nonce exchanged for a 256-bit session token, Host/Origin checks; one fallback handler so every route sits behind the guard; `hyper-util` accept loop with a 10 s header-read timeout and a 16 KiB HTTP/1 buffer), JSON API, and CSPRNG tokens from the OS. `zeroize` is already in the workspace via bbc-crypto; bbc-miner-ui now depends on it directly so wallet-create can wipe password buffers. Wallet creation uses the existing keystore (Argon2id + XChaCha20-Poly1305) in a short-lived `__wallet` helper (tight env allow-list: `PATH`/`HOME`/`TMPDIR` plus Windows essentials; no `LD_LIBRARY_PATH`); miner-side modules of the app are scanned by `miner_side_modules_of_the_app_have_no_key_paths` in `crates/bbc-miner-ui/tests/adversarial`. The miner crates still have no key paths (`bbc-miner/tests/no_private_keys.rs` is unchanged). Dev-only: `bbc-node`, `bbc-rpc` for the end-to-end test |

Planned (each needs a review when added):
* `jmt`, `redb` or `rocksdb` (T4).
