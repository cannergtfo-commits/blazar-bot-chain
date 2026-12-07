# Security policy

## Honesty first

**No amount of careful engineering can make a new blockchain "exploit-free."** That claim
is false for every production chain that exists. What we can do — and what this project
commits to — is:

1. Design for the known attack surface (see SPEC.md §8 and docs/THREAT-MODEL.md).
2. Fail closed: unknown scheme ids, out-of-gas, bad signatures, and unimplemented pieces
   reject rather than "try their best".
3. Keep consensus code free of `unsafe`, floating point, and silent integer wrap
   (workspace lints: `unsafe_code = forbid`, `arithmetic_side_effects = deny`).
   The one sanctioned exception is guest-side: `contracts/bbc-contract-env` declares the
   VM host imports (`unsafe extern` with `safe fn` items) and the `export!` macro emits
   `#[unsafe(no_mangle)]`. That code runs only inside the VM sandbox; `scripts/check-unsafe.sh`
   fails on any other `unsafe` under `contracts/`.
   The second, off-by-default exception is **GPU driver FFI** (see below).
4. Require independent review (head-of-security agent) per track before merge, then a
   professional external audit before any mainnet with real value.
5. Run fuzzing, property tests and an adversarial testnet continuously.
6. Ship a bug bounty sized to TVL once mainnet exists, and an incident runbook.

Until those gates are green, treat every binary as experimental and keep funds at zero.

## GPU driver FFI (`crates/bbc-gpu-ffi`, features `cuda` / `opencl`)

Talking to a GPU means calling the vendor driver (CUDA driver API + NVRTC, or an OpenCL
ICD) through `cudarc` / `opencl3` / `libloading`. Kernel launches, OpenCL argument binding
and Windows DLL loading are inherently `unsafe`: the compiler cannot check that host
arguments match the kernel signature. Policy:

* **All** of it lives in one small crate, `crates/bbc-gpu-ffi`, the only workspace crate
  allowed to use `unsafe`. Its `[lints]` tables equal the workspace tables except
  `unsafe_code = "allow"`, `unsafe_op_in_unsafe_fn = "deny"` and clippy
  `undocumented_unsafe_blocks = "deny"` (every `unsafe` block carries a `// SAFETY:`
  comment). The driver code is behind the `cuda` / `opencl` features (off by default;
  node builds never enable them). Kernel source can only be assembled inside the crate
  from fixed templates, numeric shape parameters and an identifier-allowlisted loop body,
  so the entry signatures the `unsafe` launch code relies on cannot be changed from outside.
* Every other crate, including `bbc-miner-gpu` (DAG layout, launch sizing, kernel
  generation) and `bbc-miner`, keeps `unsafe_code = "forbid"`, which no in-source
  attribute can lower. `scripts/check-unsafe.sh` closes the remaining escape hatches and
  fails CI on: any crate not inheriting the workspace lints (other than the FFI crate's
  pinned tables); any mention of `unsafe_code` in another crate's sources; build scripts
  (`build.rs` / `build =`); `#[path = …]` (also via `cfg_attr`), `include!` and any
  other use of the `include` token in code (aliases such as `use core::include as inc`);
  manifest `path`s that leave the checked tree (dependency paths must be workspace members
  under `crates/`, target paths must stay in their crate, no `[patch]`/`[replace]`; parsed
  with a real TOML parser); symlinks among crate sources; module directories named
  `target` are scanned like any other (only build output is skipped);
  `.cargo/config(.toml)` rustflags or rustc wrappers, `rustflags` in a manifest, and
  lint-lowering flags (`--cap-lints`, `-A`, `-W`) or extra `RUSTFLAGS` in CI scripts and
  workflows; and any attribute in the FFI crate that lowers the unsafe-documentation lints.
  Each bypass has a test (`tests/adversarial/tests/t6_miner.rs`).
* **DLL planting (Windows):** the miner calls `SetDefaultDllDirectories(System32)` first
  thing, so the driver (`nvcuda.dll`) and `OpenCL.dll` load only from `System32`. NVRTC
  (not a system DLL) is loaded only by absolute path (`--nvrtc`, `BBC_NVRTC_PATH`,
  `CUDA_PATH`), after checking the open, share-locked file matches a pinned SHA3-256 of an
  NVIDIA CUDA 12 release or a user-supplied hash (`BBC_NVRTC_TRUST_SHA3`), and must report
  version 12.x. There is no Authenticode path (T6 re-check R2-L3): NVIDIA ships NVRTC unsigned, and a
  "signer named NVIDIA Corporation" rule would admit any NVIDIA-signed DLL (downgrades,
  revoked leaked certificates). If `SetDefaultDllDirectories` fails, the miner warns at
  start-up and every GPU device-open path fails closed. Details: docs/MINING.md.
  Static imports of a release `.exe` must additionally be linked with
  `/DEPENDENTLOADFLAG:0x800` (release pipeline item; not yet built).
* The miner is **not consensus code** and holds **no keys**. Every GPU result is
  re-verified on the CPU by `bbc-pow` before it is submitted, so a kernel or FFI bug can
  lose hashrate or crash the miner but cannot produce an invalid block or move funds.
* Driver libraries are loaded at runtime from the system; nothing is downloaded. Kernel
  source is generated locally from the verifier's own parameters.

## Scope

In scope for reports: consensus rules, cryptography, VM, p2p, RPC/MCP, miners, SDKs,
native modules (tokens/NFTs/channels), and the tooling scripts in this repository.

Out of scope: social-engineering of operators, physical attacks, issues that only
reproduce after disabling CI gates or running with `unsafe` overrides, and third-party
contracts once the VM is live (report those to the contract author unless they exploit a
VM bug).

## Reporting

Private disclosure preferred. Until a public repo / bounty platform is live, report to
the repository owner through the private channel they designate. Please include:

* affected commit hash;
* impact (funds at risk, DoS, consensus split, key recovery…);
* a minimal, **non-weaponized** reproduction (unit test preferred);
* whether you believe the issue is already being exploited.

Do **not** open a public issue with an exploit, and do **not** ask us for one.

## Response expectations (once a public channel exists)

* Acknowledge within 2 business days.
* Severity triage within 5 business days.
* Fix or mitigating control for Critical / High before disclosure; Coordinated
  Vulnerability Disclosure timeline agreed case by case.

## Keys and secrets

This repository must never contain private keys, seeds, mnemonics, keystores or API
secrets. `scripts/secret-scan.sh` is a cheap net, not a substitute for care. Node and
miner binaries never ask for, log, or print secrets.

## Status of this codebase (Phase 1)

* Design + Rust workspace scaffold. No mainnet. No testnet. No token launch.
* ProgPoW verifier and WASM VM are **stubs that fail closed**.
* Native transfers and key rotation execute and are unit-tested; everything else returns
  `Unsupported` / `NotImplemented`.
* Internal review ≠ audit. There has been **no professional audit**.
