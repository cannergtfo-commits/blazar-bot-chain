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
4. Require independent review (head-of-security agent) per track before merge, then a
   professional external audit before any mainnet with real value.
5. Run fuzzing, property tests and an adversarial testnet continuously.
6. Ship a bug bounty sized to TVL once mainnet exists, and an incident runbook.

Until those gates are green, treat every binary as experimental and keep funds at zero.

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
