# ML-DSA pre-mainnet checklist

Status: **testnet-acceptable, not mainnet-acceptable** (security review of fedaba3, item 1).
Every account's safety reduces to `bbc_crypto::verify_signature` on RustCrypto `ml-dsa`
(`=0.1.2`), which has **never been independently audited**, and no audited implementation
today offers the FIPS 204 context-string API we need (`aws-lc-rs`: empty context only, C
toolchain, OpenSSL license; `libcrux-ml-dsa`: partly formally verified, pre-1.0, context OK).

Mainnet is blocked until **every** box below is ticked, with evidence linked in the PR.

## A. Assurance of the verifier (consensus-critical)
- [ ] **Independent audit** of the exact pinned `ml-dsa` version, **or** a switch to an
      audited implementation that supports context strings (re-assess `libcrux-ml-dsa`
      and `aws-lc-rs` each release; update SPEC §3.2 and docs/DEPENDENCIES.md).
- [x] Until the audit is done, **one** of: (pre-beta: dual-verify, below)
  - [x] **Dual-verify in consensus**: a signature is valid only if both `ml-dsa` and
        `libcrux-ml-dsa` accept it. This puts libcrux in the node's normal graph, so first
        resolve RUSTSEC-2026-0173 (`proc-macro-error2`, currently ignored as dev-only), update
        `tests/adversarial/tests/supply_chain.rs`, and re-run `cargo deny`/`audit`; **or**
        *Done on `pre-beta`:* `bbc_crypto::sig::verify_signature` requires both
        (`libcrux-ml-dsa =0.0.12`, portable, `mldsa65` only). RUSTSEC-2026-0173:
        `proc-macro-error2` is reached only through `cfg(hax)` (`hax-lib-macros`,
        `core-models`), never in a shipped build; `deny.toml` `[graph] targets` lists the
        shipped targets so `cargo deny` sees it absent and needs no ignore; `cargo audit`
        reads `Cargo.lock` without cfg evaluation, so `.cargo/audit.toml` keeps a
        re-justified ignore. `supply_chain.rs` asserts the hax crates are absent for every
        shipped target and that the deny targets match.
  - [ ] **Long differential in release CI on every dependency bump and every release tag**:
        `cargo test --release -p bbc-crypto --all-features --test mldsa_conformance --
        --include-ignored` (10^5 cases vs libcrux) plus a fuzz run of
        `verify_sig_differential` of at least 1 hour with no mismatch (job
        `release-differential` in `.github/workflows/ci.yml`).
- [ ] The required per-push run (`scripts/ci.sh`: 10^4 differential, release mode) is green.
- [ ] All three ACVP files pass and their SHA3-256 hashes match `tests/vectors/SOURCE.md`
      (enforced by `vector_files_match_pinned_hashes`). When NIST publishes new ACVP
      revisions, re-fetch, diff, review and update the hashes in one commit.
- [ ] No `ml-dsa` / `libcrux-ml-dsa` / `sha3` version change without re-running everything
      above; versions stay exact-pinned (`=`).

## B. Signing (secrecy of keys that hold value)
- [ ] **Constant-time evidence for signing**: dudect-style timing tests on `sign` (fixed vs
      random messages, fixed vs random keys) run on the **release target** (compiler,
      CPU, `-C target-cpu` as shipped), report archived. Rejection sampling is inherently
      variable-time in the *number of loops* but that count must not correlate with the
      key; the report must show that.
- [x] Hedged signing is the default everywhere (`MlDsa65Keypair::sign`); the deterministic
      path is test/vector-only. A grep-based CI check or lint shows no production caller of
      `sign_deterministic`. *Pre-beta: stronger than a grep:* `sign_deterministic` only
      exists under `cfg(test)` or the `deterministic-signing` feature, which only
      dev-dependencies enable; `supply_chain.rs`
      (`shipped_packages_never_enable_deterministic_signing`) asserts no shipped package
      (node, miner, miner-ui, sdk, mcp) resolves the feature.
- [ ] Zeroization evidence: seeds and expanded keys are wiped on drop (`ml-dsa` `zeroize`
      feature, `SecretSeed`); heap/stack inspection test on the release build or an
      auditor's statement.
- [ ] Keystore: Argon2id defaults reviewed against the current OWASP minimums at release
      time; wallets warn when loading a file below the default cost. *Pre-beta: the warning
      is done* (`KdfParams::below_default`; the miner app shows "weak key-file
      protection"); the OWASP review at the release tag remains.

## C. Process
- [ ] Bug-bounty scope covers signature verification (forgery, malleability, panic, and
      consensus-split classes) before mainnet.
- [ ] Subscribe to RustSec and the `ml-dsa` / `libcrux` advisory feeds; any ML-DSA
      advisory is a release blocker until triaged by the head of security.
- [ ] SLH-DSA-SHA2-128s (scheme id 2) activation remains a separate, reviewed fork; it is
      the fallback if a lattice weakness appears.
