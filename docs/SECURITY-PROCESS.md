# Security process

1. **Spec and invariants first.** Each PR states the invariants it relies on or adds.
2. **Code rules (enforced by lints):**
   * no `unsafe` (`forbid`);
   * no `unwrap`/`expect`/`panic`/indexing in non-test code;
   * no unchecked arithmetic (`arithmetic_side_effects`);
   * no lossy casts;
   * `overflow-checks` on in release;
   * no floats in consensus crates (review rule; T10 adds a lint script);
   * no `HashMap` iteration in state transition (use `BTreeMap`).
3. **Tests per PR:**
   * unit tests plus a negative test per error variant;
   * property tests for arithmetic and encoding;
   * invariant tests for state transitions;
   * a regression test for every bug found.
4. **Fuzzing:**
   * a `cargo-fuzz` target for every decoder or state-transition entry point;
   * a minimum of 10 min per target per PR touching it, and nightly 1 h+ runs;
   * crashes become regression tests.
5. **Supply chain:**
   * `Cargo.lock` committed and the toolchain pinned;
   * `cargo deny check` and `cargo audit --deny warnings` in CI;
   * new deps need a justification line in docs/DEPENDENCIES.md (license, maintainer,
     audit status, why).
6. **Review gate:**
   * head-of-security agent per track (SPEC §10.3);
   * independent review from a frozen hash;
   * no open Critical/High findings at merge.
7. **Pre-mainnet:**
   * adversarial public testnet;
   * bug bounty;
   * professional external audit of consensus, crypto, VM, p2p and the pool share chain;
   * fix review;
   * the owner's explicit go/no-go.
8. **Operations:**
   * no secrets in repo, logs or chat;
   * releases signed (ML-DSA release manifest plus platform code signing);
   * an incident runbook: alert, coordinated patch release, disclosure.

Internal review is not an audit. Releases must say "no professional audit" until there is
one.
