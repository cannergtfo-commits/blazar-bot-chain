# Blazar Bot Chain — Design Specification (Phase 1)

| | |
|---|---|
| Project | **Blazar Bot Chain** (repo `blazar-bot-chain`) |
| Native mined coin | **BBC** (18 decimals; base unit "bit", 1 BBC = 10^18 bits) |
| Status | Phase 1: spec + compiling Rust scaffold. **No mainnet, no testnet, no token, no keys.** |
| Language | Rust (edition 2024, toolchain pinned to 1.100.1) |
| License | MIT (see §13.4) |

Goals, in the owner's words: quantum resistant; agent and bot friendly; built to host
games, smart contracts (NFTs, tokens, DeFi) and other logic; mineable by an agent or a GPU,
with miner programs; tight security.

The security goal needs a plain statement up front. **Nobody can prove that a new
blockchain is exploit-free**, and every serious chain has shipped consensus bugs. What
this spec does is remove whole bug classes by design (no `unsafe`, no floats, checked
math, canonical encoding, fail-closed stubs, protocol-native tokens). It then requires
layered verification before any value is at risk: tests, fuzzing, property and invariant
tests, an adversarial testnet, an independent per-track review and a professional audit.
§8 covers this.

---

## 0. Positioning: the chain for agents and game builders, mined by gamers

**Blazar Bot Chain aims to be *the* place to plug AI agents in and build great blockchain
games, secured by gamers around the world who mine BBC on the GPUs they already own.**

Three audiences, three promises:

| Audience | Promise | Where |
|---|---|---|
| **Agent builders** | An agent can go from zero to a funded, rate-limited, scoped on-chain identity and its first simulated, then real, transaction in minutes, without ever being handed a raw main key. | §6.1 Agent onboarding |
| **Game developers** | A Game Dev Kit: game-state contract library, native in-game asset/NFT standards, session channels for real-time play, fair randomness and ready-to-fork templates, plus engine/web SDKs. | §7.4 Game Dev Kit |
| **Gamers who mine** | A one-click, signed, open-source miner for Windows and Linux (NVIDIA + AMD), a consumer-GPU-friendly PoW, a fair launch, and a decentralized pool with steady small payouts and a low minimum payout. | §4.1, §4.7, §9 |

What sets it apart is the combination: PQ security, protocol-native assets (fewer
exploitable token contracts), agent-safe APIs and session keys, and channel-based fast
gameplay. None of these is unique alone.

The honest limits:
* L1 throughput is modest (§3.5). Fast games run in channels.
* Mining income on a new chain is small and uncertain. Marketing must never promise
  earnings (§11).
* "The go-to chain" is earned through tooling quality and developer support, not
  protocol claims.

---

## 1. Requirements → design summary

| Requirement | Decision | Section |
|---|---|---|
| Quantum resistant | ML-DSA-65 (FIPS 204) signatures; SLH-DSA (FIPS 205) reserved; SHA3-256 everywhere; 32-byte addresses; p2p TLS 1.3 with hybrid X25519MLKEM768 | §3 |
| GPU mineable | ProgPoW 0.9.4 (memory-hard, GPU-tuned, the core of Ravencoin's KawPow), chain-specific epoch seed | §4.1 |
| Agent mining | Agents *operate* the miner via a JSON CLI and API; no "AI-work" consensus (unsound, see §4.3) | §4.3 |
| Smart contracts, games, DeFi | WASM contracts on the **wasmi** interpreter with fuel metering + protocol-native tokens/NFTs/channels | §5 |
| Bot friendly | JSON-RPC 2.0 + REST + SSE + MCP tools from one method table; exact fee estimates; simulation; idempotent submit; session keys | §6 |
| Games | Storage deposits (no surprise rent), session channels for high-frequency play, scoped session keys | §7 |
| Tight security | Threat model, no-unsafe policy, fuzz/property/invariant tests, review gates, audit before mainnet | §8 |
| Miner programs | `bbc-miner` engine (CPU + OpenCL + CUDA) plus a one-click **BBC Miner app** (Windows/Linux, NVIDIA + AMD) | §9 |
| Gamers earn by GPU mining worldwide | Consumer-GPU PoW, botnet-resistant, fair launch with a 30-day slow start, **decentralized P2Pool-style pool** with low minimum payout | §4.1, §4.7, §9.3 |
| Go-to chain for agents | Agent onboarding: MCP server, agent SDK with policy engine, dry-run first, agent identity + session keys with spend limits | §6.1 |
| Go-to chain for games | Game Dev Kit: game-state contracts, asset/NFT standards, channels, randomness, templates, engine SDKs | §7.4 |
| Legal/regulatory | Flagged as a risk (not a blocker), with mitigations | §11 |
| Multi-agent build | 10 tracks with crate boundaries, acceptance tests and a security gate each | §10 |

## 2. Principles

1. **Standard primitives only.** No home-made cryptography and no novel PoW hash.
2. **Fail closed.** Unknown version, tag or scheme means reject. Unimplemented means reject.
   A zero cap means nothing is allowed, not unlimited.
3. **One canonical encoding.** Every hashed or signed value has exactly one byte form
   (docs/ENCODING.md).
4. **Deterministic consensus.** No floats, no wall clock except the explicit `now` used for
   the future-drift check, no hash-map iteration order, no threads in state transition.
5. **Small trusted core.** Tokens and NFTs are native modules that are audited once.
   Contracts are for custom logic.
6. **No privileged keys in the protocol.** There is no admin, no pause key and no
   upgrade key. Changes ship as versioned hard forks that node operators choose to run.
7. **Bots are first-class users.** Everything an agent needs is machine-readable, has
   stable error codes, and is safe to retry.

---

## 3. Post-quantum cryptography

### 3.1 Hashing
* **SHA3-256 (FIPS 202)** for every consensus commitment: block ids, PoW pre-image, tx
  ids, Merkle roots, addresses and state commitments.
* 256-bit outputs give about 128-bit preimage security against Grover. Collision search
  stays at or above 128 bits in practice: the quantum BHT algorithm needs about 2^85
  quantum memory, which is not realistic.
* Every hash is **domain-separated**: `SHA3-256(len(tag) ‖ tag ‖ data)` with fixed tags
  such as `BBC/v1/txid` (`bbc-crypto::hash::tags`).
* BLAKE3 is allowed only for **non-consensus** local work (caches, p2p dedup), where speed
  matters and the value is never committed on chain.
* Merkle trees use distinct leaf and node tags, promote an odd node instead of duplicating
  it (this avoids Bitcoin's CVE-2012-2459 duplicate-leaf bug) and commit the leaf count.

### 3.2 Signatures
| Scheme | Standard | Role | PK / Sig bytes | Status |
|---|---|---|---|---|
| **ML-DSA-65** | FIPS 204, NIST cat. 3 | Default for all accounts, node identity, channels | 1952 / 3309 | Active at genesis |
| SLH-DSA-SHA2-128s | FIPS 205 | Conservative option (rests only on hash security) for cold/treasury accounts | 32 / 7856 | Scheme id 2 reserved; activation by fork after T1 review |
| FN-DSA (Falcon) | FIPS 206 (draft) | Smaller signatures | 897 / ~666 | Not planned: floating-point signing is a side-channel and determinism hazard; revisit when the standard and constant-time implementations mature |
| Ed25519/ECDSA | — | — | — | **Not used for authorization anywhere** (broken by Shor). |

* Signatures use the FIPS 204 **context string** (`BBC/v1/tx`, `BBC/v1/p2p-handshake`,
  `BBC/v1/channel-state`), so a signature made for one purpose cannot be reused for
  another.
* Signed message = `H("BBC/v1/tx-sign", chain_id ‖ genesis_id ‖ txid)`. Binding the
  genesis id as well as the chain id stops replay on forks that keep the chain id.
* **Malleability:** ML-DSA signing is randomized (hedged), so one body has many valid
  signatures. The **txid hashes only the body**, and the witness has a separate `wtxid`
  that goes into the block Merkle root. The SegWit lesson applies: nothing keys on
  signature bytes.
* Implementation: RustCrypto `ml-dsa` (pure Rust, `no_std`, no `unsafe` in our tree).
  Assurance plan (T1):
  1. NIST ACVP / KAT vectors in CI.
  2. Differential tests against a second independent implementation (`libcrux-ml-dsa`,
     whose ML-KEM sibling is formally verified, or `aws-lc-rs`, which comes from a
     FIPS-validated module) on random and edge inputs.
  3. Fuzzing the decode paths.
  4. A pinned exact version, upgraded only through review.
* The node only **verifies**. Signing lives in the SDK and wallet behind the `signing`
  feature. Production signing is hedged (randomized), as FIPS 204 recommends; the
  deterministic mode is for tests only.

### 3.3 Addresses
* `address = H("BBC/v1/address", scheme_id ‖ public_key)`, **32 bytes**. Ethereum uses 20
  bytes, which gives about 80-bit collision security; that is too weak for counterfactual
  CREATE2-style addresses.
* Encoding: **bech32m** (BIP 350), version byte 0, HRP `bbc` / `tbbc` / `rbbc` for mainnet,
  testnet and regtest. Example form: `bbc1q…` (63 chars). The decoder rejects legacy
  bech32, mixed case, the wrong network and the wrong length.
* **Key rotation:** an account's key can be replaced (`Action::RotateKey`) while the
  address stays the same. This covers compromised keys and future scheme migration
  ("crypto agility").
* A public key is **revealed on first spend** and stored in state, so later transactions
  omit it and save about 1.9 KB each. Unspent addresses expose only a hash.

### 3.4 P2P handshake (harvest-now-decrypt-later resistant)
* Transport: QUIC (`quinn`) carrying TLS 1.3 (`rustls` with the `aws-lc-rs` provider). Key
  exchange is **X25519MLKEM768**, the IETF hybrid now deployed by major browsers and CDNs.
  It stays confidential if *either* X25519 or ML-KEM-768 holds.
* TLS certificates are ephemeral and self-signed. Real **peer identity** comes from an
  ML-DSA-65 node key: each side signs the TLS exporter value (RFC 8446 §7.5) with context
  `BBC/v1/p2p-handshake`. That binds identity to this exact channel, so a relay cannot
  sit in the middle.
* Block and tx data is public anyway. Encryption mainly protects peer privacy and makes
  traffic analysis and eclipse targeting harder.

### 3.5 Size and bandwidth impact (honest numbers)
| Item | Bytes |
|---|---|
| Simple transfer, key already registered | ≈ 3.45 KB (sig 3309 + body ~140) |
| First transaction from an account (includes PK) | ≈ 5.4 KB |
| Ethereum legacy transfer, for comparison | ≈ 0.11 KB |

At a 30 M gas limit, with 16 gas per byte and 21k base plus 30k signature-verify gas,
a transfer costs about 106k gas. That gives **~280 transfers per block, about 9 TPS at the
limit and about 4.7 TPS at the fee-market target.** This is roughly Bitcoin-class L1
throughput, and it is the honest price of PQ signatures on a PoW L1. Mitigations:
1. Store each PK once on chain (done).
2. Price bandwidth through per-byte gas.
3. Let non-archive nodes **prune witnesses** older than a finality depth (signatures are
   about 95% of tx bytes), with an `assumevalid`-style fast sync.
4. Move high-frequency game and DeFi traffic **off-chain into session channels** (§7.2)
   and settle on chain.
5. Treat STARK-based signature aggregation as a research item, not a launch feature.

Worst-case chain growth is 2 MiB per 30 s, about 2.2 TB a year. Realistic early usage is
orders of magnitude lower. Block size, gas limit and per-byte gas are tuned on testnet.

### 3.6 What quantum computers do *not* change here
* PoW: Grover gives at most a quadratic speed-up, and realistic quantum clock rates and
  error correction make that far slower than GPUs for decades. It is not a design driver.
* Symmetric crypto (keystores use Argon2id plus XChaCha20-Poly1305 with 256-bit keys) is
  already fine.

---

## 4. Consensus (Proof of Work)

### 4.1 Algorithm choice
| Option | GPU-friendly | ASIC status | Maturity | Verdict |
|---|---|---|---|---|
| **ProgPoW 0.9.4** | Yes, designed to use the whole GPU (memory, cache, math) | No mass-market ASICs for KawPow (ProgPoW core) after 5+ years on Ravencoin | Spec (EIP-1057 lineage), reference code, public test vectors; the 2019 "light-evaluation" bypass was fixed in 0.9.3 | **Chosen** |
| RandomX | No (CPU-only by design) | CPU | Very mature (Monero) | Fails the GPU requirement |
| Ethash/Etchash | Yes | ASICs exist | Mature | ASIC-dominated |
| Autolykos v2 | Yes | Mostly GPU | Smaller review base | Runner-up |
| Equihash, kHeavyHash, SHA-256d, Scrypt | — | ASICs exist | — | ASIC-dominated |
| New custom hash | ? | ? | Unreviewed | **Rejected**: novel PoW is a top risk |

**Chain-specific parameters:** the epoch length is 15,000 blocks (about 5.2 days at 30 s)
and the epoch seed is domain-tagged `BBC/v1/progpow-epoch-seed`. That gives BBC its own
DAG schedule. The ProgPoW core is left exactly as specified, so published test vectors
still validate our implementation. The DAG starts at about 1 GB and grows about 8 MB per
epoch, which takes roughly 13 years to reach 8 GB, so an RTX 2070 Super (8 GB) stays
viable for a long time.

**Anti-ASIC stance, with tradeoffs:** ProgPoW narrows the ASIC advantage to roughly the
gain from a custom memory controller. It does not prevent ASICs. Remaining risks:
* GPU farms and rented hashpower (NiceHash-style) dominate. That is still more
  distributed than ASIC fabs.
* A big ProgPoW/KawPow chain's hashrate could be pointed at BBC. Our distinct DAG seed
  needs only a small miner patch, so it is a speed bump, not protection (§4.11).
* **Botnet resistance:** botnets mostly control CPUs on compromised PCs and servers. That
  is why CPU-only algorithms such as RandomX are a magnet for botnet mining. A
  GPU-memory-hard algorithm makes stolen CPUs nearly worthless. Stolen *gaming* GPUs
  (malware on gaming PCs) remain a risk; §9.2 covers how the official app avoids looking
  or acting like malware.
* **Consumer-GPU friendliness:** ProgPoW runs on any NVIDIA or AMD card from about 2016
  onward with at least 4 GB of VRAM at launch. The DAG grows slowly (§4.1), so an 8 GB
  card works for about a decade. A gaming laptop or desktop is competitive per watt with a
  farm GPU, because the algorithm uses the card the way games do.
* We do not pre-commit to "fork away ASICs": emergency PoW changes are themselves a
  governance and centralization risk. Revisit only with evidence.

### 4.2 Header PoW
`pow_preimage = H("BBC/v1/pow-header", header without nonce and mix)`, then
`ProgPoW(pow_preimage, height, nonce) → (mix_hash, value)`. The header is valid iff
`mix_hash` matches and `value ≤ target`. `target` is a full 256-bit value in the header
(no lossy "compact bits"). Light verification needs only the 16 MB-class cache, not the
DAG, so headers can be checked cheaply before any body is downloaded.

### 4.3 How "agent mining" works, and what it is not
**Sound design (adopted):** an agent is an *operator*. It runs `bbc-miner` (CPU, OpenCL or
CUDA backend), reads JSON-lines telemetry, picks backend and threads, switches pools,
watches temperatures and power, and reports earnings. The miner needs only a **payout
address** and never holds a private key. An agent on a box without a GPU can mine on the
CPU, but at a small fraction of a GPU's speed (likely 1/100 or less) on a ProgPoW-class
algorithm. That is
participation, not profit, and the docs will say so.

**Rejected, with reasons:**
* *"Proof of useful AI work"* (agents earn blocks for completing tasks or inference):
  - Results cannot be cheaply and deterministically verified, and every node must
    re-verify each block.
  - It is trivially sybil-able: one operator runs a thousand "agents".
  - Task sources become a central authority.
  - LLM outputs are nondeterministic.

  **This is not a sound consensus mechanism.** Task markets can exist as *contracts*, paid
  by users in BBC, on top of PoW.
* *Proof-of-agent identity / CAPTCHA-style mining:* sybil-able and centralizing.
* *A second CPU-only algorithm next to GPU (multi-algo):* each algorithm's share of
  security falls, so a 51% attack on the weakest algorithm gets cheaper, and the code
  surface doubles. Not at launch.

### 4.4 Difficulty: ASERT (aserti3-2d)
* Per-block absolute exponential schedule anchored at genesis:
  `target = anchor_target · 2^((t_parent − t_anchor_parent − T·(h+1)) / half_life)`.
* Integer-only, using BCH's cubic approximation constants (implemented and tested in
  `bbc-consensus::difficulty`).
* `T` = 30 s. Half-life = 2 h (240 blocks) as a starting value: it must react to rented
  hashpower swings without being noisy. Tuned on testnet.
* It has no window to game, and the Bitcoin timewarp attack (window-boundary timestamps)
  does not apply. T2 must port BCH's published ASERT test vectors.

### 4.5 Timestamps
`timestamp > median(last 11)` and `timestamp ≤ local_now + 120 s`. Timestamps are
miner-influenced, so contracts must not use them for randomness or tight deadlines (§5.7).

### 4.6 Fork choice, finality and reorgs
* The chain with the most cumulative work, `Σ floor(2^256/(target+1))`, wins. The chain
  with more blocks does not automatically win.
* Ties keep the first-seen tip. T2 evaluates uniform-random tie-breaking, which removes
  the "γ" advantage from selfish miners on fast networks. Selfish mining remains
  profitable above roughly 25–33% of hashrate. That is a known PoW property; fast block
  relay (compact blocks) narrows it.
* Finality is **probabilistic**. Recommended confirmations: under 100 BBC, 20 blocks
  (10 min); exchanges and bridges, at least 240 blocks (2 h) plus monitoring. These are
  raised if testnet hashrate is volatile.
* No consensus-level "max reorg depth" rule: it can split the network permanently. Nodes
  **alert** on reorgs deeper than 20 blocks, and release binaries may embed **hard-coded
  checkpoints** (as Bitcoin once did) with no online signing key. See decision D3.
* Coinbase maturity is 120 blocks (1 h).

### 4.7 Emission (BBC)
| Parameter | Value |
|---|---|
| Premine / dev fee | **None** (fair launch, decision D2) |
| Slow start | Reward ramps linearly from ~0 to 2.5 BBC over the first 86,400 blocks (≈30 days); implemented in `bbc-consensus::emission` |
| Full reward | 2.5 BBC from block 86,400 |
| Halving | Every 4,200,000 blocks (≈ 3.99 years) |
| Supply cap | Converges to ≈ **20.89 M BBC** (the slow start permanently forgoes ≈108,000 BBC); hard ceiling 21,000,000 (unit-tested) |
| Tail emission | Parameter `tail_emission`, default 0 (hard cap). Recommended: 0.1 BBC/block once halvings fall below it (decision D1) |
| Year-1 issuance | ≈ 2.52 M BBC (2.63 M minus the slow-start ramp) |

**Why this curve favors broad early participation:**
* *Slow start (Zcash precedent).* In the first days only insiders and a few
  well-informed miners are online. A full reward then would hand them a big share. The
  ramp keeps that share small while the miner app spreads and gamers join.
* *4-year eras instead of a steeper early curve.* Era 0 lasts about 4 years, so a gamer
  who joins in month 6 or year 2 earns at the same rate per unit of hashpower as one who
  joined in week 2.
* *No premine and no dev fee.* No one starts with a stake that later miners must dilute.
* *Decentralized pool with low minimum payout (§9.3).* A small miner gets frequent small
  payouts instead of waiting months for a solo block.
* *Optional tail emission (D1).* It keeps mining worthwhile for latecomers and keeps the
  network secure.

**Premine argument (D2).** Our recommendation is **none**:
* A premine is the clearest sign of insider advantage.
* It can strengthen a "securities" reading (§11).
* It contradicts the "gamers earn it" story.

The case *for* a small one is that audits, bug bounties and the code-signing
certificates for the miner app cost real money. If the owner wants a fund anyway, keep it
small and visible: **≤ 2% of the supply cap, fully disclosed before launch, minted
to a published address, time-locked with linear vesting over 4 years, and spent only on
audits, bounties and infrastructure, with public reports.** The better route is to
fund those costs off-chain (grants, sponsors) and keep the launch clean.

The reason to consider a tail: with a hard cap and burned base fees, the miner security
budget eventually depends on tips alone. Small PoW chains need a durable budget to resist
51% attacks. Monero's tail emission is the precedent.

### 4.8 Fee market
* EIP-1559 style. `base_fee` is in the header and computed exactly from the parent
  (±12.5% per block around a 50% gas target, with a floor of `min_base_fee`). The base fee
  is **burned** and the tip goes to the miner.
* Because the next base fee is deterministic, `bbc_estimateFee` returns the **exact**
  minimum for the next block. Bots never guess.
* Single-dimensional gas in v1, with bytes priced through per-byte gas. Separate
  "blob/bytes" pricing is a later option.

### 4.9 Block limits (starting values)
Block gas limit 30 M (fixed in v1, not miner-voted, so miners cannot ratchet it up). Max
block size is 2 MiB, max tx size 256 KiB and max contract code 192 KiB.

### 4.10 Throughput
See §3.5. About 9 TPS of simple transfers on L1 at the limit. Scale comes from channels
and, later, rollups.

### 4.11 The biggest consensus risk: 51% on a young PoW chain
Small PoW chains (ETC, BTG, Vertcoin, and others) have been double-spent with rented
hashpower. Mitigations, from cheap to costly:
1. Confirmation guidance by value (§4.6).
2. Reorg monitoring and public alerts.
3. Hard-coded release checkpoints.
4. Tail emission (security budget).
5. Optional finality layer, such as a PoS or federated checkpointing gadget. Each adds new
   attack surface and trust, so this is user decision D3 and not in v1.

---

## 5. Execution: contracts, tokens, NFTs, DeFi, games

### 5.1 VM evaluation
| | **wasmi (chosen)** | wasmtime | revm (EVM) | Move VM |
|---|---|---|---|---|
| Consensus safety | Interpreter: no JIT-compiler bug class (VM escapes from miscompiles) | JIT (Cranelift): faster, larger attack surface | Mature, audited, used by Reth/Foundry | Strong type safety, heavy integration |
| Metering | Built-in fuel | Fuel / epochs | Gas native | Gas native |
| Determinism | Good with validator rules (§5.3) | Needs NaN canonicalization and config care | Deterministic | Deterministic |
| Tooling | Rust (and AssemblyScript etc.) | same | **Solidity, Foundry, OpenZeppelin, wallets** | Smaller ecosystem |
| PQ fit | Clean: 32-byte addresses, PQ verify host call | same | Poor: 20-byte addresses, `ecrecover`/EIP-712/permit are ECDSA (quantum-broken), MetaMask can't sign ML-DSA | OK |

**Decision:** **WASM on wasmi**, plus **protocol-native modules** for the most common
asset logic. The EVM's tooling advantage is real, but its signature-based patterns
(permit, ecrecover, Safe signatures) undo quantum resistance inside contracts, and
existing EVM wallets cannot sign. An **optional revm "EVM island"** can be added later,
with `ecrecover` disabled and an ML-DSA precompile (decision D4). wasmtime stays an
option if benchmarks show wasmi is too slow, and only after a dedicated JIT-risk review.
The concrete v1 ABI, module rules and gas schedule are in [docs/VM-ABI.md](docs/VM-ABI.md).

### 5.2 Protocol-native modules (audited once, used by everyone)
Most token and NFT exploits come from each project re-implementing the same logic:
reentrancy, approval bugs, decimals, unchecked math, admin backdoors. Native modules
remove that class.
* **Tokens (module 1):** create, mint, burn, transfer, allowances with expiry and exact
  amounts. Optional issuer roles (mint cap, freeze) are fixed at creation and visible to
  everyone; supply caps are enforced by the protocol.
* **NFTs and multi-tokens (module 2):** collections, unique and semi-fungible items,
  immutable or freezable metadata hashes, royalties as a signalled field, and atomic swaps
  (no escrow drift).
* **Channels (module 3):** game and session channels (§7.2).
* Contracts can call native modules through host functions. DeFi (AMMs, lending) is built
  as contracts on top of native tokens.

### 5.3 Deterministic execution rules (enforced by the deploy-time validator)
* Reject floating-point instructions. The SDK ships fixed-point math, which games get too.
* Reject SIMD, threads/atomics, multi-memory, custom start sections with side effects,
  and unbounded tables.
* Linear memory is capped at 16 MiB (256 pages). Value stack, call depth (64) and import
  set are fixed, and the only imports allowed are `bbc::*` host functions.
* Code is instrumented or fuel-metered. Every host call charges gas **before** doing work.
* No access to time except block height and timestamp, no randomness source (§5.7), and
  no I/O.

### 5.4 Gas and limits
Phase-1 gas constants are in `bbc-runtime::gas`. T5 benchmarks every wasmi instruction
class and host function and sets gas so the worst-case block executes in under 1 s on
reference hardware (the Ryzen 7 5700G class). Gas limits are per tx and per block.
Out-of-gas reverts the frame and still charges the fee.

### 5.5 Reentrancy model
* **Deny by default.** A call into a contract that is already on the call stack fails
  (`VmError::ReentrancyDenied`) unless that contract declared `Reentrancy::Allow` at
  deploy time. This removes the classic DAO-style reentrancy class for the default case.
* Each call frame has its own revert scope. Failed subcalls roll back only their own
  writes, and the caller sees the error explicitly.
* The contract SDK provides checked math (`u128`/`U256`) and CEI-shaped helpers.

### 5.6 Addresses of contracts
`H("BBC/v1/contract-address", deployer ‖ salt ‖ code_hash)`: deterministic and
CREATE2-like, with 32-byte collision resistance. Contracts are **immutable by default**.
Upgradeability is an explicit opt-in pattern with an on-chain timelock and a visible admin.

### 5.7 Randomness for games
Block hashes and timestamps are miner-influenced and must not decide valuable outcomes.
The SDK provides **commit-reveal** primitives. Each player commits, then reveals; a
non-revealer forfeits under a timeout, and the result is mixed with a future block hash.
Off-chain games use per-session signed seeds. PQ VRFs are not standardized, so we do not
depend on one.

---

## 6. Agent and bot friendliness
* **One method table** (`bbc-rpc::METHODS`) generates the JSON-RPC 2.0 API (HTTP and
  WebSocket), the REST routes, SSE streams, an **OpenRPC** document (`/openrpc.json`), an
  **OpenAPI** document (`/openapi.json`), a human and LLM-readable `/agent.md`, and the
  **MCP** tool list (`bbc-mcp`). Docs cannot drift from code.
* Key methods:
  - `bbc_chainInfo`, `bbc_getAccount` (includes next nonce, counting pending txs) and
    `bbc_estimateFee` (exact base fee).
  - `bbc_simulate`: a dry run on the **same code path** as block execution that returns
    gas, events, state diff and a typed error.
  - `bbc_sendRawTransaction`, which is **idempotent** because the txid is deterministic.
  - `bbc_getWork` / `bbc_submitWork` for mining, and `bbc_subscribe` for streams.
* Stable numeric error codes and typed reasons (`BadNonce{expected,got}`, `FeeTooLow`,
  and so on). Errors never include stack traces or file paths.
* `valid_until` on every tx bounds mempool lifetime, and replace-by-fee uses the same
  nonce with a tip at least 10% higher. Together they give clean retry semantics.
* **Session keys:** an account can authorize extra keys scoped by contract or module
  allowlist, spend cap per period, expiry height and use count. A bot or game client gets
  a narrow key; the main key stays cold. (Native auth module, track T4.)
* Rate limiting: token buckets per IP and API key, with per-method cost weights (simulate
  and call are heavier). Admin methods are only reachable on localhost with a token.
* **MCP safety:** read tools are on by default and write tools are off. Even when write
  tools are enabled, the MCP server only relays signed transactions; signing happens in a
  local signer with confirmation and caps. All chain-sourced text (token names, metadata,
  memos) is marked untrusted, so agents should never follow instructions embedded in it.
* SDKs: Rust (`bbc-sdk`), plus TypeScript and Python built on the same Rust core compiled
  to WASM, so every language shares one encoder and one ML-DSA implementation.

### 6.1 Agent onboarding (first-class)
Target: **"agent plugged in" in under 10 minutes**, safely.
1. **MCP server (`bbc-mcp`):** works over stdio and streamable HTTP.
   * Read tools are on by default: chain info, balances, blocks, receipts, fees, simulate,
     contract views, game state views and mining stats.
   * Write tools are off by default and, when enabled, relay only transactions the local
     signer produced under policy.
   * One-line install snippets for common MCP clients.
2. **Agent SDK (TypeScript + Python, on the shared Rust core):**
   * Typed tool wrappers and a **policy engine** that every send goes through: per-tx
     and per-day spend caps, contract/module allowlist, max fee, required `bbc_simulate`
     success before signing, and a kill-switch file.
   * Dry-run is the default. Live sends need an explicit `armed` flag.
3. **Agent identity (native module 4, "agents registry"):**
   * An optional on-chain profile with the owner account, agent name, a capabilities
     manifest hash, endpoint URL and a revocation flag.
   * The profile is **self-asserted metadata, not a trust or reputation guarantee**.
     Clients show it as untrusted.
   * Reputation, if any, is built by apps on top.
4. **Session keys with spending limits (native auth, §6):**
   * The human or main account grants an agent a key scoped by allowlist, spend cap per
     period, expiry and use count.
   * The main account can revoke it in one transaction.
   * Revocation and caps are enforced **by consensus**, not by the agent's goodwill.
5. **Simulation everywhere:** `bbc_simulate` returns gas, events, state diff and typed
   errors. The SDK refuses to sign a transaction whose simulation failed, unless the
   caller overrides it.
6. **Machine-readable docs:** `/openrpc.json`, `/openapi.json`, `/agent.md`, `llms.txt`,
   JSON Schemas for every native module call, and copy-paste examples tested in CI.
7. **Testnet faucet for agents:** rate-limited per session key or IP, small amounts and a
   proof-of-work-gated request, so agents can't drain it. It is **testnet only**; mainnet
   has no faucet.
8. **Agent templates:**
   * a trading-safe wallet agent (caps, dry-run);
   * a game-playing bot that uses channels;
   * a mining-ops agent that runs the miner, watches temperatures and reports;
   * an NFT-minting agent for game studios.

## 7. Game hosting
### 7.1 State pricing
* **Storage deposit**, not rent. Writing state locks BBC per byte, and deleting it
  refunds the deposit, NEAR-style. Nothing is evicted by surprise, the cost is predictable
  for designers, and state growth is bounded by locked supply. The deposit rate is set
  with T4 benchmarks.
* Native NFTs and tokens have compact fixed-size records, so game items are cheap.

### 7.2 High-frequency logic: session channels
* Players open a channel (module 3) and lock stakes or entry fees. They exchange
  ML-DSA-signed state updates off-chain, with context `BBC/v1/channel-state`, a strictly
  increasing sequence number and a game-rules hash.
* Settlement takes the latest co-signed state. A dispute window (for example 240 blocks)
  lets anyone post a higher-sequence state, and for deterministic game rules a single
  disputed move can be re-executed **on chain in WASM** (an "optimistic" fallback).
* This gives real-time gameplay with on-chain settlement only at session end, which
  matters given the L1 throughput (§3.5).

### 7.3 Bot/agent players
Session keys (§6) and channels let game bots play without exposing main keys. Native
NFT transfers with atomic swaps cover item trading.

---

### 7.4 Game Dev Kit (GDK)
* **`bbc-gamekit` contract library** (Rust → WASM, on the contract SDK):
  * entity/component storage with storage-deposit accounting;
  * a turn-based state machine helper;
  * commit-reveal randomness (§5.7);
  * match/lobby escrow with timeouts and refunds;
  * leaderboards and seasons;
  * crafting/upgrade recipes that burn and mint native items atomically;
  * fixed-point math (no floats, §5.3).
* **In-game asset standards (native modules 1/2):**
  * "BBC-Item" profiles for unique, stackable (semi-fungible) and **soulbound**
    (non-transferable) items;
  * an attributes/metadata hash with a freeze flag;
  * equip/lock state, so an item locked in a match can't be sold mid-match;
  * game-currency tokens with protocol-enforced supply caps and optional issuer mint
    caps per period;
  * atomic item-for-token swaps for marketplaces.
* **Session channels (§7.2)** are packaged as a client library. It handles open, signed
  state updates, auto-settle and a dispute watchtower, with Unity (C#), Godot (GDScript/C#)
  and Web (TypeScript) bindings.
* **Engine/client SDKs:**
  * Unity, Godot and Web/JS, all wrapping the WASM core;
  * wallet connect for players via session keys, so games never request the main key;
  * a "guest → claim" flow: play first, then claim items into a wallet later.
* **Templates, forkable and CI-tested:**
  * a turn-based card battler / TCG (deck NFTs, match escrow, channel play);
  * a dice/party game (commit-reveal);
  * an arena or real-time-lite game (channels + on-chain settle);
  * an idle/crafting game (items + recipes);
  * an agent-vs-agent tournament (bots play via MCP + channels).
* **Tooling:**
  * one command starts a local devnet with dev PoW, test accounts and a block explorer;
  * a game-economy simulator that projects emissions, sinks and inflation before launch;
  * a gas profiler.
* **Economy safety rules shipped as lints/docs:**
  * no unlimited emission of a scarce item or token from gameplay;
  * per-wallet and per-period mint caps;
  * anti-farm budgets;
  * a clear split between off-chain "fun" currency and on-chain scarce assets.

  Agents are welcome players, so farming limits must be designed in, not assumed.

## 8. Security model
Full threat model: docs/THREAT-MODEL.md. Process: docs/SECURITY-PROCESS.md.

| Threat | Mitigation |
|---|---|
| 51% / double-spend | §4.11: confirmations by value, monitoring, checkpoints, tail emission, optional finality (D3) |
| Selfish mining | Fast relay, tie-break study (§4.6); residual risk documented |
| Timewarp / timestamp games | ASERT absolute schedule, MTP-11, +120 s future limit |
| Difficulty manipulation | Per-block ASERT, integer math, clamped to `[1, pow_limit]`, property-tested |
| PoW bypass | Standard ProgPoW 0.9.4 (post-bypass fix), test vectors, mix check before target |
| Header/block DoS | Cheap checks then PoW before bodies, size caps on every message and field, misbehavior bans |
| Eclipse / sybil peers | Bucketed addrman (/16, /32, ASN), anchors, feelers, outbound diversity, PQ-authenticated peers |
| Tx malleability | txid = body only; canonical encoding (fuzzed round-trip) |
| Replay (cross-chain, fork, in-chain) | chain_id + genesis id in the signed message; per-account nonce; `valid_until` |
| Signature forgery (quantum) | ML-DSA-65; no ECDSA anywhere; key rotation; SLH-DSA reserved |
| Integer overflow | `arithmetic_side_effects = deny`, checked math, `overflow-checks = true` in release |
| Nondeterminism | No floats, no hash-map order, no clock; validator bans float/SIMD/threads; cross-node replay tests |
| VM escape | Interpreter (no JIT), no `unsafe` in our code, memory and stack caps, `cargo-deny` on deps, VM fuzzing |
| Reentrancy | Deny-by-default (§5.5), native modules for assets |
| Panics as DoS | `unwrap_used`/`expect_used`/`panic`/`indexing_slicing` denied in non-test code |
| Supply-chain | Pinned toolchain, `Cargo.lock` committed, `cargo deny` + `cargo audit` in CI, short dependency list (docs/DEPENDENCIES.md) |
| Key theft | Node never holds user keys; miner holds none; session keys; hedged signing; zeroize |
| RPC abuse | Rate limits, cost weights, simulate gas cap, admin localhost-only |
| Prompt injection via chain data (agents) | MCP marks chain text as untrusted; write tools off by default |

**Unsafe policy:** `unsafe_code = "forbid"` for the whole workspace. The only planned
exception is GPU FFI inside `bbc-miner`, which never runs consensus validation and must
be justified in this file.

**Verification layers (all required before mainnet):** unit and negative tests →
property tests (proptest) → invariant tests (supply conservation, no negative balances,
fee burn accounting) → fuzzing (`cargo-fuzz`) of every decoder, ASERT, `apply_tx`, the
WASM validator and p2p parsers → cross-implementation differential tests (crypto,
ProgPoW vs reference) → multi-node devnet with fault injection → **adversarial public
testnet with a bug bounty** → **professional external audit** of consensus, crypto, VM
and p2p → mainnet, if the owner decides.

---

## 9. Miner programs
### 9.1 Mining engine

* **`bbc-miner`** is one binary with backends selected by `--backend cpu|opencl|cuda`.
  * **CUDA:** primary for NVIDIA (the owner's RTX 2070 Super, 8 GB), via `cudarc` and
    kernels generated per ProgPoW period (as kawpowminer does). Public KawPow figures
    put this card in the mid-teens of MH/s at roughly 150–175 W. That is an estimate,
    to be benchmarked by T6.
  * **OpenCL:** AMD and NVIDIA fallback, via `opencl3`. Also covers the Ryzen 7 5700G's
    Vega iGPU, which mines but slowly because it shares system RAM. Benchmark before
    promising numbers.
  * **CPU:** the reference implementation and the path for agent boxes. Far slower; for
    testing, participation and verification.
* **Interfaces:**
  * JSON-lines telemetry on stdout: hashrate, shares, temperature and power where
    available, errors.
  * A localhost control API protected by a token.
  * Exit codes are documented.
  * Config is a file with a payout address. **There are no private keys in the miner.**
* **Solo mining:** `bbc_getWork` / `bbc_submitWork` against the operator's own node. This
  is the recommended path because it keeps template choice decentralized.
* **Pools:** ProgPoW-style stratum (an EthereumStratum/1.0.0 variant, which KawPow pools
  use, so existing open-source pool software adapts easily). Stratum runs **over TLS 1.3
  with hybrid PQ key exchange**, because plain stratum lets ISPs hijack shares.
  Pool-centralization risk is documented; miner-chosen templates (Stratum V2-like) are
  future work.
* **Licensing:** kawpowminer is GPL-3.0, so its code is **not copied** into this MIT repo.
  Kernels are written from the ProgPoW spec, and porting from the Apache-2.0 `chfast/ethash`
  reference keeps its NOTICE.
* **Safety:** temperature and power limits honored by default, no auto-overclocking, and
  no remote code or kernels downloaded at runtime.

### 9.2 BBC Miner app (one-click, for gamers)
* **Platforms:** Windows 10/11 x64 and Linux x64 (AppImage plus .deb), NVIDIA (CUDA) and
  AMD (OpenCL/ROCm), auto-detected. macOS is out of scope (no suitable GPUs or drivers).
* **Flow:**
  1. Download from the official site or GitHub releases.
  2. Paste or create a payout address. The app can generate a local wallet with an
     encrypted keystore and backup prompt. The mining process itself never touches the
     key.
  3. Press **Start**.
  4. A dashboard shows hashrate, temperature, power, estimated (not promised) earnings,
     pending and paid balance, and electricity cost if the user enters a price.
* **Gamer-friendly behavior:**
  * "Pause while gaming" (detects full-screen apps or GPU load);
  * scheduled mining hours;
  * power-limit presets (Eco/Balanced);
  * temperature ceiling;
  * auto-update **only** to signed releases.
* **Trust and anti-malware posture:**
  * open source;
  * reproducible builds;
  * Authenticode-signed Windows binaries and signed Linux artifacts;
  * published SHA-256 sums plus an ML-DSA-signed release manifest;
  * no hidden dev fee;
  * no auto-start without explicit opt-in;
  * no silent installs and no bundling;
  * no running elevated.

  Miners are routinely flagged by antivirus, so we submit releases to AV vendors for
  allowlisting. Code-signing certificates are a **paid** cost, which needs owner approval
  before purchase.
* **Localization** for major gamer regions, and a units/currency selector. The app never
  shows fiat "profit" claims; it shows estimates with a disclaimer.
* Distribution channels are listed with their policies in mind. Steam, Microsoft Store,
  Apple and Google stores generally **disallow mining apps**, so distribution is direct
  download plus GitHub (§11).

### 9.3 Pools: built-in decentralized pool so small miners get steady payouts
Solo mining a 30 s chain is high-variance for one GPU, and centralized pools concentrate
hashpower and custody funds. The design is a **P2Pool-style decentralized pool built into
the node and app** (Monero P2Pool is the working precedent):
* **Share chain:** a side chain of low-difficulty "shares" (target about 3 s) that only
  pool participants validate. Each share commits to a main-chain block template whose
  coinbase pays **all recent share-holders directly** under PPLNS over the last N shares.
* **Non-custodial:** no pool operator ever holds miners' coins. Payouts appear in the
  coinbase and mature after 120 blocks. That removes pool-operator theft and exit-scam
  risk and avoids custodial money-transmission questions (§11).
* **Protocol support needed (T2/T4):**
  * coinbase transactions with up to 1,024 outputs (32-byte addresses, no signatures, so
    cheap);
  * a coinbase output dust floor of 0.0001 BBC, which is the effective **minimum payout**.

  Shares below the floor roll forward in the PPLNS window rather than being lost.
* **"Mini" share chain** with lower share difficulty for small GPUs and laptops, so even
  one mid-range card earns a share every few minutes.
* **Built-in mode:**
  * the app runs a light node plus the pool sidechain with one toggle ("Decentralized
    pool, recommended");
  * "Solo" and "Custom stratum pool" remain options.
* **Compatibility:** standard stratum (over TLS with hybrid PQ key exchange) to a local
  P2Pool node, so third-party miners also work.
* **Risks:**
  * the share chain is a new consensus surface: it gets its own fuzzing, review gate and
    DoS limits;
  * PPLNS can be gamed by pool-hopping (PPLNS is the standard mitigation);
  * a big miner joining the mini chain could crowd it, which the sidechain difficulty
    adjusts for.
* **Centralized pools** run by third parties are allowed (permissionless), but the app
  defaults to the decentralized pool, and docs encourage it for network health.

---

## 10. Multi-agent build plan
Tracks are separate crates with trait or type interfaces already defined in this
scaffold. Each track works on its own branch and merges only after its **review gate**
passes (§10.3). Details are in docs/TRACKS.md.

| Track | Crates | Owns | Depends on |
|---|---|---|---|
| **T1 Crypto** | `bbc-crypto` | Hedged signing, ACVP/KAT vectors, differential tests, SLH-DSA path, encrypted keystore, zeroize | — |
| **T2 Consensus + PoW** | `bbc-consensus`, `bbc-pow` | ProgPoW 0.9.4 (cache, DAG, light verify, vectors), ASERT vectors, chain index and reorgs, genesis, checkpoints | T1 (stable hash API) |
| **T3 P2P + Mempool** | `bbc-p2p`, `bbc-mempool` | QUIC + rustls hybrid PQ, identity binding, addrman, header-first sync, compact blocks, stateful mempool, RBF | T1, T2 (header validation) |
| **T4 State + Runtime** | `bbc-state`, `bbc-runtime` | JMT state tree plus DB, block execution, receipts, storage deposits, session keys, native tokens/NFTs/channels | T1 |
| **T5 VM + Contract SDK** | `bbc-vm` (+ new `bbc-contract-sdk`) | wasmi integration, validator, host functions, gas benchmarks, reentrancy guard, example contracts (token-like, NFT game item, AMM) | T4 host API (trait exists) |
| **T6 Miners** | `bbc-miner` | CPU (multithreaded), CUDA, OpenCL, getwork client, stratum-TLS client, telemetry, benchmarks | T2 ProgPoW reference |
| **T7 Agent API** | `bbc-rpc`, `bbc-mcp` | JSON-RPC/REST/SSE server (axum), OpenRPC/OpenAPI generation, rate limiting, simulate, MCP server | T4 (simulate), mock first |
| **T8 Node** | `bbc-node` | Wiring, config, storage paths, regtest/devnet tooling, metrics, logging (no secrets) | all |
| **T9 SDKs + Wallet** | `bbc-sdk` (+ TS/Python) | Builders, hedged signing, keystore CLI wallet, WASM bindings, docs site | T1, T7 |
| **T10 Security** | `fuzz/`, CI | Fuzz harnesses and corpora, invariant suites, adversarial devnet scenarios, audit pack, review gates | continuous |
| **T11 Miner app + decentralized pool** | new `bbc-pool` (share chain), `apps/miner-app` | One-click Windows/Linux GUI (NVIDIA + AMD auto-detect), pause-while-gaming, power presets, signed reproducible releases, P2Pool-style share chain + mini chain, multi-output coinbase, 0.0001 BBC min payout, local stratum-TLS | T2, T6, T4 (coinbase outputs) |
| **T12 Game Dev Kit** | new `bbc-gamekit` (+ Unity/Godot/Web SDKs, `templates/`) | Game-state contract library, BBC-Item asset profiles, channel client library + watchtower, randomness helpers, 5 templates, devnet-in-one-command, economy simulator | T4 native modules, T5 VM |
| **T13 Agent onboarding** | `bbc-mcp`, new `bbc-agent-sdk` (TS/Python), native agents registry | MCP server packaging + client install snippets, policy engine (caps, allowlists, simulate-before-sign, kill switch), session-key UX, agent identity module, `agent.md`/`llms.txt`, testnet faucet, 4 agent templates | T7, T9, T4 (session keys) |

### 10.1 Suggested parallel order
* **Wave 1, start now in parallel:**
  * T1 Crypto.
  * T2 ProgPoW reference plus ASERT vectors.
  * T5 VM validator and wasmi, behind the existing `Vm` trait.
  * T7 API schema plus mock backend.
  * T10 fuzz and CI hardening.
  * **T11 design spike:** share-chain spec and miner-app UX mockups (no consensus code yet).
  * **T12/T13 design spikes:** asset-profile schemas, the policy-engine API and the MCP
    tool schemas against the mock API.
* **Wave 2:**
  * T4 State and runtime, once T1's API is frozen.
  * T6 miners: the CPU backend right after T2's reference passes vectors, then CUDA, then
    OpenCL.
  * T3 P2P.
* **Wave 3:**
  * T8 node integration and T9 SDKs and wallet.
  * **T11 implementation:** pool share chain and miner app on devnet.
  * **T12 GDK** contract library and templates.
  * **T13** agent SDK, policy engine and agents registry.
* **Wave 4:**
  * Devnet.
  * Public testnet (owner OK needed) with bug bounty.
  * External audit.
  * Mainnet, only on the owner's explicit decision.

### 10.2 Milestones
| M | Exit criteria |
|---|---|
| M0 | This scaffold: spec, workspace builds, `scripts/ci.sh` green (**done**) |
| M1 | ML-DSA KAT plus differential tests; ProgPoW passes published vectors; ASERT passes BCH vectors |
| M2 | Single-node regtest produces blocks with transfers (DevSha3) and invariant tests pass |
| M3 | 4+ node devnet on ProgPoW with CPU and GPU miners; reorg and fault-injection tests |
| M4 | Native tokens/NFTs, WASM contracts and channels on devnet; simulate/estimate APIs; MCP server |
| M4b | Miner app (Win/Linux, NVIDIA + AMD) mining through the decentralized pool on devnet with payouts at or above 0.0001 BBC; 2 GDK templates playable; an agent onboards via MCP + session key in under 10 min |
| M5 | Public testnet, adversarial campaign, bug bounty; legal review (§11) before any incentivized testnet or gamer marketing |
| M6 | External audit complete; all High/Critical fixed and re-reviewed |

### 10.3 Review gate (every track, head-of-security agent)
1. The author freezes a commit hash and lists the files, interfaces and invariants.
2. `scripts/ci.sh` is green: fmt, clippy `-D warnings`, tests, unsafe check, `cargo deny`,
   `cargo audit`, secret scan.
3. The track's acceptance tests (docs/TRACKS.md) exist and pass. For each finding class,
   a negative test is present.
4. Fuzz targets exist for every new parser or state-transition entry point, with the
   minimum fuzz time logged.
5. The author writes the threat-model delta.
6. The reviewer works **independently** from the frozen hash and writes findings before
   reading the author's notes. Merge needs zero open Critical/High findings; Medium items
   are fixed or explicitly accepted by the owner.
7. Re-review after fixes, against the new hash.

---

## 11. Distribution, legal and regulatory risks (flagged, not blocking)
This section is not legal advice. Before any public testnet incentive, mainnet, or
marketing to gamers, the owner should get review from a lawyer in the relevant
jurisdictions.

| Risk | Why it matters | Mitigation in this design |
|---|---|---|
| **Securities law** (e.g. US Howey test, others abroad) | Tokens sold or promised with profit expectations from a promoter's efforts can be securities. | No sale, no premine (or a small disclosed one, D2), PoW fair launch, no earnings promises, no "investment" marketing, decentralized development |
| **EU MiCA** and similar regimes | Offering crypto-assets to the public or providing crypto services can trigger white-paper and licensing duties. | No public offer or sale. Avoid operating custodial or exchange services. Get counsel on whether any white paper is needed |
| **Money transmission / custody** | A custodial pool or wallet service that holds and pays out others' coins can be a regulated activity. | Decentralized, non-custodial P2Pool payouts. Non-custodial wallet. No official custodial pool unless licensed (D5) |
| **Tax** | Mined coins are commonly taxable income at receipt, and disposal may trigger gains. | App exports a mining-rewards CSV with timestamps. Docs tell users to check local rules |
| **Sanctions / export controls** | Providing services to sanctioned persons or regions is restricted. Publishing open-source code is generally treated differently from operating services. | Official hosted services (faucet, explorer, any pool) follow sanctions screening. Open-source software is published publicly |
| **Mining bans and energy rules** | Some countries ban or restrict crypto mining. Electricity costs can exceed rewards. | App shows an electricity-cost estimator and local-law disclaimer. No geo-promotion to restricted regions |
| **Minors and consumer protection** | Gamers include minors. Encouraging minors to mine or trade crypto raises consumer-protection and platform-policy issues. | 18+ (or local age of majority) acknowledgment in the app. No earnings claims. Clear risk disclosure. Marketing aimed at adults |
| **App store and platform policies** | Steam, Apple, Google and Microsoft stores restrict mining apps. Some games' terms ban bundled miners. | Direct download and GitHub distribution. Never bundle the miner into games or run it without consent |
| **Malware perception** | Miners are often flagged, and fake "BBC miner" downloads will appear. | Code signing, reproducible builds, a single official download domain, signed manifest, AV allowlisting |
| **In-game asset rules** | Loot-box/gambling laws apply in some regions to paid random rewards. | GDK docs flag paid randomness (gacha/loot boxes) as legally sensitive per region, and templates avoid paid loot boxes by default |

## 12. Decisions that need the owner
| # | Decision | Recommendation |
|---|---|---|
| D1 | Hard cap 21 M vs tail emission | Tail emission of 0.1 BBC/block after halvings fall below it (security budget) |
| D2 | Premine / dev fund (for example, to pay for audits) | **None** (fair launch, §4.7). If wanted: ≤ 2%, disclosed, time-locked 4-year vesting, audits/bounties only |
| D3 | Pure PoW vs adding a finality/checkpoint layer later | Pure PoW + release checkpoints + monitoring at launch; revisit after testnet |
| D4 | Add an EVM-compatible island (revm) later for Solidity tooling | Not in v1; reconsider after the WASM ecosystem exists |
| D5 | Run an official hosted (custodial) pool in addition to the decentralized pool? | No: decentralized non-custodial pool only (legal and custody risk, §11). Third parties may run pools |

Lower-stakes parameters (block time, half-life, gas limit, deposit rate) are tuned on
testnet by the tracks and do not need the owner.

## 13. Appendices
### 13.1 Parameter table (proposal; `bbc-types::params`)
| Param | Mainnet | Testnet | Regtest |
|---|---|---|---|
| chain_id | 0xBBC00001 | 0xBBC00002 | 0xBBC00003 |
| PoW | ProgPoW 0.9.4 | ProgPoW 0.9.4 | DevSha3 (refused elsewhere) |
| Block time | 30 s | 30 s | 30 s |
| ASERT half-life | 2 h | 2 h | 2 h |
| Future drift / MTP | 120 s / 11 | same | same |
| Coinbase maturity | 120 | 120 | 10 |
| Reward / halving | 2.5 BBC / 4.2 M blocks | same | same |
| Slow start | 86,400 blocks | 86,400 | 0 |
| Gas limit / block bytes | 30 M / 2 MiB | same | same |
| Base fee change / elasticity | 1/8 / 2 | same | same |

### 13.2 Encoding
docs/ENCODING.md.

### 13.3 References
* FIPS 202 (SHA-3), FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA).
* draft-ietf-tls-ecdhe-mlkem (X25519MLKEM768); RFC 8446 (TLS 1.3, exporters).
* EIP-1057 / ProgPoW 0.9.4 spec; KawPow (Ravencoin); "ProgPoW bypass" (Kik, 2019).
* BCH aserti3-2d specification and test vectors.
* BIP 350 (bech32m); EIP-1559 (fee market).
* Eyal & Sirer, "Majority is not Enough" (selfish mining); Heilman et al., "Eclipse
  Attacks on Bitcoin's P2P Network".
* CVE-2012-2459 (Merkle duplicate leaves); CVE-2018-17144 (Bitcoin inflation bug) as
  motivation for invariant tests.

### 13.4 License
MIT, as the owner asked and for maximum reuse. Dependencies are limited to permissive
licenses by `deny.toml`. GPL miner code (kawpowminer) is not copied in.
