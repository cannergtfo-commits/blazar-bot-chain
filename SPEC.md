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
* Signed message = `H("BBC/v2/tx-sign", chain_id ‖ genesis_id ‖ scheme_id ‖ txid)`
  (`v2` since the body gained the signed `max_storage_deposit`, §7.1).
  Binding the genesis id as well as the chain id stops replay on forks that keep the
  chain id; binding the witness `scheme_id` (security review R27-L5) stops a signature
  being re-read under another scheme once a second scheme or session keys exist.
* **Malleability:** ML-DSA signing is randomized (hedged), so one body has many valid
  signatures. The **txid hashes only the body**, and the witness has a separate `wtxid`
  that goes into the block Merkle root. The SegWit lesson applies: nothing keys on
  signature bytes.
* Implementation: RustCrypto `ml-dsa` **pinned `=0.1.2`** (pure Rust, `no_std`, no
  `unsafe` in our tree). **Audit gap (flagged):** no ML-DSA crate is both audited and fits
  our constraints. `aws-lc-rs` is FIPS-validated but only exposes pure ML-DSA with an
  *empty* context (we need context strings), needs a C toolchain and carries the OpenSSL
  license; `libcrux-ml-dsa` is partly formally verified (arithmetic, NTT, serialisation)
  but pre-1.0 and had verify bugs fixed in 0.0.8/0.0.9 (RUSTSEC-2026-0076/0077,
  0125/0126). RustCrypto `ml-dsa` has never been independently audited. We therefore
  rely on layered testing now and an external audit before mainnet; the full
  pre-mainnet checklist (audit or audited context-capable crate, dual-verify or long
  release-CI differential, constant-time evidence for signing, pinned vector hashes) is in
  docs/ML-DSA-PREMAINNET.md. Assurance (T1, done):
  1. NIST ACVP ML-DSA-65 vectors in CI: keyGen (25), sigGen (60: external/pure with
     context and internal, deterministic and hedged), sigVer (30, 24 negative), all pass.
  2. Differential tests against `libcrux-ml-dsa =0.0.12` (portable backend, after the
     advisories above; test-only dev-dependency): byte-identical keys and signatures and
     identical accept/reject on valid and mutated inputs (10^3 cases per CI run, 10^4 run
     for Wave 1, 10^5 in an ignored test), plus the `verify_sig_differential` fuzz target.
  3. 10^4 random/mutated invalid signatures never panic; fuzzing of the verify path.
  4. Exact pins for `ml-dsa`, `sha3`, `keccak`, `bech32`, `ruint`; upgrades only through
     review.
* The node only **verifies**. Signing lives in the SDK and wallet behind the `signing`
  feature. Production signing is hedged (randomized, OS CSPRNG), as FIPS 204 recommends;
  the deterministic mode is for tests and vectors only. Seeds are held in a zeroizing,
  non-`Debug`, constant-time-compared `SecretSeed`; wallets store them in an encrypted
  keystore (`keystore` feature): Argon2id (default 256 MiB, 3 passes) + XChaCha20-Poly1305
  with the header as associated data, one error for wrong-password and tamper, bounded
  KDF parameters on open.

### 3.3 Addresses
* `address = H("BBC/v1/address", scheme_id ‖ public_key)`, **32 bytes**. Ethereum uses 20
  bytes, which gives about 80-bit collision security; that is too weak for counterfactual
  CREATE2-style addresses.
* Encoding: **bech32m** (BIP 350), version byte 0, HRP `bbc` / `tbbc` / `rbbc` for mainnet,
  testnet and regtest. Example form: `bbc1q…` (63 chars). The decoder rejects legacy
  bech32, mixed case, the wrong network and the wrong length.
* **Key rotation:** an account's key can be replaced (`Action::RotateKey`) while the
  address stays the same. This covers compromised keys and future scheme migration
  ("crypto agility"). Rules (`bbc-crypto::keys`): the new key's scheme must be active and
  its length exact; rotating to the same key is rejected; the rotation is authorised by
  the current key (the tx signature) **and** carries a proof of possession by the new key
  over `H("BBC/v1/key-rotation", chain_id ‖ genesis_id ‖ address ‖ new_key_epoch ‖
  scheme_id ‖ new_pk)` with context `BBC/v1/key-rotation`; `key_epoch` increments by one
  per rotation so old proofs cannot roll an account back. The PoP stops a typo bricking
  an account (review I-4). Adding the PoP field to `RotateKey` is T4's encoding change.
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
| **ProgPoW 0.9.4** | Yes, designed to use the whole GPU (memory, cache, math) | No mass-market ASICs for KawPow (ProgPoW core) after 5+ years on Ravencoin | Spec (EIP-1057 lineage), reference code, public test vectors; the 2019 light-evaluation bypass (Kik) was fixed in **0.9.4** (512 DAG parents + `hash_init ‖ digest` final pass); 0.9.3 changed the period and op counts | **Chosen** |
| RandomX | No (CPU-only by design) | CPU | Very mature (Monero) | Fails the GPU requirement |
| Ethash/Etchash | Yes | ASICs exist | Mature | ASIC-dominated |
| Autolykos v2 | Yes | Mostly GPU | Smaller review base | Runner-up |
| Equihash, kHeavyHash, SHA-256d, Scrypt | — | ASICs exist | — | ASIC-dominated |
| New custom hash | ? | ? | Unreviewed | **Rejected**: novel PoW is a top risk |

**Chain-specific parameters:** BBC runs the unmodified ProgPoW 0.9.4 *algorithm* with
its own *parameters* (`ChainParams::progpow`, §4.1.1) and a domain-tagged epoch seed
`BBC/v1/progpow-epoch-seed`. The implementation reproduces all eight published 0.9.4
`progPowHash` vectors (and the primitive vectors) with the reference parameters, and our
own generated vectors pin the BBC parameters.

**Conformance note (reviewer flag):** the 0.9.4 README prose, its CUDA kernel, the
upstream `ethash.h` (256 parents on master) and the published vectors do not fully agree.
We follow the **vectors** (512 parents, `hash_init ‖ digest` final pass, seed =
`hash_init[1]<<32 | hash_init[0]`, no Keccak padding words), the only externally checkable
definition; GPU kernels must match these vectors, not the README pseudocode.

#### 4.1.1 BBC-specific ProgPoW parameters (PROPOSED, flagged for review)
Rented hashpower is the main launch risk. Quantus (a post-quantum PoW chain) saw
difficulty rise ~3,100x in its first 40 hours as rented rigs arrived; Nember forked
KawPow with its own parameters (fixed 2.5 GB DAG, changed counts) so NiceHash KawPow rigs
cannot simply point at it. A different epoch seed alone needs only a one-line miner
patch, so BBC also changes the program shape and DAG size:

| Param | ProgPoW 0.9.4 ref | KawPow | **BBC proposal** | Why |
|---|---|---|---|---|
| Epoch length | 30,000 | 7,500 | **15,000** (~5.2 d) | Similar wall-clock to Ethash at 30 s blocks |
| `PROGPOW_PERIOD` | 10 | 3 | **4** (~2 min) | Same wall-clock program lifetime as reference (10 x 13 s); shorter period raises FPGA/ASIC precompile cost |
| `CNT_DAG` | 64 | 64 | **64** | Sets DAG bandwidth per hash, the memory-hard core; unchanged |
| `CNT_CACHE` | 11 | 11 | **12** | Different program shape: reference/KawPow kernels give wrong hashes |
| `CNT_MATH` | 18 | 18 | **20** | Same; +11% math keeps Turing/RDNA compute-to-bandwidth balance close |
| LANES / REGS / DAG_LOADS / cache | 16 / 32 / 4 / 16 KiB | same | **same** | Shape warp layout, registers, shared memory; changing them is a kernel redesign |
| DAG init / growth | 1 GiB / 8 MiB per epoch | Ethash growth on RVN's epochs | **3 GiB / 4 MiB per epoch** | A DAG size and schedule no rental-market chain uses, so stock miner builds don't fit; slow growth (~280 MiB/year) for 8 GB cards |
| Light cache | 16 MiB / 128 KiB | | **48 MiB / 64 KiB** (1/64 of DAG) | Verifier memory: 4-slot epoch LRU ≈ 200 MiB (tip-1..tip+1 pinned) |
| Epoch cap | | | **2047** | ~58 years; beyond it headers fail closed |

*Consumer cards:* an RTX 2070 Super (8 GB) keeps the DAG plus driver headroom (DAG < 7.5
GiB) for ≥ 1,100 epochs, about 15 years (unit-tested). **The 3 GiB DAG excludes every
card of 3 GB or less from day one**, and **4 GB cards drop off after about 230 epochs
(~3.3 years at 5.2-day epochs)**; 6 GB cards last ~6 years. Excluding small-memory cards
is deliberate (it also raises the bar for small-memory FPGA/ASIC designs), and the paper
must say so. Note also: a 4 GB card at launch has no headroom for driver and OS use, so in
practice it is out earlier than the epoch count suggests. Hashrate is bandwidth-bound, so
the counts change hashes, not who is fastest.

*Honest limit:* modified parameters raise the **switching cost** for renters (they need a
retuned kernel and a 3 GiB-DAG miner build, and NiceHash's KawPow pool cannot be pointed
at BBC) but they **do not stop a determined attacker**, who can retune open-source
kernels in days. They buy time during the slow start, nothing more; the real defences are
§4.11. Final values must be set after GPU benchmarking (T2/T8 kernel on 2070S, 3060,
RX 6600) and reviewed; **the parameters stay *proposed* until NVIDIA and AMD benchmarks
across 2-3 GPU generations are in** (`PROGPOW_BBC_PROPOSED`). Verification cost at the
proposed values (8 vCPU box, release build): 14.9 ms per header, 1.5 s to build one
48 MiB light cache, 0.64 us for the claimed-mix pre-check.

**Miner/verifier agreement (T6 gate):** upstream ProgPoW CUDA/OpenCL kernels apply Keccak
padding words that the published 0.9.4 vectors do not, and KawPoW-derived kernels use
other constants; a miner built from either produces blocks every node rejects. A
kernel-vs-verifier differential test on the pinned BBC vectors (and random headers) is a
required acceptance gate for every miner release (docs/TRACKS.md T6).

*Published vectors for third-party miners* (`PROGPOW_BBC_PROPOSED`, BBC epoch seed;
header `ffeeddccbbaa9988776655443322110000112233445566778899aabbccddeeff`, hex as the
verifier encodes `mix_hash` / `final_hash`; source of truth
`crates/bbc-pow/tests/progpow_vectors.rs`):

| block | nonce | mix_hash | final_hash |
|---|---|---|---|
| 0 | 0 | `ddaa3c193a4f81da09aa623873d0ba429d974c89c0f6134aad15092e5209581c` | `83f711585fd3c53f4e49acc06fc8a68806ce4ca687da6be5a4b941be8948cd6d` |
| 3 | 1 | `4b6bfe4fbc71de49f30889b7567f327fbf5f8d7b47b8666fe73f3afc1b50c943` | `4743aa79ba509af174ee586080a7500004eb533585dd77ecebd6e79dda71a600` |
| 4 | 1 | `fb215e5b34b711befa97a64ebdc388a5240002bc5a79587e339dbe6b3d8216df` | `a1b40b65ec2fd39e873290733a41638518b309272c205bd73e12d2ea1de08480` |
| 14999 | 0x123456789abcdef0 | `464d9ddc68356f0f2952fd1704b7ce8d47cccbeb178d84320edbe16f9e0f3466` | `5840243e22ca710153022088d81631fe0378ba1c6087a313add6323c8cda7801` |
| 15000 | 0x123456789abcdef0 | `92b4c8eba75dca759636b553d51e8e9fa19fac6c19367482b1c2b27df12fe3b7` | `2c9f68cf57b9a3fbda4d5d02b52a8d8db081c8181aaa98750450bf8660cd9835` |

`bbc-miner kernel --backend cuda|opencl --height H` prints the exact per-period kernel
source; `bbc-miner selftest` checks the first vector.

**Verifier DoS controls (R-FE-M1):** the claimed mix is checked against the target before
any cache work; epoch-cache builds are single-flight and serialised; the cache is a real
LRU of 4 slots with the tip window (`tip-1..tip+1`) pinned (≈200 MiB at launch). Node-side
limits (epoch window, max reorg depth, side-branch low-work limits, per-peer build budgets)
are T8 acceptance criteria.

**Anti-ASIC stance, with tradeoffs:** BBC is **ASIC-resistant, not ASIC-proof**, and
re-tunable by hard fork (KawPow-class FPGA and ASIC efforts exist). ProgPoW narrows the ASIC advantage to roughly the
gain from a custom memory controller. It does not prevent ASICs. Remaining risks:
* GPU farms and rented hashpower (NiceHash-style) dominate. That is still more
  distributed than ASIC fabs.
* A big ProgPoW/KawPow chain's hashrate could be pointed at BBC. Our own seed,
  program shape and DAG size (§4.1.1) need a retuned kernel, so it is a bigger speed bump,
  still not protection (§4.11).
* **Botnet resistance:** botnets mostly control CPUs on compromised PCs and servers. That
  is why CPU-only algorithms such as RandomX are a magnet for botnet mining. A
  GPU-memory-hard algorithm makes stolen CPUs nearly worthless. Stolen *gaming* GPUs
  (malware on gaming PCs) remain a risk; §9.2 covers how the official app avoids looking
  or acting like malware.
* **Consumer-GPU friendliness:** ProgPoW runs on any NVIDIA or AMD card from about 2016
  onward with at least 6 GB of VRAM at launch (3 GiB DAG, §4.1.1). The DAG grows slowly,
  so an 8 GB card works for about 15 years. A gaming laptop or desktop is competitive per watt with a
  farm GPU, because the algorithm uses the card the way games do.
* We do not pre-commit to "fork away ASICs": emergency PoW changes are themselves a
  governance and centralization risk. Revisit only with evidence.

### 4.2 Header PoW
`pow_preimage = H("BBC/v1/pow-header", header without nonce and mix)`, then
`ProgPoW(pow_preimage, height, nonce) → (mix_hash, value)`. The header is valid iff
`mix_hash` matches and `value ≤ target`. `target` is a full 256-bit value in the header
(no lossy "compact bits"). Light verification needs only the light cache (48 MiB at
launch), not the DAG, so headers can be checked cheaply before any body is downloaded.
* The verifier is **bound to the chain params** (`PowAlgorithm::binds_to`, review R27-L1):
  `validate_header` rejects any verifier that is not the one `params.pow`/`params.progpow`
  mandate, so dev SHA3 work can never pass with mainnet or testnet params.
* DoS bounds (review spec item 2): PoW is checked last, only for headers that connect to
  a known parent and pass every cheap check; a header's epoch is at most its parent's + 1
  by construction (height = parent + 1); epoch caches live in an LRU of 3; epochs above
  the cap fail closed. Per-peer rate limits are T5's.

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
  does not apply. All 12 BCH aserti3-2d vector runs pass with BCH parameters, plus a port
  to 30 s / 2 h and property tests (target always in `[1, pow_limit]`, monotone in time
  and height, holding timestamps back only hardens, max future drift is a one-off
  ≤ 1.2% easing).
* **Fail closed (review R27-L2):** consensus calls `try_next_target`/`try_next_base_fee`;
  impossible parameters or overflow reject the header. Errors never mean "easiest
  target" or "keep the parent fee".

### 4.5 Timestamps
`timestamp > median(last 11)` and `timestamp ≤ local_now + 120 s`. The MTP window is
taken from the header tree and must be exactly `min(11, parent_height + 1)` timestamps
ending with the parent's (callers cannot under-supply it). Timestamps are
miner-influenced, so contracts must not use them for randomness or tight deadlines (§5.7).

### 4.6 Fork choice, finality and reorgs
* The chain with the most cumulative work, `Σ floor(2^256/(target+1))`, wins. The chain
  with more blocks does not automatically win.
* Implemented in `bbc-consensus::chain` (`ChainIndex`): a deeper equal-work fork does not
  switch; a more-work fork switches even with fewer blocks (tests).
* Ties keep the first-seen tip. T2 evaluated uniform-random tie-breaking, which removes
  the "γ" advantage from selfish miners on fast networks (Eyal-Sirer: threshold rises
  from ~0% at γ=1 toward 25% at γ=1/2) but makes honest nodes flip between equal tips and
  needs a shared notion of "arrived together". Recommendation: keep first-seen for v1
  (implemented), revisit random tie-breaking among equal-work tips seen within one block
  interval once T3 has relay-latency data. Selfish mining remains
  profitable above roughly 25–33% of hashrate. That is a known PoW property; fast block
  relay (compact blocks) narrows it.
* Finality is **probabilistic**. Recommended confirmations: more than the node's
  `max_reorg_depth`, i.e. `recommended_confirmations` from `bbc_chainInfo.finality`
  (120 blocks, 1 h, with the default N = 100); exchanges and bridges, at least 240 blocks
  (2 h) plus monitoring during the launch ramp (§4.11). These are raised if testnet
  hashrate is volatile.
* No consensus-level "max reorg depth" rule: it can split the network permanently.
  Instead a **node policy** (DECISIONS W3-15): a node refuses ("parks") a heavier branch
  that would disconnect more than `max_reorg_depth` blocks (default 100 on testnet and
  mainnet, 1,000 on regtest), logs an ERROR, counts it and reports it through
  `bbc_getReorgAlerts` (RPC, REST, MCP). Block validity is unchanged. The policy is off
  in IBD, below `min_chain_work`, before the checkpoint is reached, and when neither
  `min_chain_work` nor a checkpoint is configured. Operators resolve a
  split with loopback-only `admin_invalidateBlock` / `admin_reconsiderBlock` and a
  checkpoint (docs/RUNBOOK-51.md). Release binaries may embed **hard-coded checkpoints**
  (as Bitcoin once did) with no online signing key. See decision D3.
* Coinbase maturity is `coinbase_maturity` blocks: 120 (1 h) on mainnet and testnet, 10
  on regtest (§13.1). Exact rule (consensus, `bbc-runtime::maturity`):
  * every coinbase output paid by the block at height `h` is recorded in a per-address
    ledger (protocol storage of the miner-pool account, so it is in the state root and
    is rolled back with its block) and unlocks at `h + coinbase_maturity`: transactions
    in block `h + coinbase_maturity` and later may spend it (Bitcoin's rule);
  * at height `H` an address's *locked* amount is the sum of its outputs with unlock
    height `> H`. Accounts have one balance, so the lock is on the amount: a tx is
    invalid (`ImmatureCoinbase`, never included, sender's nonce unchanged) if
    `balance - locked < gas_limit × max_fee_per_gas + value`, and any later debit
    during execution (vault stake, contract value moves including contracts that
    received a coinbase, storage deposits) that would take the balance below `locked`
    fails like an insufficient-funds debit (tx included as failed, fee paid);
  * `coinbase_maturity = 0` disables the ledger.
  Nodes refuse such txs at mempool admission with reason `ImmatureCoinbase` and data
  `{locked, spendable_from_height}`. After a reorg, every sender with pending txs is
  re-checked at the next height (policy, not consensus): nonce continuity and the
  running `balance − locked` against each tx's max cost (`gas_limit × max_fee_per_gas` +
  value + native-module BBC amounts + `max_storage_deposit`), without re-execution. A tx that no longer passes (e.g. its coinbase is
  immature on the new branch, or contract-credited funds vanished) is evicted with its
  higher-nonce successors. Txs of disconnected blocks are re-admitted lowest nonce first
  under a per-hold dry-run budget. Admission applies the same cumulative rule and caps a
  sender's pending gas at 2 × the block gas limit (NODE.md, Mempool).

### 4.7 Emission (BBC)
| Parameter | Value |
|---|---|
| Premine / dev fee | **None. Decided (D2, confirmed by the owner)** (fair launch) |
| Slow start | Reward ramps linearly from ~0 to 2.5 BBC over the first 86,400 blocks (≈30 days); implemented in `bbc-consensus::emission` |
| Full reward | 2.5 BBC from block 86,400 |
| Halving | Every 4,200,000 blocks (≈ 3.99 years) |
| Supply cap | Converges to ≈ **20.89 M BBC** (the slow start permanently forgoes ≈108,000 BBC); hard ceiling 21,000,000 (unit-tested) |
| Tail emission | **None. Decided (D1, 2026-12-06): hard cap.** `EmissionPolicy::HardCap`; a 0.1 BBC/block tail exists only as a documented, disabled constant (`TAIL_0_1_BBC`) and enabling it would be a hard fork reversing D1 |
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
* *Hard cap (D1, decided).* Every BBC that will ever exist is mined under one published
  schedule. Long-run security comes from fees (§4.8: miners collectively earn half of
  every base fee, smoothed over ~1 day, plus all tips), not perpetual issuance.

**Premine argument (D2, decided: none).** The reasoning, kept for the record:
* A premine is the clearest sign of insider advantage.
* It can strengthen a "securities" reading (§11).
* It contradicts the "gamers earn it" story.

The case *for* a small one is that audits, bug bounties and the code-signing
certificates for the miner app cost real money. If the owner wants a fund anyway, keep it
small and visible: **≤ 2% of the supply cap, fully disclosed before launch, minted
to a published address, time-locked with linear vesting over 4 years, and spent only on
audits, bounties and infrastructure, with public reports.** The better route is to
fund those costs off-chain (grants, sponsors) and keep the launch clean.

**Why no tail, and what replaces it.** The original case for a tail (Monero precedent) was
that with a hard cap *and burned base fees* the security budget would shrink to tips. The
owner decided both: hard cap (D1) and **no burn** (§4.8). Nothing is burned, so the
long-run budget is subsidy (falling to zero) + 50% of base fees (paid out through the
miner pool, §4.8) + 100% of tips. Supply
changes only by subsidy, never by fees (unit- and property-tested). The residual risk is
a fee-poor chain after the halvings run down; that is monitored on testnet and is the
main input if D1 is ever revisited (a hard fork).

### 4.8 Fee market
* EIP-1559 style. `base_fee` is in the header and computed exactly from the parent
  (±12.5% per block around a 50% gas target, with a floor of `min_base_fee`).
* **Nothing is burned (owner decision, 2026-12-06).** Each transaction's base fee
  (`gas_used × base_fee`) is split **per transaction**: the **miner half** is
  `floor(fee_i / 2)` (rounded down) and the **vault half** is the remainder, so the two
  halves sum to the base fee exactly. The vault half goes to the holder staking vault
  (§4.8.1). **100% of tips go to the block's miner.** Constants
  `BASE_FEE_MINER_NUM/DEN = 1/2`, `split_base_fee` in `bbc-consensus::fees`, per-tx
  accumulation in `bbc-consensus::coinbase::BlockFees`.
* **Miner smoothing pool (R-FE-M2, owner decision 2026-12-06).** The miner half does
  **not** go to the miner of the block that collected it. It goes into a protocol **miner
  pool** at the keyless address `H("BBC/v1/miner-pool")` (`bbc-consensus::miner_pool`),
  and every block pays its miner a release from that pool:
  * `release = floor(pool_before / K)` with `K = pool_release_blocks = 2,880` (~1 day,
    same on every network); if `pool_before < K` base units the **whole pool** is released.
    The pool math itself therefore drains to zero when no new fees arrive.
  * **INFO (dust residue, review of 5af7a67):** the coinbase dust floor is 0.0001 BBC. If
    the subsidy is zero (past about 260 M blocks) and fees are tiny, a release below that
    floor cannot be claimed. The pool then idles at roughly `K × dust` = 0.288 BBC and is
    released once fees lift it. Funds are not lost. Pinned by
    `stranded_pool_floor_when_subsidy_is_zero`. No action.
  * `pool_before` is the pool balance in the **parent** block's post-state. The release
    is computed once per height (consecutive-height guard in `MinerPool::settle`), and
    the block's own miner half is credited **after** the release is computed:
    `pool_after = pool_before − released + miner_half`. A block's base fee is therefore
    never paid back to its own miner in that block.
  * Exponential drip, O(1) state: mean delay `K` blocks, ~63% paid within one day, >99%
    within five. Honest miners earn the same total over time, just evenly. On a fresh
    chain the pool starts empty, so the first ~day pays almost no base-fee revenue (the
    slow start makes this irrelevant).
  * **Keyless.** No public key hashes to the pool address (different domain tag from
    `BBC/v1/address`). The runtime rejects a transaction whose sender, transfer recipient
    or block miner is the pool address, and the coinbase may not pay it, so nothing but
    the consensus release can move pool funds. No admin key, no RPC. The pool balance is
    consensus state (part of the state root from T4), so it follows reorgs automatically.
* **Coinbase settlement** (`bbc-consensus::coinbase`, `MinerPool::settle`): the coinbase
  may claim at most `subsidy + release + tips`. Claim order is tips, then release, then
  subsidy. Unclaimed tips go to the vault, an unclaimed release stays in the pool, and
  unclaimed subsidy is never minted (forgone). At most 1,024 coinbase outputs, each
  ≥ 0.0001 BBC, none to a reserved address. Invariants (tested, including proptests over
  random block streams): miner half + vault half = base fee, per tx; per block
  `outputs + vault inflow + pool_after = minted + base fees + tips + pool_before`; over the
  chain `pool + Σ vault inflow + Σ fees paid to miners = Σ fees in`; `release ≤
  pool_before`; `Σ released ≤ Σ miner halves`; minted ≤ subsidy, so total supply changes
  only by subsidy and never exceeds the cap; the release does not depend on the block's
  own fees; reorgs restore the fork point's pool state.
* **Incentive note:** with the miner half paid out immediately, a miner could fill its own
  block with its own transactions and recover 50% of the base fee it pays (plus its vault
  share). Smoothing cuts that to its hashrate share `h` of the miner half, because the
  stuffed fee is released to whoever mines the next ~2,880 blocks. It also removes the
  fee-sniping incentive to reorg a single fee-rich block. The residual incentives are
  quantified in §4.8.2.
* **Runtime (T4, `bbc-runtime`).** `apply_tx` splits each tx's base fee with
  `split_base_fee` and credits the miner half to the pool account and the vault half to
  the vault account at once, exactly as the receipt reports. The tip is debited from the
  sender and paid **only** through the coinbase (never credited per tx), so tips count
  once. `block::apply_block` checks the stored `MinerPool` record against the pool account
  (parent state), executes the txs (accumulating `BlockFees` per tx), settles through
  `MinerPool::settle` only, pays the outputs, moves the release out of the pool account,
  sends unclaimed tips to the vault, re-checks record == account (child state) and calls
  the vault `on_block` exactly once. Any failure rejects the whole block with no state
  change. The pool record (`MinerPool::to_bytes`, 56 bytes) lives in state storage at
  `(miner_pool_address, "pool")`, inside the state root. `fee_split_live` is per-network:
  `true` on regtest and on the in-memory mock when it is built with regtest params (the
  usual case); `false` on testnet and mainnet. A public multi-party testnet must not flip
  the flag until the R-FM-M1 monitoring in §4.8.2 is implemented (top-staker share > 25%,
  miner/staker correlation, base fee vs utilisation, per-miner full-block share). Mainnet
  stays blocked by JMT persistence, the real-DB benchmark, native modules 1–4 and session
  keys.
* **Env bound to the parent (review M-3 of 9e31795).** The block producer chooses the
  base fee only in the sense that consensus fixes it: `apply_block` refuses a `BlockEnv`
  whose base fee is not `next_base_fee(parent.base_fee, parent.gas_used)`
  (`BlockError::BaseFeeMismatch`), so a producer cannot lower the base fee to turn the
  pool/vault halves into tips it collects. The parent's height, base fee, gas used and
  timestamp are kept as a 40-byte record at `(miner_pool_address, "parent")` (written by
  genesis with `min_base_fee`, then by every block), so the check does not trust the
  caller. Height must be parent + 1 (`HeightMismatch`) and the env's vault delays must
  equal `ChainParams` (`HeaderMismatch`). Nodes build the env with
  `BlockEnv::from_header(params, genesis_id, parent, header, miner)`, which re-checks chain
  id, height, parent link, gas limit and `header.base_fee` against the parent header, and
  after execution `check_header_commitments(outcome, header)` compares gas used, receipts
  root and state root. `next_env(state, ...)` derives the env from state for block
  templates.

#### 4.8.1 Holder staking vault (native module; state machine is T4)
* Protocol-native module with **no admin key and no owner**; parameters change only by
  hard fork. Opt-in: holders stake BBC to earn a share of the vault's base-fee inflow.
* **Accounting:** reward-per-share accumulator, O(1) per action. `acc_per_share` is fixed
  point with 10^30 scale; each staker's debt and the undistributed carry are kept exactly
  in scaled `U256` units, and payouts round down, so the vault **never pays out more than
  it received** (property-tested, including the classic MasterChef floor-of-sum leak).
* **Stake / unstake:** stake ≥ `MIN_STAKE` (0.01 BBC, bounds the precision loss per
  staker); unstaking starts an **unbonding delay** (`UNBONDING_BLOCKS` = 20,160, ~7 days)
  during which the stake earns nothing and cannot move; new stake earns only after a
  **warm-up** (`WARMUP_BLOCKS` = 2,880, ~1 day), which defeats just-in-time staking
  around large-fee blocks. Both values are proposals for testnet tuning.
* **No stakers:** when effective stake is zero, the vault share **rolls over** into a
  carry, never burned or paid to anyone else. The carry is **streamed, not lumped**
  (R-FE-L1): once someone is effectively staked, each block releases `1/2,880` of the
  remaining carry (`CARRY_DRIP_BLOCKS`, exponential drip: ~63% out after one day, >99%
  after five), so fees that piled up at launch or after a mass unbonding cannot go to
  whoever became effective first. Fresh inflow is still distributed immediately. T4 must
  call `on_block` every block, including blocks with zero inflow.
* **Claim** at any time; claiming does not reset warm-up.
* Interface: `bbc_consensus::vault::StakingVault` (`stake`, `unstake`, `withdraw`,
  `claim`, `on_block`) and the accumulator math (`VaultAcc`, `pending`) are fixed in Wave
  1; T4 implements the state machine, storage and the `Stake`/`Unstake`/`Claim` actions.
* Invariant for T4: Σ claims + Σ pending + carry ≤ Σ vault inflows, at every block.
* **T4 implementation (`bbc_runtime::vault`, native module 5, transactions only; not
  callable from contracts).** Address `H("BBC/v1/vault")` (keyless, own tag). Methods:
  `STAKE = 0` (args: amount, u128 LE, ≥ `MIN_STAKE`), `UNSTAKE = 1` (amount, from the
  effective stake only; a remainder below `MIN_STAKE` is refused), `WITHDRAW = 2` (all
  matured unbonding), `CLAIM = 3`. Gas `VAULT_OP = 40,000`. **Failures (review L-1):** a
  *stateless* malformed op (unknown method, bad argument length, stake below `MIN_STAKE`,
  unstake of 0, arguments on `WITHDRAW`/`CLAIM`) makes the tx invalid and it is never
  included. A *state-dependent* failure (not enough effective stake, dust remainder,
  insufficient balance, nothing to withdraw, not matured, nothing to claim) is an
  included, fee-paying failed tx (`ExecFailure::Vault`, RPC status `vault_failed`), like a
  contract failure: the vault op rolls back, the fee is paid and the nonce advances. This
  stops free spam of ops that pass the mempool but fail at execution. The warm-up and
  unbonding delays come from `ChainParams::vault_warmup_blocks` /
  `vault_unbonding_blocks` (review L-2), carried in `BlockEnv` and checked against the
  params by `apply_block`. Records in vault storage:
  `"state"` (accumulator + last height, 104 B), `"pos/" ‖ address` (112 B, deleted when
  empty), `"warm/" ‖ height_be` (addresses whose warm-up ends at that height; promotion
  happens in `on_block` before that block's credit). A top-up restarts the warm-up of all
  still-warming stake (conservative; never earlier than the newest stake's). **A second
  unstake restarts unbonding (review L-3):** all stake already unbonding moves to the new
  unstake's maturity height `height + unbonding_blocks`, so staggered unstakes do not
  mature separately (one unbonding bucket per position; withdraw first to avoid the
  reset). `on_block` rejects any height other than last + 1.
* Because the next base fee is deterministic, `bbc_estimateFee` returns the **exact**
  minimum for the next block. Bots never guess.
* Single-dimensional gas in v1, with bytes priced through per-byte gas. Separate
  "blob/bytes" pricing is a later option.

#### 4.8.2 Block-stuffing simulation (R-FE-M2 condition 3)
`crates/bbc-consensus/tests/fee_stuffing_sim.rs` drives the real consensus code
(`next_base_fee`, per-tx `BlockFees`, `MinerPool::settle`) for a miner with hashrate share
`h` that also owns a share `s` of the effective vault stake and stuffs its own blocks with
zero-tip transactions up to `fill × gas_limit`. Organic demand is iso-elastic,
`d(B) = target · (B*/B)^ε` (zero above `16 B*`); ε < 1 means a higher base fee raises what
organic users pay, which is what makes stuffing pay. Δ is the change in the miner's
payoff (base-fee revenue + `s` × vault inflow − stuffing spend, with expected future
releases `h · pool_end` counted in the smoothed regime) versus not stuffing, in % of its
honest payoff, at the best `fill` in {0.55, 0.6, 0.8, 1.0}; 14,400 warm-up + 40,000
measured blocks, same block winners in every run. Full table:
`cargo test --release -p bbc-consensus --test fee_stuffing_sim -- --ignored --nocapture`.

| h | s | ε | Immediate (old rule) Δ | Smoothed (R-FE-M2) Δ |
|---|---|---|---|---|
| 0.10 | 0.00 | 0.25 / 0.5 / 1.0 | −8.2% / −10.3% / −11.3% | −17.4% / −19.1% / −20.0% |
| 0.10 | 0.25 | 0.25 / 0.5 / 1.0 | **+3.8%** / −1.3% / −2.4% | −2.1% / −4.2% / −5.3% |
| 0.10 | 0.50 | 0.25 / 0.5 / 1.0 | **+26.5%** / **+0.6%** / −1.0% | **+2.1%** / −1.5% / −2.6% |
| 0.25 | 0.00 | 0.25 / 0.5 / 1.0 | −4.6% / −10.8% / −13.8% | −14.9% / −20.1% / −22.6% |
| 0.25 | 0.25 | 0.25 / 0.5 / 1.0 | **+20.0%** / −1.9% / −5.2% | −0.7% / −7.0% / −10.0% |
| 0.25 | 0.50 | 0.25 / 0.5 / 1.0 | **+111.9%** / **+3.6%** / −2.3% | **+11.7%** / −2.5% / −5.6% |
| 0.40 | 0.00 | 0.25 / 0.5 / 1.0 | **+1.0%** / −12.0% / −17.9% | −11.4% / −22.0% / −26.7% |
| 0.40 | 0.25 | 0.25 / 0.5 / 1.0 | **+25.9%** / −1.7% / −8.3% | **+4.5%** / −8.4% / −14.3% |
| 0.40 | 0.50 | 0.25 / 0.5 / 1.0 | **+167.3%** / **+5.4%** / −4.0% | **+23.5%** / −2.2% / −8.5% |

Pure self-dealing (ε = 1, no base-fee uplift): the miner recovers ≈ `(1 + s)/2` of each
unit it stuffs under the old rule and ≈ `(h + s)/2` with smoothing (test
`recovery_matches_closed_form`), so stuffing is a loss in both regimes at ε = 1, and a
much bigger one with smoothing.

**Reading.** Smoothing lowers the stuffing payoff in every cell (CI asserts this on a
smaller grid; the extended grid in `tests/adversarial/tests/fee_stuffing_extra.rs` held it
too: smoothed Δ ≤ immediate Δ + 0.5 pt across 64 cells × 3 seeds).

"Pure self-dealing is always a loss" for a miner with no vault stake (`s = 0`) holds
**only for ε ≥ 0.25** (every `s = 0` cell in the table above is negative, −11% to −27%
smoothed). It does **not** hold at lower elasticity (R-FM-M1):

* **ε = 0.1, s = 0:** stuffing still pays at `h ≥ 0.25` under smoothing, roughly +2% at
  `h = 0.25` and +33% at `h = 0.40` (up to +70% at `h = 0.5`). With ±20% demand noise it
  is about +2.6% and +34.5%. The immediate rule is much worse (about +120% at `h = 0.4`).
  Smoothing cuts the gain by 2–4×, not to zero.
* **ε = 0 (price-insensitive demand):** a very large gain under both rules, because
  stuffing ratchets the base fee up and nothing pulls it down until the model's 16×B*
  cutoff. Demand noise does not fix it. This is the degenerate edge, but it shows the
  attack works whenever demand barely reacts to price.

The remaining profitable region at ε ≥ 0.25 is **base-fee manipulation**, not
self-dealing recovery: when organic demand is very inelastic (ε = 0.25) and the miner
also holds a large share of the effective vault stake (`s ≥ 0.25` with `h ≥ 0.4`, or
`s = 0.5`), pushing the base fee up extracts more from organic users than stuffing
costs, and the miner gets that back through its pool *and* vault shares. At ε ≤ 0.1 the
same manipulation pays even at `s = 0` (from organic users alone). No fee split that pays
base fees to parties the miner can also be removes this entirely (only a burn does, which
the owner rejected, D6).

The ±12.5%/block base-fee change bound (the EIP-1559 step; denominators 8/16/32) does
**not** help: a sweep of those denominators left the gain unchanged, because the gain
comes from the new equilibrium, not the ramp speed. Do not rely on it as a mitigation.
The vault warm-up and unbonding still bound just-in-time staking.

**Testnet go/no-go and monitoring (R-FM-M1).** Measured demand elasticity ε is a go/no-go
metric on testnet. If measured ε comes out below about 0.25, the economics must be
revisited before mainnet. Monitor, with alert thresholds:

* the share of effective vault stake held by the top 1, 5 and 10 addresses (alert if one
  entity has more than 25%);
* correlation of top miners with top stakers;
* base fee vs utilisation (sustained base fee growth with blocks mostly above target from
  one miner);
* the per-miner share of full blocks.

Candidate non-burn mitigations if monitoring shows trouble (design for later, not now): a
per-address cap on effective vault stake, or sub-linear weight; the "both halves through
the pool, no holder vault" variant (it removes the `s` column but not the ε ≤ 0.1
miner-only case); a longer release window. The lawyer-friendly variant (both halves
through the pool, no holder vault, §11) would cap recovery at `h` and make the `s` column
irrelevant; this pool mechanism already implements that half of it.

### 4.9 Block limits (starting values)
Block gas limit 30 M (fixed in v1, not miner-voted, so miners cannot ratchet it up). Max
block size is 2 MiB, max tx size 256 KiB and max contract code 192 KiB.

### 4.10 Throughput
See §3.5. About 9 TPS of simple transfers on L1 at the limit. Scale comes from channels
and, later, rollups.

### 4.11 The biggest consensus risk: 51% on a young PoW chain
Small PoW chains (ETC, BTG, Vertcoin, and others) have been double-spent with rented
hashpower. Mitigations, from cheap to costly:
1. Confirmation guidance by value (§4.6): always more than `max_reorg_depth`.
2. Reorg guard (node policy, §4.6, DECISIONS W3-15): nodes refuse reorgs deeper than
   `max_reorg_depth` (100) and raise alerts (`bbc_getReorgAlerts`); public monitoring on
   top. N is policy to revisit as hashrate grows; an estimate of the cost of N blocks of
   majority hashrate (to derive confirmation counts by value) is future work.
3. Hard-coded release checkpoints, and operator split recovery (docs/RUNBOOK-51.md).
4. Security budget from fees: no burn, miners earn 50% of base fees (smoothed over ~1 day
   through the miner pool, which also removes the incentive to reorg a fee-rich block)
   and all tips (§4.8).
   (Tail emission was considered and **rejected**, D1.)

**Launch window (review spec item 1).** The 30-day slow start (§4.7) lowers miner revenue
exactly when hashrate is smallest, and KawPow-class hashrate is rentable (Quantus: ~3,100x
difficulty in 40 hours). Treat the first months as **no value at risk**: no exchange or
bridge listings during the ramp, confirmation guidance ≥ 240 blocks, a checkpoint in every
release, public reorg alerts, and a published launch time so honest miners arrive
together. BBC-specific ProgPoW parameters (§4.1.1) raise the switching cost for renters
during this window but do not stop a determined attacker. Whether the ramp should be
shorter is an open owner question.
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
* **Agents registry (module 4).**
* **Holder staking vault (module 5, §4.8.1):** implemented in T4. Transactions only.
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
* **T4 (proposal, `bbc_runtime::deposit`):** `PER_BYTE = 10^13` base units (0.00001 BBC;
  1 BBC per 100 KB). A slot is charged `64 + key + value` bytes, a contract
  `128 + code` bytes. Deposits are held on the contract's `storage_deposit` (counted in
  supply), never burned. A tx that cannot pay its deposit is included as failed: all its
  effects roll back and it still pays its gas fee.
* **Payer ledger (review M-2 of 9e31795).** Each deposit records who paid it: one 48-byte
  record (`payer ‖ amount`) per slot and one per contract for the code deposit, kept in the
  keyless account `H("BBC/v1/deposit-ledger", contract)` (code at key `0x00`, slot `k` at
  `0x01 ‖ k`; inside the state root, not visible to contracts). Rules: a new slot is charged
  to the tx sender; a write that shrinks or keeps the size refunds the difference to the
  **recorded payer** (not the freer) and keeps that payer; a write that grows a slot already
  paid by the same payer charges the difference; a write that grows a slot paid by someone
  else refunds that payer in full and charges the grower in full (the grower becomes the
  payer); deleting refunds the recorded payer. The code deposit is locked for good (no
  contract deletion in v1). So freeing someone else's storage never pays the freer.
* **Signed cap (review M-1).** `TxBody.max_storage_deposit` (u128, signed, encoded after
  the action; signing domain `BBC/v2/tx-sign`) is the most deposit the tx may lock, summed
  over every charge in the tx (refunds do not offset it). Going above it fails the tx with
  `ExecFailure::StorageDepositLimit` (fee-paying, everything rolled back), even if a
  contract catches the failing sub-call. A sender's worst-case spend is therefore
  `value + gas_limit × max_fee_per_gas + max_storage_deposit`. Receipts, simulations and
  RPC fee output show `storage_deposit_charged` and `storage_deposit_refunded`;
  `bbc_estimateFee` reports `storage_deposit_per_byte`.
* **Growing someone else's slot (review R2-L1, LOW).** After B grows a slot A paid for, B
  becomes the payer and the next growth of that slot is charged the *whole* post-write
  slot deposit, not just the delta. A's own later one-byte growth therefore needs a
  `max_storage_deposit` covering the full slot, or the tx fails (fee-paying) on a tight
  "delta" cap. Griefing costs B a refundable lock of the whole slot. Wallets and
  `bbc_simulate` should set the cap to the full post-write slot deposit, not a guessed
  delta.
* **Shard storage per user (review R2-INFO).** A contract that keeps growing one shared
  slot makes every grower lock the whole slot, which is expensive by design. Contracts
  should give each user their own slot (or a compact per-user record) so growth and
  refunds stay proportional to that user's data.
  Bounded total: `SUPPLY_CAP / PER_BYTE` ≈ 2.1 TB.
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
| 51% / double-spend | §4.11: confirmations by value, monitoring, checkpoints, fee-funded security budget (no burn), BBC-specific ProgPoW params, optional finality (D3) |
| Selfish mining | Fast relay, tie-break study (§4.6); residual risk documented |
| Timewarp / timestamp games | ASERT absolute schedule, MTP-11, +120 s future limit |
| Difficulty manipulation | Per-block ASERT, integer math, clamped to `[1, pow_limit]`, property-tested |
| PoW bypass | ProgPoW 0.9.4 (post-bypass fix), published vectors pass, mix check before target, verifier bound to params (R27-L1), epoch cap fails closed |
| Header/block DoS | Cheap checks then PoW before bodies, size caps on every message and field, misbehavior bans |
| Eclipse / sybil peers | Bucketed addrman (/16, /32, ASN), anchors, feelers, outbound diversity, PQ-authenticated peers |
| Tx malleability | txid = body only; canonical encoding (fuzzed round-trip) |
| Replay (cross-chain, fork, in-chain, cross-scheme) | chain_id + genesis id + scheme id in the signed message; per-account nonce; `valid_until` |
| Fee / vault accounting | Exact 50/50 split, settlement invariants, vault never pays more than inflow (property tests); no admin key |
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
fee split and vault accounting) → fuzzing (`cargo-fuzz`) of every decoder, ASERT, `apply_tx`, the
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
| **Securities law: staking vault fee revenue (QUESTION FOR A LAWYER)** | Paying protocol fee revenue to holders who stake (§4.8.1) looks more like a passive return on holding than mining does, which can strengthen a securities (Howey "expectation of profit from the efforts of others") reading in the US and elsewhere. | Native module with no admin, owner or operator; opt-in; no marketing of yield or APY; no promises; same rules for everyone. **Get counsel before testnet incentives or mainnet**, and before any UI shows a staking rate |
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
| D1 | Hard cap 21 M vs tail emission | **Decided 2026-12-06: hard cap, no tail emission** (§4.7) |
| D2 | Premine / dev fund (for example, to pay for audits) | **Decided: none** (fair launch, §4.7) |
| D6 | Fee model | **Decided 2026-12-06: nothing burned; base fee 50% miner / 50% holder staking vault; tips 100% miner** (§4.8). **Miner half smoothed over ~2,880 blocks through a keyless protocol miner pool (R-FE-M2, decided 2026-12-06)**. Securities question flagged (§11) |
| D7 | BBC-specific ProgPoW parameters (§4.1.1) | **Open:** proposal `PROGPOW_BBC_PROPOSED`; confirm after GPU benchmarks and review |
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
| Coinbase maturity (blocks; spendable from `h + n`, §4.6) | 120 | 120 | 10 |
| Reward / halving | 2.5 BBC / 4.2 M blocks | same | same |
| Slow start | 86,400 blocks | 86,400 | 0 |
| Gas limit / block bytes | 30 M / 2 MiB | same | same |
| Base fee change / elasticity | 1/8 / 2 | same | same |
| Base fee split | 50% miner pool / 50% vault, per tx, no burn | same | same |
| Miner pool release `K` | 2,880 blocks (`floor(pool/K)`, all if `pool < K`) | same | same |
| Tips | 100% miner | same | same |
| Tail emission | none (hard cap, D1) | same | same |
| ProgPoW params | `PROGPOW_BBC_PROPOSED` (§4.1.1, under review) | same | n/a |
| Vault warm-up / unbonding / min stake | 2,880 / 20,160 blocks / 0.01 BBC (proposal) | same | same |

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
