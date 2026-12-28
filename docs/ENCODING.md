# Canonical encoding (consensus-critical)

Implemented in `bbc-types::encode`. Rules:

* Integers are fixed-width little-endian: u8, u32, u64, u128. U256 targets are 32 bytes
  **big-endian**, so they compare as byte strings.
* Byte strings are a `u32` LE length followed by the bytes. Every field has a hard cap
  (`bbc-types::tx::MAX_*`), and decoding rejects lengths above the cap before allocating.
* Enums are a one-byte tag. Unknown tags are rejected.
* `Option<T>` is `0x00` for None or `0x01 ‖ T` for Some. Other tags are rejected.
* Decoding must consume all input; trailing bytes are an error.
* Semantic checks happen at decode where cheap (for example tip ≤ max fee, header
  version).

Property (fuzzed in `fuzz/fuzz_targets/decode_*`): `decode(b) = Ok(v) ⇒ encode(v) = b`.
Exactly one encoding exists per value, which rules out malleable ids.

Layouts:
* **Header:**
  `version u32 ‖ chain_id u32 ‖ height u64 ‖ prev_id [32] ‖ timestamp u64 ‖ tx_root [32] ‖
  state_root [32] ‖ receipts_root [32] ‖ target [32 BE] ‖ base_fee u128 ‖ gas_used u64 ‖
  gas_limit u64 ‖ nonce u64 ‖ mix_hash [32]`. The PoW pre-image omits the last two fields.
* **TxBody:**
  `chain_id u32 ‖ sender [32] ‖ nonce u64 ‖ valid_until u64 ‖ gas_limit u64 ‖
  max_fee u128 ‖ max_tip u128 ‖ action ‖ max_storage_deposit u128`
  (`max_storage_deposit` added in T4 review M-1; signing tag bumped to `BBC/v2/tx-sign`).
* **Action:**
  * tag 0 Transfer: `to [32] ‖ amount u128`;
  * tag 1 RotateKey: `scheme u8 ‖ pk bytes ‖ pop bytes` (T4: `pop` is the new key's
    proof of possession over `rotation_pop_message(chain_id, genesis_id, address,
    key_epoch + 1, new_key)`, context `BBC/v1/key-rotation`, at most 16 KiB);
  * tag 2 Deploy: `code ‖ init_args ‖ salt [32]`;
  * tag 3 Call: `contract [32] ‖ value u128 ‖ entry ‖ args`;
  * tag 4 Native: `module u32 ‖ method u32 ‖ args`;
  * tag 5 Batch (agent fork): `n u8 ‖ n × Action` (`n` in 1..=8; each inner is a leaf);
  * tag 6 Sponsored (agent fork): `fee_payer [32] ‖ max_sponsor_fee u128 ‖
    sponsor_scheme u8 ‖ option(sponsor_pk) ‖ sponsor_sig ‖ inner Action`;
  * tag 7 DelayUntil (agent fork): `valid_after u64 ‖ inner Action`.
* **Witness:** `scheme u8 ‖ option(pk bytes) ‖ signature bytes`.

Tags 5–7 decode on every network but are invalid until `agent_fork_height`.
Mainnet and testnet leave that height unset. See docs/AGENT-ROADMAP.md.
