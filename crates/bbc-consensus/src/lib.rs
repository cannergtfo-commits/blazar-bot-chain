//! # bbc-consensus
//!
//! Pure, deterministic consensus rules. No I/O, no clocks (the caller passes "now"),
//! no floating point, no `unsafe`, checked integer math only (clippy
//! `arithmetic_side_effects` is denied workspace-wide).

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod chain;
pub mod coinbase;
pub mod difficulty;
pub mod emission;
pub mod fees;
pub mod fork_choice;
pub mod miner_pool;
pub mod validate;
pub mod vault;

pub use coinbase::{BlockFees, CoinbaseSettlement};
pub use difficulty::{AsertAnchor, asert_raw, next_target, try_next_target, work_from_target};
pub use emission::block_reward;
pub use fees::{BaseFeeSplit, next_base_fee, split_base_fee, try_next_base_fee};
pub use miner_pool::{MinerPool, is_reserved_address, miner_pool_address, pool_release};
pub use validate::{HeaderError, validate_header};
pub use vault::vault_address;
