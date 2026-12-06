//! # bbc-consensus
//!
//! Pure, deterministic consensus rules. No I/O, no clocks (the caller passes "now"),
//! no floating point, no `unsafe`, checked integer math only (clippy
//! `arithmetic_side_effects` is denied workspace-wide).

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod difficulty;
pub mod emission;
pub mod fees;
pub mod fork_choice;
pub mod validate;

pub use difficulty::{AsertAnchor, next_target};
pub use emission::block_reward;
pub use fees::next_base_fee;
pub use validate::{HeaderError, validate_header};
