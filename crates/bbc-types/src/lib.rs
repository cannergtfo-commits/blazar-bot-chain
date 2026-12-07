//! # bbc-types
//!
//! Shared, consensus-critical data types for Blazar Bot Chain and their **canonical**
//! binary encoding. Every byte that is hashed or signed is produced by [`encode`], which
//! has exactly one valid encoding per value (fixed-width little-endian integers,
//! length-prefixed byte strings with hard caps, no trailing bytes). That rules out
//! encoding malleability and makes tx ids / block ids unique.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod amount;
pub mod block;
pub mod coinbase;
pub mod encode;
pub mod header;
pub mod params;
pub mod tx;

pub use amount::Amount;
pub use bbc_crypto::{Address, Hash32, Network};
pub use block::{Block, CoinbaseOutput};
pub use coinbase::coinbase_id;
pub use header::BlockHeader;
pub use params::ChainParams;
pub use tx::{Action, SignedTx, TxBody, Witness};

/// Ticker of the native mined coin.
pub const TICKER: &str = "BBC";
/// Decimal places of the native coin. 1 BBC = 10^18 base units ("bits").
pub const DECIMALS: u32 = 18;
/// Base units per 1 BBC.
pub const BASE_UNITS_PER_BBC: u128 = 1_000_000_000_000_000_000;

/// 256-bit unsigned integer (PoW targets, cumulative work, VM math).
pub type U256 = ruint::aliases::U256;

/// Block height (genesis = 0).
pub type Height = u64;
