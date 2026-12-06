//! Genesis state (track T4).
//!
//! * **No premine** (owner decision): mainnet genesis allocates nothing. Every BBC is
//!   mined through the coinbase. Testnet/regtest may allocate test funds.
//! * Allocations may never name a reserved keyless address (T4-3) or exceed the supply
//!   cap; duplicates are rejected.
//! * Writes the genesis miner-pool record (`MinerPool::GENESIS`, empty, height 0) and the
//!   genesis vault record (height 0). Blocks refuse to run without them.

use crate::block::{ParentRecord, save_parent, save_pool};
use crate::vault;
use bbc_consensus::miner_pool::{MinerPool, is_reserved_address};
use bbc_state::{Account, StateWrite};
use bbc_types::params::{ChainParams, SUPPLY_CAP};
use bbc_types::{Address, Amount, Network};

/// Genesis failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GenesisError {
    /// Mainnet genesis must allocate nothing (no premine).
    #[error("mainnet genesis allocations are forbidden (no premine)")]
    Premine,
    /// An allocation names a reserved keyless address.
    #[error("genesis allocation to a reserved address")]
    ReservedAddress,
    /// Same address twice.
    #[error("duplicate genesis allocation")]
    Duplicate,
    /// Allocations exceed the supply cap.
    #[error("genesis allocations exceed the supply cap")]
    OverCap,
    /// Bad chain parameters.
    #[error("bad chain parameters: {0}")]
    BadParams(&'static str),
}

/// Initialise an empty state as genesis.
pub fn apply_genesis<S: StateWrite>(
    state: &mut S,
    params: &ChainParams,
    allocations: &[(Address, u128)],
) -> Result<(), GenesisError> {
    params
        .validate()
        .map_err(|e| GenesisError::BadParams(e.0))?;
    if params.network == Network::Mainnet && !allocations.is_empty() {
        return Err(GenesisError::Premine);
    }
    let mut total: u128 = 0;
    for (i, (a, v)) in allocations.iter().enumerate() {
        if is_reserved_address(a) {
            return Err(GenesisError::ReservedAddress);
        }
        if allocations.iter().take(i).any(|(b, _)| b == a) {
            return Err(GenesisError::Duplicate);
        }
        total = total.checked_add(*v).ok_or(GenesisError::OverCap)?;
    }
    if total > SUPPLY_CAP {
        return Err(GenesisError::OverCap);
    }
    for (a, v) in allocations {
        state.set_account(
            *a,
            Account {
                balance: Amount(*v),
                ..Account::default()
            },
        );
    }
    save_pool(state, &MinerPool::GENESIS);
    // The genesis block's base fee is `min_base_fee` (block 1 derives from it).
    save_parent(
        state,
        &ParentRecord {
            height: 0,
            base_fee: params.min_base_fee,
            gas_used: 0,
            timestamp: 0,
        },
    );
    vault::init_genesis(state);
    Ok(())
}
