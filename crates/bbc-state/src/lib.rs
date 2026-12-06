//! # bbc-state
//!
//! World state interface. Phase 1 ships the traits, the account record and an in-memory
//! backend for tests. Track T4 adds the persistent authenticated store (Jellyfish Merkle
//! Tree over SHA3-256, RocksDB or redb backend) behind the same [`StateView`]/[`StateWrite`]
//! traits so the runtime never changes.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

use bbc_crypto::hash::{merkle_root, tagged_hash};
use bbc_types::{Address, Amount, Hash32};
use std::collections::BTreeMap;

/// Account record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Account {
    /// Next expected nonce.
    pub nonce: u64,
    /// Native balance.
    pub balance: Amount,
    /// Registered authorization key `(scheme id, public key)`; `None` until first spend.
    pub auth_key: Option<(u8, Vec<u8>)>,
    /// BBC locked as storage deposit for bytes this account (or contract) occupies.
    pub storage_deposit: Amount,
}

/// Read access to state.
pub trait StateView {
    /// Account, or default (empty) if absent.
    fn account(&self, addr: &Address) -> Account;
    /// Contract storage slot.
    fn storage(&self, contract: &Address, key: &[u8]) -> Option<Vec<u8>>;
}

/// Write access to state.
pub trait StateWrite: StateView {
    /// Replace an account record.
    fn set_account(&mut self, addr: Address, acct: Account);
    /// Set or delete (`None`) a storage slot.
    fn set_storage(&mut self, contract: Address, key: Vec<u8>, value: Option<Vec<u8>>);
    /// Authenticated commitment to the full state.
    fn state_root(&self) -> Hash32;
}

/// Ordered in-memory state (tests, regtest, simulation sandboxes).
#[derive(Clone, Debug, Default)]
pub struct MemoryState {
    accounts: BTreeMap<Address, Account>,
    storage: BTreeMap<(Address, Vec<u8>), Vec<u8>>,
}

impl MemoryState {
    /// Sum of all balances and deposits (for supply-conservation invariant tests).
    pub fn total_native(&self) -> Option<u128> {
        self.accounts.values().try_fold(0u128, |acc, a| {
            acc.checked_add(a.balance.0)?
                .checked_add(a.storage_deposit.0)
        })
    }
}

impl StateView for MemoryState {
    fn account(&self, addr: &Address) -> Account {
        self.accounts.get(addr).cloned().unwrap_or_default()
    }
    fn storage(&self, contract: &Address, key: &[u8]) -> Option<Vec<u8>> {
        self.storage.get(&(*contract, key.to_vec())).cloned()
    }
}

impl StateWrite for MemoryState {
    fn set_account(&mut self, addr: Address, acct: Account) {
        if acct == Account::default() {
            self.accounts.remove(&addr);
        } else {
            self.accounts.insert(addr, acct);
        }
    }
    fn set_storage(&mut self, contract: Address, key: Vec<u8>, value: Option<Vec<u8>>) {
        match value {
            Some(v) => {
                self.storage.insert((contract, key), v);
            }
            None => {
                self.storage.remove(&(contract, key));
            }
        }
    }
    /// Placeholder commitment: Merkle root over sorted leaf hashes. NOT the final
    /// format (T4 replaces it with JMT); deterministic and order-independent of inserts.
    fn state_root(&self) -> Hash32 {
        let mut leaves = Vec::new();
        for (a, acct) in &self.accounts {
            let (scheme, pk) = acct.auth_key.clone().unwrap_or((0, Vec::new()));
            leaves.push(tagged_hash(
                "BBC/v1/state-account",
                &[
                    &a.0,
                    &acct.nonce.to_le_bytes(),
                    &acct.balance.0.to_le_bytes(),
                    &[scheme],
                    &pk,
                    &acct.storage_deposit.0.to_le_bytes(),
                ],
            ));
        }
        for ((c, k), v) in &self.storage {
            let klen = u32::try_from(k.len()).unwrap_or(u32::MAX).to_le_bytes();
            leaves.push(tagged_hash("BBC/v1/state-storage", &[&c.0, &klen, k, v]));
        }
        merkle_root(&leaves)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_is_insert_order_independent() {
        let mut a = MemoryState::default();
        let mut b = MemoryState::default();
        let x = Account {
            balance: Amount(5),
            ..Default::default()
        };
        let y = Account {
            balance: Amount(7),
            ..Default::default()
        };
        a.set_account(Address([1; 32]), x.clone());
        a.set_account(Address([2; 32]), y.clone());
        b.set_account(Address([2; 32]), y);
        b.set_account(Address([1; 32]), x);
        assert_eq!(a.state_root(), b.state_root());
        a.set_storage(Address([1; 32]), b"k".to_vec(), Some(b"v".to_vec()));
        assert_ne!(a.state_root(), b.state_root());
        a.set_storage(Address([1; 32]), b"k".to_vec(), None);
        assert_eq!(a.state_root(), b.state_root());
    }
}
