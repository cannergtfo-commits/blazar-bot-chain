//! # bbc-state
//!
//! World state interface. Phase 1 ships the traits, the account record and an in-memory
//! backend. Track T4 adds:
//!
//! * per-account `key_epoch` (key-rotation counter bound into rotation proofs) and
//!   `code_hash` (contract accounts), and a content-addressed code store;
//! * [`Journaled`], an undo-log wrapper over any [`StateWrite`] with nested checkpoints,
//!   used for atomic transactions, contract call frames and whole-block rollback.
//!
//! The persistent authenticated store (Jellyfish Merkle Tree over SHA3-256 on a disk
//! backend) is still open; it plugs in behind the same [`StateView`]/[`StateWrite`]
//! traits so the runtime does not change.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

use bbc_crypto::hash::{merkle_root, tagged_hash, tags};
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
    /// Number of key rotations so far (bound into the next rotation's proof of
    /// possession, so an old proof can never roll the account back).
    pub key_epoch: u32,
    /// Code hash of a contract account (`None` for user and protocol accounts).
    pub code_hash: Option<Hash32>,
}

/// Read access to state.
pub trait StateView {
    /// Account, or default (empty) if absent.
    fn account(&self, addr: &Address) -> Account;
    /// Contract storage slot.
    fn storage(&self, contract: &Address, key: &[u8]) -> Option<Vec<u8>>;
    /// Contract code by code hash.
    fn code(&self, hash: &Hash32) -> Option<Vec<u8>>;
}

/// Write access to state.
pub trait StateWrite: StateView {
    /// Replace an account record.
    fn set_account(&mut self, addr: Address, acct: Account);
    /// Set or delete (`None`) a storage slot.
    fn set_storage(&mut self, contract: Address, key: Vec<u8>, value: Option<Vec<u8>>);
    /// Store (`Some`) or remove (`None`, rollback only) a code blob under its hash.
    fn set_code(&mut self, hash: Hash32, code: Option<Vec<u8>>);
    /// Authenticated commitment to the full state.
    fn state_root(&self) -> Hash32;
}

/// Ordered in-memory state (tests, regtest, simulation sandboxes).
#[derive(Clone, Debug, Default)]
pub struct MemoryState {
    accounts: BTreeMap<Address, Account>,
    storage: BTreeMap<(Address, Vec<u8>), Vec<u8>>,
    code: BTreeMap<Hash32, Vec<u8>>,
}

impl MemoryState {
    /// Sum of all balances and deposits (for supply-conservation invariant tests).
    pub fn total_native(&self) -> Option<u128> {
        self.accounts.values().try_fold(0u128, |acc, a| {
            acc.checked_add(a.balance.0)?
                .checked_add(a.storage_deposit.0)
        })
    }

    /// All non-empty accounts, in address order (invariant tests, tooling).
    pub fn accounts(&self) -> impl Iterator<Item = (&Address, &Account)> {
        self.accounts.iter()
    }

    /// Every storage slot `(owner, key, value)`, in order (invariant tests, tooling).
    /// Includes slots of accounts with no account record (e.g. native module state).
    pub fn slots(&self) -> impl Iterator<Item = (&Address, &[u8], &[u8])> {
        self.storage
            .iter()
            .map(|((c, k), v)| (c, k.as_slice(), v.as_slice()))
    }

    /// Every stored code blob `(hash, code)` (invariant tests, tooling).
    pub fn codes(&self) -> impl Iterator<Item = (&Hash32, &[u8])> {
        self.code.iter().map(|(h, c)| (h, c.as_slice()))
    }

    /// Slots of `contract` with key `>= start`, in key order (RPC holdings scans; not
    /// consensus).
    pub fn storage_from<'a>(
        &'a self,
        contract: &'a Address,
        start: &[u8],
    ) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + 'a {
        self.storage
            .range((*contract, start.to_vec())..)
            .take_while(move |((c, _), _)| c == contract)
            .map(|((_, k), v)| (k.as_slice(), v.as_slice()))
    }

    /// All storage slots of `contract`, in key order (invariant tests, tooling).
    pub fn storage_of<'a>(
        &'a self,
        contract: &'a Address,
    ) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + 'a {
        self.storage
            .range((*contract, Vec::new())..)
            .take_while(move |((c, _), _)| c == contract)
            .map(|((_, k), v)| (k.as_slice(), v.as_slice()))
    }
}

impl StateView for MemoryState {
    fn account(&self, addr: &Address) -> Account {
        self.accounts.get(addr).cloned().unwrap_or_default()
    }
    fn storage(&self, contract: &Address, key: &[u8]) -> Option<Vec<u8>> {
        self.storage.get(&(*contract, key.to_vec())).cloned()
    }
    fn code(&self, hash: &Hash32) -> Option<Vec<u8>> {
        self.code.get(hash).cloned()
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
    fn set_code(&mut self, hash: Hash32, code: Option<Vec<u8>>) {
        match code {
            Some(c) => {
                self.code.insert(hash, c);
            }
            None => {
                self.code.remove(&hash);
            }
        }
    }
    /// Placeholder commitment: Merkle root over sorted leaf hashes. NOT the final
    /// format (the JMT replaces it); deterministic and independent of insertion order.
    /// Every field of every record is committed, with length prefixes on variable data.
    fn state_root(&self) -> Hash32 {
        let mut leaves = Vec::new();
        for (a, acct) in &self.accounts {
            leaves.push(account_leaf(a, acct));
        }
        for ((c, k), v) in &self.storage {
            let klen = u32::try_from(k.len()).unwrap_or(u32::MAX).to_le_bytes();
            leaves.push(tagged_hash(tags::STATE_STORAGE, &[&c.0, &klen, k, v]));
        }
        for (h, c) in &self.code {
            leaves.push(tagged_hash(tags::STATE_CODE, &[&h.0, c]));
        }
        merkle_root(&leaves)
    }
}

/// State-root leaf of one account record.
fn account_leaf(a: &Address, acct: &Account) -> Hash32 {
    let (has_key, scheme, pk) = match &acct.auth_key {
        Some((s, pk)) => (1u8, *s, pk.as_slice()),
        None => (0u8, 0u8, &[][..]),
    };
    let pklen = u32::try_from(pk.len()).unwrap_or(u32::MAX).to_le_bytes();
    let (has_code, code_hash) = match &acct.code_hash {
        Some(h) => (1u8, h.0),
        None => (0u8, [0u8; 32]),
    };
    tagged_hash(
        tags::STATE_ACCOUNT,
        &[
            &a.0,
            &acct.nonce.to_le_bytes(),
            &acct.balance.0.to_le_bytes(),
            &acct.storage_deposit.0.to_le_bytes(),
            &acct.key_epoch.to_le_bytes(),
            &[has_code],
            &code_hash,
            &[has_key, scheme],
            &pklen,
            pk,
        ],
    )
}

/// Undo record for [`Journaled`].
#[derive(Clone, Debug)]
enum Undo {
    Account(Address, Account),
    Storage(Address, Vec<u8>, Option<Vec<u8>>),
    Code(Hash32, Option<Vec<u8>>),
}

/// Handle returned by [`Journaled::checkpoint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JournalMark(usize);

/// Undo-log wrapper: writes go straight to the inner state and are recorded, so any
/// suffix can be rolled back exactly. Checkpoints nest (call frames, transactions, the
/// block). Dropping a `Journaled` keeps every write; call [`Journaled::rollback`] to
/// undo.
pub struct Journaled<'a, S: StateWrite> {
    inner: &'a mut S,
    log: Vec<Undo>,
}

impl<'a, S: StateWrite> Journaled<'a, S> {
    /// Wrap `inner`; nothing is recorded yet.
    pub fn new(inner: &'a mut S) -> Self {
        Journaled {
            inner,
            log: Vec::new(),
        }
    }
    /// Mark the current position.
    pub fn checkpoint(&self) -> JournalMark {
        JournalMark(self.log.len())
    }
    /// Undo every write made after `mark` (newest first).
    pub fn rollback(&mut self, mark: JournalMark) {
        while self.log.len() > mark.0 {
            match self.log.pop() {
                Some(Undo::Account(a, old)) => self.inner.set_account(a, old),
                Some(Undo::Storage(c, k, old)) => self.inner.set_storage(c, k, old),
                Some(Undo::Code(h, old)) => self.inner.set_code(h, old),
                None => break,
            }
        }
    }
    /// Accounts written after `mark`, each with its value at `mark` (first write wins), in
    /// first-write order. Used to re-check every debited account after execution.
    pub fn accounts_since(&self, mark: JournalMark) -> Vec<(Address, Account)> {
        let mut out: Vec<(Address, Account)> = Vec::new();
        for u in self.log.get(mark.0..).unwrap_or_default() {
            if let Undo::Account(a, old) = u
                && !out.iter().any(|(x, _)| x == a)
            {
                out.push((*a, old.clone()));
            }
        }
        out
    }
    /// Number of recorded writes (tests).
    pub fn len(&self) -> usize {
        self.log.len()
    }
    /// True when nothing has been written.
    pub fn is_empty(&self) -> bool {
        self.log.is_empty()
    }
}

impl<S: StateWrite> StateView for Journaled<'_, S> {
    fn account(&self, addr: &Address) -> Account {
        self.inner.account(addr)
    }
    fn storage(&self, contract: &Address, key: &[u8]) -> Option<Vec<u8>> {
        self.inner.storage(contract, key)
    }
    fn code(&self, hash: &Hash32) -> Option<Vec<u8>> {
        self.inner.code(hash)
    }
}

impl<S: StateWrite> StateWrite for Journaled<'_, S> {
    fn set_account(&mut self, addr: Address, acct: Account) {
        let old = self.inner.account(&addr);
        if old == acct {
            return;
        }
        self.log.push(Undo::Account(addr, old));
        self.inner.set_account(addr, acct);
    }
    fn set_storage(&mut self, contract: Address, key: Vec<u8>, value: Option<Vec<u8>>) {
        let old = self.inner.storage(&contract, &key);
        if old == value {
            return;
        }
        self.log.push(Undo::Storage(contract, key.clone(), old));
        self.inner.set_storage(contract, key, value);
    }
    fn set_code(&mut self, hash: Hash32, code: Option<Vec<u8>>) {
        let old = self.inner.code(&hash);
        if old == code {
            return;
        }
        self.log.push(Undo::Code(hash, old));
        self.inner.set_code(hash, code);
    }
    fn state_root(&self) -> Hash32 {
        self.inner.state_root()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accounts_since_reports_first_value_after_the_mark() {
        let mut base = MemoryState::default();
        let acct = |b: u128| Account {
            balance: Amount(b),
            ..Default::default()
        };
        base.set_account(Address([1; 32]), acct(10));
        let mut j = Journaled::new(&mut base);
        j.set_account(Address([1; 32]), acct(9));
        let m = j.checkpoint();
        j.set_account(Address([1; 32]), acct(5));
        j.set_account(Address([2; 32]), acct(3));
        j.set_account(Address([1; 32]), acct(1));
        let got = j.accounts_since(m);
        assert_eq!(
            got,
            vec![(Address([1; 32]), acct(9)), (Address([2; 32]), acct(0))]
        );
        j.rollback(m);
        assert!(j.accounts_since(m).is_empty());
    }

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
        a.set_code(Hash32([9; 32]), Some(vec![1]));
        assert_ne!(a.state_root(), b.state_root());
    }

    #[test]
    fn every_account_field_is_committed() {
        let base = Account {
            nonce: 1,
            balance: Amount(2),
            auth_key: Some((1, vec![3; 4])),
            storage_deposit: Amount(5),
            key_epoch: 6,
            code_hash: Some(Hash32([7; 32])),
        };
        let root = |acct: &Account| {
            let mut s = MemoryState::default();
            s.set_account(Address([1; 32]), acct.clone());
            s.state_root()
        };
        let r0 = root(&base);
        let variants = [
            Account {
                nonce: 9,
                ..base.clone()
            },
            Account {
                balance: Amount(9),
                ..base.clone()
            },
            Account {
                auth_key: None,
                ..base.clone()
            },
            Account {
                auth_key: Some((2, vec![3; 4])),
                ..base.clone()
            },
            Account {
                storage_deposit: Amount(9),
                ..base.clone()
            },
            Account {
                key_epoch: 9,
                ..base.clone()
            },
            Account {
                code_hash: None,
                ..base.clone()
            },
        ];
        for v in &variants {
            assert_ne!(root(v), r0, "{v:?}");
        }
    }

    #[test]
    fn journal_rolls_back_exactly_and_nests() {
        let mut s = MemoryState::default();
        s.set_account(
            Address([1; 32]),
            Account {
                balance: Amount(10),
                ..Default::default()
            },
        );
        let r0 = s.state_root();
        let mut j = Journaled::new(&mut s);
        let outer = j.checkpoint();
        j.set_account(
            Address([2; 32]),
            Account {
                balance: Amount(3),
                ..Default::default()
            },
        );
        let inner = j.checkpoint();
        j.set_storage(Address([2; 32]), b"k".to_vec(), Some(b"v".to_vec()));
        j.set_code(Hash32([4; 32]), Some(vec![0, 1]));
        j.set_account(Address([1; 32]), Account::default());
        j.rollback(inner);
        assert_eq!(j.account(&Address([1; 32])).balance, Amount(10));
        assert_eq!(j.storage(&Address([2; 32]), b"k"), None);
        assert_eq!(j.code(&Hash32([4; 32])), None);
        assert_eq!(j.account(&Address([2; 32])).balance, Amount(3));
        j.rollback(outer);
        assert!(j.is_empty());
        drop(j);
        assert_eq!(s.state_root(), r0);
    }

    #[test]
    fn storage_of_lists_only_that_contract() {
        let mut s = MemoryState::default();
        s.set_storage(Address([1; 32]), b"a".to_vec(), Some(b"1".to_vec()));
        s.set_storage(Address([2; 32]), b"b".to_vec(), Some(b"2".to_vec()));
        s.set_storage(Address([2; 32]), b"c".to_vec(), Some(b"3".to_vec()));
        s.set_storage(Address([3; 32]), b"d".to_vec(), Some(b"4".to_vec()));
        let v: Vec<_> = s.storage_of(&Address([2; 32])).collect();
        assert_eq!(v, vec![(&b"b"[..], &b"2"[..]), (&b"c"[..], &b"3"[..])]);
    }
}
