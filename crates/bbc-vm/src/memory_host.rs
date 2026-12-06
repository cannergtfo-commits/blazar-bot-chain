//! Journaled in-memory [`HostApi`] for tests, examples and simulation sandboxes.
//!
//! Every mutation appends an undo record; [`HostApi::rollback`] replays them backwards to
//! the checkpoint. Native modules are **mocks** (enough for contract tests): module 2
//! (NFTs/items) supports `MINT` and `OWNER_OF`; everything else fails with
//! `NativeFailed`. The real modules are track T4/T5b work in `bbc-runtime`.

use crate::{Checkpoint, GasMeter, HostApi, VmError};
use bbc_contract_sdk::abi::native;
use bbc_crypto::sig::{SigScheme, verify_signature};
use bbc_types::{Address, Amount, Hash32};
use std::collections::BTreeMap;

/// Mock NFT module methods (module 2).
pub mod nft_methods {
    /// `MINT(to[32] ‖ id u64 LE)`: mint item `id` of collection = calling contract.
    pub const MINT: u32 = 1;
    /// `OWNER_OF(collection[32] ‖ id u64 LE)` -> owner[32].
    pub const OWNER_OF: u32 = 2;
}

/// An emitted event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// Emitting contract.
    pub contract: Address,
    /// Topic.
    pub topic: Hash32,
    /// Data.
    pub data: Vec<u8>,
}

#[derive(Clone, Debug)]
enum Undo {
    Storage(Address, Vec<u8>, Option<Vec<u8>>),
    Balance(Address, u128),
    Event,
    Nft((Address, u64), Option<Address>),
}

/// In-memory, journaled state.
#[derive(Clone, Debug, Default)]
pub struct MemoryHost {
    /// Native balances.
    pub balances: BTreeMap<Address, u128>,
    /// Contract storage.
    pub storage: BTreeMap<(Address, Vec<u8>), Vec<u8>>,
    /// Deployed code.
    pub contracts: BTreeMap<Address, Vec<u8>>,
    /// Events, in order.
    pub events: Vec<Event>,
    /// Mock NFT ownership `(collection, id) -> owner`.
    pub nfts: BTreeMap<(Address, u64), Address>,
    journal: Vec<Undo>,
    marks: Vec<usize>,
}

impl MemoryHost {
    /// Empty state.
    pub fn new() -> Self {
        Self::default()
    }
    /// Deploy code at `addr` (no validation here; the runtime validates at deploy).
    pub fn deploy(&mut self, addr: Address, code: Vec<u8>) {
        self.contracts.insert(addr, code);
    }
    /// Balance of `a`.
    pub fn balance(&self, a: &Address) -> u128 {
        self.balances.get(a).copied().unwrap_or(0)
    }
    /// Set a balance (test setup; not journaled).
    pub fn set_balance(&mut self, a: Address, v: u128) {
        self.balances.insert(a, v);
    }
    /// Storage value.
    pub fn get(&self, contract: &Address, key: &[u8]) -> Option<&Vec<u8>> {
        self.storage.get(&(*contract, key.to_vec()))
    }
    /// Number of undo records plus open scopes (0 once every scope is closed).
    pub fn journal_len(&self) -> usize {
        self.journal.len().saturating_add(self.marks.len())
    }

    fn put_balance(&mut self, a: Address, v: u128) {
        let old = self.balance(&a);
        self.journal.push(Undo::Balance(a, old));
        if v == 0 {
            self.balances.remove(&a);
        } else {
            self.balances.insert(a, v);
        }
    }

    fn mock_nft(&mut self, caller: &Address, method: u32, args: &[u8]) -> Result<Vec<u8>, VmError> {
        let (addr, id) = match args {
            [a @ .., i0, i1, i2, i3, i4, i5, i6, i7] if a.len() == 32 => {
                let mut addr = [0u8; 32];
                addr.copy_from_slice(a);
                (
                    Address(addr),
                    u64::from_le_bytes([*i0, *i1, *i2, *i3, *i4, *i5, *i6, *i7]),
                )
            }
            _ => return Err(VmError::NativeFailed),
        };
        match method {
            nft_methods::MINT => {
                let key = (*caller, id);
                if self.nfts.contains_key(&key) {
                    return Err(VmError::NativeFailed);
                }
                self.journal.push(Undo::Nft(key, None));
                self.nfts.insert(key, addr);
                Ok(Vec::new())
            }
            nft_methods::OWNER_OF => self
                .nfts
                .get(&(addr, id))
                .map(|o| o.0.to_vec())
                .ok_or(VmError::NativeFailed),
            _ => Err(VmError::NativeFailed),
        }
    }
}

impl HostApi for MemoryHost {
    fn storage_get(
        &mut self,
        _gas: &mut GasMeter,
        contract: &Address,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, VmError> {
        Ok(self.get(contract, key).cloned())
    }

    fn storage_set(
        &mut self,
        _gas: &mut GasMeter,
        contract: &Address,
        key: &[u8],
        value: Option<&[u8]>,
    ) -> Result<(), VmError> {
        let k = (*contract, key.to_vec());
        let old = match value {
            Some(v) => self.storage.insert(k, v.to_vec()),
            None => self.storage.remove(&k),
        };
        self.journal
            .push(Undo::Storage(*contract, key.to_vec(), old));
        Ok(())
    }

    fn transfer(
        &mut self,
        _gas: &mut GasMeter,
        from: &Address,
        to: &Address,
        amount: Amount,
    ) -> Result<(), VmError> {
        let fb = self
            .balance(from)
            .checked_sub(amount.0)
            .ok_or(VmError::InsufficientFunds)?;
        self.put_balance(*from, fb);
        let tb = self
            .balance(to)
            .checked_add(amount.0)
            .ok_or(VmError::Host)?;
        self.put_balance(*to, tb);
        Ok(())
    }

    fn emit(
        &mut self,
        _gas: &mut GasMeter,
        contract: &Address,
        topic: &Hash32,
        data: &[u8],
    ) -> Result<(), VmError> {
        self.events.push(Event {
            contract: *contract,
            topic: *topic,
            data: data.to_vec(),
        });
        self.journal.push(Undo::Event);
        Ok(())
    }

    fn verify_signature(
        &mut self,
        _gas: &mut GasMeter,
        scheme: u8,
        pk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
    ) -> Result<bool, VmError> {
        let Ok(scheme) = SigScheme::from_id(scheme) else {
            return Ok(false);
        };
        Ok(verify_signature(scheme, pk, msg, ctx, sig).is_ok())
    }

    fn native_call(
        &mut self,
        _gas: &mut GasMeter,
        caller: &Address,
        module: u32,
        method: u32,
        args: &[u8],
    ) -> Result<Vec<u8>, VmError> {
        match module {
            native::NFTS => self.mock_nft(caller, method, args),
            _ => Err(VmError::NativeFailed),
        }
    }

    fn contract_code(
        &mut self,
        _gas: &mut GasMeter,
        addr: &Address,
    ) -> Result<Option<Vec<u8>>, VmError> {
        Ok(self.contracts.get(addr).cloned())
    }

    fn checkpoint(&mut self) -> Checkpoint {
        self.marks.push(self.journal.len());
        Checkpoint(u64::try_from(self.marks.len().saturating_sub(1)).unwrap_or(u64::MAX))
    }

    fn rollback(&mut self, cp: Checkpoint) {
        let idx = usize::try_from(cp.0).unwrap_or(usize::MAX);
        let Some(&mark) = self.marks.get(idx) else {
            return;
        };
        self.marks.truncate(idx);
        while self.journal.len() > mark {
            match self.journal.pop() {
                Some(Undo::Storage(c, k, old)) => {
                    match old {
                        Some(v) => self.storage.insert((c, k), v),
                        None => self.storage.remove(&(c, k)),
                    };
                }
                Some(Undo::Balance(a, old)) => {
                    if old == 0 {
                        self.balances.remove(&a);
                    } else {
                        self.balances.insert(a, old);
                    }
                }
                Some(Undo::Event) => {
                    self.events.pop();
                }
                Some(Undo::Nft(k, old)) => {
                    match old {
                        Some(o) => self.nfts.insert(k, o),
                        None => self.nfts.remove(&k),
                    };
                }
                None => break,
            }
        }
    }

    fn commit(&mut self, cp: Checkpoint) {
        // Writes stay journaled so an enclosing scope can still roll them back. When the
        // outermost scope commits, the journal is no longer needed.
        let idx = usize::try_from(cp.0).unwrap_or(usize::MAX);
        if idx < self.marks.len() {
            self.marks.truncate(idx);
        }
        if self.marks.is_empty() {
            self.journal.clear();
        }
    }
}
