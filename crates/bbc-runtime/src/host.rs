//! [`HostApi`] over real state: what contracts see when the runtime executes them.
//!
//! * **Atomicity:** every write goes through a [`Journaled`] state; VM checkpoints map to
//!   journal marks, so a reverted frame (or a failed transaction) leaves no writes.
//! * **Reserved addresses (T4-3):** `transfer` (host `transfer` and sub-call value)
//!   refuses the miner pool and the vault as source or destination with
//!   [`VmError::ReservedAddress`]; no contract can ever hold a reserved address
//!   (contract addresses use their own domain tag and are re-checked at deploy).
//! * **Native modules:** contracts reach only modules 1-4 (the vault is not callable from
//!   contracts at all); those are not implemented yet and fail with `NativeFailed`.
//! * **Storage deposits (R-B1-L1, SPEC §7.1):** see [`crate::deposit`]. Growing a slot
//!   locks `deposit::PER_BYTE` per byte from the transaction's **payer** (its sender) into
//!   the contract account's `storage_deposit`; shrinking or deleting refunds from the
//!   contract's `storage_deposit` to the payer of the freeing transaction (like an
//!   Ethereum `SSTORE` clear refund, but in BBC, so there is no gas-token arbitrage).
//!   Invariant: `storage_deposit(c) == PER_BYTE * (Σ slot bytes of c + code bytes)`.

use crate::deposit;
use bbc_consensus::miner_pool::is_reserved_address;
use bbc_crypto::sig::{SigScheme, verify_signature};
use bbc_state::{JournalMark, Journaled, StateView, StateWrite};
use bbc_types::{Address, Amount, Hash32};
use bbc_vm::{Checkpoint, GasMeter, HostApi, VmError};

/// An event emitted by a contract during the transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// Emitting contract.
    pub contract: Address,
    /// Topic.
    pub topic: Hash32,
    /// Data.
    pub data: Vec<u8>,
}

/// Contract host over a journaled state for one transaction.
pub struct StateHost<'j, 'a, S: StateWrite> {
    state: &'j mut Journaled<'a, S>,
    payer: Address,
    marks: Vec<(JournalMark, usize)>,
    /// Events emitted so far (rolled back with their frame).
    pub events: Vec<Event>,
}

impl<'j, 'a, S: StateWrite> StateHost<'j, 'a, S> {
    /// Host for a transaction whose sender (`payer`) pays storage deposits.
    pub fn new(state: &'j mut Journaled<'a, S>, payer: Address) -> Self {
        StateHost {
            state,
            payer,
            marks: Vec::new(),
            events: Vec::new(),
        }
    }
}

/// Move `amount` between two non-reserved accounts.
pub(crate) fn move_balance<S: StateWrite>(
    s: &mut S,
    from: &Address,
    to: &Address,
    amount: u128,
) -> Result<(), VmError> {
    if is_reserved_address(from) || is_reserved_address(to) {
        return Err(VmError::ReservedAddress);
    }
    if amount == 0 {
        return Ok(());
    }
    let mut f = s.account(from);
    f.balance = f
        .balance
        .checked_sub(Amount(amount))
        .ok_or(VmError::InsufficientFunds)?;
    s.set_account(*from, f);
    let mut t = s.account(to);
    t.balance = t.balance.checked_add(Amount(amount)).ok_or(VmError::Host)?;
    s.set_account(*to, t);
    Ok(())
}

impl<S: StateWrite> HostApi for StateHost<'_, '_, S> {
    fn storage_get(
        &mut self,
        _gas: &mut GasMeter,
        contract: &Address,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, VmError> {
        Ok(self.state.storage(contract, key))
    }

    fn storage_set(
        &mut self,
        _gas: &mut GasMeter,
        contract: &Address,
        key: &[u8],
        value: Option<&[u8]>,
    ) -> Result<(), VmError> {
        if is_reserved_address(contract) {
            return Err(VmError::ReservedAddress);
        }
        let old = self.state.storage(contract, key);
        let old_bytes = match &old {
            Some(v) => deposit::slot_bytes(key.len(), v.len()).ok_or(VmError::Host)?,
            None => 0,
        };
        let new_bytes = match value {
            Some(v) => deposit::slot_bytes(key.len(), v.len()).ok_or(VmError::Host)?,
            None => 0,
        };
        if new_bytes > old_bytes {
            let d = deposit::for_bytes(new_bytes.saturating_sub(old_bytes)).ok_or(VmError::Host)?;
            let mut p = self.state.account(&self.payer);
            p.balance = p
                .balance
                .checked_sub(Amount(d))
                .ok_or(VmError::InsufficientFunds)?;
            self.state.set_account(self.payer, p);
            let mut c = self.state.account(contract);
            c.storage_deposit = c
                .storage_deposit
                .checked_add(Amount(d))
                .ok_or(VmError::Host)?;
            self.state.set_account(*contract, c);
        } else if old_bytes > new_bytes {
            let d = deposit::for_bytes(old_bytes.saturating_sub(new_bytes)).ok_or(VmError::Host)?;
            let mut c = self.state.account(contract);
            // Underflow would mean the deposit invariant is broken: fail closed.
            c.storage_deposit = c
                .storage_deposit
                .checked_sub(Amount(d))
                .ok_or(VmError::Host)?;
            self.state.set_account(*contract, c);
            let mut p = self.state.account(&self.payer);
            p.balance = p.balance.checked_add(Amount(d)).ok_or(VmError::Host)?;
            self.state.set_account(self.payer, p);
        }
        self.state
            .set_storage(*contract, key.to_vec(), value.map(<[u8]>::to_vec));
        Ok(())
    }

    fn transfer(
        &mut self,
        _gas: &mut GasMeter,
        from: &Address,
        to: &Address,
        amount: Amount,
    ) -> Result<(), VmError> {
        move_balance(self.state, from, to, amount.0)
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
        _caller: &Address,
        _module: u32,
        _method: u32,
        _args: &[u8],
    ) -> Result<Vec<u8>, VmError> {
        // Native modules 1-4 (tokens, NFTs, channels, agents) are not implemented yet;
        // the vault (5) is deliberately unreachable from contracts.
        Err(VmError::NativeFailed)
    }

    fn contract_code(
        &mut self,
        _gas: &mut GasMeter,
        addr: &Address,
    ) -> Result<Option<Vec<u8>>, VmError> {
        Ok(self
            .state
            .account(addr)
            .code_hash
            .and_then(|h| self.state.code(&h)))
    }

    fn checkpoint(&mut self) -> Checkpoint {
        self.marks
            .push((self.state.checkpoint(), self.events.len()));
        Checkpoint(u64::try_from(self.marks.len().saturating_sub(1)).unwrap_or(u64::MAX))
    }

    fn rollback(&mut self, cp: Checkpoint) {
        let idx = usize::try_from(cp.0).unwrap_or(usize::MAX);
        let Some(&(mark, events)) = self.marks.get(idx) else {
            return;
        };
        self.marks.truncate(idx);
        self.state.rollback(mark);
        self.events.truncate(events);
    }

    fn commit(&mut self, cp: Checkpoint) {
        let idx = usize::try_from(cp.0).unwrap_or(usize::MAX);
        if idx < self.marks.len() {
            self.marks.truncate(idx);
        }
    }
}
