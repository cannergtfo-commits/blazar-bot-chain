//! [`HostApi`] over real state: what contracts see when the runtime executes them.
//!
//! * **Atomicity:** every write goes through a [`Journaled`] state; VM checkpoints map to
//!   journal marks, so a reverted frame (or a failed transaction) leaves no writes.
//! * **Reserved addresses (T4-3):** `transfer` (host `transfer` and sub-call value)
//!   refuses the miner pool and the vault as source or destination with
//!   [`VmError::ReservedAddress`]; no contract can ever hold a reserved address
//!   (contract addresses use their own domain tag and are re-checked at deploy).
//! * **Native modules:** contracts reach only modules 1-4 ([`crate::native`]) with the
//!   calling contract as caller and the tx sender paying storage deposits; the vault (5)
//!   and the auth module are not callable from contracts at all (`NativeFailed`).
//! * **Storage deposits (R-B1-L1, SPEC §7.1, review M-1/M-2):** see [`crate::deposit`].
//!   Growth is charged to the transaction sender up to its signed
//!   `max_storage_deposit`; freed bytes are refunded to the slot's recorded payer.
//!   The deposit meter is rolled back with its frame (the cap-exceeded flag is not).

use crate::BlockEnv;
use crate::deposit::{self, DepositMeter};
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
    marks: Vec<(JournalMark, usize, u128, u128)>,
    /// Events emitted so far (rolled back with their frame).
    pub events: Vec<Event>,
    /// Storage deposits charged/refunded so far in this transaction.
    pub deposits: DepositMeter,
    env: BlockEnv,
}

impl<'j, 'a, S: StateWrite> StateHost<'j, 'a, S> {
    /// Host for a transaction whose sender (`payer`) pays storage deposits, continuing
    /// the transaction's deposit meter.
    pub fn new(
        state: &'j mut Journaled<'a, S>,
        payer: Address,
        deposits: DepositMeter,
        env: BlockEnv,
    ) -> Self {
        StateHost {
            state,
            payer,
            marks: Vec::new(),
            events: Vec::new(),
            deposits,
            env,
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
    // Immature coinbase outputs cannot be moved (SPEC §4.6; covers contract recipients).
    if f.balance.0 < crate::maturity::locked_at(s, from, crate::maturity::current_height(s)) {
        return Err(VmError::InsufficientFunds);
    }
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
        deposit::set_slot(
            self.state,
            &mut self.deposits,
            &self.payer,
            contract,
            key,
            value,
        )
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
        gas: &mut GasMeter,
        caller: &Address,
        module: u32,
        method: u32,
        args: &[u8],
    ) -> Result<Vec<u8>, VmError> {
        // Modules 1-4 only; the vault (5) is deliberately unreachable from contracts.
        // The VM charged `NATIVE + 8/byte` and opened a revert scope around this call.
        let op =
            crate::native::Op::parse(module, method, args).map_err(|_| VmError::NativeFailed)?;
        gas.charge(op.gas())?;
        let mut ctx = crate::native::Ctx {
            state: &mut *self.state,
            deposits: &mut self.deposits,
            payer: self.payer,
            caller: *caller,
            env: &self.env,
        };
        op.exec(&mut ctx).map_err(|e| e.to_vm())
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
        self.marks.push((
            self.state.checkpoint(),
            self.events.len(),
            self.deposits.charged,
            self.deposits.refunded,
        ));
        Checkpoint(u64::try_from(self.marks.len().saturating_sub(1)).unwrap_or(u64::MAX))
    }

    fn rollback(&mut self, cp: Checkpoint) {
        let idx = usize::try_from(cp.0).unwrap_or(usize::MAX);
        let Some(&(mark, events, charged, refunded)) = self.marks.get(idx) else {
            return;
        };
        self.marks.truncate(idx);
        self.state.rollback(mark);
        self.events.truncate(events);
        self.deposits.charged = charged;
        self.deposits.refunded = refunded;
    }

    fn commit(&mut self, cp: Checkpoint) {
        let idx = usize::try_from(cp.0).unwrap_or(usize::MAX);
        if idx < self.marks.len() {
            self.marks.truncate(idx);
        }
    }
}
