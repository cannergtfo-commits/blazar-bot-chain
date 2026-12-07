//! Storage deposits (SPEC §7.1, R-B1-L1; security review of 9e31795 M-1, M-2).
//!
//! State growth is paid for by locking BBC, not rent: nothing is evicted, freeing bytes
//! refunds the deposit, and total state is bounded by locked supply (at most
//! `SUPPLY_CAP / PER_BYTE` ≈ 2.1 TB even if every BBC were locked). Prices are a
//! PROPOSAL pending real-backend benchmarks.
//!
//! * **Consent (M-1).** Deposits are charged to the transaction sender only up to the
//!   signed `TxBody::max_storage_deposit`, summed over every charge in the tx (code and
//!   slot growth). The first charge that would exceed it fails the transaction (fee
//!   still paid, every effect rolled back), even if a contract catches the failing
//!   sub-call.
//! * **Refunds go to the payer (M-2).** Every slot (and every contract's code) has a
//!   ledger record `payer ‖ amount` in the keyless ledger namespace
//!   [`ledger_address`]`(contract)`, which no contract can write. Shrinking or deleting
//!   a slot refunds to the recorded payer, never to whoever frees it. Growing a slot
//!   paid by someone else refunds the old payer in full and makes the grower the payer
//!   of the whole new deposit; a rewrite that does not grow keeps the original payer.
//!   Code deposits are never refunded (contracts are immutable).
//! * Invariants: `storage_deposit(c) == Σ ledger amounts of c ==
//!   PER_BYTE · (contract bytes + Σ slot bytes)`; deposits are counted in supply, never
//!   burned.

use bbc_crypto::hash::{tagged_hash, tags};
use bbc_state::{StateView, StateWrite};
use bbc_types::{Address, Amount};
use bbc_vm::VmError;

/// Base units locked per byte: 10^13 = 0.00001 BBC (1 BBC per 100 KB).
pub const PER_BYTE: u128 = 10_000_000_000_000;
/// Bytes charged per storage slot on top of key + value (index/trie overhead and the
/// slot's 48-byte ledger record).
pub const SLOT_OVERHEAD: u64 = 64;
/// Bytes charged per deployed contract on top of its code (account record).
pub const ACCOUNT_OVERHEAD: u64 = 128;

/// Charged bytes of a slot with a `key_len`-byte key and `value_len`-byte value.
pub fn slot_bytes(key_len: usize, value_len: usize) -> Option<u128> {
    u128::from(SLOT_OVERHEAD)
        .checked_add(u128::try_from(key_len).ok()?)?
        .checked_add(u128::try_from(value_len).ok()?)
}
/// Charged bytes of a contract with `code_len` bytes of code.
pub fn contract_bytes(code_len: usize) -> Option<u128> {
    u128::from(ACCOUNT_OVERHEAD).checked_add(u128::try_from(code_len).ok()?)
}
/// Deposit for `bytes` charged bytes.
pub fn for_bytes(bytes: u128) -> Option<u128> {
    bytes.checked_mul(PER_BYTE)
}

/// Keyless namespace holding `contract`'s deposit ledger:
/// `H("BBC/v1/deposit-ledger", contract)`. Its own domain tag, so it is never an account,
/// contract or reserved address; only the runtime writes it.
pub fn ledger_address(contract: &Address) -> Address {
    Address(tagged_hash(tags::DEPOSIT_LEDGER, &[&contract.0]).0)
}

const CODE_KEY: &[u8] = &[0];

fn slot_ledger_key(key: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(key.len().saturating_add(1));
    k.push(1);
    k.extend_from_slice(key);
    k
}

/// Who paid a deposit, and how much is locked for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    /// Account refunded when the bytes are freed.
    pub payer: Address,
    /// Locked amount (base units).
    pub amount: u128,
}

impl Record {
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(48);
        v.extend_from_slice(&self.payer.0);
        v.extend_from_slice(&self.amount.to_le_bytes());
        v
    }
    fn decode(b: &[u8]) -> Option<Record> {
        let (p, a) = b.split_first_chunk::<32>()?;
        let a: [u8; 16] = a.try_into().ok()?;
        Some(Record {
            payer: Address(*p),
            amount: u128::from_le_bytes(a),
        })
    }
}

fn read(s: &impl StateView, contract: &Address, k: &[u8]) -> Result<Option<Record>, VmError> {
    match s.storage(&ledger_address(contract), k) {
        None => Ok(None),
        // A malformed record means the ledger invariant is broken: fail closed.
        Some(b) => Record::decode(&b).map(Some).ok_or(VmError::Host),
    }
}

/// Ledger record of `contract`'s slot `key` (`None` if the slot is empty).
pub fn slot_record(
    s: &impl StateView,
    contract: &Address,
    key: &[u8],
) -> Result<Option<Record>, VmError> {
    read(s, contract, &slot_ledger_key(key))
}

/// Ledger record of `contract`'s code deposit.
pub fn code_record(s: &impl StateView, contract: &Address) -> Result<Option<Record>, VmError> {
    read(s, contract, CODE_KEY)
}

/// Per-transaction deposit accounting (copied into the receipt).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DepositMeter {
    /// Signed cap (`TxBody::max_storage_deposit`).
    pub cap: u128,
    /// Charged to the sender so far (gross).
    pub charged: u128,
    /// Refunded so far, to whichever payers the freed bytes belonged to.
    pub refunded: u128,
    /// Sticky: a charge hit the cap (survives frame rollback, fails the tx).
    pub exceeded: bool,
}

impl DepositMeter {
    /// Meter for a tx that agreed to lock at most `cap`.
    pub fn new(cap: u128) -> Self {
        DepositMeter {
            cap,
            ..DepositMeter::default()
        }
    }
}

fn charge<S: StateWrite>(
    s: &mut S,
    m: &mut DepositMeter,
    payer: &Address,
    contract: &Address,
    amount: u128,
) -> Result<(), VmError> {
    if amount == 0 {
        return Ok(());
    }
    let charged = m.charged.checked_add(amount).ok_or(VmError::Host)?;
    if charged > m.cap {
        m.exceeded = true;
        return Err(VmError::LimitExceeded(
            "storage deposit above max_storage_deposit",
        ));
    }
    let mut p = s.account(payer);
    p.balance = p
        .balance
        .checked_sub(Amount(amount))
        .ok_or(VmError::InsufficientFunds)?;
    // Immature coinbase outputs cannot pay storage deposits (SPEC §4.6).
    if p.balance.0 < crate::maturity::locked_at(s, payer, crate::maturity::current_height(s)) {
        return Err(VmError::InsufficientFunds);
    }
    s.set_account(*payer, p);
    let mut c = s.account(contract);
    c.storage_deposit = c
        .storage_deposit
        .checked_add(Amount(amount))
        .ok_or(VmError::Host)?;
    s.set_account(*contract, c);
    m.charged = charged;
    Ok(())
}

fn refund<S: StateWrite>(
    s: &mut S,
    m: &mut DepositMeter,
    to: &Address,
    contract: &Address,
    amount: u128,
) -> Result<(), VmError> {
    if amount == 0 {
        return Ok(());
    }
    let mut c = s.account(contract);
    // Underflow would mean the deposit invariant is broken: fail closed.
    c.storage_deposit = c
        .storage_deposit
        .checked_sub(Amount(amount))
        .ok_or(VmError::Host)?;
    s.set_account(*contract, c);
    let mut p = s.account(to);
    p.balance = p.balance.checked_add(Amount(amount)).ok_or(VmError::Host)?;
    s.set_account(*to, p);
    m.refunded = m.refunded.checked_add(amount).ok_or(VmError::Host)?;
    Ok(())
}

/// Write (`Some`) or delete (`None`) `contract`'s slot `key`, charging `payer` for growth
/// and refunding freed bytes to the slot's recorded payer.
pub(crate) fn set_slot<S: StateWrite>(
    s: &mut S,
    m: &mut DepositMeter,
    payer: &Address,
    contract: &Address,
    key: &[u8],
    value: Option<&[u8]>,
) -> Result<(), VmError> {
    let lk = slot_ledger_key(key);
    let old = read(s, contract, &lk)?;
    if old.is_some() != s.storage(contract, key).is_some() {
        return Err(VmError::Host); // ledger out of sync with storage: fail closed
    }
    let new_amount = match value {
        Some(v) => slot_bytes(key.len(), v.len())
            .and_then(for_bytes)
            .ok_or(VmError::Host)?,
        None => 0,
    };
    let rec = match old {
        None => {
            charge(s, m, payer, contract, new_amount)?;
            Record {
                payer: *payer,
                amount: new_amount,
            }
        }
        Some(r) if new_amount <= r.amount => {
            // Not growing: the original payer keeps the slot and gets the difference.
            refund(
                s,
                m,
                &r.payer,
                contract,
                r.amount.saturating_sub(new_amount),
            )?;
            Record {
                payer: r.payer,
                amount: new_amount,
            }
        }
        Some(r) if r.payer == *payer => {
            charge(s, m, payer, contract, new_amount.saturating_sub(r.amount))?;
            Record {
                payer: *payer,
                amount: new_amount,
            }
        }
        Some(r) => {
            // Growing someone else's slot: refund them in full, the grower pays it all.
            refund(s, m, &r.payer, contract, r.amount)?;
            charge(s, m, payer, contract, new_amount)?;
            Record {
                payer: *payer,
                amount: new_amount,
            }
        }
    };
    let rec = (value.is_some()).then(|| rec.encode());
    s.set_storage(ledger_address(contract), lk, rec);
    s.set_storage(*contract, key.to_vec(), value.map(<[u8]>::to_vec));
    Ok(())
}

/// Lock the code deposit of a new contract from its deployer (never refunded).
pub(crate) fn lock_code<S: StateWrite>(
    s: &mut S,
    m: &mut DepositMeter,
    payer: &Address,
    contract: &Address,
    code_len: usize,
) -> Result<(), VmError> {
    let amount = contract_bytes(code_len)
        .and_then(for_bytes)
        .ok_or(VmError::Host)?;
    charge(s, m, payer, contract, amount)?;
    let rec = Record {
        payer: *payer,
        amount,
    };
    s.set_storage(
        ledger_address(contract),
        CODE_KEY.to_vec(),
        Some(rec.encode()),
    );
    Ok(())
}
