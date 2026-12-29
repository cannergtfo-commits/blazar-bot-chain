//! Holder-staking vault: the native module (id [`crate::modules::VAULT`]) and its
//! per-block hook. SPEC.md §4.8.1; math in `bbc_consensus::vault`.
//!
//! * **Funds** live in the keyless vault account ([`vault_address`]): every staked,
//!   warming and unbonding unit, settled-but-unclaimed rewards (`owed`) and not yet
//!   distributed inflow. Nothing else may move them (T4-3): no transaction may be sent
//!   from, transfer to, or pay the vault; contracts cannot reach this module.
//! * **Records** are protocol storage slots of the vault account, so they are inside the
//!   state root and follow reorgs: the global [`VaultState`] (`state`), one [`Position`]
//!   per staker (`pos/<address>`) and a warm-up queue per maturity height
//!   (`warm/<height BE>`, a list of addresses).
//! * **Per block** [`on_block`] runs **exactly once**, after the block's transactions,
//!   with a consecutive-height guard (it rejects a repeated, skipped or out-of-order
//!   height, R-FE-L1): it first promotes positions whose warm-up ends at this height
//!   (debt set at promotion, so warm-up is never bypassed retroactively), then credits
//!   the block's vault inflow (`VaultAcc::credit`, also on empty blocks: the carry drip
//!   is per call).
//! * **MIN_STAKE:** every stake is `>= MIN_STAKE` and an unstake may not leave a dust
//!   remainder, so each effective position is 0 or `>= MIN_STAKE` and the accumulator's
//!   overflow bound (`bbc_consensus::vault`) holds.

use crate::codec::{Rd, put_u64, put_u128, put_u256};
use bbc_consensus::vault::{MIN_STAKE, VaultAcc, entitlement_scaled, pending, vault_address};
use bbc_state::{StateView, StateWrite};
use bbc_types::{Address, Amount, U256};

/// Vault method ids (consensus-critical).
pub mod methods {
    /// `args = amount u128 LE`. Lock `amount >= MIN_STAKE`; earns after the warm-up.
    pub const STAKE: u32 = 0;
    /// `args = amount u128 LE`. Stop earning now; withdrawable after unbonding.
    pub const UNSTAKE: u32 = 1;
    /// `args = []`. Withdraw matured unbonded funds.
    pub const WITHDRAW: u32 = 2;
    /// `args = []`. Pay out all settled and pending rewards.
    pub const CLAIM: u32 = 3;
}

const KEY_STATE: &[u8] = b"state";
const POS_PREFIX: &[u8] = b"pos/";
const QUEUE_PREFIX: &[u8] = b"warm/";

/// Vault failures. In [`on_block`] they reject the block. In a transaction (review L-1):
/// **stateless** errors (malformed arguments, unknown method, stake below `MIN_STAKE`;
/// see [`check_static`]) and integrity errors (`BadState`, `Overflow`) make it invalid;
/// **state-dependent** errors ([`VaultError::is_state_dependent`]) make it an included,
/// fee-paying failed transaction whose vault effects are rolled back.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    /// Stake below `MIN_STAKE`.
    #[error("stake below MIN_STAKE")]
    BelowMinStake,
    /// Unstake would leave an effective stake in `(0, MIN_STAKE)`.
    #[error("unstake would leave a dust position")]
    DustRemainder,
    /// Unstake larger than the effective stake (or zero).
    #[error("not enough effective stake")]
    NotEnoughStake,
    /// Sender cannot pay the stake.
    #[error("insufficient funds")]
    InsufficientFunds,
    /// Nothing unbonding.
    #[error("nothing to withdraw")]
    NothingToWithdraw,
    /// Unbonding not finished.
    #[error("unbonding not matured")]
    NotMatured,
    /// No rewards.
    #[error("nothing to claim")]
    NothingToClaim,
    /// Malformed arguments.
    #[error("bad arguments")]
    BadArgs,
    /// Unknown method id.
    #[error("unknown vault method")]
    UnknownMethod,
    /// `on_block` called for a height other than last + 1.
    #[error("vault on_block out of order: expected {expected}, got {got}")]
    HeightMismatch {
        /// Height the vault expects next.
        expected: u64,
        /// Height supplied.
        got: u64,
    },
    /// A stored record is malformed or the vault account cannot cover a payout.
    #[error("invalid vault state")]
    BadState,
    /// Arithmetic overflow (fail closed).
    #[error("overflow")]
    Overflow,
}

impl VaultError {
    /// Errors that depend on the sender's current position or balance (nothing to claim,
    /// unbonding not matured, ...): the tx is included as failed and pays its fee.
    pub fn is_state_dependent(&self) -> bool {
        matches!(
            self,
            VaultError::DustRemainder
                | VaultError::NotEnoughStake
                | VaultError::InsufficientFunds
                | VaultError::NothingToWithdraw
                | VaultError::NotMatured
                | VaultError::NothingToClaim
        )
    }
}

/// Checks that need no state: method id, argument shape, `MIN_STAKE`. A tx failing these
/// is invalid (never included).
pub fn check_static(method: u32, args: &[u8]) -> Result<(), VaultError> {
    match method {
        methods::STAKE => {
            if amount_arg(args)? < MIN_STAKE {
                return Err(VaultError::BelowMinStake);
            }
        }
        methods::UNSTAKE => {
            if amount_arg(args)? == 0 {
                return Err(VaultError::BadArgs);
            }
        }
        methods::WITHDRAW | methods::CLAIM => {
            if !args.is_empty() {
                return Err(VaultError::BadArgs);
            }
        }
        _ => return Err(VaultError::UnknownMethod),
    }
    Ok(())
}

/// BBC a vault call moves out of the sender's balance at most (`STAKE` amount); 0 otherwise.
/// Mempool policy only (the node's `max_cost`).
pub fn bbc_outflow_bound(method: u32, args: &[u8]) -> u128 {
    match method {
        methods::STAKE => amount_arg(args).unwrap_or(0),
        _ => 0,
    }
}

/// Global vault record: the accumulator plus the height of the last `on_block`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VaultState {
    /// Reward-per-share accumulator.
    pub acc: VaultAcc,
    /// Height of the last block that ran [`on_block`] (genesis: 0).
    pub height: u64,
}

impl VaultState {
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(104);
        put_u256(&mut v, self.acc.acc_per_share);
        put_u256(&mut v, self.acc.carry_scaled);
        put_u128(&mut v, self.acc.total_effective);
        put_u128(&mut v, self.acc.total_in);
        put_u64(&mut v, self.height);
        v
    }
    fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let s = VaultState {
            acc: VaultAcc {
                acc_per_share: r.u256()?,
                carry_scaled: r.u256()?,
                total_effective: r.u128()?,
                total_in: r.u128()?,
            },
            height: r.u64()?,
        };
        r.done().then_some(s)
    }
}

/// One staker's position.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Position {
    /// Warmed-up stake that earns (0 or `>= MIN_STAKE`).
    pub effective: u128,
    /// `entitlement_scaled(effective, acc)` at the last settlement.
    pub debt_scaled: U256,
    /// Rewards settled into the position but not yet claimed.
    pub owed: u128,
    /// Stake waiting for its warm-up to end.
    pub warming: u128,
    /// Height at which `warming` becomes effective.
    pub warm_at: u64,
    /// Stake in its unbonding delay (earns nothing, cannot move).
    pub unbonding: u128,
    /// Height from which `unbonding` can be withdrawn.
    pub unbond_at: u64,
}

impl Position {
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(112);
        put_u128(&mut v, self.effective);
        put_u256(&mut v, self.debt_scaled);
        put_u128(&mut v, self.owed);
        put_u128(&mut v, self.warming);
        put_u64(&mut v, self.warm_at);
        put_u128(&mut v, self.unbonding);
        put_u64(&mut v, self.unbond_at);
        v
    }
    fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let p = Position {
            effective: r.u128()?,
            debt_scaled: r.u256()?,
            owed: r.u128()?,
            warming: r.u128()?,
            warm_at: r.u64()?,
            unbonding: r.u128()?,
            unbond_at: r.u64()?,
        };
        r.done().then_some(p)
    }
    fn is_empty(&self) -> bool {
        self.effective == 0 && self.owed == 0 && self.warming == 0 && self.unbonding == 0
    }
    /// Move accrued rewards into `owed` and reset the debt to the current entitlement.
    fn settle(&mut self, acc: U256) -> Result<(), VaultError> {
        let p = pending(self.effective, acc, self.debt_scaled).ok_or(VaultError::Overflow)?;
        self.owed = self.owed.checked_add(p).ok_or(VaultError::Overflow)?;
        self.debt_scaled = entitlement_scaled(self.effective, acc).ok_or(VaultError::Overflow)?;
        Ok(())
    }
}

fn pos_key(who: &Address) -> Vec<u8> {
    let mut k = POS_PREFIX.to_vec();
    k.extend_from_slice(&who.0);
    k
}

/// Every staker's position, in address order (R-FM-M1 monitoring and tooling; not
/// consensus). Slots that do not decode are skipped (they cannot exist: every write goes
/// through [`save_position`]). Cost is linear in the number of stakers.
pub fn positions(s: &bbc_state::MemoryState) -> Vec<(Address, Position)> {
    let vault = vault_address();
    s.storage_from(&vault, POS_PREFIX)
        .take_while(|(k, _)| k.starts_with(POS_PREFIX))
        .filter_map(|(k, v)| {
            let a: [u8; 32] = k.get(POS_PREFIX.len()..)?.try_into().ok()?;
            Some((Address(a), Position::decode(v)?))
        })
        .collect()
}

/// One cursor-paged slice of holder-staking positions in ascending address order
/// (read-only RPC helper; not consensus). `after`, when present, is exclusive.
/// Returns `(items, next_cursor)` where `next_cursor` is the last address in `items`
/// iff at least one more position follows.
pub fn positions_page(
    s: &bbc_state::MemoryState,
    after: Option<&Address>,
    limit: usize,
) -> (Vec<(Address, Position)>, Option<Address>) {
    if limit == 0 {
        return (Vec::new(), None);
    }
    let vault = vault_address();
    let start = match after {
        Some(a) => pos_key(a),
        None => POS_PREFIX.to_vec(),
    };
    let mut items = Vec::with_capacity(limit);
    let mut has_more = false;
    for (k, v) in s
        .storage_from(&vault, &start)
        .take_while(|(k, _)| k.starts_with(POS_PREFIX))
    {
        if after.is_some() && k == start.as_slice() {
            continue;
        }
        let Some(raw) = k.get(POS_PREFIX.len()..) else {
            continue;
        };
        let Ok(a) = <[u8; 32]>::try_from(raw) else {
            continue;
        };
        let Some(pos) = Position::decode(v) else {
            continue;
        };
        if items.len() == limit {
            has_more = true;
            break;
        }
        items.push((Address(a), pos));
    }
    let next_cursor = if has_more {
        items.last().map(|(a, _)| *a)
    } else {
        None
    };
    (items, next_cursor)
}

fn queue_key(height: u64) -> Vec<u8> {
    let mut k = QUEUE_PREFIX.to_vec();
    k.extend_from_slice(&height.to_be_bytes());
    k
}

/// Read the global vault record (absent before genesis wrote it: default, height 0).
pub fn load_state<S: StateView>(s: &S) -> Result<VaultState, VaultError> {
    match s.storage(&vault_address(), KEY_STATE) {
        None => Ok(VaultState::default()),
        Some(b) => VaultState::decode(&b).ok_or(VaultError::BadState),
    }
}

fn save_state<S: StateWrite>(s: &mut S, st: &VaultState) {
    s.set_storage(vault_address(), KEY_STATE.to_vec(), Some(st.encode()));
}

/// Write the genesis vault record (height 0, empty accumulator).
pub(crate) fn init_genesis<S: StateWrite>(s: &mut S) {
    save_state(s, &VaultState::default());
}

/// A staker's position (default when absent).
pub fn load_position<S: StateView>(s: &S, who: &Address) -> Result<Position, VaultError> {
    match s.storage(&vault_address(), &pos_key(who)) {
        None => Ok(Position::default()),
        Some(b) => Position::decode(&b).ok_or(VaultError::BadState),
    }
}

fn save_position<S: StateWrite>(s: &mut S, who: &Address, p: &Position) {
    let v = (!p.is_empty()).then(|| p.encode());
    s.set_storage(vault_address(), pos_key(who), v);
}

fn move_native<S: StateWrite>(
    s: &mut S,
    from: &Address,
    to: &Address,
    amount: u128,
    short: VaultError,
) -> Result<(), VaultError> {
    if amount == 0 {
        return Ok(());
    }
    let mut f = s.account(from);
    // Immature coinbase outputs cannot be staked or moved (SPEC §4.6).
    let locked = crate::maturity::locked_at(s, from, crate::maturity::current_height(s));
    match f.balance.checked_sub(Amount(amount)) {
        Some(b) if b.0 >= locked => f.balance = b,
        _ => return Err(short),
    }
    s.set_account(*from, f);
    let mut t = s.account(to);
    t.balance = t
        .balance
        .checked_add(Amount(amount))
        .ok_or(VaultError::Overflow)?;
    s.set_account(*to, t);
    Ok(())
}

fn amount_arg(args: &[u8]) -> Result<u128, VaultError> {
    let a: [u8; 16] = args.try_into().map_err(|_| VaultError::BadArgs)?;
    Ok(u128::from_le_bytes(a))
}

/// Execute one vault method for `who` (the transaction sender) at `height`, with the
/// chain's warm-up and unbonding delays (`ChainParams::vault_*_blocks`, review L-2).
///
/// A new stake starts warming until `height + warmup_blocks`; a **top-up restarts** the
/// warm-up of everything still warming. An unstake moves effective stake to unbonding
/// until `height + unbonding_blocks`; a **second unstake restarts the unbonding** of
/// everything already unbonding (review L-3; self-inflicted, documented in SPEC §4.8.1).
pub fn call<S: StateWrite>(
    s: &mut S,
    who: &Address,
    method: u32,
    args: &[u8],
    height: u64,
    warmup_blocks: u64,
    unbonding_blocks: u64,
) -> Result<(), VaultError> {
    check_static(method, args)?;
    let vault = vault_address();
    let mut st = load_state(s)?;
    let mut pos = load_position(s, who)?;
    match method {
        methods::STAKE => {
            let amount = amount_arg(args)?;
            if amount < MIN_STAKE {
                return Err(VaultError::BelowMinStake);
            }
            move_native(s, who, &vault, amount, VaultError::InsufficientFunds)?;
            let warm_at = height
                .checked_add(warmup_blocks)
                .ok_or(VaultError::Overflow)?;
            pos.warming = pos
                .warming
                .checked_add(amount)
                .ok_or(VaultError::Overflow)?;
            // A top-up restarts the warm-up of everything still warming (conservative:
            // never earlier than the newest stake's own warm-up).
            pos.warm_at = warm_at;
            let qk = queue_key(warm_at);
            let mut q = s.storage(&vault, &qk).unwrap_or_default();
            if !q.as_chunks::<32>().0.contains(&who.0) {
                q.extend_from_slice(&who.0);
                s.set_storage(vault, qk, Some(q));
            }
        }
        methods::UNSTAKE => {
            let amount = amount_arg(args)?;
            if amount == 0 || amount > pos.effective {
                return Err(VaultError::NotEnoughStake);
            }
            let rest = pos.effective.saturating_sub(amount);
            if rest != 0 && rest < MIN_STAKE {
                return Err(VaultError::DustRemainder);
            }
            pos.settle(st.acc.acc_per_share)?;
            pos.effective = rest;
            pos.debt_scaled =
                entitlement_scaled(rest, st.acc.acc_per_share).ok_or(VaultError::Overflow)?;
            st.acc.total_effective = st
                .acc
                .total_effective
                .checked_sub(amount)
                .ok_or(VaultError::BadState)?;
            pos.unbonding = pos
                .unbonding
                .checked_add(amount)
                .ok_or(VaultError::Overflow)?;
            pos.unbond_at = height
                .checked_add(unbonding_blocks)
                .ok_or(VaultError::Overflow)?;
            save_state(s, &st);
        }
        methods::WITHDRAW => {
            if !args.is_empty() {
                return Err(VaultError::BadArgs);
            }
            if pos.unbonding == 0 {
                return Err(VaultError::NothingToWithdraw);
            }
            if height < pos.unbond_at {
                return Err(VaultError::NotMatured);
            }
            let amount = pos.unbonding;
            pos.unbonding = 0;
            move_native(s, &vault, who, amount, VaultError::BadState)?;
        }
        methods::CLAIM => {
            if !args.is_empty() {
                return Err(VaultError::BadArgs);
            }
            pos.settle(st.acc.acc_per_share)?;
            let amount = pos.owed;
            if amount == 0 {
                return Err(VaultError::NothingToClaim);
            }
            pos.owed = 0;
            move_native(s, &vault, who, amount, VaultError::BadState)?;
        }
        _ => return Err(VaultError::UnknownMethod),
    }
    save_position(s, who, &pos);
    Ok(())
}

/// The once-per-block vault hook. Must be called for **every** block, including empty
/// ones, with that block's coinbase `vault_inflow` (already credited to the vault
/// account by execution and settlement). Rejects any height other than last + 1.
pub fn on_block<S: StateWrite>(s: &mut S, inflow: u128, height: u64) -> Result<(), VaultError> {
    let vault = vault_address();
    let mut st = load_state(s)?;
    let expected = st.height.checked_add(1).ok_or(VaultError::Overflow)?;
    if height != expected {
        return Err(VaultError::HeightMismatch {
            expected,
            got: height,
        });
    }
    // 1. Promote stakes whose warm-up ends here, before crediting this block.
    let qk = queue_key(height);
    if let Some(q) = s.storage(&vault, &qk) {
        let (entries, rest) = q.as_chunks::<32>();
        if !rest.is_empty() {
            return Err(VaultError::BadState);
        }
        for c in entries {
            let who = Address(*c);
            let mut pos = load_position(s, &who)?;
            if pos.warming == 0 || pos.warm_at != height {
                continue; // superseded by a later top-up
            }
            pos.settle(st.acc.acc_per_share)?;
            pos.effective = pos
                .effective
                .checked_add(pos.warming)
                .ok_or(VaultError::Overflow)?;
            st.acc.total_effective = st
                .acc
                .total_effective
                .checked_add(pos.warming)
                .ok_or(VaultError::Overflow)?;
            pos.warming = 0;
            pos.debt_scaled = entitlement_scaled(pos.effective, st.acc.acc_per_share)
                .ok_or(VaultError::Overflow)?;
            save_position(s, &who, &pos);
        }
        s.set_storage(vault, qk, None);
    }
    // 2. Credit (drip runs on every call).
    st.acc.credit(inflow).ok_or(VaultError::Overflow)?;
    st.height = height;
    save_state(s, &st);
    Ok(())
}

#[cfg(test)]
mod page_tests {
    use super::*;

    #[test]
    fn positions_page_cursor_and_bounds() {
        let mut s = bbc_state::MemoryState::default();
        let a1 = Address([0x01; 32]);
        let a2 = Address([0x02; 32]);
        let a3 = Address([0x03; 32]);
        for a in [a3, a1, a2] {
            save_position(
                &mut s,
                &a,
                &Position {
                    effective: 100,
                    ..Position::default()
                },
            );
        }
        let (p1, c1) = positions_page(&s, None, 2);
        assert_eq!(p1.len(), 2);
        assert_eq!(p1[0].0, a1);
        assert_eq!(p1[1].0, a2);
        assert_eq!(c1, Some(a2));

        let (p2, c2) = positions_page(&s, c1.as_ref(), 2);
        assert_eq!(p2.len(), 1);
        assert_eq!(p2[0].0, a3);
        assert_eq!(c2, None);

        let (p3, c3) = positions_page(&s, None, 3);
        assert_eq!(p3.len(), 3);
        assert_eq!(c3, None);

        let (p0, c0) = positions_page(&s, None, 0);
        assert!(p0.is_empty());
        assert_eq!(c0, None);
    }
}
