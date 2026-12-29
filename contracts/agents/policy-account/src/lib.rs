//! Spending-policy smart account.
//!
//! Funds sit in this contract. The owner registers agent keys that may pay BBC
//! or call allowlisted contracts, within a per-tx cap, a period cap, and an
//! expiry height. Agents sign with **their own** account keys (`caller`); this
//! is not module 6.
//!
//! When to use which:
//! * **Module 6 session keys** — the agent acts *as the owner account*: same
//!   nonce, consensus-enforced scopes, one-tx revoke. Cannot deploy, touch the
//!   vault, OPEN/JOIN channels, or ACCEPT_OFFER. Prefer this when the agent
//!   should spend from the owner's own address.
//! * **This contract** — funds are isolated; a compromised agent key drains at
//!   most the policy caps, not the owner's EOA. Use when you want a dedicated
//!   pot, contract-call allowlists with value, or a policy the owner can change
//!   without rotating the main key. Session keys cannot call this module's
//!   GRANT path for you; the owner still signs policy updates.
//!
//! Entry points:
//! * `init(owner[32])` once (deployer typically passes their address).
//! * `deposit()` payable (anyone).
//! * `set_agent(agent[32] per_tx u128 period_cap u128 period_blocks u64 expiry u64 allow_any u8)` owner.
//! * `allow(agent[32] target[32])` / `deny(agent[32] target[32])` owner.
//! * `revoke(agent[32])` owner.
//! * `pay(to[32] amount u128)` agent.
//! * `exec(to[32] value u128 entry_len u8 entry args_len u16 args)` agent.
//! * `owner_withdraw(amount u128)` owner, ignores agent caps.
//! * `owner_withdraw_token(token[32] amount u128)` owner, withdraws module-1 tokens.
//! * `agent_of(agent) -> record`.
//!
//! Threats:
//! * T-PA-1 agent exceeds per-tx cap.
//! * T-PA-2 agent exceeds period cap (window = `height / period_blocks`).
//! * T-PA-3 expired agent still spends.
//! * T-PA-4 pay / call a non-allowlisted recipient when `allow_any = 0`.
//! * T-PA-5 stranger calls pay/exec.
//! * T-PA-6 revoked agent spends.
//! * T-PA-7 agent withdraws via owner_withdraw.
//! * T-PA-8 reentrancy on pay: CEI debit of spent-this-period before transfer.
//!
//! Limits: `period_blocks >= 1`; caps of 0 mean nothing is allowed (fail closed);
//! `allow_any` is 0 or 1; max 1 allowlist slot per `(agent, target)` (no unbounded
//! iteration). Adjacent windows can spend up to 2× `period_cap` across a boundary
//! (same caveat as module 6). Owner is immutable after `init` and can always
//! withdraw native BBC or module-1 tokens. WARNING: never allowlist `multicall`
//! or `keeper` in `policy_account`, because `exec` only checks the immediate
//! `to` address and a batch helper can forward calls to non-allowlisted targets.

#![cfg_attr(target_arch = "wasm32", no_std)]

use bbc_agent_common as c;
use bbc_contract_sdk::codec::{Reader, Writer};
use bbc_contract_sdk::storage::{get_array, get_u64, set_u64};
use bbc_contract_sdk::{Addr, Error, Host, Result, Topic, topic};

/// `Deposited(who ‖ amount)`.
pub const DEPOSITED: Topic = topic("Deposited");
/// `AgentSet(agent)`.
pub const AGENT_SET: Topic = topic("AgentSet");
/// `AgentRevoked(agent)`.
pub const AGENT_REVOKED: Topic = topic("AgentRevoked");
/// `Paid(agent ‖ to ‖ amount)`.
pub const PAID: Topic = topic("Paid");
/// `Executed(agent ‖ to ‖ value)`.
pub const EXECUTED: Topic = topic("Executed");
/// `OwnerWithdraw(amount)`.
pub const OWNER_WITHDRAW: Topic = topic("OwnerWithdraw");
/// `OwnerWithdrawToken(token ‖ amount)`.
pub const OWNER_WITHDRAW_TOKEN: Topic = topic("OwnerWithdrawToken");

const K_OWNER: &[u8] = b"O";
/// Agent policy record length.
pub const POLICY_LEN: usize = 16 + 16 + 8 + 8 + 1 + 16 + 8;

/// Stored policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Per-tx cap.
    pub per_tx: u128,
    /// Period cap.
    pub period_cap: u128,
    /// Period length in blocks.
    pub period_blocks: u64,
    /// Last valid height (inclusive).
    pub expiry: u64,
    /// 1 = any recipient.
    pub allow_any: u8,
    /// Spent in `window`.
    pub spent: u128,
    /// Window id (`height / period_blocks`).
    pub window: u64,
}

impl Policy {
    fn encode(&self) -> Result<[u8; POLICY_LEN]> {
        let mut out = [0u8; POLICY_LEN];
        let mut w = Writer::new(&mut out);
        w.u128(self.per_tx)?;
        w.u128(self.period_cap)?;
        w.u64(self.period_blocks)?;
        w.u64(self.expiry)?;
        w.u8(self.allow_any)?;
        w.u128(self.spent)?;
        w.u64(self.window)?;
        Ok(out)
    }
    fn decode(b: &[u8]) -> Result<Policy> {
        let mut r = Reader::new(b);
        let p = Policy {
            per_tx: r.u128()?,
            period_cap: r.u128()?,
            period_blocks: r.u64()?,
            expiry: r.u64()?,
            allow_any: r.u8()?,
            spent: r.u128()?,
            window: r.u64()?,
        };
        r.finish()?;
        Ok(p)
    }
}

fn owner(h: &impl Host) -> Result<Addr> {
    get_array::<32>(h, K_OWNER)?.ok_or(Error::InvalidState)
}
fn policy_key(a: &Addr) -> Result<[u8; 33]> {
    c::skey(b'A', &[a])
}
fn epoch_key(agent: &Addr) -> Result<[u8; 33]> {
    c::skey(b'E', &[agent])
}
fn allow_key(agent: &Addr, epoch: u64, target: &Addr) -> Result<[u8; 73]> {
    c::skey(b'L', &[agent, &epoch.to_le_bytes(), target])
}

fn require_owner(h: &impl Host) -> Result<()> {
    if h.caller() != owner(h)? {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

fn load_policy(h: &impl Host, agent: &Addr) -> Result<Policy> {
    Policy::decode(&c::load::<POLICY_LEN>(h, &policy_key(agent)?)?)
}

fn charge(h: &mut impl Host, agent: &Addr, amount: u128, target: &Addr) -> Result<Policy> {
    let mut p = load_policy(h, agent)?;
    if h.block_height() > p.expiry {
        return Err(Error::Unauthorized);
    }
    // PA-1 / R2-PA-1: a zero `per_tx` or a zero `period_cap` fails closed for all
    // agent actions, including a value=0 exec.
    if p.per_tx == 0 || p.period_cap == 0 {
        return Err(Error::Unauthorized);
    }
    if amount > p.per_tx {
        return Err(Error::Insufficient);
    }
    if p.allow_any == 0 {
        let epoch = get_u64(h, &epoch_key(agent)?)?;
        match get_array::<1>(h, &allow_key(agent, epoch, target)?)? {
            Some([1]) => {}
            _ => return Err(Error::Unauthorized),
        }
    }
    let window = h
        .block_height()
        .checked_div(p.period_blocks)
        .ok_or(Error::Overflow)?;
    if window != p.window {
        p.window = window;
        p.spent = 0;
    }
    let next = p.spent.checked_add(amount).ok_or(Error::Overflow)?;
    if next > p.period_cap {
        return Err(Error::Insufficient);
    }
    p.spent = next;
    h.storage_write(&policy_key(agent)?, &p.encode()?);
    Ok(p)
}

/// `init(owner)`.
pub fn init(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    if get_array::<32>(h, K_OWNER)?.is_some() {
        return Err(Error::AlreadyExists);
    }
    let (buf, n) = c::args::<32>(h)?;
    let mut r = c::reader(&buf, n)?;
    let o = r.addr()?;
    r.finish()?;
    c::check_party(h, &o)?;
    h.storage_write(K_OWNER, &o);
    Ok(())
}

/// `deposit()` payable.
pub fn deposit(h: &mut impl Host) -> Result<()> {
    let _ = owner(h)?;
    if h.value() == 0 {
        return Err(Error::InvalidArgument);
    }
    c::emit_parts::<48>(h, &DEPOSITED, &[&h.caller(), &h.value().to_le_bytes()])
}

/// `set_agent(...)`.
pub fn set_agent(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    require_owner(h)?;
    let (buf, n) = c::args::<{ 32 + 16 + 16 + 8 + 8 + 1 }>(h)?;
    let mut r = c::reader(&buf, n)?;
    let agent = r.addr()?;
    let per_tx = r.u128()?;
    let period_cap = r.u128()?;
    let period_blocks = r.u64()?;
    let expiry = r.u64()?;
    let allow_any = r.u8()?;
    r.finish()?;
    c::check_party(h, &agent)?;
    if period_blocks == 0 || allow_any > 1 {
        return Err(Error::InvalidArgument);
    }
    let cur_window = h
        .block_height()
        .checked_div(period_blocks)
        .ok_or(Error::Overflow)?;
    let (spent, window) = match get_array::<POLICY_LEN>(h, &policy_key(&agent)?)? {
        Some(raw) => {
            let old = Policy::decode(&raw)?;
            let old_cur = h
                .block_height()
                .checked_div(old.period_blocks)
                .ok_or(Error::Overflow)?;
            if old.window == old_cur {
                (old.spent, cur_window)
            } else {
                (0, cur_window)
            }
        }
        None => (0, cur_window),
    };
    let p = Policy {
        per_tx,
        period_cap,
        period_blocks,
        expiry,
        allow_any,
        spent,
        window,
    };
    h.storage_write(&policy_key(&agent)?, &p.encode()?);
    c::emit_parts::<32>(h, &AGENT_SET, &[&agent])
}

fn allow_flag(h: &mut impl Host, on: bool) -> Result<()> {
    c::no_value(h)?;
    require_owner(h)?;
    let (buf, n) = c::args::<64>(h)?;
    let mut r = c::reader(&buf, n)?;
    let agent = r.addr()?;
    let target = r.addr()?;
    r.finish()?;
    if on {
        c::check_party(h, &target)?;
    }
    let epoch = get_u64(h, &epoch_key(&agent)?)?;
    let k = allow_key(&agent, epoch, &target)?;
    if on {
        h.storage_write(&k, &[1]);
    } else {
        h.storage_remove(&k);
    }
    Ok(())
}

/// `allow(agent, target)`.
pub fn allow(h: &mut impl Host) -> Result<()> {
    allow_flag(h, true)
}
/// `deny(agent, target)`.
pub fn deny(h: &mut impl Host) -> Result<()> {
    allow_flag(h, false)
}

/// `revoke(agent)`.
pub fn revoke(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    require_owner(h)?;
    let (buf, n) = c::args::<32>(h)?;
    let mut r = c::reader(&buf, n)?;
    let agent = r.addr()?;
    r.finish()?;
    h.storage_remove(&policy_key(&agent)?);
    let ek = epoch_key(&agent)?;
    let next_epoch = get_u64(h, &ek)?.checked_add(1).ok_or(Error::Overflow)?;
    set_u64(h, &ek, next_epoch);
    c::emit_parts::<32>(h, &AGENT_REVOKED, &[&agent])
}

/// `pay(to, amount)`.
pub fn pay(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<48>(h)?;
    let mut r = c::reader(&buf, n)?;
    let to = r.addr()?;
    let amount = r.u128()?;
    r.finish()?;
    c::check_party(h, &to)?;
    if amount == 0 {
        return Err(Error::InvalidArgument);
    }
    let agent = h.caller();
    charge(h, &agent, amount, &to)?;
    c::emit_parts::<80>(h, &PAID, &[&agent, &to, &amount.to_le_bytes()])?;
    h.transfer(&to, amount)
}

/// `exec(...)`.
pub fn exec(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let mut buf = [0u8; 2048];
    let n = h.input(&mut buf)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let to = r.addr()?;
    let value = r.u128()?;
    let entry_len = r.u8()?;
    let entry = r.take(usize::from(entry_len))?;
    let args_len = u16::from_le_bytes([r.u8()?, r.u8()?]);
    let args = r.take(usize::from(args_len))?;
    r.finish()?;
    c::check_party(h, &to)?;
    if entry_len == 0 {
        return Err(Error::InvalidArgument);
    }
    let agent = h.caller();
    charge(h, &agent, value, &to)?;
    c::emit_parts::<80>(h, &EXECUTED, &[&agent, &to, &value.to_le_bytes()])?;
    h.call(&to, value, entry, args, 0)?;
    let mut ret = [0u8; 2048];
    if let Ok(rn) = h.return_data(&mut ret)
        && rn > 0
        && let Some(slice) = ret.get(..rn)
    {
        h.set_return(slice);
    }
    Ok(())
}

/// `owner_withdraw(amount)`.
pub fn owner_withdraw(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    require_owner(h)?;
    let (buf, n) = c::args::<16>(h)?;
    let mut r = c::reader(&buf, n)?;
    let amount = r.u128()?;
    r.finish()?;
    if amount == 0 {
        return Err(Error::InvalidArgument);
    }
    let o = owner(h)?;
    c::emit_parts::<16>(h, &OWNER_WITHDRAW, &[&amount.to_le_bytes()])?;
    h.transfer(&o, amount)
}

/// `owner_withdraw_token(token[32], amount u128)`: recover module-1 tokens held by this account.
pub fn owner_withdraw_token(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    require_owner(h)?;
    let (buf, n) = c::args::<48>(h)?;
    let mut r = c::reader(&buf, n)?;
    let token = r.addr()?;
    let amount = r.u128()?;
    r.finish()?;
    if token == c::ZERO || amount == 0 {
        return Err(Error::InvalidArgument);
    }
    let o = owner(h)?;
    c::emit_parts::<48>(h, &OWNER_WITHDRAW_TOKEN, &[&token, &amount.to_le_bytes()])?;
    c::push_token(h, &token, &o, amount)
}

/// `agent_of(agent) -> policy`.
pub fn agent_of(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<32>(h)?;
    let mut r = c::reader(&buf, n)?;
    let agent = r.addr()?;
    r.finish()?;
    h.set_return(&load_policy(h, &agent)?.encode()?);
    Ok(())
}

#[cfg(target_arch = "wasm32")]
bbc_contract_env::export!(
    init,
    deposit,
    set_agent,
    allow,
    deny,
    revoke,
    pay,
    exec,
    owner_withdraw,
    owner_withdraw_token,
    agent_of
);

#[cfg(test)]
mod tests;
