//! Native session channels (module 3, SPEC §7.2; DECISIONS W3-7).
//!
//! Lifecycle: `OPEN` (the opener names 2..=8 key-holding participants and their BBC
//! deposits and pays its own) → every other participant `JOIN`s and pays → **Active**.
//! Before that, any joined participant may `CANCEL` (all deposits refunded).
//!
//! Off-chain, participants co-sign states `(seq, final, balances)` with ML-DSA under
//! context `BBC/v1/channel-state`. The signed message is
//! `H("BBC/v1/channel-state-msg", chain_id ‖ genesis ‖ channel ‖ seq ‖ rules ‖ final ‖ n
//! ‖ balances)`, so a state never verifies on another chain or channel. Balances must sum
//! to the deposits (BBC is conserved; the escrow never pays out more than it holds).
//!
//! Closing: `CLOSE` with a `final` state signed by everyone pays out at once.
//! Otherwise a participant `START_CLOSE`s (with the best stored state, initially the
//! deposits at seq 0) or anyone `SUBMIT_STATE`s a fully co-signed state with a higher
//! seq. The first move into closing opens the dispute window (`close_start`,
//! `deadline = close_start + dispute_blocks`); each higher state submitted while closing
//! moves the deadline to `height + dispute_blocks`, but never past `close_start +
//! 2 × dispute_blocks` (HoS W3-D: a participant holding many intermediate states can no
//! longer delay `SETTLE` by N windows; the honest party ends extensions by submitting the
//! latest state within the first window). A `SUBMIT_STATE` at or after the deadline is
//! refused (`Expired`, PB-09). After the deadline, anyone may `SETTLE` (a watchtower),
//! paying the latest state.
//!
//! Signers are bound at JOIN/OPEN time by a key commitment `H("BBC/v1/channel-key",
//! scheme ‖ pk)` of the participant's then-current account key, so a later key rotation
//! cannot invalidate (or forge) channel states. Contracts hold no key and cannot be
//! participants. On-chain WASM re-execution of a disputed move is **deferred**.
//!
//! Escrowed BBC sits in the module's reserved account; invariant: its balance equals the
//! sum of the deposits of all open channels.

use super::{CHANNELS, Ctx, NativeError, b32, done, gas, key, party, u8_, u64_, u128_};
use crate::codec::{Rd, put_u64, put_u128};
use bbc_crypto::hash::{tagged_hash, tags};
use bbc_crypto::sig::{SigScheme, contexts, verify_signature};
use bbc_state::{StateView, StateWrite};
use bbc_types::Address;

/// Method ids (consensus-critical).
pub mod methods {
    /// `salt[32] ‖ rules[32] ‖ dispute_blocks u64 ‖ n u8 ‖ n × (addr[32] ‖ deposit u128)`
    /// → `channel[32]`. The caller must be a participant.
    pub const OPEN: u32 = 1;
    /// `channel[32]`.
    pub const JOIN: u32 = 2;
    /// `channel[32]` (before Active).
    pub const CANCEL: u32 = 3;
    /// `channel[32] ‖ state ‖ n × sig` with `final = 1`: pay out now.
    pub const CLOSE: u32 = 4;
    /// `channel[32] ‖ state ‖ n × sig`: store a higher-seq state, (re)start the window.
    pub const SUBMIT_STATE: u32 = 5;
    /// `channel[32]`: start the dispute window on the stored state.
    pub const START_CLOSE: u32 = 6;
    /// `channel[32]`: after the window, pay the stored state.
    pub const SETTLE: u32 = 7;
    /// `channel[32]` → channel record.
    pub const INFO: u32 = 8;
}

/// Max participants.
pub const MAX_PARTICIPANTS: usize = 8;
/// Dispute window bounds in blocks (30 s blocks: 10 minutes .. 1 week).
pub const MIN_DISPUTE_BLOCKS: u64 = 20;
/// See [`MIN_DISPUTE_BLOCKS`].
pub const MAX_DISPUTE_BLOCKS: u64 = 20_160;
/// Max public key / signature bytes accepted per signer.
pub const MAX_SIG_PART: usize = 8_192;

/// Waiting for joins.
pub const PHASE_OPENING: u8 = 0;
/// Open for play.
pub const PHASE_ACTIVE: u8 = 1;
/// Dispute window running.
pub const PHASE_CLOSING: u8 = 2;

/// A co-signed off-chain state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// Strictly increasing sequence number.
    pub seq: u64,
    /// Final (cooperative close).
    pub final_: bool,
    /// One balance per participant, in channel order.
    pub balances: Vec<u128>,
}

/// One participant's signature over a [`State`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sig {
    /// Scheme id.
    pub scheme: u8,
    /// Public key (must match the participant's key commitment).
    pub pk: Vec<u8>,
    /// Signature.
    pub sig: Vec<u8>,
}

/// Parsed channel call.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Op {
    Open {
        salt: [u8; 32],
        rules: [u8; 32],
        dispute_blocks: u64,
        parts: Vec<(Address, u128)>,
    },
    Join {
        ch: [u8; 32],
    },
    Cancel {
        ch: [u8; 32],
    },
    Close {
        ch: [u8; 32],
        state: State,
        sigs: Vec<Sig>,
    },
    SubmitState {
        ch: [u8; 32],
        state: State,
        sigs: Vec<Sig>,
    },
    StartClose {
        ch: [u8; 32],
    },
    Settle {
        ch: [u8; 32],
    },
    Info {
        ch: [u8; 32],
    },
}

/// BBC `caller` escrows through `op` at most (its deposit on `OPEN` / `JOIN`); 0 otherwise.
pub(super) fn bbc_outflow_bound<S: StateView>(s: &S, caller: &Address, op: &Op) -> u128 {
    match op {
        Op::Open { parts, .. } => parts
            .iter()
            .filter(|(a, _)| a == caller)
            .fold(0u128, |acc, (_, d)| acc.saturating_add(*d)),
        Op::Join { ch } => load(s, ch).map_or(0, |c| {
            c.parts
                .iter()
                .filter(|p| p.addr == *caller)
                .fold(0u128, |acc, p| acc.saturating_add(p.deposit))
        }),
        _ => 0,
    }
}

fn parse_signed(r: &mut Rd<'_>) -> Result<(State, Vec<Sig>), NativeError> {
    let seq = u64_(r)?;
    let final_ = super::flag(r)?;
    let n = usize::from(u8_(r)?);
    if !(2..=MAX_PARTICIPANTS).contains(&n) {
        return Err(NativeError::BadArgs);
    }
    let mut balances = Vec::with_capacity(n);
    for _ in 0..n {
        balances.push(u128_(r)?);
    }
    let mut sigs = Vec::with_capacity(n);
    for _ in 0..n {
        let scheme = u8_(r)?;
        let pk = r.medium().ok_or(NativeError::BadArgs)?.to_vec();
        let sig = r.medium().ok_or(NativeError::BadArgs)?.to_vec();
        if pk.is_empty() || sig.is_empty() || pk.len() > MAX_SIG_PART || sig.len() > MAX_SIG_PART {
            return Err(NativeError::BadArgs);
        }
        sigs.push(Sig { scheme, pk, sig });
    }
    Ok((
        State {
            seq,
            final_,
            balances,
        },
        sigs,
    ))
}

impl Op {
    /// Parse (stateless).
    pub fn parse(method: u32, args: &[u8]) -> Result<Op, NativeError> {
        let mut r = Rd::new(args);
        let op = match method {
            methods::OPEN => {
                let salt = b32(&mut r)?;
                let rules = b32(&mut r)?;
                let dispute_blocks = u64_(&mut r)?;
                let n = usize::from(u8_(&mut r)?);
                if !(2..=MAX_PARTICIPANTS).contains(&n)
                    || !(MIN_DISPUTE_BLOCKS..=MAX_DISPUTE_BLOCKS).contains(&dispute_blocks)
                {
                    return Err(NativeError::BadArgs);
                }
                let mut parts: Vec<(Address, u128)> = Vec::with_capacity(n);
                let mut total: u128 = 0;
                for _ in 0..n {
                    let a = party(&mut r)?;
                    let d = u128_(&mut r)?;
                    if parts.iter().any(|(p, _)| *p == a) {
                        return Err(NativeError::BadArgs);
                    }
                    total = total.checked_add(d).ok_or(NativeError::BadArgs)?;
                    parts.push((a, d));
                }
                if total == 0 {
                    return Err(NativeError::BadArgs);
                }
                Op::Open {
                    salt,
                    rules,
                    dispute_blocks,
                    parts,
                }
            }
            methods::JOIN => Op::Join { ch: b32(&mut r)? },
            methods::CANCEL => Op::Cancel { ch: b32(&mut r)? },
            methods::CLOSE | methods::SUBMIT_STATE => {
                let ch = b32(&mut r)?;
                let (state, sigs) = parse_signed(&mut r)?;
                if method == methods::CLOSE {
                    if !state.final_ {
                        return Err(NativeError::BadArgs);
                    }
                    Op::Close { ch, state, sigs }
                } else {
                    Op::SubmitState { ch, state, sigs }
                }
            }
            methods::START_CLOSE => Op::StartClose { ch: b32(&mut r)? },
            methods::SETTLE => Op::Settle { ch: b32(&mut r)? },
            methods::INFO => Op::Info { ch: b32(&mut r)? },
            _ => return Err(NativeError::UnknownMethod),
        };
        done(&r)?;
        Ok(op)
    }

    /// Gas (fixed by the parsed size).
    pub fn gas(&self) -> u64 {
        let n = |k: usize| u64::try_from(k).unwrap_or(u64::MAX);
        match self {
            Op::Open { parts, .. } => {
                gas::writes(2).saturating_add(n(parts.len()).saturating_mul(gas::READ))
            }
            Op::Join { .. } | Op::StartClose { .. } => gas::writes(2),
            Op::Cancel { .. } | Op::Settle { .. } => {
                gas::writes(1).saturating_add(n(MAX_PARTICIPANTS).saturating_mul(gas::WRITE))
            }
            Op::Close { sigs, .. } | Op::SubmitState { sigs, .. } => gas::writes(1).saturating_add(
                n(sigs.len()).saturating_mul(gas::VERIFY.saturating_add(gas::WRITE)),
            ),
            Op::Info { .. } => gas::READ,
        }
    }

    /// Execute.
    pub fn exec<S: StateWrite>(&self, ctx: &mut Ctx<'_, S>) -> Result<Vec<u8>, NativeError> {
        let caller = ctx.caller;
        let height = ctx.env.height;
        let escrow = super::module_address(CHANNELS);
        match self {
            Op::Open {
                salt,
                rules,
                dispute_blocks,
                parts,
            } => {
                let id = channel_id(&caller, salt);
                if ctx.get(CHANNELS, &chan_key(&id)).is_some() {
                    return Err(NativeError::Exists);
                }
                if !parts.iter().any(|(a, _)| *a == caller) {
                    return Err(NativeError::Unauthorized);
                }
                let mut ps = Vec::with_capacity(parts.len());
                for (a, d) in parts {
                    ps.push(Participant {
                        addr: *a,
                        key: key_commitment(ctx.state, a)?,
                        deposit: *d,
                        joined: false,
                    });
                }
                let mut c = Channel {
                    phase: PHASE_OPENING,
                    rules: *rules,
                    dispute_blocks: *dispute_blocks,
                    parts: ps,
                    seq: 0,
                    balances: Vec::new(),
                    deadline: 0,
                    close_start: 0,
                };
                join(ctx, &mut c, &caller, &escrow)?;
                ctx.put(CHANNELS, &chan_key(&id), Some(&c.encode()))?;
                Ok(id.to_vec())
            }
            Op::Join { ch } => {
                let mut c = load(ctx.state, ch)?;
                if c.phase != PHASE_OPENING {
                    return Err(NativeError::WrongState);
                }
                join(ctx, &mut c, &caller, &escrow)?;
                ctx.put(CHANNELS, &chan_key(ch), Some(&c.encode()))?;
                Ok(Vec::new())
            }
            Op::Cancel { ch } => {
                let c = load(ctx.state, ch)?;
                if c.phase != PHASE_OPENING {
                    return Err(NativeError::WrongState);
                }
                if !c.parts.iter().any(|p| p.addr == caller && p.joined) {
                    return Err(NativeError::Unauthorized);
                }
                ctx.put(CHANNELS, &chan_key(ch), None)?;
                for p in c.parts.iter().filter(|p| p.joined) {
                    ctx.move_bbc(&escrow, &p.addr, p.deposit)
                        .map_err(|_| NativeError::BadState)?;
                }
                Ok(Vec::new())
            }
            Op::Close { ch, state, sigs } => {
                let c = load(ctx.state, ch)?;
                if c.phase == PHASE_OPENING {
                    return Err(NativeError::WrongState);
                }
                check_state(ctx, ch, &c, state, sigs)?;
                ctx.put(CHANNELS, &chan_key(ch), None)?;
                payout(ctx, &c, &state.balances, &escrow)?;
                Ok(Vec::new())
            }
            Op::SubmitState { ch, state, sigs } => {
                let mut c = load(ctx.state, ch)?;
                if c.phase == PHASE_OPENING {
                    return Err(NativeError::WrongState);
                }
                // PB-09: the dispute window is a window. Once the deadline has passed a
                // higher state is too late (anyone may SETTLE from then on), instead of
                // racing the settle transaction.
                if c.phase == PHASE_CLOSING && height >= c.deadline {
                    return Err(NativeError::Expired);
                }
                check_state(ctx, ch, &c, state, sigs)?;
                c.seq = state.seq;
                c.balances.clone_from(&state.balances);
                let window_end = height
                    .checked_add(c.dispute_blocks)
                    .ok_or(NativeError::Overflow)?;
                if c.phase == PHASE_CLOSING {
                    // Bounded extension (W3-D): at most two windows from the close start,
                    // and never earlier than the current deadline.
                    let cap = c
                        .dispute_blocks
                        .checked_mul(2)
                        .and_then(|w| c.close_start.checked_add(w))
                        .ok_or(NativeError::Overflow)?;
                    c.deadline = c.deadline.max(window_end.min(cap));
                } else {
                    c.phase = PHASE_CLOSING;
                    c.close_start = height;
                    c.deadline = window_end;
                }
                ctx.put(CHANNELS, &chan_key(ch), Some(&c.encode()))?;
                Ok(Vec::new())
            }
            Op::StartClose { ch } => {
                let mut c = load(ctx.state, ch)?;
                if c.phase != PHASE_ACTIVE {
                    return Err(NativeError::WrongState);
                }
                if !c.parts.iter().any(|p| p.addr == caller) {
                    return Err(NativeError::Unauthorized);
                }
                c.phase = PHASE_CLOSING;
                c.close_start = height;
                c.deadline = height
                    .checked_add(c.dispute_blocks)
                    .ok_or(NativeError::Overflow)?;
                ctx.put(CHANNELS, &chan_key(ch), Some(&c.encode()))?;
                Ok(Vec::new())
            }
            Op::Settle { ch } => {
                let c = load(ctx.state, ch)?;
                if c.phase != PHASE_CLOSING {
                    return Err(NativeError::WrongState);
                }
                if height < c.deadline {
                    return Err(NativeError::TooEarly);
                }
                ctx.put(CHANNELS, &chan_key(ch), None)?;
                let b = c.balances.clone();
                payout(ctx, &c, &b, &escrow)?;
                Ok(Vec::new())
            }
            Op::Info { ch } => Ok(load(ctx.state, ch)?.encode()),
        }
    }
}

/// Channel id: `H("BBC/v1/channel-id", opener ‖ salt)`.
pub fn channel_id(opener: &Address, salt: &[u8; 32]) -> [u8; 32] {
    tagged_hash(tags::CHANNEL_ID, &[&opener.0, salt]).0
}

/// Digest a participant signs (FIPS 204 context [`contexts::CHANNEL_STATE`]).
pub fn state_digest(
    chain_id: u32,
    genesis: &[u8; 32],
    ch: &[u8; 32],
    rules: &[u8; 32],
    s: &State,
) -> [u8; 32] {
    let mut bal = Vec::with_capacity(s.balances.len().saturating_mul(16));
    for b in &s.balances {
        put_u128(&mut bal, *b);
    }
    let n = u8::try_from(s.balances.len()).unwrap_or(u8::MAX);
    tagged_hash(
        tags::CHANNEL_STATE_MSG,
        &[
            &chain_id.to_le_bytes(),
            genesis,
            ch,
            &s.seq.to_le_bytes(),
            rules,
            &[u8::from(s.final_), n],
            &bal,
        ],
    )
    .0
}

/// Key commitment `H("BBC/v1/channel-key", scheme ‖ pk)`.
pub fn key_hash(scheme: u8, pk: &[u8]) -> [u8; 32] {
    tagged_hash(tags::CHANNEL_KEY, &[&[scheme], pk]).0
}

fn key_commitment<S: StateView>(s: &S, a: &Address) -> Result<[u8; 32], NativeError> {
    let acct = s.account(a);
    if acct.code_hash.is_some() {
        return Err(NativeError::WrongState);
    }
    let (scheme, pk) = acct.auth_key.ok_or(NativeError::WrongState)?;
    Ok(key_hash(scheme, &pk))
}

fn join<S: StateWrite>(
    ctx: &mut Ctx<'_, S>,
    c: &mut Channel,
    who: &Address,
    escrow: &Address,
) -> Result<(), NativeError> {
    let key = key_commitment(ctx.state, who)?;
    let p = c
        .parts
        .iter_mut()
        .find(|p| p.addr == *who)
        .ok_or(NativeError::Unauthorized)?;
    if p.joined {
        return Err(NativeError::WrongState);
    }
    p.joined = true;
    p.key = key;
    let d = p.deposit;
    ctx.move_bbc(who, escrow, d)?;
    if c.parts.iter().all(|p| p.joined) {
        c.phase = PHASE_ACTIVE;
        c.balances = c.parts.iter().map(|p| p.deposit).collect();
    }
    Ok(())
}

fn check_state<S: StateWrite>(
    ctx: &Ctx<'_, S>,
    ch: &[u8; 32],
    c: &Channel,
    s: &State,
    sigs: &[Sig],
) -> Result<(), NativeError> {
    if s.balances.len() != c.parts.len() || sigs.len() != c.parts.len() {
        return Err(NativeError::WrongState);
    }
    if s.seq <= c.seq {
        return Err(NativeError::Stale);
    }
    let mut sum: u128 = 0;
    for b in &s.balances {
        sum = sum.checked_add(*b).ok_or(NativeError::WrongState)?;
    }
    if sum != c.total()? {
        return Err(NativeError::WrongState);
    }
    let msg = state_digest(ctx.env.chain_id, &ctx.env.genesis_id.0, ch, &c.rules, s);
    for (p, g) in c.parts.iter().zip(sigs) {
        if key_hash(g.scheme, &g.pk) != p.key {
            return Err(NativeError::BadSignature);
        }
        let scheme = SigScheme::from_id(g.scheme).map_err(|_| NativeError::BadSignature)?;
        verify_signature(scheme, &g.pk, &msg, contexts::CHANNEL_STATE, &g.sig)
            .map_err(|_| NativeError::BadSignature)?;
    }
    Ok(())
}

fn payout<S: StateWrite>(
    ctx: &mut Ctx<'_, S>,
    c: &Channel,
    balances: &[u128],
    escrow: &Address,
) -> Result<(), NativeError> {
    for (p, b) in c.parts.iter().zip(balances) {
        ctx.move_bbc(escrow, &p.addr, *b)
            .map_err(|_| NativeError::BadState)?;
    }
    Ok(())
}

/// One participant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Participant {
    /// Account.
    pub addr: Address,
    /// Key commitment (refreshed at JOIN).
    pub key: [u8; 32],
    /// Deposit.
    pub deposit: u128,
    /// Paid in.
    pub joined: bool,
}

/// Channel record.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Channel {
    pub phase: u8,
    pub rules: [u8; 32],
    pub dispute_blocks: u64,
    pub parts: Vec<Participant>,
    /// Seq of the stored state (0 = deposits).
    pub seq: u64,
    /// Stored state balances (empty while opening).
    pub balances: Vec<u128>,
    /// End of the dispute window (closing).
    pub deadline: u64,
    /// Height at which the channel entered closing (0 before). Bounds extensions to
    /// `close_start + 2 × dispute_blocks` (W3-D).
    pub close_start: u64,
}

impl Channel {
    /// Sum of deposits.
    pub fn total(&self) -> Result<u128, NativeError> {
        let mut t: u128 = 0;
        for p in &self.parts {
            t = t.checked_add(p.deposit).ok_or(NativeError::BadState)?;
        }
        Ok(t)
    }
    /// Fixed layout (also the `INFO` return value).
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(64usize.saturating_add(self.parts.len().saturating_mul(97)));
        v.push(self.phase);
        v.extend_from_slice(&self.rules);
        put_u64(&mut v, self.dispute_blocks);
        v.push(u8::try_from(self.parts.len()).unwrap_or(u8::MAX));
        for p in &self.parts {
            v.extend_from_slice(&p.addr.0);
            v.extend_from_slice(&p.key);
            put_u128(&mut v, p.deposit);
            v.push(u8::from(p.joined));
        }
        put_u64(&mut v, self.seq);
        v.push(u8::try_from(self.balances.len()).unwrap_or(u8::MAX));
        for b in &self.balances {
            put_u128(&mut v, *b);
        }
        put_u64(&mut v, self.deadline);
        put_u64(&mut v, self.close_start);
        v
    }
    /// Strict decode.
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let phase = r.u8()?;
        let rules = r.b32()?;
        let dispute_blocks = r.u64()?;
        let n = usize::from(r.u8()?);
        if n > MAX_PARTICIPANTS || phase > PHASE_CLOSING {
            return None;
        }
        let mut parts = Vec::with_capacity(n);
        for _ in 0..n {
            parts.push(Participant {
                addr: Address(r.b32()?),
                key: r.b32()?,
                deposit: r.u128()?,
                joined: match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return None,
                },
            });
        }
        let seq = r.u64()?;
        let m = usize::from(r.u8()?);
        if m > MAX_PARTICIPANTS {
            return None;
        }
        let mut balances = Vec::with_capacity(m);
        for _ in 0..m {
            balances.push(r.u128()?);
        }
        let deadline = r.u64()?;
        let close_start = r.u64()?;
        r.done().then_some(Channel {
            phase,
            rules,
            dispute_blocks,
            parts,
            seq,
            balances,
            deadline,
            close_start,
        })
    }
}

fn chan_key(id: &[u8; 32]) -> Vec<u8> {
    key(&[b"K", id])
}

/// Channel record (`NotFound` if absent).
pub fn load<S: StateView>(s: &S, id: &[u8; 32]) -> Result<Channel, NativeError> {
    let b = s
        .storage(&super::module_address(CHANNELS), &chan_key(id))
        .ok_or(NativeError::NotFound)?;
    Channel::decode(&b).ok_or(NativeError::BadState)
}
