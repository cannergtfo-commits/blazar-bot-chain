//! Session keys: the native auth module (id [`crate::modules::AUTH`] = 6; SPEC §6, §6.1
//! item 4; DECISIONS W3-9). Transactions only; contracts cannot reach it.
//!
//! * **GRANT** (method 1, signed by the account key): register a delegated key for the
//!   sender with an **expiry height**, a **use count**, a **spend cap per period** and an
//!   **allowlist** of scopes (`Contract(addr)`, `Module(module, method)` for modules 1-4,
//!   `Recipient(addr)` for plain transfers). `id = H("BBC/v1/session-id", account ‖ salt)`.
//! * **REVOKE** (method 2, account key): delete it at once (one transaction).
//! * **EXECUTE** (method 3): `session_id[32] ‖ inner Action` signed by the **session key**
//!   over the normal signing message with the FIPS 204 context `BBC/v1/session-tx` (never
//!   `BBC/v1/tx`), witness without a public key. The account nonce is shared, so replay
//!   protection is the account's. Before anything executes, consensus checks the record:
//!   not expired, uses left, inner action in scope, and the worst-case spend
//!   `value + gas_limit · max_fee_per_gas + max_storage_deposit` fits the period's
//!   remaining cap. Any failure makes the tx **invalid** (never included, no fee taken
//!   from the account). An included tx consumes one use and its worst-case spend even if
//!   its action then fails.
//! * **Never in scope** (no escalation): key rotation, deploys, the vault, this module,
//!   nested EXECUTE, and native methods that can move the account's BBC outside `value`
//!   (channel OPEN/JOIN, NFT ACCEPT_OFFER, and NFT OFFER giving BBC).
//! * **Native counterparties and token amounts** (review W3-B): every `to` / `spender` /
//!   `taker` / `locker` (and frozen account) of an in-scope native call must be the
//!   account itself or an allowed `Recipient(addr)`; an open offer (taker 0) never is. Any
//!   token amount the call moves out of, approves from, burns from or offers from the
//!   account counts against a per-period `TokenCap(token, cap)` scope; without one the
//!   token can't be touched. Token MINT counts against the same cap (review R2-2).
//! * **Item amounts** (review R2-1): every item unit a call mints, transfers, burns or
//!   offers from the account counts against a per-period `ItemCap(collection, cap)`
//!   scope (all ids of the collection together); LOCK needs one too. Without it the
//!   collection can't be touched.
//! * **REVOKE kills the key, not what it did** (review R2-3): offers, approvals and locks
//!   made through the session stay live; the account (or its wallet) cancels them with
//!   CANCEL_OFFER / APPROVE 0 / waiting out or asking the locker to UNLOCK.
//! * Record `G‖account‖id` in the module's reserved account; the account's storage
//!   deposit pays for it. REVOKE replaces it with a one-byte tombstone (review W3-E,
//!   refunding the rest), so a revoked id can never be granted again.

use crate::codec::{Rd, put_medium, put_u64, put_u128};
use crate::deposit::{self, DepositMeter};
use crate::native::{self, NativeError, module_address};
use bbc_consensus::is_reserved_address;
use bbc_crypto::hash::{tagged_hash, tags};
use bbc_crypto::keys::PublicKey;
use bbc_crypto::sig::{SigScheme, contexts, verify_signature};
use bbc_state::{StateView, StateWrite};
use bbc_types::encode::Canonical;
use bbc_types::{Action, Address, SignedTx};

/// Module id.
pub const AUTH: u32 = 6;

/// Method ids (consensus-critical).
pub mod methods {
    /// `salt[32] ‖ scheme u8 ‖ pk(u16) ‖ expires_at u64 ‖ uses u32 ‖ period_blocks u64 ‖
    /// period_cap u128 ‖ n u8 ‖ n × scope` → `session_id[32]`.
    pub const GRANT: u32 = 1;
    /// `session_id[32]`.
    pub const REVOKE: u32 = 2;
    /// `session_id[32] ‖ inner Action (canonical)`.
    pub const EXECUTE: u32 = 3;
    /// Same as GRANT plus `max_fee_per_gas u128` after the scopes (agent fork).
    /// `0` is rejected (fail closed). Scope tag 6 (`ContractEntry`) is allowed.
    pub const GRANT_EXT: u32 = 4;
}

/// Max scopes per session.
pub const MAX_SCOPES: usize = 16;

/// Native methods that can move the caller's BBC outside a tx `value`: never grantable.
pub const FORBIDDEN_METHODS: &[(u32, u32)] = &[
    (native::CHANNELS, native::channels::methods::OPEN),
    (native::CHANNELS, native::channels::methods::JOIN),
    (native::NFTS, native::nfts::methods::ACCEPT_OFFER),
];

/// Session-key failures. All make the transaction invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SessionError {
    /// Malformed arguments.
    #[error("bad arguments")]
    BadArgs,
    /// Unknown method.
    #[error("unknown method")]
    UnknownMethod,
    /// No such session (never granted, or revoked).
    #[error("unknown or revoked session")]
    NotFound,
    /// Session id already in use.
    #[error("session exists")]
    Exists,
    /// Past the expiry height.
    #[error("session expired")]
    Expired,
    /// No uses left.
    #[error("session has no uses left")]
    NoUsesLeft,
    /// Inner action not in the allowlist (or never allowed).
    #[error("action outside the session scope")]
    OutOfScope,
    /// Worst-case spend above the remaining period cap.
    #[error("session spend cap exceeded")]
    CapExceeded,
    /// Session key unusable (bad encoding, inactive scheme, equals the account key).
    #[error("bad session key")]
    BadKey,
    /// The witness is wrong for a session transaction (carries a key, wrong scheme) or the
    /// account has no registered key.
    #[error("bad session witness")]
    BadWitness,
    /// Session signature does not verify.
    #[error("bad session signature")]
    BadSignature,
    /// `max_fee_per_gas` of the tx is above the session ceiling.
    #[error("session max fee exceeded")]
    FeeTooHigh,
    /// GRANT_EXT / ContractEntry used before the agent fork.
    #[error("session extension requires the agent fork")]
    NeedsFork,
    /// Malformed stored record (fail closed).
    #[error("invalid session state")]
    BadState,
}

/// One allowlist entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    /// `1 ‖ addr`: `CallContract` to this contract.
    Contract(Address),
    /// `2 ‖ module u32 ‖ method u32`: this native method (modules 1-4).
    Module(u32, u32),
    /// `3 ‖ addr`: an allowed counterparty: the recipient of a plain `Transfer`, and the
    /// `to` / `spender` / `taker` / `locker` of a native token or item method (review
    /// W3-B). The account itself is always an allowed counterparty.
    Recipient(Address),
    /// `4 ‖ token[32] ‖ cap u128`: the native token amount the session may move out of,
    /// approve from, burn from or offer from the account per period (review W3-B). A
    /// session without a `TokenCap` for a token can't touch that token's balance.
    TokenCap([u8; 32], u128),
    /// `5 ‖ collection[32] ‖ cap u128`: the item units (all ids of the collection) the
    /// session may mint, transfer, burn or offer per period (review R2-1). A session
    /// without an `ItemCap` for a collection can't touch its items.
    ItemCap([u8; 32], u128),
    /// `6 ‖ addr[32] ‖ entry (u8 len ‖ bytes)`: `CallContract` to this contract and
    /// entry only (agent fork). A `Contract(addr)` scope still allows every entry.
    ContractEntry(Address, Vec<u8>),
}

impl Scope {
    fn parse(r: &mut Rd<'_>) -> Option<Scope> {
        Some(match r.u8()? {
            1 => Scope::Contract(Address(r.b32()?)),
            2 => {
                let m = u32::from_le_bytes(r.bytes(4)?.try_into().ok()?);
                let f = u32::from_le_bytes(r.bytes(4)?.try_into().ok()?);
                Scope::Module(m, f)
            }
            3 => Scope::Recipient(Address(r.b32()?)),
            4 => Scope::TokenCap(r.b32()?, r.u128()?),
            5 => Scope::ItemCap(r.b32()?, r.u128()?),
            6 => {
                let addr = Address(r.b32()?);
                let n = usize::from(r.u8()?);
                if n == 0 || n > 64 {
                    return None;
                }
                let entry = r.bytes(n)?.to_vec();
                if !entry
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
                {
                    return None;
                }
                Scope::ContractEntry(addr, entry)
            }
            _ => return None,
        })
    }
    fn encode(&self, v: &mut Vec<u8>) {
        match self {
            Scope::Contract(a) => {
                v.push(1);
                v.extend_from_slice(&a.0);
            }
            Scope::Module(m, f) => {
                v.push(2);
                v.extend_from_slice(&m.to_le_bytes());
                v.extend_from_slice(&f.to_le_bytes());
            }
            Scope::Recipient(a) => {
                v.push(3);
                v.extend_from_slice(&a.0);
            }
            Scope::TokenCap(id, cap) => {
                v.push(4);
                v.extend_from_slice(id);
                put_u128(v, *cap);
            }
            Scope::ItemCap(coll, cap) => {
                v.push(5);
                v.extend_from_slice(coll);
                put_u128(v, *cap);
            }
            Scope::ContractEntry(a, entry) => {
                v.push(6);
                v.extend_from_slice(&a.0);
                v.push(u8::try_from(entry.len()).unwrap_or(u8::MAX));
                v.extend_from_slice(entry);
            }
        }
    }
    fn valid(&self) -> bool {
        match self {
            Scope::Contract(a) | Scope::Recipient(a) => {
                *a != Address([0; 32]) && !is_reserved_address(a)
            }
            Scope::ContractEntry(a, entry) => {
                *a != Address([0; 32])
                    && !is_reserved_address(a)
                    && !entry.is_empty()
                    && entry.len() <= 64
                    && entry
                        .iter()
                        .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
            }
            Scope::Module(m, f) => {
                (native::TOKENS..=native::AGENTS).contains(m)
                    && !FORBIDDEN_METHODS.contains(&(*m, *f))
            }
            Scope::TokenCap(_, cap) | Scope::ItemCap(_, cap) => *cap > 0,
        }
    }
}

/// A session record.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Session {
    pub scheme: u8,
    pub pk: Vec<u8>,
    pub expires_at: u64,
    pub uses_left: u32,
    pub period_blocks: u64,
    pub period_cap: u128,
    pub period_index: u64,
    pub spent: u128,
    pub scopes: Vec<Scope>,
    /// Amounts used this period, one per `TokenCap` / `ItemCap` scope (in scope order).
    pub cap_spent: Vec<u128>,
    /// Ceiling on `tx.max_fee_per_gas`. [`u128::MAX`] means no extra ceiling (v1 GRANT).
    pub max_fee_per_gas: u128,
}

/// What a cap scope limits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CapKey {
    Token([u8; 32]),
    Items([u8; 32]),
}

fn cap_of(s: &Scope) -> Option<(CapKey, u128)> {
    match s {
        Scope::TokenCap(t, c) => Some((CapKey::Token(*t), *c)),
        Scope::ItemCap(k, c) => Some((CapKey::Items(*k), *c)),
        _ => None,
    }
}

fn cap_count(scopes: &[Scope]) -> usize {
    scopes.iter().filter(|s| cap_of(s).is_some()).count()
}

impl Session {
    /// Fixed layout.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(self.pk.len().saturating_add(128));
        v.push(self.scheme);
        put_medium(&mut v, &self.pk);
        put_u64(&mut v, self.expires_at);
        v.extend_from_slice(&self.uses_left.to_le_bytes());
        put_u64(&mut v, self.period_blocks);
        put_u128(&mut v, self.period_cap);
        put_u64(&mut v, self.period_index);
        put_u128(&mut v, self.spent);
        v.push(u8::try_from(self.scopes.len()).unwrap_or(u8::MAX));
        for s in &self.scopes {
            s.encode(&mut v);
        }
        for t in &self.cap_spent {
            put_u128(&mut v, *t);
        }
        if self.max_fee_per_gas != u128::MAX
            || self
                .scopes
                .iter()
                .any(|s| matches!(s, Scope::ContractEntry(..)))
        {
            put_u128(&mut v, self.max_fee_per_gas);
        }
        v
    }
    /// Strict decode.
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let scheme = r.u8()?;
        let pk = r.medium()?.to_vec();
        let expires_at = r.u64()?;
        let uses_left = u32::from_le_bytes(r.bytes(4)?.try_into().ok()?);
        let period_blocks = r.u64()?;
        let period_cap = r.u128()?;
        let period_index = r.u64()?;
        let spent = r.u128()?;
        let n = usize::from(r.u8()?);
        if n == 0 || n > MAX_SCOPES {
            return None;
        }
        let mut scopes = Vec::with_capacity(n);
        for _ in 0..n {
            scopes.push(Scope::parse(&mut r)?);
        }
        let cap_spent = (0..cap_count(&scopes))
            .map(|_| r.u128())
            .collect::<Option<Vec<_>>>()?;
        let needs_ext = scopes.iter().any(|s| matches!(s, Scope::ContractEntry(..)));
        let max_fee_per_gas = if r.remaining() == 16 {
            r.u128()?
        } else if needs_ext {
            return None;
        } else {
            u128::MAX
        };
        r.done().then_some(Session {
            scheme,
            pk,
            expires_at,
            uses_left,
            period_blocks,
            period_cap,
            period_index,
            spent,
            scopes,
            cap_spent,
            max_fee_per_gas,
        })
    }
}

/// Session id.
pub fn session_id(account: &Address, salt: &[u8; 32]) -> [u8; 32] {
    tagged_hash(tags::SESSION_ID, &[&account.0, salt]).0
}

fn record_key(account: &Address, id: &[u8; 32]) -> Vec<u8> {
    let mut k = Vec::with_capacity(65);
    k.push(b'G');
    k.extend_from_slice(&account.0);
    k.extend_from_slice(id);
    k
}

/// Value left in a revoked session's slot (review W3-E): the id stays taken forever, so a
/// GRANT with the same salt can't revive old signed EXECUTEs. One byte, and never a
/// valid record (a record starts with an active scheme id, which is never 0).
pub const TOMBSTONE: &[u8] = &[0];

/// Stored live session (`None` if never granted or revoked).
pub fn load<S: StateView>(
    s: &S,
    account: &Address,
    id: &[u8; 32],
) -> Result<Option<Session>, SessionError> {
    match s.storage(&module_address(AUTH), &record_key(account, id)) {
        None => Ok(None),
        Some(b) if b.as_slice() == TOMBSTONE => Ok(None),
        Some(b) => Session::decode(&b).ok_or(SessionError::BadState).map(Some),
    }
}

/// Whether `id` was revoked under `account` (its slot holds the tombstone).
pub fn is_revoked<S: StateView>(s: &S, account: &Address, id: &[u8; 32]) -> bool {
    s.storage(&module_address(AUTH), &record_key(account, id))
        .is_some_and(|b| b.as_slice() == TOMBSTONE)
}

/// A parsed GRANT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    salt: [u8; 32],
    session: Session,
}

/// Parsed auth-module call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Call {
    /// GRANT.
    Grant(Box<Grant>),
    /// REVOKE.
    Revoke([u8; 32]),
    /// EXECUTE `(session id, inner action)`.
    Execute([u8; 32], Box<Action>),
}

/// Parse a module-6 call completely (stateless).
pub fn parse(method: u32, args: &[u8]) -> Result<Call, SessionError> {
    let mut r = Rd::new(args);
    let bad = SessionError::BadArgs;
    let c = match method {
        methods::GRANT | methods::GRANT_EXT => {
            let ext = method == methods::GRANT_EXT;
            let salt = r.b32().ok_or(bad.clone())?;
            let scheme = r.u8().ok_or(bad.clone())?;
            let pk = r.medium().ok_or(bad.clone())?.to_vec();
            let expires_at = r.u64().ok_or(bad.clone())?;
            let uses_left = u32::from_le_bytes(
                r.bytes(4)
                    .ok_or(bad.clone())?
                    .try_into()
                    .map_err(|_| bad.clone())?,
            );
            let period_blocks = r.u64().ok_or(bad.clone())?;
            let period_cap = r.u128().ok_or(bad.clone())?;
            let n = usize::from(r.u8().ok_or(bad.clone())?);
            if n == 0 || n > MAX_SCOPES || uses_left == 0 || period_blocks == 0 || period_cap == 0 {
                return Err(bad);
            }
            let mut scopes: Vec<Scope> = Vec::with_capacity(n);
            for _ in 0..n {
                let s = Scope::parse(&mut r).ok_or(bad.clone())?;
                if !ext && matches!(s, Scope::ContractEntry(..)) {
                    return Err(bad);
                }
                let key = cap_of(&s).map(|(k, _)| k);
                let dup_token = |x: &Scope| key.is_some() && cap_of(x).map(|(k, _)| k) == key;
                if !s.valid() || scopes.contains(&s) || scopes.iter().any(dup_token) {
                    return Err(bad);
                }
                scopes.push(s);
            }
            let max_fee_per_gas = if ext {
                let m = r.u128().ok_or(bad.clone())?;
                if m == 0 {
                    return Err(bad);
                }
                m
            } else {
                u128::MAX
            };
            let cap_spent = vec![0; cap_count(&scopes)];
            let key = PublicKey::from_wire(scheme, pk.clone()).map_err(|_| SessionError::BadKey)?;
            if !key.scheme().is_active() {
                return Err(SessionError::BadKey);
            }
            Call::Grant(Box::new(Grant {
                salt,
                session: Session {
                    scheme,
                    pk,
                    expires_at,
                    uses_left,
                    period_blocks,
                    period_cap,
                    period_index: 0,
                    spent: 0,
                    scopes,
                    cap_spent,
                    max_fee_per_gas,
                },
            }))
        }
        methods::REVOKE => Call::Revoke(r.b32().ok_or(bad.clone())?),
        methods::EXECUTE => {
            let id = r.b32().ok_or(bad.clone())?;
            let rest = r.bytes(args.len().saturating_sub(32)).ok_or(bad.clone())?;
            let inner = Action::from_canonical_bytes(rest).map_err(|_| bad.clone())?;
            static_scope(&inner)?;
            Call::Execute(id, Box::new(inner))
        }
        _ => return Err(SessionError::UnknownMethod),
    };
    if !r.done() {
        return Err(bad);
    }
    Ok(c)
}

/// Inner actions a session can never perform, whatever its allowlist.
fn static_scope(a: &Action) -> Result<(), SessionError> {
    match a {
        Action::Transfer { .. } | Action::CallContract { .. } => Ok(()),
        Action::Batch { actions } => {
            if actions.is_empty() {
                return Err(SessionError::OutOfScope);
            }
            for inner in actions {
                static_scope(inner)?;
            }
            Ok(())
        }
        Action::DelayUntil { inner, .. } => static_scope(inner),
        Action::Sponsored { .. } | Action::RotateKey { .. } | Action::DeployContract { .. } => {
            Err(SessionError::OutOfScope)
        }
        Action::Native {
            module,
            method,
            args,
        } if (native::TOKENS..=native::AGENTS).contains(module) => {
            if FORBIDDEN_METHODS.contains(&(*module, *method)) {
                return Err(SessionError::OutOfScope);
            }
            // The inner call must itself parse (else the tx would be invalid anyway).
            let op =
                native::Op::parse(*module, *method, args).map_err(|_| SessionError::BadArgs)?;
            if let native::Op::Nfts(native::nfts::Op::Offer {
                give: native::nfts::Asset::Bbc { .. },
                ..
            }) = op
            {
                return Err(SessionError::OutOfScope);
            }
            Ok(())
        }
        _ => Err(SessionError::OutOfScope),
    }
}

/// Counterparties and token outflows of a native call made by `account` (review W3-B).
#[derive(Default)]
struct Effects {
    parties: Vec<Address>,
    /// Amounts counted against cap scopes (an amount of 0 still needs the scope).
    caps: Vec<(CapKey, u128)>,
}

fn effects(account: &Address, op: &native::Op) -> Effects {
    use native::nfts::{Asset, Op as N};
    use native::tokens::Op as T;
    let mut e = Effects::default();
    let tok = |e: &mut Effects, id: &[u8; 32], amount: u128| {
        e.caps.push((CapKey::Token(*id), amount));
    };
    let item = |e: &mut Effects, coll: &[u8; 32], amount: u128| {
        e.caps.push((CapKey::Items(*coll), amount));
    };
    match op {
        native::Op::Tokens(t) => match t {
            T::Mint { id, to, amount } => {
                e.parties.push(*to);
                tok(&mut e, id, *amount);
            }
            T::Burn { id, amount } => tok(&mut e, id, *amount),
            T::Transfer { id, to, amount } => {
                e.parties.push(*to);
                tok(&mut e, id, *amount);
            }
            T::Approve {
                id,
                spender,
                amount,
                ..
            } => {
                e.parties.push(*spender);
                tok(&mut e, id, *amount);
            }
            T::TransferFrom {
                id,
                owner,
                to,
                amount,
            } => {
                e.parties.push(*to);
                if owner == account {
                    tok(&mut e, id, *amount);
                }
            }
            T::SetFrozen { account: who, .. } => e.parties.push(*who),
            T::Create { .. } | T::BalanceOf { .. } | T::Info { .. } | T::Allowance { .. } => {}
        },
        native::Op::Nfts(n) => match n {
            N::Mint { to, .. } => {
                e.parties.push(*to);
                item(&mut e, &native::nfts::collection_id(account, &[0; 32]), 1);
            }
            N::MintTo {
                coll, to, amount, ..
            }
            | N::Transfer {
                coll, to, amount, ..
            } => {
                e.parties.push(*to);
                item(&mut e, coll, *amount);
            }
            N::Burn { coll, amount, .. } => item(&mut e, coll, *amount),
            N::Lock { coll, locker, .. } => {
                e.parties.push(*locker);
                item(&mut e, coll, 0);
            }
            N::Offer { give, taker, .. } => {
                // An open offer (taker 0 = anyone) is never allowlisted.
                e.parties.push(*taker);
                match give {
                    Asset::Token { id, amount } => tok(&mut e, id, *amount),
                    Asset::Item { coll, amount, .. } => item(&mut e, coll, *amount),
                    _ => {}
                }
            }
            _ => {}
        },
        native::Op::Channels(_) | native::Op::Agents(_) => {}
    }
    e
}

fn in_scope(s: &Session, account: &Address, a: &Action) -> bool {
    match a {
        Action::Transfer { to, .. } => s.scopes.contains(&Scope::Recipient(*to)),
        Action::CallContract {
            contract, entry, ..
        } => s.scopes.contains(&Scope::Contract(*contract))
            || s.scopes.iter().any(
                |sc| matches!(sc, Scope::ContractEntry(addr, e) if addr == contract && e == entry),
            ),
        Action::Batch { actions } => actions.iter().all(|inner| in_scope(s, account, inner)),
        Action::DelayUntil { inner, .. } => in_scope(s, account, inner),
        Action::Native {
            module,
            method,
            args,
        } => {
            if !s.scopes.contains(&Scope::Module(*module, *method)) {
                return false;
            }
            let Ok(op) = native::Op::parse(*module, *method, args) else {
                return false;
            };
            effects(account, &op)
                .parties
                .iter()
                .all(|p| p == account || s.scopes.contains(&Scope::Recipient(*p)))
        }
        _ => false,
    }
}

/// Add the inner action's capped amounts (tokens, items) to the period's usage.
fn charge_caps(n: &mut Session, account: &Address, a: &Action) -> Result<(), SessionError> {
    match a {
        Action::Batch { actions } => {
            for inner in actions {
                charge_caps(n, account, inner)?;
            }
            return Ok(());
        }
        Action::DelayUntil { inner, .. } => return charge_caps(n, account, inner),
        _ => {}
    }
    let Action::Native {
        module,
        method,
        args,
    } = a
    else {
        return Ok(());
    };
    let op = native::Op::parse(*module, *method, args).map_err(|_| SessionError::BadArgs)?;
    for (key, amount) in effects(account, &op).caps {
        let (slot, cap) = n
            .scopes
            .iter()
            .filter_map(cap_of)
            .enumerate()
            .find(|(_, (k, _))| *k == key)
            .map(|(i, (_, c))| (i, c))
            .ok_or(SessionError::OutOfScope)?;
        let used = n.cap_spent.get_mut(slot).ok_or(SessionError::BadState)?;
        *used = used
            .checked_add(amount)
            .filter(|v| *v <= cap)
            .ok_or(SessionError::CapExceeded)?;
    }
    Ok(())
}

/// Authorize an EXECUTE: signature by the session key, expiry, uses, scope and the
/// worst-case `spend` against the period cap. Returns the updated record to store
/// (one use and `spend` consumed).
pub fn authorize(
    s: &Session,
    tx: &SignedTx,
    chain_id: u32,
    genesis: &bbc_types::Hash32,
    height: u64,
    inner: &Action,
    spend: u128,
) -> Result<Session, SessionError> {
    authorize_mode(s, tx, chain_id, genesis, height, inner, spend, false)
}

/// [`authorize`], optionally skipping the session signature (unsigned simulation only).
#[allow(clippy::too_many_arguments)]
pub fn authorize_mode(
    s: &Session,
    tx: &SignedTx,
    chain_id: u32,
    genesis: &bbc_types::Hash32,
    height: u64,
    inner: &Action,
    spend: u128,
    skip_sig: bool,
) -> Result<Session, SessionError> {
    if !skip_sig && (tx.witness.public_key.is_some() || tx.witness.scheme != s.scheme) {
        return Err(SessionError::BadWitness);
    }
    if tx.body.chain_id != chain_id {
        return Err(SessionError::BadWitness);
    }
    if height > s.expires_at {
        return Err(SessionError::Expired);
    }
    if s.uses_left == 0 {
        return Err(SessionError::NoUsesLeft);
    }
    let account = tx.body.sender;
    if !in_scope(s, &account, inner) {
        return Err(SessionError::OutOfScope);
    }
    if tx.body.max_fee_per_gas > s.max_fee_per_gas {
        return Err(SessionError::FeeTooHigh);
    }
    if !skip_sig {
        let scheme = SigScheme::from_id(s.scheme).map_err(|_| SessionError::BadKey)?;
        let msg = tx.body.signing_message_for(genesis, s.scheme);
        verify_signature(
            scheme,
            &s.pk,
            msg.as_bytes(),
            contexts::SESSION_TX,
            &tx.witness.signature,
        )
        .map_err(|_| SessionError::BadSignature)?;
    }
    let mut n = s.clone();
    let idx = height
        .checked_div(s.period_blocks)
        .ok_or(SessionError::BadState)?;
    if idx != n.period_index {
        n.period_index = idx;
        n.spent = 0;
        n.cap_spent.iter_mut().for_each(|t| *t = 0);
    }
    charge_caps(&mut n, &account, inner)?;
    n.spent = n
        .spent
        .checked_add(spend)
        .filter(|v| *v <= n.period_cap)
        .ok_or(SessionError::CapExceeded)?;
    n.uses_left = n.uses_left.saturating_sub(1);
    Ok(n)
}

/// Store an updated record whose size did not change (no deposit moves).
pub(crate) fn store_same_size<S: StateWrite>(
    st: &mut S,
    account: &Address,
    id: &[u8; 32],
    s: &Session,
) -> Result<(), SessionError> {
    let mut m = DepositMeter::new(0);
    deposit::set_slot(
        st,
        &mut m,
        account,
        &module_address(AUTH),
        &record_key(account, id),
        Some(&s.encode()),
    )
    .map_err(|_| SessionError::BadState)
}

/// Execute GRANT / REVOKE for `account` (authorized by the account key). State-dependent
/// failures are returned as [`NativeError`] so the caller can include the tx as failed.
pub(crate) fn exec<S: StateWrite>(
    st: &mut S,
    deposits: &mut DepositMeter,
    account: &Address,
    height: u64,
    call: &Call,
) -> Result<Vec<u8>, NativeError> {
    let auth = module_address(AUTH);
    let from_vm = |e: bbc_vm::VmError| match e {
        bbc_vm::VmError::InsufficientFunds => NativeError::InsufficientFunds,
        bbc_vm::VmError::LimitExceeded(_) => NativeError::DepositLimit,
        _ => NativeError::BadState,
    };
    match call {
        Call::Grant(g) => {
            let id = session_id(account, &g.salt);
            let k = record_key(account, &id);
            if st.storage(&auth, &k).is_some() {
                return Err(NativeError::Exists);
            }
            if g.session.expires_at < height {
                return Err(NativeError::Expired);
            }
            let acct = st.account(account);
            if acct
                .auth_key
                .as_ref()
                .is_some_and(|(sc, pk)| *sc == g.session.scheme && *pk == g.session.pk)
            {
                return Err(NativeError::Unauthorized);
            }
            let mut s = g.session.clone();
            s.period_index = height.checked_div(s.period_blocks).unwrap_or(0);
            deposit::set_slot(st, deposits, account, &auth, &k, Some(&s.encode()))
                .map_err(from_vm)?;
            Ok(id.to_vec())
        }
        Call::Revoke(id) => {
            let k = record_key(account, id);
            if load(st, account, id)
                .map_err(|_| NativeError::BadState)?
                .is_none()
            {
                return Err(NativeError::NotFound);
            }
            deposit::set_slot(st, deposits, account, &auth, &k, Some(TOMBSTONE))
                .map_err(from_vm)?;
            Ok(Vec::new())
        }
        Call::Execute(..) => Err(NativeError::BadState),
    }
}
