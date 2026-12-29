//! Ledger-backed [`Host`] for native tests: BBC balances, module-1 tokens, module-4
//! profiles, optional reentrancy on payout, and real ML-DSA `verify_sig`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use bbc_contract_sdk::abi::{native, status};
use bbc_contract_sdk::mock::MockHost;
use bbc_contract_sdk::{Addr, Error, Host, Result, Topic};
use bbc_crypto::sig::{SigScheme, verify_signature};
use std::collections::BTreeMap;

/// Native token INFO flags offset (matches the contracts).
pub const TOK_INFO_FLAGS_AT: usize = 65;

/// Token ledger key.
type TokKey = ([u8; 32], Addr);

/// What a payout hook does: re-enter `entry` as `caller`.
#[derive(Clone)]
pub struct Reenter {
    /// Caller of the nested entry.
    pub caller: Addr,
    /// Nested input.
    pub input: Vec<u8>,
    /// Nested entry.
    pub entry: fn(&mut Chain) -> Result<()>,
}

/// One contract plus BBC / token / agent ledgers.
#[derive(Clone, Default)]
pub struct Chain {
    /// Inner mock (storage, events, caller, height).
    pub m: MockHost,
    /// Native BBC balances, including the contract.
    pub bbc: BTreeMap<Addr, u128>,
    /// Module-1 balances.
    pub tok: BTreeMap<TokKey, u128>,
    /// Allowances `(token, owner, spender) -> amount`.
    pub allow: BTreeMap<([u8; 32], Addr, Addr), u128>,
    /// Tokens whose INFO reports FREEZABLE.
    pub freezable: Vec<[u8; 32]>,
    /// Live module-4 profiles: owner -> revoked.
    pub agents: BTreeMap<Addr, bool>,
    /// Optional reentrancy hook fired from `transfer`.
    pub reenter: Option<Reenter>,
    /// Results of nested reentry attempts.
    pub reentry_results: Vec<Result<()>>,
    native_ret: Vec<u8>,
    /// Other contracts this host can `call`.
    pub callees: BTreeMap<Addr, fn(&mut Chain) -> Result<()>>,
    /// Remaining gas reported by `gas_left` (defaults to `u64::MAX`).
    pub gas: Option<u64>,
}

impl Chain {
    /// Empty chain with `this` as the contract address.
    pub fn new(this: Addr) -> Chain {
        let mut c = Chain::default();
        c.m.this = this;
        c.m.height = 100;
        c.m.timestamp = 1_000_000;
        c
    }

    /// Credit BBC.
    pub fn fund(&mut self, a: Addr, v: u128) {
        *self.bbc.entry(a).or_default() += v;
    }

    /// BBC balance.
    pub fn bal(&self, a: &Addr) -> u128 {
        self.bbc.get(a).copied().unwrap_or(0)
    }

    /// Token balance.
    pub fn tbal(&self, t: &[u8; 32], a: &Addr) -> u128 {
        self.tok.get(&(*t, *a)).copied().unwrap_or(0)
    }

    /// Credit tokens.
    pub fn fund_tok(&mut self, t: [u8; 32], a: Addr, v: u128) {
        *self.tok.entry((t, a)).or_default() += v;
    }

    /// Approve `spender` for `amount` of `t` from `owner`.
    pub fn approve(&mut self, t: [u8; 32], owner: Addr, spender: Addr, amount: u128) {
        self.allow.insert((t, owner, spender), amount);
    }

    /// Register a live module-4 profile.
    pub fn register_agent(&mut self, a: Addr) {
        self.agents.insert(a, false);
    }

    /// Atomically run `f` as `caller` with `value` and `input`. Failed runs roll back.
    pub fn run(
        &mut self,
        caller: Addr,
        value: u128,
        input: &[u8],
        f: fn(&mut Chain) -> Result<()>,
    ) -> Result<Vec<u8>> {
        let snap = self.clone();
        self.m.caller = caller;
        self.m.input = input.to_vec();
        self.m.value = value;
        self.m.ret.clear();
        let res = (|| {
            if value != 0 {
                let b = self.bbc.entry(caller).or_default();
                *b = b
                    .checked_sub(value)
                    .ok_or(Error::Host(status::INSUFFICIENT_FUNDS))?;
                *self.bbc.entry(self.m.this).or_default() += value;
            }
            f(self)
        })();
        match res {
            Ok(()) => Ok(core::mem::take(&mut self.m.ret)),
            Err(e) => {
                *self = snap;
                Err(e)
            }
        }
    }
}

fn mv(map: &mut BTreeMap<TokKey, u128>, t: [u8; 32], from: Addr, to: Addr, a: u128) -> Result<()> {
    let f = map.entry((t, from)).or_default();
    *f = f.checked_sub(a).ok_or(Error::Host(status::NATIVE_FAILED))?;
    *map.entry((t, to)).or_default() += a;
    Ok(())
}

impl Host for Chain {
    fn input_len(&self) -> usize {
        self.m.input_len()
    }
    fn input(&self, buf: &mut [u8]) -> Result<usize> {
        self.m.input(buf)
    }
    fn set_return(&mut self, data: &[u8]) {
        self.m.set_return(data)
    }
    fn caller(&self) -> Addr {
        self.m.caller
    }
    fn self_address(&self) -> Addr {
        self.m.this
    }
    fn value(&self) -> u128 {
        self.m.value
    }
    fn block_height(&self) -> u64 {
        self.m.height
    }
    fn block_timestamp(&self) -> u64 {
        self.m.timestamp
    }
    fn gas_left(&self) -> u64 {
        self.gas.unwrap_or(u64::MAX)
    }
    fn storage_read(&self, key: &[u8], out: &mut [u8]) -> Result<Option<usize>> {
        self.m.storage_read(key, out)
    }
    fn storage_write(&mut self, key: &[u8], value: &[u8]) {
        self.m.storage_write(key, value)
    }
    fn storage_remove(&mut self, key: &[u8]) {
        self.m.storage_remove(key)
    }
    fn emit(&mut self, topic: &Topic, data: &[u8]) {
        self.m.emit(topic, data)
    }
    fn transfer(&mut self, to: &Addr, amount: u128) -> Result<()> {
        let c = self.bbc.entry(self.m.this).or_default();
        *c = c
            .checked_sub(amount)
            .ok_or(Error::Host(status::INSUFFICIENT_FUNDS))?;
        *self.bbc.entry(*to).or_default() += amount;
        if let Some(r) = self.reenter.take() {
            let (caller, input, value) = (self.m.caller, self.m.input.clone(), self.m.value);
            self.m.caller = r.caller;
            self.m.input = r.input.clone();
            self.m.value = 0;
            let res = (r.entry)(self);
            self.reentry_results.push(res);
            (self.m.caller, self.m.input, self.m.value) = (caller, input, value);
        }
        Ok(())
    }
    fn call(&mut self, to: &Addr, value: u128, entry: &[u8], args: &[u8], _gas: u64) -> Result<()> {
        let Some(f) = self.callees.get(to).copied() else {
            return Err(Error::Host(status::NO_CONTRACT));
        };
        let prev_this = self.m.this;
        let prev_caller = self.m.caller;
        let prev_input = self.m.input.clone();
        let prev_value = self.m.value;
        if value != 0 {
            let c = self.bbc.entry(prev_this).or_default();
            *c = c
                .checked_sub(value)
                .ok_or(Error::Host(status::INSUFFICIENT_FUNDS))?;
            *self.bbc.entry(*to).or_default() += value;
        }
        self.m.this = *to;
        self.m.caller = prev_this;
        self.m.input = args.to_vec();
        self.m.value = value;
        let _ = entry;
        let res = f(self);
        self.native_ret = self.m.ret.clone();
        self.m.this = prev_this;
        self.m.caller = prev_caller;
        self.m.input = prev_input;
        self.m.value = prev_value;
        res
    }
    fn native(&mut self, module: u32, method: u32, args: &[u8]) -> Result<()> {
        self.native_ret.clear();
        let fail = Err(Error::Host(status::NATIVE_FAILED));
        match module {
            native::TOKENS => match method {
                9 => {
                    let t: [u8; 32] = args.get(..32).ok_or(Error::Decode)?.try_into().unwrap();
                    if !self.tok.keys().any(|(tok, _)| tok == &t) && !self.freezable.contains(&t) {
                        // Unknown token still returns a dummy INFO so tests can create ids
                        // without pre-seeding; freezable list is the only flag source.
                    }
                    let mut info = vec![0u8; 140];
                    info[TOK_INFO_FLAGS_AT] = if self.freezable.contains(&t) { 3 } else { 1 };
                    self.native_ret = info;
                    Ok(())
                }
                4 => {
                    let t: [u8; 32] = args.get(..32).ok_or(Error::Decode)?.try_into().unwrap();
                    let to: Addr = args.get(32..64).ok_or(Error::Decode)?.try_into().unwrap();
                    let a = u128::from_le_bytes(
                        args.get(64..80).ok_or(Error::Decode)?.try_into().unwrap(),
                    );
                    mv(&mut self.tok, t, self.m.this, to, a)
                }
                6 => {
                    let t: [u8; 32] = args.get(..32).ok_or(Error::Decode)?.try_into().unwrap();
                    let owner: Addr = args.get(32..64).ok_or(Error::Decode)?.try_into().unwrap();
                    let to: Addr = args.get(64..96).ok_or(Error::Decode)?.try_into().unwrap();
                    let a = u128::from_le_bytes(
                        args.get(96..112).ok_or(Error::Decode)?.try_into().unwrap(),
                    );
                    let spender = self.m.this;
                    let al = self.allow.entry((t, owner, spender)).or_default();
                    if *al < a {
                        return fail;
                    }
                    *al -= a;
                    mv(&mut self.tok, t, owner, to, a)
                }
                _ => fail,
            },
            native::AGENTS if method == 3 => {
                let owner: Addr = args.get(..32).ok_or(Error::Decode)?.try_into().unwrap();
                let Some(revoked) = self.agents.get(&owner).copied() else {
                    return fail;
                };
                // name "a", empty endpoint
                let mut rec = Vec::new();
                rec.push(1);
                rec.push(b'a');
                rec.extend_from_slice(&[0u8; 32]);
                rec.extend_from_slice(&0u16.to_le_bytes());
                rec.push(u8::from(revoked));
                rec.extend_from_slice(&1u64.to_le_bytes());
                self.native_ret = rec;
                Ok(())
            }
            _ => fail,
        }
    }
    fn return_data(&self, buf: &mut [u8]) -> Result<usize> {
        let n = self.native_ret.len();
        buf.get_mut(..n)
            .ok_or(Error::BufferTooSmall)?
            .copy_from_slice(&self.native_ret);
        Ok(n)
    }
    fn hash(&self, data: &[u8]) -> [u8; 32] {
        self.m.hash(data)
    }
    fn verify_sig(&self, scheme: u8, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        let Ok(scheme) = SigScheme::from_id(scheme) else {
            return false;
        };
        verify_signature(scheme, pk, msg, ctx, sig).is_ok()
    }
}
