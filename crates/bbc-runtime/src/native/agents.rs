//! Native agents registry (module 4, SPEC §6.1 item 3).
//!
//! One optional profile per owner account: name, capabilities-manifest hash, endpoint
//! URL and a revocation flag. It is **self-asserted metadata, not a trust or reputation
//! guarantee**; RPC and MCP mark it untrusted. Revocation is one-way: a revoked profile
//! stays visible as revoked and can no longer be updated (W3-8).
//! Record: `P‖owner`.

use super::{AGENTS, Ctx, NativeError, addr, b32, done, gas, key, text};
use crate::codec::{Rd, put_medium, put_short, put_u64};
use bbc_state::{StateView, StateWrite};
use bbc_types::Address;

/// Method ids (consensus-critical).
pub mod methods {
    /// `name(u8 len) ‖ manifest[32] ‖ endpoint(u16 len)`: create or update the caller's
    /// profile.
    pub const REGISTER: u32 = 1;
    /// `[]`: revoke the caller's profile (one-way).
    pub const REVOKE: u32 = 2;
    /// `owner[32]` → profile record.
    pub const GET: u32 = 3;
}

/// Max name bytes.
pub const MAX_NAME: usize = 64;
/// Max endpoint bytes.
pub const MAX_ENDPOINT: usize = 256;

/// Parsed agents call.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Op {
    Register {
        name: Vec<u8>,
        manifest: [u8; 32],
        endpoint: Vec<u8>,
    },
    Revoke,
    Get {
        owner: Address,
    },
}

impl Op {
    /// Parse (stateless). The endpoint is empty or an `https://` URL of printable ASCII
    /// without spaces.
    pub fn parse(method: u32, args: &[u8]) -> Result<Op, NativeError> {
        let mut r = Rd::new(args);
        let op = match method {
            methods::REGISTER => {
                let name = r.short().ok_or(NativeError::BadArgs)?.to_vec();
                let manifest = b32(&mut r)?;
                let endpoint = r.medium().ok_or(NativeError::BadArgs)?.to_vec();
                text(&name, 1, MAX_NAME, false)?;
                if !endpoint.is_empty() {
                    text(&endpoint, 9, MAX_ENDPOINT, true)?;
                    if !endpoint.starts_with(b"https://") {
                        return Err(NativeError::BadArgs);
                    }
                }
                Op::Register {
                    name,
                    manifest,
                    endpoint,
                }
            }
            methods::REVOKE => Op::Revoke,
            methods::GET => Op::Get {
                owner: addr(&mut r)?,
            },
            _ => return Err(NativeError::UnknownMethod),
        };
        done(&r)?;
        Ok(op)
    }

    /// Gas.
    pub fn gas(&self) -> u64 {
        match self {
            Op::Register { .. } | Op::Revoke => gas::writes(1),
            Op::Get { .. } => gas::READ,
        }
    }

    /// Execute.
    pub fn exec<S: StateWrite>(&self, ctx: &mut Ctx<'_, S>) -> Result<Vec<u8>, NativeError> {
        let caller = ctx.caller;
        match self {
            Op::Register {
                name,
                manifest,
                endpoint,
            } => {
                if load(ctx.state, &caller)?.is_some_and(|p| p.revoked) {
                    return Err(NativeError::WrongState);
                }
                let p = Profile {
                    name: name.clone(),
                    manifest: *manifest,
                    endpoint: endpoint.clone(),
                    revoked: false,
                    updated_at: ctx.env.height,
                };
                ctx.put(AGENTS, &profile_key(&caller), Some(&p.encode()))?;
                Ok(Vec::new())
            }
            Op::Revoke => {
                let mut p = load(ctx.state, &caller)?.ok_or(NativeError::NotFound)?;
                if p.revoked {
                    return Err(NativeError::WrongState);
                }
                p.revoked = true;
                p.updated_at = ctx.env.height;
                ctx.put(AGENTS, &profile_key(&caller), Some(&p.encode()))?;
                Ok(Vec::new())
            }
            Op::Get { owner } => Ok(load(ctx.state, owner)?
                .ok_or(NativeError::NotFound)?
                .encode()),
        }
    }
}

/// An agent profile (untrusted, self-asserted).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Profile {
    pub name: Vec<u8>,
    pub manifest: [u8; 32],
    pub endpoint: Vec<u8>,
    pub revoked: bool,
    pub updated_at: u64,
}

impl Profile {
    /// Fixed layout (also the `GET` return value).
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(100);
        put_short(&mut v, &self.name);
        v.extend_from_slice(&self.manifest);
        put_medium(&mut v, &self.endpoint);
        v.push(u8::from(self.revoked));
        put_u64(&mut v, self.updated_at);
        v
    }
    /// Strict decode.
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let p = Profile {
            name: r.short()?.to_vec(),
            manifest: r.b32()?,
            endpoint: r.medium()?.to_vec(),
            revoked: match r.u8()? {
                0 => false,
                1 => true,
                _ => return None,
            },
            updated_at: r.u64()?,
        };
        r.done().then_some(p)
    }
}

fn profile_key(owner: &Address) -> Vec<u8> {
    key(&[b"P", &owner.0])
}

/// Profile of `owner`, if any.
pub fn load<S: StateView>(s: &S, owner: &Address) -> Result<Option<Profile>, NativeError> {
    s.storage(&super::module_address(AGENTS), &profile_key(owner))
        .map(|b| Profile::decode(&b).ok_or(NativeError::BadState))
        .transpose()
}
