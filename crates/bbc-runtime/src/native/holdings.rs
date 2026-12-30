//! Owner holdings across native tokens (module 1) and NFTs/items (module 2), for
//! `bbc_getTokenBalances` (e2e I6). Read-only and **not consensus**: it scans the
//! owner-first key ranges `B‖owner‖…` and `O‖owner‖…` of the module accounts.

use super::{NFTS, NativeError, TOKENS, module_address, nfts, tokens};
use bbc_state::MemoryState;
use bbc_types::Address;

/// One holding. `symbol` is chain-sourced display text: untrusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawHolding {
    /// 1 tokens, 2 NFTs/items.
    pub module: u32,
    /// Token id hex, or `<collection hex>:<item id>`.
    pub asset: String,
    /// Balance (base units / item count).
    pub amount: u128,
    /// Token symbol or collection name (untrusted; may be empty).
    pub symbol: String,
    /// Module 1 token decimals from its INFO record; None for NFTs/items.
    pub decimals: Option<u8>,
}

fn hex_encode(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len().saturating_mul(2));
    for x in b {
        s.push(char::from(
            D.get(usize::from(x >> 4)).copied().unwrap_or(b'0'),
        ));
        s.push(char::from(
            D.get(usize::from(x & 15)).copied().unwrap_or(b'0'),
        ));
    }
    s
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let nib = |c: u8| match c {
        b'0'..=b'9' => c.checked_sub(b'0'),
        b'a'..=b'f' => c.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        _ => None,
    };
    let b = s.as_bytes();
    let (pairs, rest) = b.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|[h, l]| Some((nib(*h)? << 4) | nib(*l)?))
        .collect()
}

/// Resume point: `(module, full storage key of the last returned holding)`.
pub type HoldingsCursor = (u32, Vec<u8>);

/// Encode a cursor as `<module>-<hex of the key after the owner prefix>` (≤ 82 chars).
pub fn encode_cursor(c: &HoldingsCursor) -> String {
    let suffix = c.1.get(33..).unwrap_or(&[]);
    format!("{}-{}", c.0, hex_encode(suffix))
}

/// Strict cursor parse for `owner`: a token id (32 bytes) or an item (collection 32 ‖
/// id 8) suffix.
pub fn parse_cursor(owner: &Address, s: &str) -> Option<HoldingsCursor> {
    let (m, k) = s.split_once('-')?;
    let (module, prefix, len): (u32, &[u8], usize) = match m {
        "1" => (TOKENS, b"B", 32),
        "2" => (NFTS, b"O", 40),
        _ => return None,
    };
    let suffix = hex_decode(k)?;
    if suffix.len() != len {
        return None;
    }
    let mut key = prefix.to_vec();
    key.extend_from_slice(&owner.0);
    key.extend_from_slice(&suffix);
    Some((module, key))
}

/// Up to `limit` holdings of `owner` after `after`, and the cursor for the next page.
pub fn holdings(
    s: &MemoryState,
    owner: &Address,
    after: Option<&HoldingsCursor>,
    limit: usize,
) -> Result<(Vec<RawHolding>, Option<HoldingsCursor>), NativeError> {
    let mut out: Vec<(RawHolding, HoldingsCursor)> = Vec::new();
    let want = limit.saturating_add(1);
    for (module, tag) in [(TOKENS, b"B"), (NFTS, b"O")] {
        if after.is_some_and(|(m, _)| *m > module) {
            continue;
        }
        let mut prefix = tag.to_vec();
        prefix.extend_from_slice(&owner.0);
        let start = match after {
            Some((m, k)) if *m == module => k.clone(),
            _ => prefix.clone(),
        };
        let acct = module_address(module);
        for (k, v) in s.storage_from(&acct, &start) {
            if !k.starts_with(&prefix) || out.len() >= want {
                break;
            }
            if after.is_some_and(|(m, ak)| *m == module && ak.as_slice() == k) {
                continue;
            }
            let rest = k.get(prefix.len()..).ok_or(NativeError::BadState)?;
            let h = if module == TOKENS {
                let id: [u8; 32] = rest.try_into().map_err(|_| NativeError::BadState)?;
                let amount = tokens::decode_amount(v).ok_or(NativeError::BadState)?;
                let info = tokens::load(s, &id)?;
                RawHolding {
                    module,
                    asset: hex_encode(&id),
                    amount,
                    symbol: String::from_utf8_lossy(&info.symbol).into_owned(),
                    decimals: Some(info.decimals),
                }
            } else {
                let (coll, id) = rest
                    .split_first_chunk::<32>()
                    .ok_or(NativeError::BadState)?;
                let id: [u8; 8] = id.try_into().map_err(|_| NativeError::BadState)?;
                let h = nfts::Holding::decode(v).ok_or(NativeError::BadState)?;
                let c = nfts::load_collection(s, coll)?;
                RawHolding {
                    module,
                    asset: format!("{}:{}", hex_encode(coll), u64::from_be_bytes(id)),
                    amount: h.amount,
                    symbol: String::from_utf8_lossy(&c.name).into_owned(),
                    decimals: None,
                }
            };
            out.push((h, (module, k.to_vec())));
        }
    }
    let more = out.len() > limit;
    out.truncate(limit);
    let next = if more {
        out.last().map(|(_, c)| c.clone())
    } else {
        None
    };
    Ok((out.into_iter().map(|(h, _)| h).collect(), next))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use crate::native::{Ctx, Op};
    use crate::{BlockEnv, deposit::DepositMeter};
    use bbc_state::{Account, Journaled, StateWrite};
    use bbc_types::{Amount, Hash32};

    #[test]
    fn pages_tokens_then_items_with_strict_cursor() {
        let a = Address([0xa1; 32]);
        let mut s = MemoryState::default();
        s.set_account(
            a,
            Account {
                balance: Amount(10u128.pow(22)),
                ..Default::default()
            },
        );
        let env = BlockEnv {
            chain_id: 1,
            genesis_id: Hash32([0; 32]),
            height: 1,
            timestamp: 1,
            base_fee: 1,
            miner: Address([0xee; 32]),
            vault_warmup_blocks: 1,
            vault_unbonding_blocks: 1,
        };
        {
            let mut j = Journaled::new(&mut s);
            let mut dm = DepositMeter::new(u128::MAX);
            let mut ctx = Ctx {
                state: &mut j,
                deposits: &mut dm,
                payer: a,
                caller: a,
                env: &env,
            };
            for salt in 0..3u8 {
                let mut args = vec![salt; 32];
                args.push(0);
                args.extend(10u128.to_le_bytes());
                args.extend(10u128.to_le_bytes());
                args.push(0);
                args.extend(0u64.to_le_bytes());
                args.extend(0u128.to_le_bytes());
                args.extend([1, b'n', 1, b'S']);
                Op::parse(TOKENS, 1, &args).unwrap().exec(&mut ctx).unwrap();
            }
            for id in 0..2u64 {
                let mut args = a.0.to_vec();
                args.extend(id.to_le_bytes());
                Op::parse(NFTS, 1, &args).unwrap().exec(&mut ctx).unwrap();
            }
        }
        let mut seen = Vec::new();
        let mut cur = None;
        loop {
            let (items, next) = holdings(&s, &a, cur.as_ref(), 2).unwrap();
            seen.extend(items);
            match next {
                None => break,
                Some(c) => {
                    let enc = encode_cursor(&c);
                    assert_eq!(parse_cursor(&a, &enc), Some(c.clone()));
                    cur = Some(c);
                }
            }
        }
        assert_eq!(seen.len(), 5);
        assert!(seen[..3].iter().all(|h| h.decimals == Some(0)));
        assert!(seen[3..].iter().all(|h| h.decimals.is_none()));
        assert_eq!(seen.iter().filter(|h| h.module == 1).count(), 3);
        assert!(seen[3].asset.ends_with(":0") && seen[4].asset.ends_with(":1"));
        // Malformed cursors are refused.
        assert_eq!(
            parse_cursor(&a, &format!("1-{}", hex_encode(&[1; 31]))),
            None
        );
        assert_eq!(
            parse_cursor(&a, &format!("2-{}", hex_encode(&[1; 32]))),
            None
        );
        assert_eq!(parse_cursor(&a, "3-00"), None);
        assert_eq!(parse_cursor(&a, "1-zz"), None);
        assert!(
            holdings(&s, &Address([9; 32]), None, 10)
                .unwrap()
                .0
                .is_empty()
        );
    }
}
