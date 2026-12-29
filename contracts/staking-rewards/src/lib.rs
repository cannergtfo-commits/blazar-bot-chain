//! Permissionless creator-funded streaming staking rewards for Blazar Bot Chain (BBC).
//!
//! # Architecture & Trust Model
//! - Native holder staking (Module 5) is unreachable from WASM contracts. Therefore, stake
//!   weights are sampled off-chain via the read-only `bbc_getStakePositions` RPC and
//!   committed on-chain per epoch as a domain-separated SHA3-256 Merkle root alongside the
//!   `snapshot_hash` of the canonical public snapshot JSON so anyone can independently
//!   recompute and audit every allocation.
//! - **Zero admin custody**: the `snapshot_publisher` cannot withdraw any campaign funds,
//!   cannot alter campaign rates/assets/creators, and cannot collect fees. On-chain epoch
//!   budget checks ensure `total_allocated <= epoch_budget` for every epoch.
//! - **BBC value accrual (no burn)**:
//!   1. Only staked BBC earns campaign rewards.
//!   2. Opening a campaign can require a configurable BBC opening fee (`open_fee_bbc`, may
//!      be 0 at launch) credited 100% to Campaign 0 (the in-contract BBC Staker Fee Pool),
//!      never to an admin and never burned.
//!   3. Opening a campaign can require a configurable refundable BBC bond (`min_bond_bbc`,
//!      may be 0) locked until `end_height` and returned to the creator via `reclaim_bond`.
//!   4. All campaign transactions and claims pay gas in native BBC.
//! - **Continuous per-block streaming**: once an epoch's Merkle root is published for
//!   `[epoch_start, epoch_end]`, each staker's `share_amount` vests linearly per block
//!   (`mul_div(share_amount, elapsed, epoch_end - epoch_start)`) and can be claimed at any
//!   block without waiting for the epoch to finish.
//! - **Campaign modes**:
//!   - `0 = StakeProRata`: rewards weighted by effective staked BBC.
//!   - `1 = FeeCashback`: optional mode rewarding qualifying stakers (effective stake >=
//!     `min_stake_units`) weighted by BBC transaction fees they paid during the epoch,
//!     capped per address at `fees_paid * max_rebate_bps / 10_000` (`max_rebate_bps <= 10_000`).
//!
//! # Threats & Limits
//! - **Freezable tokens**: refused at `open_campaign` and `top_up` via Module-1 `INFO`,
//!   so an issuer cannot freeze contract escrow. QK has `flags = 0` (non-freezable).
//! - **Plain transfers**: native BBC or Module-1 transfers sent directly to the contract
//!   without calling `open_campaign` / `top_up` are not booked and cannot be recovered.
//! - **Publisher liveness / honesty**: if `snapshot_publisher` goes offline or submits a
//!   bad root, anyone can detect it by comparing against public `bbc_getStakePositions` data;
//!   unallocated funds remain refundable to creators after `end_height`.
//! - **Campaign 0 release rate (D-1)**: every Campaign 0 epoch ends at least
//!   MIN_VEST_BLOCKS after publication. One epoch allocates at most the available pool times
//!   its actual vesting length divided by FEE_POOL_REFERENCE_BLOCKS, and never more than half
//!   of the available pool. Epochs do not overlap; the remainder carries to later epochs.
//!   A bad publisher can still misdirect each epoch's bounded share, and the watchdog only
//!   detects it (the contract has no pause).
//! - **Status**: Beta · AI security-reviewed, not independently audited.
//!
//! # Error Codes (`bbc_contract_sdk::Error`)
//! - `1` Decode, `2` Overflow, `3` Unauthorized, `4` NotFound, `5` AlreadyExists,
//!   `6` Insufficient, `7` InvalidState, `8` BufferTooSmall, `9` InvalidArgument,
//!   `0x1000 + status` Host/Native error.
#![cfg_attr(target_arch = "wasm32", no_std)]

use bbc_agent_common::{
    ZERO, args, cat, check_party, emit_parts, exact_value, no_value, pay_out, pull_token, reader,
    skey,
};
use bbc_contract_sdk::codec::{Reader, Writer};
use bbc_contract_sdk::math::{add, mul_div, sub};
use bbc_contract_sdk::storage::{get_u128, set_u128};
use bbc_contract_sdk::{Addr, Error, Host, Result, Topic, topic};

/// Emitted on `init`.
pub const TOPIC_INITIALIZED: Topic = topic("StakingRewardsInit");
/// Emitted when a creator opens a campaign.
pub const TOPIC_CAMPAIGN_OPENED: Topic = topic("CampaignOpened");
/// Emitted when a campaign is topped up.
pub const TOPIC_CAMPAIGN_TOPPED_UP: Topic = topic("CampaignToppedUp");
/// Emitted when an epoch Merkle root is published.
pub const TOPIC_EPOCH_PUBLISHED: Topic = topic("EpochPublished");
/// Emitted when a staker claims vested rewards.
pub const TOPIC_REWARD_CLAIMED: Topic = topic("RewardClaimed");
/// Emitted when a creator reclaims their refundable BBC bond.
pub const TOPIC_BOND_RECLAIMED: Topic = topic("BondReclaimed");
/// Emitted when a creator reclaims unallocated remainder after campaign end.
pub const TOPIC_UNALLOCATED_REFUNDED: Topic = topic("UnallocatedRefunded");

/// Campaign weighting mode: pro rata by effective staked BBC.
pub const MODE_STAKE_PRO_RATA: u8 = 0;
/// Campaign weighting mode: fee cashback weighted by BBC fees paid (with min stake & <= 1.0x cap).
pub const MODE_FEE_CASHBACK: u8 = 1;

/// Maximum campaign duration in blocks (~10 years at 30s blocks).
pub const MAX_DURATION_BLOCKS: u64 = 10_512_000;
/// Maximum Merkle proof depth (2^24 = 16,777,216 leaves).
pub const MAX_PROOF_DEPTH: usize = 24;
/// Maximum basis points for fee cashback rebate (100% = 1.0x).
pub const MAX_REBATE_BPS: u16 = 10_000;
/// Maximum game name length in bytes.
pub const MAX_GAME_NAME_LEN: usize = 64;
/// Maximum game URL length in bytes.
pub const MAX_GAME_URL_LEN: usize = 128;
/// Maximum token symbol length in bytes.
pub const MAX_SYMBOL_LEN: usize = 12;
/// Default cap on the length of one published epoch, in blocks (~1 day at 30 s blocks).
/// Used when init args omit the optional trailing max_epoch_blocks:u64.
pub const DEFAULT_MAX_EPOCH_BLOCKS: u64 = 2_880;
/// Campaign 0 (BBC Staker Fee Pool): minimum blocks between publishing an epoch and its end
/// (~1 hour at 30 s blocks; six runs of the documented 10-minute watchdog).
pub const MIN_VEST_BLOCKS: u64 = 120;
/// Campaign 0 reference window (~2 days at 30 s blocks). One epoch may allocate at most
/// available pool x vesting blocks / FEE_POOL_REFERENCE_BLOCKS.
pub const FEE_POOL_REFERENCE_BLOCKS: u64 = 5_760;
/// Required https:// prefix for a non-empty game_url (blocks javascript: / data: links).
pub const GAME_URL_PREFIX: &[u8] = b"https://";

/// Domain tag for Merkle leaf hashes.
pub const LEAF_TAG: &[u8] = b"BBC/v1/stake-reward-leaf";
/// Domain tag for Merkle internal node hashes.
pub const NODE_TAG: &[u8] = b"BBC/v1/stake-reward-node";

const KEY_CONFIG: &[u8] = b"G";
const CONFIG_LEN: usize = 120;
const CAMPAIGN_LEN: usize = 197;
const EPOCH_LEN: usize = 120;
const META_MAX_LEN: usize = 3 + MAX_GAME_NAME_LEN + MAX_GAME_URL_LEN + MAX_SYMBOL_LEN;

/// Immutable protocol parameters + global counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Authorized publisher of verifiable stake-weight epoch Merkle roots.
    pub snapshot_publisher: Addr,
    /// BBC opening fee per campaign, credited 100% to Campaign 0 (BBC Staker Fee Pool).
    pub open_fee_bbc: u128,
    /// Refundable BBC bond locked per campaign until `end_height`.
    pub min_bond_bbc: u128,
    /// Anti-spam minimum campaign duration in blocks.
    pub min_duration_blocks: u64,
    /// Anti-spam minimum reward deposit in asset base units.
    pub min_deposit_units: u128,
    /// Total campaigns including reserved Campaign 0 (BBC Staker Fee Pool).
    pub campaign_count: u64,
    /// Cumulative native BBC collected from campaign opening fees (Campaign 0 budget).
    pub bbc_fee_pool: u128,
    /// Maximum length (epoch_end - epoch_start) of one published epoch, in blocks.
    pub max_epoch_blocks: u64,
}

impl Config {
    fn encode(&self) -> Result<[u8; CONFIG_LEN]> {
        let mut out = [0u8; CONFIG_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.snapshot_publisher)?;
        w.u128(self.open_fee_bbc)?;
        w.u128(self.min_bond_bbc)?;
        w.u64(self.min_duration_blocks)?;
        w.u128(self.min_deposit_units)?;
        w.u64(self.campaign_count)?;
        w.u128(self.bbc_fee_pool)?;
        w.u64(self.max_epoch_blocks)?;
        Ok(out)
    }

    fn decode(buf: &[u8]) -> Result<Self> {
        let mut r = Reader::new(buf);
        let cfg = Self {
            snapshot_publisher: r.addr()?,
            open_fee_bbc: r.u128()?,
            min_bond_bbc: r.u128()?,
            min_duration_blocks: r.u64()?,
            min_deposit_units: r.u128()?,
            campaign_count: r.u64()?,
            bbc_fee_pool: r.u128()?,
            max_epoch_blocks: r.u64()?,
        };
        r.finish()?;
        Ok(cfg)
    }
}

/// On-chain campaign state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Campaign {
    /// Creator address (ZERO for reserved Campaign 0).
    pub creator: Addr,
    /// Reward asset ID (ZERO for native BBC, else Module-1 token ID).
    pub asset_id: [u8; 32],
    /// Total reward units funded across `open_campaign` + `top_up`.
    pub total_funded: u128,
    /// First block height of streaming.
    pub start_height: u64,
    /// Final block height of streaming (exclusive upper bound of vesting window).
    pub end_height: u64,
    /// End height of the most recently published epoch (starts at `start_height`).
    pub published_until: u64,
    /// Budget accounted across published epochs (allocated + unspent).
    pub accounted_budget: u128,
    /// Sum of `epoch.total_allocated` across published epochs.
    pub total_allocated: u128,
    /// Sum of rewards claimed so far across all epochs.
    pub total_claimed: u128,
    /// Refundable BBC bond locked by creator.
    pub bond_bbc: u128,
    /// 1 if `reclaim_bond` already executed.
    pub bond_reclaimed: u8,
    /// 1 if `refund_unallocated` already executed.
    pub unallocated_refunded: u8,
    /// Weighting mode: 0 = StakeProRata, 1 = FeeCashback.
    pub mode: u8,
    /// FeeCashback cap in basis points (<= 10_000 = 1.0x). 0 for StakeProRata.
    pub max_rebate_bps: u16,
    /// Minimum effective staked BBC required to qualify for rewards.
    pub min_stake_units: u128,
    /// Number of published epochs for this campaign (0-indexed).
    pub epoch_count: u64,
}

impl Campaign {
    fn encode(&self) -> Result<[u8; CAMPAIGN_LEN]> {
        let mut out = [0u8; CAMPAIGN_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.creator)?;
        w.put(&self.asset_id)?;
        w.u128(self.total_funded)?;
        w.u64(self.start_height)?;
        w.u64(self.end_height)?;
        w.u64(self.published_until)?;
        w.u128(self.accounted_budget)?;
        w.u128(self.total_allocated)?;
        w.u128(self.total_claimed)?;
        w.u128(self.bond_bbc)?;
        w.u8(self.bond_reclaimed)?;
        w.u8(self.unallocated_refunded)?;
        w.u8(self.mode)?;
        w.put(&self.max_rebate_bps.to_le_bytes())?;
        w.u128(self.min_stake_units)?;
        w.u64(self.epoch_count)?;
        Ok(out)
    }

    fn decode(buf: &[u8]) -> Result<Self> {
        let mut r = Reader::new(buf);
        let creator = r.addr()?;
        let asset_id = r.addr()?;
        let total_funded = r.u128()?;
        let start_height = r.u64()?;
        let end_height = r.u64()?;
        let published_until = r.u64()?;
        let accounted_budget = r.u128()?;
        let total_allocated = r.u128()?;
        let total_claimed = r.u128()?;
        let bond_bbc = r.u128()?;
        let bond_reclaimed = r.u8()?;
        let unallocated_refunded = r.u8()?;
        let mode = r.u8()?;
        let bps_bytes = r.take(2)?;
        let max_rebate_bps = u16::from_le_bytes([
            *bps_bytes.first().ok_or(Error::Decode)?,
            *bps_bytes.get(1).ok_or(Error::Decode)?,
        ]);
        let min_stake_units = r.u128()?;
        let epoch_count = r.u64()?;
        r.finish()?;
        Ok(Self {
            creator,
            asset_id,
            total_funded,
            start_height,
            end_height,
            published_until,
            accounted_budget,
            total_allocated,
            total_claimed,
            bond_bbc,
            bond_reclaimed,
            unallocated_refunded,
            mode,
            max_rebate_bps,
            min_stake_units,
            epoch_count,
        })
    }
}

/// One published reward epoch for a campaign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Epoch {
    /// Start block height of linear vesting.
    pub start_height: u64,
    /// End block height of linear vesting (100% vested at `height >= end_height`).
    pub end_height: u64,
    /// Chain height at which `bbc_getStakePositions` was snapshotted.
    pub snapshot_height: u64,
    /// Sum of all staker leaves in `merkle_root`.
    pub total_allocated: u128,
    /// Cumulative amount claimed from this epoch so far.
    pub total_claimed: u128,
    /// Domain-separated sorted-pair SHA3-256 Merkle root.
    pub merkle_root: [u8; 32],
    /// SHA3-256 hash of the canonical off-chain snapshot JSON (for public verification).
    pub snapshot_hash: [u8; 32],
}

impl Epoch {
    fn encode(&self) -> Result<[u8; EPOCH_LEN]> {
        let mut out = [0u8; EPOCH_LEN];
        let mut w = Writer::new(&mut out);
        w.u64(self.start_height)?;
        w.u64(self.end_height)?;
        w.u64(self.snapshot_height)?;
        w.u128(self.total_allocated)?;
        w.u128(self.total_claimed)?;
        w.put(&self.merkle_root)?;
        w.put(&self.snapshot_hash)?;
        Ok(out)
    }

    fn decode(buf: &[u8]) -> Result<Self> {
        let mut r = Reader::new(buf);
        let ep = Self {
            start_height: r.u64()?,
            end_height: r.u64()?,
            snapshot_height: r.u64()?,
            total_allocated: r.u128()?,
            total_claimed: r.u128()?,
            merkle_root: r.addr()?,
            snapshot_hash: r.addr()?,
        };
        r.finish()?;
        Ok(ep)
    }
}

fn load_config(h: &impl Host) -> Result<Config> {
    let mut buf = [0u8; CONFIG_LEN];
    let n = h
        .storage_read(KEY_CONFIG, &mut buf)?
        .ok_or(Error::InvalidState)?;
    if n != CONFIG_LEN {
        return Err(Error::Decode);
    }
    Config::decode(&buf)
}

fn save_config(h: &mut impl Host, cfg: &Config) -> Result<()> {
    let enc = cfg.encode()?;
    h.storage_write(KEY_CONFIG, &enc);
    Ok(())
}

fn campaign_key(id: u64) -> Result<[u8; 9]> {
    skey(b'C', &[&id.to_le_bytes()])
}

fn meta_key(id: u64) -> Result<[u8; 9]> {
    skey(b'M', &[&id.to_le_bytes()])
}

fn epoch_key(campaign_id: u64, epoch_id: u64) -> Result<[u8; 17]> {
    skey(b'E', &[&campaign_id.to_le_bytes(), &epoch_id.to_le_bytes()])
}

fn claimed_key(campaign_id: u64, epoch_id: u64, staker: &Addr) -> Result<[u8; 49]> {
    skey(
        b'K',
        &[&campaign_id.to_le_bytes(), &epoch_id.to_le_bytes(), staker],
    )
}

fn load_campaign(h: &impl Host, id: u64) -> Result<Campaign> {
    let k = campaign_key(id)?;
    let mut buf = [0u8; CAMPAIGN_LEN];
    let n = h.storage_read(&k, &mut buf)?.ok_or(Error::NotFound)?;
    if n != CAMPAIGN_LEN {
        return Err(Error::Decode);
    }
    Campaign::decode(&buf)
}

fn save_campaign(h: &mut impl Host, id: u64, c: &Campaign) -> Result<()> {
    let k = campaign_key(id)?;
    let enc = c.encode()?;
    h.storage_write(&k, &enc);
    Ok(())
}

fn load_epoch(h: &impl Host, campaign_id: u64, epoch_id: u64) -> Result<Epoch> {
    let k = epoch_key(campaign_id, epoch_id)?;
    let mut buf = [0u8; EPOCH_LEN];
    let n = h.storage_read(&k, &mut buf)?.ok_or(Error::NotFound)?;
    if n != EPOCH_LEN {
        return Err(Error::Decode);
    }
    Epoch::decode(&buf)
}

fn save_epoch(h: &mut impl Host, campaign_id: u64, epoch_id: u64, ep: &Epoch) -> Result<()> {
    let k = epoch_key(campaign_id, epoch_id)?;
    let enc = ep.encode()?;
    h.storage_write(&k, &enc);
    Ok(())
}

/// Compute the domain-separated SHA3-256 Merkle leaf for a staker's epoch share.
/// Preimage: LEAF_TAG || self_address[32] || campaign_id:u64 || epoch_id:u64 || staker[32] || share:u128.
pub fn leaf_hash(
    h: &impl Host,
    campaign_id: u64,
    epoch_id: u64,
    staker: &Addr,
    share_amount: u128,
) -> Result<[u8; 32]> {
    // L-1: bind this deployment's address so a proof can never be replayed on another
    // deployment that happens to publish the same campaign/epoch/staker/share tuple.
    let me = h.self_address();
    let (buf, n) = cat::<120>(&[
        LEAF_TAG,
        &me,
        &campaign_id.to_le_bytes(),
        &epoch_id.to_le_bytes(),
        staker,
        &share_amount.to_le_bytes(),
    ])?;
    Ok(h.hash(buf.get(..n).ok_or(Error::Decode)?))
}

/// Compute the domain-separated sorted-pair SHA3-256 parent node hash.
pub fn node_hash(h: &impl Host, a: &[u8; 32], b: &[u8; 32]) -> Result<[u8; 32]> {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let (buf, n) = cat::<88>(&[NODE_TAG, lo, hi])?;
    Ok(h.hash(buf.get(..n).ok_or(Error::Decode)?))
}

/// Compute linearly vested amount at `height` for `[start_height, end_height]`.
/// Floors in the contract's favor; reaches `share_amount` at `height >= end_height`.
pub fn vested_amount(
    share_amount: u128,
    start_height: u64,
    end_height: u64,
    height: u64,
) -> Result<u128> {
    if height <= start_height {
        return Ok(0);
    }
    if height >= end_height {
        return Ok(share_amount);
    }
    let duration = end_height
        .checked_sub(start_height)
        .ok_or(Error::InvalidState)?;
    if duration == 0 {
        return Ok(share_amount);
    }
    let elapsed = height
        .checked_sub(start_height)
        .ok_or(Error::InvalidState)?;
    mul_div(share_amount, u128::from(elapsed), u128::from(duration))
}

fn validate_ascii_printable(bytes: &[u8], allow_spaces: bool) -> Result<()> {
    for &b in bytes {
        let ok = if allow_spaces {
            (0x20..=0x7E).contains(&b)
        } else {
            (0x21..=0x7E).contains(&b)
        };
        if !ok {
            return Err(Error::InvalidArgument);
        }
    }
    Ok(())
}

/// One-time deploy initializer.
/// Args: `snapshot_publisher[32] open_fee_bbc:u128 min_bond_bbc:u128 min_duration_blocks:u64 min_deposit_units:u128` (88 bytes).
/// Optional trailing arg: max_epoch_blocks:u64 (96 bytes total). When omitted,
/// max_epoch_blocks = DEFAULT_MAX_EPOCH_BLOCKS (2,880). It must be in
/// MIN_VEST_BLOCKS..=MAX_DURATION_BLOCKS so that Campaign 0 can always publish an epoch.
pub fn init(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let mut existing = [0u8; 1];
    if h.storage_read(KEY_CONFIG, &mut existing)?.is_some() {
        return Err(Error::AlreadyExists);
    }
    let (buf, n) = args::<96>(h)?;
    if n != 88 && n != 96 {
        return Err(Error::InvalidArgument);
    }
    let mut r = reader(&buf, n)?;
    let snapshot_publisher = r.addr()?;
    check_party(h, &snapshot_publisher)?;
    let open_fee_bbc = r.u128()?;
    let min_bond_bbc = r.u128()?;
    let min_duration_blocks = r.u64()?;
    let min_deposit_units = r.u128()?;
    let max_epoch_blocks = if n == 96 {
        r.u64()?
    } else {
        DEFAULT_MAX_EPOCH_BLOCKS
    };
    r.finish()?;

    if !(MIN_VEST_BLOCKS..=MAX_DURATION_BLOCKS).contains(&max_epoch_blocks) {
        return Err(Error::InvalidArgument);
    }
    if min_duration_blocks == 0 || min_duration_blocks > MAX_DURATION_BLOCKS {
        return Err(Error::InvalidArgument);
    }
    if min_deposit_units == 0 {
        return Err(Error::InvalidArgument);
    }

    let cfg = Config {
        snapshot_publisher,
        open_fee_bbc,
        min_bond_bbc,
        min_duration_blocks,
        min_deposit_units,
        campaign_count: 1, // Campaign 0 is the built-in BBC Staker Fee Pool.
        bbc_fee_pool: 0,
        max_epoch_blocks,
    };
    save_config(h, &cfg)?;

    let pool_campaign = Campaign {
        creator: ZERO,
        asset_id: ZERO,
        total_funded: 0,
        start_height: h.block_height(),
        end_height: u64::MAX,
        published_until: h.block_height(),
        accounted_budget: 0,
        total_allocated: 0,
        total_claimed: 0,
        bond_bbc: 0,
        bond_reclaimed: 1,
        unallocated_refunded: 1,
        mode: MODE_STAKE_PRO_RATA,
        max_rebate_bps: 0,
        min_stake_units: 0,
        epoch_count: 0,
    };
    save_campaign(h, 0, &pool_campaign)?;

    // Store minimal metadata for Campaign 0.
    let (meta, mlen) = cat::<32>(&[&[19u8], b"BBC Staker Fee Pool", &[0u8], &[3u8], b"BBC"])?;
    h.storage_write(&meta_key(0)?, meta.get(..mlen).ok_or(Error::Decode)?);

    emit_parts::<40>(
        h,
        &TOPIC_INITIALIZED,
        &[&snapshot_publisher, &h.block_height().to_le_bytes()],
    )?;
    Ok(())
}

/// Permissionlessly open a new reward campaign.
///
/// Args (variable, <= 290 bytes):
/// `asset_id[32] deposit:u128 start_height:u64 duration_blocks:u64 mode:u8 max_rebate_bps:u16 min_stake_units:u128`
/// `game_name_len:u8 game_name[...] game_url_len:u8 game_url[...] symbol_len:u8 symbol[...]`
///
/// Value:
/// - If `asset_id == ZERO` (native BBC campaign): `h.value() == deposit + open_fee_bbc + min_bond_bbc`.
/// - If `asset_id != ZERO` (Module-1 asset): `h.value() == open_fee_bbc + min_bond_bbc`, and
///   caller must have pre-approved `deposit` of `asset_id` to this contract.
///
/// Returns: `campaign_id:u64` (8 LE bytes).
pub fn open_campaign(h: &mut impl Host) -> Result<()> {
    let mut cfg = load_config(h)?;
    let caller = h.caller();
    check_party(h, &caller)?;

    let (buf, n) = args::<300>(h)?;
    let mut r = reader(&buf, n)?;
    let asset_id = r.addr()?;
    let deposit = r.u128()?;
    let raw_start = r.u64()?;
    let duration_blocks = r.u64()?;
    let mode = r.u8()?;
    let bps_bytes = r.take(2)?;
    let max_rebate_bps = u16::from_le_bytes([
        *bps_bytes.first().ok_or(Error::Decode)?,
        *bps_bytes.get(1).ok_or(Error::Decode)?,
    ]);
    let min_stake_units = r.u128()?;

    let name_len = usize::from(r.u8()?);
    if name_len == 0 || name_len > MAX_GAME_NAME_LEN {
        return Err(Error::InvalidArgument);
    }
    let game_name = r.take(name_len)?;
    validate_ascii_printable(game_name, true)?;

    let url_len = usize::from(r.u8()?);
    if url_len > MAX_GAME_URL_LEN {
        return Err(Error::InvalidArgument);
    }
    let game_url = r.take(url_len)?;
    validate_ascii_printable(game_url, false)?;
    // H-2: a non-empty game_url must be an https:// URL, so it can never carry a
    // javascript:, data: or other active scheme into a dApp link.
    if url_len != 0
        && (game_url.len() <= GAME_URL_PREFIX.len() || !game_url.starts_with(GAME_URL_PREFIX))
    {
        return Err(Error::InvalidArgument);
    }

    let sym_len = usize::from(r.u8()?);
    if sym_len == 0 || sym_len > MAX_SYMBOL_LEN {
        return Err(Error::InvalidArgument);
    }
    let symbol = r.take(sym_len)?;
    validate_ascii_printable(symbol, false)?;
    r.finish()?;

    if deposit < cfg.min_deposit_units {
        return Err(Error::InvalidArgument);
    }
    if duration_blocks < cfg.min_duration_blocks || duration_blocks > MAX_DURATION_BLOCKS {
        return Err(Error::InvalidArgument);
    }
    // Require at least 1 base unit per block so streaming is non-degenerate.
    if deposit < u128::from(duration_blocks) {
        return Err(Error::InvalidArgument);
    }
    match mode {
        MODE_STAKE_PRO_RATA => {
            if max_rebate_bps != 0 {
                return Err(Error::InvalidArgument);
            }
        }
        MODE_FEE_CASHBACK => {
            if max_rebate_bps == 0 || max_rebate_bps > MAX_REBATE_BPS {
                return Err(Error::InvalidArgument);
            }
            // Fee cashback requires a non-zero minimum stake to prevent spam farming.
            if min_stake_units == 0 {
                return Err(Error::InvalidArgument);
            }
        }
        _ => return Err(Error::InvalidArgument),
    }

    let now = h.block_height();
    let start_height = if raw_start == 0 { now } else { raw_start };
    if start_height < now {
        return Err(Error::InvalidArgument);
    }
    let end_height = start_height
        .checked_add(duration_blocks)
        .ok_or(Error::Overflow)?;

    let fee_plus_bond = add(cfg.open_fee_bbc, cfg.min_bond_bbc)?;
    if asset_id == ZERO {
        let want = add(deposit, fee_plus_bond)?;
        exact_value(h, want)?;
    } else {
        exact_value(h, fee_plus_bond)?;
    }

    let id = cfg.campaign_count;
    cfg.campaign_count = id.checked_add(1).ok_or(Error::Overflow)?;
    if cfg.open_fee_bbc != 0 {
        cfg.bbc_fee_pool = add(cfg.bbc_fee_pool, cfg.open_fee_bbc)?;
        let mut pool0 = load_campaign(h, 0)?;
        pool0.total_funded = add(pool0.total_funded, cfg.open_fee_bbc)?;
        save_campaign(h, 0, &pool0)?;
    }
    save_config(h, &cfg)?;

    let camp = Campaign {
        creator: caller,
        asset_id,
        total_funded: deposit,
        start_height,
        end_height,
        published_until: start_height,
        accounted_budget: 0,
        total_allocated: 0,
        total_claimed: 0,
        bond_bbc: cfg.min_bond_bbc,
        bond_reclaimed: u8::from(cfg.min_bond_bbc == 0),
        unallocated_refunded: 0,
        mode,
        max_rebate_bps,
        min_stake_units,
        epoch_count: 0,
    };
    save_campaign(h, id, &camp)?;

    // Save metadata blob.
    let (meta, mlen) = cat::<META_MAX_LEN>(&[
        &[u8::try_from(name_len).map_err(|_| Error::Overflow)?],
        game_name,
        &[u8::try_from(url_len).map_err(|_| Error::Overflow)?],
        game_url,
        &[u8::try_from(sym_len).map_err(|_| Error::Overflow)?],
        symbol,
    ])?;
    h.storage_write(&meta_key(id)?, meta.get(..mlen).ok_or(Error::Decode)?);

    // Pull Module-1 asset after state writes (reverts whole frame on failure).
    if asset_id != ZERO {
        pull_token(h, &asset_id, &caller, deposit)?;
    }

    emit_parts::<104>(
        h,
        &TOPIC_CAMPAIGN_OPENED,
        &[
            &id.to_le_bytes(),
            &caller,
            &asset_id,
            &deposit.to_le_bytes(),
            &start_height.to_le_bytes(),
            &end_height.to_le_bytes(),
        ],
    )?;
    h.set_return(&id.to_le_bytes());
    Ok(())
}

/// Top up an existing campaign before its final epoch is published.
/// Args: `campaign_id:u64 extra_amount:u128` (24 bytes).
/// Value: `extra_amount` if native BBC campaign, else `0` (with prior Module-1 APPROVE).
pub fn top_up(h: &mut impl Host) -> Result<()> {
    let caller = h.caller();
    check_party(h, &caller)?;
    let (buf, n) = args::<24>(h)?;
    if n != 24 {
        return Err(Error::InvalidArgument);
    }
    let mut r = reader(&buf, n)?;
    let campaign_id = r.u64()?;
    let extra = r.u128()?;
    r.finish()?;

    if extra == 0 {
        return Err(Error::InvalidArgument);
    }
    let mut camp = load_campaign(h, campaign_id)?;
    // L-3: also refuse once the campaign has ended by height, even if its final epoch
    // has not been published yet (those funds could never stream and only add refund work).
    if campaign_id != 0
        && (camp.published_until >= camp.end_height || h.block_height() >= camp.end_height)
    {
        return Err(Error::InvalidState);
    }
    if camp.asset_id == ZERO {
        exact_value(h, extra)?;
    } else {
        no_value(h)?;
    }

    camp.total_funded = add(camp.total_funded, extra)?;
    save_campaign(h, campaign_id, &camp)?;

    if campaign_id == 0 {
        let mut cfg = load_config(h)?;
        cfg.bbc_fee_pool = add(cfg.bbc_fee_pool, extra)?;
        save_config(h, &cfg)?;
    } else if camp.asset_id != ZERO {
        pull_token(h, &camp.asset_id, &caller, extra)?;
    }

    emit_parts::<56>(
        h,
        &TOPIC_CAMPAIGN_TOPPED_UP,
        &[&campaign_id.to_le_bytes(), &caller, &extra.to_le_bytes()],
    )?;
    Ok(())
}

/// Publish a verifiable epoch Merkle root for a campaign. Only callable by `snapshot_publisher`.
///
/// Args (112 bytes):
/// `campaign_id:u64 epoch_start:u64 epoch_end:u64 snapshot_height:u64 total_allocated:u128 merkle_root[32] snapshot_hash[32]`
///
/// Returns: `epoch_id:u64` (8 LE bytes).
pub fn publish_epoch(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let cfg = load_config(h)?;
    if h.caller() != cfg.snapshot_publisher {
        return Err(Error::Unauthorized);
    }
    let (buf, n) = args::<112>(h)?;
    if n != 112 {
        return Err(Error::InvalidArgument);
    }
    let mut r = reader(&buf, n)?;
    let campaign_id = r.u64()?;
    let epoch_start = r.u64()?;
    let epoch_end = r.u64()?;
    let snapshot_height = r.u64()?;
    let total_allocated = r.u128()?;
    let merkle_root = r.addr()?;
    let snapshot_hash = r.addr()?;
    r.finish()?;

    if epoch_start >= epoch_end {
        return Err(Error::InvalidArgument);
    }
    if snapshot_height > h.block_height() {
        return Err(Error::InvalidArgument);
    }
    if total_allocated > 0 && merkle_root == ZERO {
        return Err(Error::InvalidArgument);
    }

    let now = h.block_height();
    // M-2: bound one epoch's length, and require the epoch to end strictly after the
    // block that publishes it, so a published epoch always has at least one block of
    // vesting left and can never be fully vested the moment it lands.
    let ep_len = epoch_end
        .checked_sub(epoch_start)
        .ok_or(Error::InvalidArgument)?;
    if ep_len > cfg.max_epoch_blocks {
        return Err(Error::InvalidArgument);
    }
    if epoch_end <= now {
        return Err(Error::InvalidArgument);
    }

    let mut camp = load_campaign(h, campaign_id)?;
    let epoch_budget = if campaign_id == 0 {
        // Campaign 0 (BBC Staker Fee Pool): non-overlapping epochs bounded by available fee pool.
        if epoch_start < camp.published_until {
            return Err(Error::InvalidArgument);
        }
        // D-1: leave time after publication for a watchdog to compare the published root.
        let earliest_end = now.checked_add(MIN_VEST_BLOCKS).ok_or(Error::Overflow)?;
        if epoch_end < earliest_end {
            return Err(Error::InvalidArgument);
        }
        let available = sub(camp.total_funded, camp.accounted_budget)?;
        let cap = fee_pool_epoch_cap(available, epoch_start, epoch_end, now, cfg.max_epoch_blocks)?;
        if total_allocated > cap {
            return Err(Error::Insufficient);
        }
        total_allocated
    } else {
        // Regular campaign: contiguous epochs covering [start_height, end_height].
        if epoch_start != camp.published_until || epoch_end > camp.end_height {
            return Err(Error::InvalidArgument);
        }
        let rem_blocks = camp
            .end_height
            .checked_sub(camp.published_until)
            .ok_or(Error::InvalidState)?;
        let ep_blocks = epoch_end
            .checked_sub(epoch_start)
            .ok_or(Error::InvalidState)?;
        let rem_budget = sub(camp.total_funded, camp.accounted_budget)?;
        let budget = mul_div(rem_budget, u128::from(ep_blocks), u128::from(rem_blocks))?;
        if total_allocated > budget {
            return Err(Error::Insufficient);
        }
        budget
    };

    let epoch_id = camp.epoch_count;
    camp.epoch_count = epoch_id.checked_add(1).ok_or(Error::Overflow)?;
    camp.published_until = epoch_end;
    camp.accounted_budget = add(camp.accounted_budget, epoch_budget)?;
    camp.total_allocated = add(camp.total_allocated, total_allocated)?;
    save_campaign(h, campaign_id, &camp)?;

    // M-2: vesting starts no earlier than the publishing block. A late publication of a
    // window that began in the past therefore streams from now to epoch_end instead of
    // being partly (or, for Campaign 0, almost fully) vested on arrival. The fee/stake
    // window itself stays [epoch_start, epoch_end).
    let ep = Epoch {
        start_height: epoch_start.max(now),
        end_height: epoch_end,
        snapshot_height,
        total_allocated,
        total_claimed: 0,
        merkle_root,
        snapshot_hash,
    };
    save_epoch(h, campaign_id, epoch_id, &ep)?;

    emit_parts::<96>(
        h,
        &TOPIC_EPOCH_PUBLISHED,
        &[
            &campaign_id.to_le_bytes(),
            &epoch_id.to_le_bytes(),
            &total_allocated.to_le_bytes(),
            &merkle_root,
            &snapshot_hash,
        ],
    )?;
    h.set_return(&epoch_id.to_le_bytes());
    Ok(())
}

/// D-1: maximum Campaign 0 allocation for one epoch.
/// available x min(actual vesting blocks, max_epoch_blocks) / FEE_POOL_REFERENCE_BLOCKS,
/// capped at half of the available pool even if max_epoch_blocks is configured above the
/// reference window. Only blocks from publication onward count, so a late publication of a
/// window that began in the past cannot claim a larger share.
pub fn fee_pool_epoch_cap(
    available: u128,
    epoch_start: u64,
    epoch_end: u64,
    now: u64,
    max_epoch_blocks: u64,
) -> Result<u128> {
    let vest_start = epoch_start.max(now);
    if epoch_end <= vest_start {
        return Ok(0);
    }
    let vest_blocks = epoch_end
        .checked_sub(vest_start)
        .ok_or(Error::InvalidState)?
        .min(max_epoch_blocks);
    // At most half of the reference window counts, which caps one epoch at half the pool
    // and guarantees the multiplication result fits in u128.
    mul_div(
        available,
        u128::from(vest_blocks.min(FEE_POOL_REFERENCE_BLOCKS / 2)),
        u128::from(FEE_POOL_REFERENCE_BLOCKS),
    )
}

/// Claim vested rewards for the caller from a published epoch.
/// Can be called repeatedly as blocks advance through `[epoch.start_height, epoch.end_height]`.
///
/// Args: `campaign_id:u64 epoch_id:u64 share_amount:u128 proof_len:u8 proof[32 * proof_len]`.
/// Returns: `payout:u128` (16 LE bytes).
pub fn claim(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let staker = h.caller();
    check_party(h, &staker)?;

    const MAX_CLAIM_INPUT: usize = 33 + 32 * MAX_PROOF_DEPTH;
    let (buf, n) = args::<MAX_CLAIM_INPUT>(h)?;
    let mut r = reader(&buf, n)?;
    let campaign_id = r.u64()?;
    let epoch_id = r.u64()?;
    let share_amount = r.u128()?;
    let proof_len = usize::from(r.u8()?);
    if share_amount == 0 || proof_len > MAX_PROOF_DEPTH {
        return Err(Error::InvalidArgument);
    }

    let mut cur = leaf_hash(h, campaign_id, epoch_id, &staker, share_amount)?;
    for _ in 0..proof_len {
        let sib = r.addr()?;
        cur = node_hash(h, &cur, &sib)?;
    }
    r.finish()?;

    let mut camp = load_campaign(h, campaign_id)?;
    let mut ep = load_epoch(h, campaign_id, epoch_id)?;
    if cur != ep.merkle_root {
        return Err(Error::Unauthorized);
    }

    let vested = vested_amount(
        share_amount,
        ep.start_height,
        ep.end_height,
        h.block_height(),
    )?;
    let ck = claimed_key(campaign_id, epoch_id, &staker)?;
    let already = get_u128(h, &ck)?;
    let payout = vested.checked_sub(already).ok_or(Error::InvalidState)?;
    if payout == 0 {
        return Err(Error::InvalidState);
    }

    // Defense-in-depth solvency check: epoch claims may never exceed epoch allocation.
    let new_ep_claimed = add(ep.total_claimed, payout)?;
    if new_ep_claimed > ep.total_allocated {
        return Err(Error::Insufficient);
    }
    let new_camp_claimed = add(camp.total_claimed, payout)?;
    if new_camp_claimed > camp.total_allocated {
        return Err(Error::Insufficient);
    }

    // Checks-effects-interactions: commit all state before moving assets.
    set_u128(h, &ck, add(already, payout)?);
    ep.total_claimed = new_ep_claimed;
    save_epoch(h, campaign_id, epoch_id, &ep)?;
    camp.total_claimed = new_camp_claimed;
    save_campaign(h, campaign_id, &camp)?;

    if camp.asset_id == ZERO {
        pay_out(h, &staker, payout, &ZERO, 0)?;
    } else {
        pay_out(h, &staker, 0, &camp.asset_id, payout)?;
    }

    emit_parts::<64>(
        h,
        &TOPIC_REWARD_CLAIMED,
        &[
            &campaign_id.to_le_bytes(),
            &epoch_id.to_le_bytes(),
            &staker,
            &payout.to_le_bytes(),
        ],
    )?;
    h.set_return(&payout.to_le_bytes());
    Ok(())
}

/// Reclaim the creator's refundable BBC bond once `block_height >= campaign.end_height`.
/// Args: `campaign_id:u64` (8 bytes).
pub fn reclaim_bond(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let (buf, n) = args::<8>(h)?;
    if n != 8 {
        return Err(Error::InvalidArgument);
    }
    let mut r = reader(&buf, n)?;
    let campaign_id = r.u64()?;
    r.finish()?;

    if campaign_id == 0 {
        return Err(Error::InvalidArgument);
    }
    let mut camp = load_campaign(h, campaign_id)?;
    if h.caller() != camp.creator {
        return Err(Error::Unauthorized);
    }
    if h.block_height() < camp.end_height {
        return Err(Error::InvalidState);
    }
    if camp.bond_reclaimed != 0 || camp.bond_bbc == 0 {
        return Err(Error::InvalidState);
    }

    let bond = camp.bond_bbc;
    camp.bond_reclaimed = 1;
    save_campaign(h, campaign_id, &camp)?;

    pay_out(h, &camp.creator, bond, &ZERO, 0)?;
    emit_parts::<56>(
        h,
        &TOPIC_BOND_RECLAIMED,
        &[
            &campaign_id.to_le_bytes(),
            &camp.creator,
            &bond.to_le_bytes(),
        ],
    )?;
    h.set_return(&bond.to_le_bytes());
    Ok(())
}

/// Refund unallocated reward balance (e.g. empty epochs or unpublished remainder) to creator
/// once `block_height >= campaign.end_height`.
/// Args: `campaign_id:u64` (8 bytes).
pub fn refund_unallocated(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let (buf, n) = args::<8>(h)?;
    if n != 8 {
        return Err(Error::InvalidArgument);
    }
    let mut r = reader(&buf, n)?;
    let campaign_id = r.u64()?;
    r.finish()?;

    if campaign_id == 0 {
        return Err(Error::InvalidArgument);
    }
    let mut camp = load_campaign(h, campaign_id)?;
    if h.caller() != camp.creator {
        return Err(Error::Unauthorized);
    }
    if h.block_height() < camp.end_height {
        return Err(Error::InvalidState);
    }
    if camp.unallocated_refunded != 0 {
        return Err(Error::InvalidState);
    }

    let unallocated = sub(camp.total_funded, camp.total_allocated)?;
    if unallocated == 0 {
        return Err(Error::InvalidState);
    }
    camp.unallocated_refunded = 1;
    // Mark full campaign published so no further epochs can allocate refunded funds.
    camp.published_until = camp.end_height;
    camp.accounted_budget = camp.total_funded;
    save_campaign(h, campaign_id, &camp)?;

    if camp.asset_id == ZERO {
        pay_out(h, &camp.creator, unallocated, &ZERO, 0)?;
    } else {
        pay_out(h, &camp.creator, 0, &camp.asset_id, unallocated)?;
    }
    emit_parts::<56>(
        h,
        &TOPIC_UNALLOCATED_REFUNDED,
        &[
            &campaign_id.to_le_bytes(),
            &camp.creator,
            &unallocated.to_le_bytes(),
        ],
    )?;
    h.set_return(&unallocated.to_le_bytes());
    Ok(())
}

/// View: return encoded `Config` (120 bytes; trailing max_epoch_blocks:u64). Rejects attached value.
pub fn get_config(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    if h.input_len() != 0 {
        return Err(Error::InvalidArgument);
    }
    let cfg = load_config(h)?;
    h.set_return(&cfg.encode()?);
    Ok(())
}

/// View: `get_campaign(campaign_id:u64) -> Campaign` (197 bytes). Rejects attached value.
pub fn get_campaign(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let (buf, n) = args::<8>(h)?;
    if n != 8 {
        return Err(Error::InvalidArgument);
    }
    let mut r = reader(&buf, n)?;
    let id = r.u64()?;
    r.finish()?;
    let camp = load_campaign(h, id)?;
    h.set_return(&camp.encode()?);
    Ok(())
}

/// View: `get_campaign_meta(campaign_id:u64) -> metadata bytes`. Rejects attached value.
pub fn get_campaign_meta(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let (buf, n) = args::<8>(h)?;
    if n != 8 {
        return Err(Error::InvalidArgument);
    }
    let mut r = reader(&buf, n)?;
    let id = r.u64()?;
    r.finish()?;
    let mut out = [0u8; META_MAX_LEN];
    let mlen = h
        .storage_read(&meta_key(id)?, &mut out)?
        .ok_or(Error::NotFound)?;
    h.set_return(out.get(..mlen).ok_or(Error::Decode)?);
    Ok(())
}

/// View: `get_epoch(campaign_id:u64, epoch_id:u64) -> Epoch` (120 bytes). Rejects attached value.
pub fn get_epoch(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let (buf, n) = args::<16>(h)?;
    if n != 16 {
        return Err(Error::InvalidArgument);
    }
    let mut r = reader(&buf, n)?;
    let campaign_id = r.u64()?;
    let epoch_id = r.u64()?;
    r.finish()?;
    let ep = load_epoch(h, campaign_id, epoch_id)?;
    h.set_return(&ep.encode()?);
    Ok(())
}

/// View: `claimable(campaign_id:u64, epoch_id:u64, staker[32], share_amount:u128) -> u128`.
/// Computes current per-block vested amount minus already claimed. Rejects attached value.
pub fn claimable(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let (buf, n) = args::<64>(h)?;
    if n != 64 {
        return Err(Error::InvalidArgument);
    }
    let mut r = reader(&buf, n)?;
    let campaign_id = r.u64()?;
    let epoch_id = r.u64()?;
    let staker = r.addr()?;
    let share_amount = r.u128()?;
    r.finish()?;

    let ep = load_epoch(h, campaign_id, epoch_id)?;
    let vested = vested_amount(
        share_amount,
        ep.start_height,
        ep.end_height,
        h.block_height(),
    )?;
    let already = get_u128(h, &claimed_key(campaign_id, epoch_id, &staker)?)?;
    let rem = vested.saturating_sub(already);
    h.set_return(&rem.to_le_bytes());
    Ok(())
}

#[cfg(target_arch = "wasm32")]
bbc_contract_env::export!(
    init,
    open_campaign,
    top_up,
    publish_epoch,
    claim,
    reclaim_bond,
    refund_unallocated,
    get_config,
    get_campaign,
    get_campaign_meta,
    get_epoch,
    claimable
);

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use bbc_agent_testhost::{Chain, Reenter};

    const CONTRACT: Addr = [0xAA; 32];
    const PUBLISHER: Addr = [0xBB; 32];
    const CREATOR: Addr = [0xCC; 32];
    const STAKER1: Addr = [0x11; 32];
    const STAKER2: Addr = [0x22; 32];
    const ATTACKER: Addr = [0x99; 32];
    const QK_TOKEN: [u8; 32] = [0x43; 32];
    const ONE: u128 = 1_000_000_000_000_000_000;

    fn encode_init(
        pub_addr: Addr,
        open_fee: u128,
        min_bond: u128,
        min_dur: u64,
        min_dep: u128,
    ) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&pub_addr);
        v.extend_from_slice(&open_fee.to_le_bytes());
        v.extend_from_slice(&min_bond.to_le_bytes());
        v.extend_from_slice(&min_dur.to_le_bytes());
        v.extend_from_slice(&min_dep.to_le_bytes());
        v
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_open(
        asset: [u8; 32],
        deposit: u128,
        start: u64,
        dur: u64,
        mode: u8,
        rebate_bps: u16,
        min_stake: u128,
        name: &str,
        url: &str,
        sym: &str,
    ) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&asset);
        v.extend_from_slice(&deposit.to_le_bytes());
        v.extend_from_slice(&start.to_le_bytes());
        v.extend_from_slice(&dur.to_le_bytes());
        v.push(mode);
        v.extend_from_slice(&rebate_bps.to_le_bytes());
        v.extend_from_slice(&min_stake.to_le_bytes());
        v.push(name.len() as u8);
        v.extend_from_slice(name.as_bytes());
        v.push(url.len() as u8);
        v.extend_from_slice(url.as_bytes());
        v.push(sym.len() as u8);
        v.extend_from_slice(sym.as_bytes());
        v
    }

    fn encode_publish(
        cid: u64,
        start: u64,
        end: u64,
        snap_h: u64,
        alloc: u128,
        root: [u8; 32],
        snap_hash: [u8; 32],
    ) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&cid.to_le_bytes());
        v.extend_from_slice(&start.to_le_bytes());
        v.extend_from_slice(&end.to_le_bytes());
        v.extend_from_slice(&snap_h.to_le_bytes());
        v.extend_from_slice(&alloc.to_le_bytes());
        v.extend_from_slice(&root);
        v.extend_from_slice(&snap_hash);
        v
    }

    fn encode_claim(cid: u64, eid: u64, share: u128, proof: &[[u8; 32]]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&cid.to_le_bytes());
        v.extend_from_slice(&eid.to_le_bytes());
        v.extend_from_slice(&share.to_le_bytes());
        v.push(proof.len() as u8);
        for p in proof {
            v.extend_from_slice(p);
        }
        v
    }

    fn setup() -> Chain {
        let mut c = Chain::new(CONTRACT);
        c.fund(CREATOR, 100 * ONE);
        c.fund(PUBLISHER, 10 * ONE);
        c.fund(ATTACKER, 10 * ONE);
        c.fund_tok(QK_TOKEN, CREATOR, 500_000_000_000_000 * ONE);
        let init_args = encode_init(PUBLISHER, ONE / 10, ONE / 2, 10, 1000);
        c.run(CREATOR, 0, &init_args, init).unwrap();
        c
    }

    #[test]
    fn qk_campaign_stream_claim_and_bond_reclaim() {
        let mut c = setup();
        // Creator approves 10M QK for 100 blocks (100k QK/block).
        let deposit = 10_000_000 * ONE;
        c.approve(QK_TOKEN, CREATOR, CONTRACT, deposit);
        let open_args = encode_open(
            QK_TOKEN,
            deposit,
            100,
            100,
            MODE_STAKE_PRO_RATA,
            0,
            0,
            "Kitty Bastion",
            "https://kitty.blazarforce.net",
            "QK",
        );
        // Attach exact open_fee (0.1 BBC) + min_bond (0.5 BBC) = 0.6 BBC.
        let ret = c
            .run(CREATOR, 6 * (ONE / 10), &open_args, open_campaign)
            .unwrap();
        let cid = u64::from_le_bytes(ret.try_into().unwrap());
        assert_eq!(cid, 1);
        assert_eq!(c.tbal(&QK_TOKEN, &CONTRACT), deposit);

        // Verify Campaign 0 (BBC Staker Fee Pool) received the 0.1 BBC opening fee!
        let cfg_bytes = c.run(ATTACKER, 0, &[], get_config).unwrap();
        let cfg = Config::decode(&cfg_bytes).unwrap();
        assert_eq!(cfg.bbc_fee_pool, ONE / 10);

        // Publish Epoch 0 covering [100, 150] (50% of campaign = 5M QK):
        // STAKER1 gets 3M QK (60%), STAKER2 gets 2M QK (40%).
        let s1 = 3_000_000 * ONE;
        let s2 = 2_000_000 * ONE;
        let l1 = leaf_hash(&c, cid, 0, &STAKER1, s1).unwrap();
        let l2 = leaf_hash(&c, cid, 0, &STAKER2, s2).unwrap();
        let root = node_hash(&c, &l1, &l2).unwrap();
        let pub_args = encode_publish(cid, 100, 150, 100, s1 + s2, root, [0x77; 32]);
        c.run(PUBLISHER, 0, &pub_args, publish_epoch).unwrap();

        // At height 100 (start): nothing vested yet.
        assert_eq!(
            c.run(STAKER1, 0, &encode_claim(cid, 0, s1, &[l2]), claim),
            Err(Error::InvalidState)
        );

        // Advance to height 125 (halfway through epoch [100, 150]): 50% vested = 1.5M QK!
        c.m.height = 125;
        let p1 = c
            .run(STAKER1, 0, &encode_claim(cid, 0, s1, &[l2]), claim)
            .unwrap();
        assert_eq!(u128::from_le_bytes(p1.try_into().unwrap()), 1_500_000 * ONE);
        assert_eq!(c.tbal(&QK_TOKEN, &STAKER1), 1_500_000 * ONE);

        // Calling claim again at the same block fails (idempotent, no double claim).
        assert_eq!(
            c.run(STAKER1, 0, &encode_claim(cid, 0, s1, &[l2]), claim),
            Err(Error::InvalidState)
        );

        // Advance to height 150 (epoch end): remaining 1.5M QK for STAKER1 + full 2M QK for STAKER2.
        c.m.height = 150;
        let p1b = c
            .run(STAKER1, 0, &encode_claim(cid, 0, s1, &[l2]), claim)
            .unwrap();
        assert_eq!(
            u128::from_le_bytes(p1b.try_into().unwrap()),
            1_500_000 * ONE
        );
        let p2 = c
            .run(STAKER2, 0, &encode_claim(cid, 0, s2, &[l1]), claim)
            .unwrap();
        assert_eq!(u128::from_le_bytes(p2.try_into().unwrap()), 2_000_000 * ONE);
        assert_eq!(c.tbal(&QK_TOKEN, &STAKER1), 3_000_000 * ONE);
        assert_eq!(c.tbal(&QK_TOKEN, &STAKER2), 2_000_000 * ONE);

        // Bond cannot be reclaimed before end_height (200).
        assert_eq!(
            c.run(CREATOR, 0, &cid.to_le_bytes(), reclaim_bond),
            Err(Error::InvalidState)
        );

        // At height 200, creator reclaims 0.5 BBC bond AND refunds unallocated 5M QK.
        c.m.height = 200;
        let creator_bbc_before = c.bal(&CREATOR);
        c.run(CREATOR, 0, &cid.to_le_bytes(), reclaim_bond).unwrap();
        assert_eq!(c.bal(&CREATOR) - creator_bbc_before, ONE / 2);

        // Second bond reclaim rejected.
        assert_eq!(
            c.run(CREATOR, 0, &cid.to_le_bytes(), reclaim_bond),
            Err(Error::InvalidState)
        );

        let creator_qk_before = c.tbal(&QK_TOKEN, &CREATOR);
        c.run(CREATOR, 0, &cid.to_le_bytes(), refund_unallocated)
            .unwrap();
        assert_eq!(
            c.tbal(&QK_TOKEN, &CREATOR) - creator_qk_before,
            5_000_000 * ONE
        );
    }

    #[test]
    fn bbc_fee_pool_campaign_zero_distributes_opening_fees_to_stakers() {
        let mut c = setup();
        let deposit = 1_000_000 * ONE;
        c.approve(QK_TOKEN, CREATOR, CONTRACT, deposit);
        let open_args = encode_open(
            QK_TOKEN,
            deposit,
            100,
            20,
            MODE_STAKE_PRO_RATA,
            0,
            0,
            "Agent Game",
            "https://game.example",
            "QK",
        );
        c.run(CREATOR, 6 * (ONE / 10), &open_args, open_campaign)
            .unwrap();

        // Publisher distributes half of the 0.1 BBC fee pool via a full-day Campaign 0 epoch.
        let fee_share = ONE / 20;
        let root = leaf_hash(&c, 0, 0, &STAKER1, fee_share).unwrap();
        let end = 100 + DEFAULT_MAX_EPOCH_BLOCKS;
        let pub_args = encode_publish(0, 100, end, 100, fee_share, root, [0x55; 32]);
        c.run(PUBLISHER, 0, &pub_args, publish_epoch).unwrap();

        // Over-allocating Campaign 0 beyond the next epoch's share fails.
        let bad_pub = encode_publish(
            0,
            end,
            end + DEFAULT_MAX_EPOCH_BLOCKS,
            100,
            fee_share + 1,
            root,
            [0x56; 32],
        );
        assert_eq!(
            c.run(PUBLISHER, 0, &bad_pub, publish_epoch),
            Err(Error::Insufficient)
        );

        c.m.height = end;
        let before = c.bal(&STAKER1);
        c.run(STAKER1, 0, &encode_claim(0, 0, fee_share, &[]), claim)
            .unwrap();
        assert_eq!(c.bal(&STAKER1) - before, fee_share);
    }

    #[test]
    fn fee_cashback_mode_validates_bounds_and_min_stake() {
        let mut c = setup();
        let deposit = 10 * ONE;
        // Invalid: max_rebate_bps > 10_000 (> 1.0x self-dealing prevention).
        let bad_rebate = encode_open(
            ZERO,
            deposit,
            100,
            20,
            MODE_FEE_CASHBACK,
            10_001,
            ONE,
            "Gas Cashback",
            "",
            "BBC",
        );
        assert_eq!(
            c.run(
                CREATOR,
                deposit + 6 * (ONE / 10),
                &bad_rebate,
                open_campaign
            ),
            Err(Error::InvalidArgument)
        );

        // Invalid: min_stake_units == 0 for FeeCashback.
        let bad_stake = encode_open(
            ZERO,
            deposit,
            100,
            20,
            MODE_FEE_CASHBACK,
            5_000,
            0,
            "Gas Cashback",
            "",
            "BBC",
        );
        assert_eq!(
            c.run(CREATOR, deposit + 6 * (ONE / 10), &bad_stake, open_campaign),
            Err(Error::InvalidArgument)
        );

        // Valid: 50% cashback (5000 bps) with 1 BBC min stake.
        let ok = encode_open(
            ZERO,
            deposit,
            100,
            20,
            MODE_FEE_CASHBACK,
            5_000,
            ONE,
            "Gas Cashback",
            "https://bbc.blazarforce.net",
            "BBC",
        );
        let ret = c
            .run(CREATOR, deposit + 6 * (ONE / 10), &ok, open_campaign)
            .unwrap();
        let cid = u64::from_le_bytes(ret.try_into().unwrap());
        let camp = Campaign::decode(
            &c.run(ATTACKER, 0, &cid.to_le_bytes(), get_campaign)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(camp.mode, MODE_FEE_CASHBACK);
        assert_eq!(camp.max_rebate_bps, 5_000);
        assert_eq!(camp.min_stake_units, ONE);
    }

    #[test]
    fn security_rejects_freezable_token_value_on_views_and_reentrancy() {
        let mut c = setup();
        // 1. Freezable token rejected.
        let bad_tok = [0xFE; 32];
        c.freezable.push(bad_tok);
        c.fund_tok(bad_tok, CREATOR, 10_000);
        c.approve(bad_tok, CREATOR, CONTRACT, 10_000);
        let open_bad = encode_open(
            bad_tok,
            10_000,
            100,
            10,
            MODE_STAKE_PRO_RATA,
            0,
            0,
            "Bad",
            "",
            "BAD",
        );
        assert_eq!(
            c.run(CREATOR, 6 * (ONE / 10), &open_bad, open_campaign),
            Err(Error::InvalidArgument)
        );

        // 2. Views reject attached BBC value (DV-02).
        assert_eq!(
            c.run(ATTACKER, 1, &[], get_config),
            Err(Error::InvalidArgument)
        );
        assert_eq!(
            c.run(ATTACKER, 1, &0u64.to_le_bytes(), get_campaign),
            Err(Error::InvalidArgument)
        );

        // 3. Reentrancy during BBC claim payout cannot double-claim (state committed first).
        let open_bbc = encode_open(
            ZERO,
            10 * ONE,
            100,
            10,
            MODE_STAKE_PRO_RATA,
            0,
            0,
            "BBC Pool",
            "",
            "BBC",
        );
        let ret = c
            .run(CREATOR, 10 * ONE + 6 * (ONE / 10), &open_bbc, open_campaign)
            .unwrap();
        let cid = u64::from_le_bytes(ret.try_into().unwrap());
        let root = leaf_hash(&c, cid, 0, &ATTACKER, 10 * ONE).unwrap();
        c.run(
            PUBLISHER,
            0,
            &encode_publish(cid, 100, 110, 100, 10 * ONE, root, [0x11; 32]),
            publish_epoch,
        )
        .unwrap();
        c.m.height = 110;
        let claim_args = encode_claim(cid, 0, 10 * ONE, &[]);
        c.reenter = Some(Reenter {
            caller: ATTACKER,
            input: claim_args.clone(),
            entry: claim,
        });
        c.run(ATTACKER, 0, &claim_args, claim).unwrap();
        assert_eq!(c.reentry_results, vec![Err(Error::InvalidState)]);
        assert_eq!(c.bal(&ATTACKER), 20 * ONE); // 10 initial + 10 claimed once, never 20!
    }

    #[test]
    fn security_publisher_cannot_overallocate_or_steal_or_skip_heights() {
        let mut c = setup();
        let deposit = 1000 * ONE;
        c.approve(QK_TOKEN, CREATOR, CONTRACT, deposit);
        let open_args = encode_open(
            QK_TOKEN,
            deposit,
            100,
            100,
            MODE_STAKE_PRO_RATA,
            0,
            0,
            "Game",
            "",
            "QK",
        );
        let ret = c
            .run(CREATOR, 6 * (ONE / 10), &open_args, open_campaign)
            .unwrap();
        let cid = u64::from_le_bytes(ret.try_into().unwrap());

        // Non-publisher cannot publish.
        let root = leaf_hash(&c, cid, 0, &ATTACKER, 100 * ONE).unwrap();
        assert_eq!(
            c.run(
                ATTACKER,
                0,
                &encode_publish(cid, 100, 110, 100, 100 * ONE, root, [0x01; 32]),
                publish_epoch
            ),
            Err(Error::Unauthorized)
        );

        // Over-allocating 10 blocks (budget = 100 * ONE) by 1 base unit fails.
        assert_eq!(
            c.run(
                PUBLISHER,
                0,
                &encode_publish(cid, 100, 110, 100, 100 * ONE + 1, root, [0x01; 32]),
                publish_epoch
            ),
            Err(Error::Insufficient)
        );

        // Skipping start height fails.
        assert_eq!(
            c.run(
                PUBLISHER,
                0,
                &encode_publish(cid, 105, 115, 100, 100 * ONE, root, [0x01; 32]),
                publish_epoch
            ),
            Err(Error::InvalidArgument)
        );

        // Wrong Merkle proof / forged share amount fails.
        c.run(
            PUBLISHER,
            0,
            &encode_publish(cid, 100, 110, 100, 100 * ONE, root, [0x01; 32]),
            publish_epoch,
        )
        .unwrap();
        c.m.height = 110;
        assert_eq!(
            c.run(
                ATTACKER,
                0,
                &encode_claim(cid, 0, 100 * ONE + 1, &[]),
                claim
            ),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            c.run(STAKER1, 0, &encode_claim(cid, 0, 100 * ONE, &[]), claim),
            Err(Error::Unauthorized)
        );
    }

    #[test]
    fn top_up_spreads_cleanly_over_remaining_blocks() {
        let mut c = setup();
        let deposit = 100 * ONE;
        c.approve(QK_TOKEN, CREATOR, CONTRACT, 200 * ONE);
        let open_args = encode_open(
            QK_TOKEN,
            deposit,
            100,
            100,
            MODE_STAKE_PRO_RATA,
            0,
            0,
            "TopUp Game",
            "",
            "QK",
        );
        let cid = u64::from_le_bytes(
            c.run(CREATOR, 6 * (ONE / 10), &open_args, open_campaign)
                .unwrap()
                .try_into()
                .unwrap(),
        );

        // Epoch 0: [100, 150] gets 50 * ONE.
        let r0 = leaf_hash(&c, cid, 0, &STAKER1, 50 * ONE).unwrap();
        c.run(
            PUBLISHER,
            0,
            &encode_publish(cid, 100, 150, 100, 50 * ONE, r0, [0x01; 32]),
            publish_epoch,
        )
        .unwrap();

        // Top up 100 * ONE before Epoch 1: remaining 50 blocks now have 150 * ONE!
        let mut tu = Vec::new();
        tu.extend_from_slice(&cid.to_le_bytes());
        tu.extend_from_slice(&(100 * ONE).to_le_bytes());
        c.run(CREATOR, 0, &tu, top_up).unwrap();

        let r1 = leaf_hash(&c, cid, 1, &STAKER1, 150 * ONE).unwrap();
        c.run(
            PUBLISHER,
            0,
            &encode_publish(cid, 150, 200, 100, 150 * ONE, r1, [0x02; 32]),
            publish_epoch,
        )
        .unwrap();

        c.m.height = 200;
        c.run(STAKER1, 0, &encode_claim(cid, 0, 50 * ONE, &[]), claim)
            .unwrap();
        c.run(STAKER1, 0, &encode_claim(cid, 1, 150 * ONE, &[]), claim)
            .unwrap();
        assert_eq!(c.tbal(&QK_TOKEN, &STAKER1), 200 * ONE);
    }

    fn encode_epoch_q(cid: u64, eid: u64) -> Vec<u8> {
        let mut v = cid.to_le_bytes().to_vec();
        v.extend_from_slice(&eid.to_le_bytes());
        v
    }

    fn encode_claimable(cid: u64, eid: u64, staker: Addr, share: u128) -> Vec<u8> {
        let mut v = cid.to_le_bytes().to_vec();
        v.extend_from_slice(&eid.to_le_bytes());
        v.extend_from_slice(&staker);
        v.extend_from_slice(&share.to_le_bytes());
        v
    }

    fn decode_u128_ret(b: &[u8]) -> u128 {
        u128::from_le_bytes(b.try_into().unwrap())
    }

    // ----- Security review fixes (H-2, M-2, L-1, L-3) -----

    fn open_qk(c: &mut Chain, url: &str, start: u64, dur: u64) -> u64 {
        let deposit = 1_000_000 * ONE;
        c.approve(QK_TOKEN, CREATOR, CONTRACT, deposit);
        let open_args = encode_open(
            QK_TOKEN,
            deposit,
            start,
            dur,
            MODE_STAKE_PRO_RATA,
            0,
            0,
            "Game",
            url,
            "QK",
        );
        let ret = c
            .run(CREATOR, 6 * (ONE / 10), &open_args, open_campaign)
            .unwrap();
        u64::from_le_bytes(ret.try_into().unwrap())
    }

    #[test]
    fn h2_game_url_must_be_https() {
        for bad in [
            "javascript:alert(1)",
            "JAVASCRIPT:alert(1)",
            "data:text/html,x",
            "http://game.example",
            "https://",
            "//evil",
            "game.example",
        ] {
            let mut c = setup();
            let deposit = 1_000_000 * ONE;
            c.approve(QK_TOKEN, CREATOR, CONTRACT, deposit);
            let open_args = encode_open(
                QK_TOKEN,
                deposit,
                100,
                20,
                MODE_STAKE_PRO_RATA,
                0,
                0,
                "Game",
                bad,
                "QK",
            );
            assert_eq!(
                c.run(CREATOR, 6 * (ONE / 10), &open_args, open_campaign),
                Err(Error::InvalidArgument),
                "url {bad} must be rejected"
            );
        }
        let mut c = setup();
        open_qk(&mut c, "https://game.example", 100, 20);
        let mut c = setup();
        open_qk(&mut c, "", 100, 20);
    }

    #[test]
    fn l1_leaf_hash_binds_contract_address() {
        let c = setup();
        let a = leaf_hash(&c, 1, 0, &STAKER1, 5 * ONE).unwrap();
        let mut other = setup();
        other.m.this = [0xAB; 32];
        let b = leaf_hash(&other, 1, 0, &STAKER1, 5 * ONE).unwrap();
        assert_ne!(
            a, b,
            "same tuple on another deployment must hash differently"
        );
        let mut pre = Vec::new();
        pre.extend_from_slice(LEAF_TAG);
        pre.extend_from_slice(&CONTRACT);
        pre.extend_from_slice(&1u64.to_le_bytes());
        pre.extend_from_slice(&0u64.to_le_bytes());
        pre.extend_from_slice(&STAKER1);
        pre.extend_from_slice(&(5 * ONE).to_le_bytes());
        assert_eq!(a, bbc_contract_sdk::Host::hash(&c, &pre));
    }

    #[test]
    fn m2_init_max_epoch_blocks_default_and_override() {
        let mut c = setup();
        let cfg = Config::decode(&c.run(ATTACKER, 0, &[], get_config).unwrap()).unwrap();
        assert_eq!(cfg.max_epoch_blocks, DEFAULT_MAX_EPOCH_BLOCKS);

        let mut c = Chain::new(CONTRACT);
        let mut args = encode_init(PUBLISHER, 0, 0, 10, 1000);
        args.extend_from_slice(&150u64.to_le_bytes());
        c.run(CREATOR, 0, &args, init).unwrap();
        let cfg = Config::decode(&c.run(ATTACKER, 0, &[], get_config).unwrap()).unwrap();
        assert_eq!(cfg.max_epoch_blocks, 150);

        for bad in [0u64, MIN_VEST_BLOCKS - 1, MAX_DURATION_BLOCKS + 1] {
            let mut c = Chain::new(CONTRACT);
            let mut args = encode_init(PUBLISHER, 0, 0, 10, 1000);
            args.extend_from_slice(&bad.to_le_bytes());
            assert_eq!(c.run(CREATOR, 0, &args, init), Err(Error::InvalidArgument));
        }
    }

    #[test]
    fn m2_epoch_length_is_capped() {
        let mut c = setup(); // default cap 2,880
        let cid = open_qk(&mut c, "", 100, 6000);
        let root = leaf_hash(&c, cid, 0, &STAKER1, ONE).unwrap();
        // 2,881 blocks > default cap 2,880.
        assert_eq!(
            c.run(
                PUBLISHER,
                0,
                &encode_publish(cid, 100, 2981, 100, ONE, root, [1; 32]),
                publish_epoch
            ),
            Err(Error::InvalidArgument)
        );
        // Exactly 2,880 is fine.
        c.run(
            PUBLISHER,
            0,
            &encode_publish(cid, 100, 2980, 100, ONE, root, [1; 32]),
            publish_epoch,
        )
        .unwrap();
        assert_eq!(
            c.run(
                PUBLISHER,
                0,
                &encode_publish(0, 100, 2981, 100, 0, ZERO, [1; 32]),
                publish_epoch
            ),
            Err(Error::InvalidArgument)
        );
    }

    #[test]
    fn m2_campaign_zero_cannot_be_drained_instantly() {
        let mut c = setup();
        open_qk(&mut c, "", 100, 20); // fee pool gets 0.1 BBC
        let fee_share =
            (ONE / 10) * u128::from(MIN_VEST_BLOCKS) / u128::from(FEE_POOL_REFERENCE_BLOCKS);
        let root = leaf_hash(&c, 0, 0, &ATTACKER, fee_share).unwrap();
        c.m.height = 1000;
        assert_eq!(
            c.run(
                PUBLISHER,
                0,
                &encode_publish(0, 100, 101, 100, fee_share, root, [1; 32]),
                publish_epoch
            ),
            Err(Error::InvalidArgument)
        );
        assert_eq!(
            c.run(
                PUBLISHER,
                0,
                &encode_publish(0, 100, 1000, 100, fee_share, root, [1; 32]),
                publish_epoch
            ),
            Err(Error::InvalidArgument)
        );
        c.run(
            PUBLISHER,
            0,
            &encode_publish(0, 100, 1120, 100, fee_share, root, [1; 32]),
            publish_epoch,
        )
        .unwrap();
        let ep = Epoch::decode(
            &c.run(ATTACKER, 0, &encode_epoch_q(0, 0), get_epoch)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(ep.start_height, 1000);
        assert_eq!(ep.end_height, 1120);
        let got = decode_u128_ret(
            &c.run(
                ATTACKER,
                0,
                &encode_claimable(0, 0, ATTACKER, fee_share),
                claimable,
            )
            .unwrap(),
        );
        assert_eq!(got, 0, "nothing vested in the publishing block");
        c.m.height = 1060;
        let got = decode_u128_ret(
            &c.run(
                ATTACKER,
                0,
                &encode_claimable(0, 0, ATTACKER, fee_share),
                claimable,
            )
            .unwrap(),
        );
        assert_eq!(got, fee_share / 2);
    }

    #[test]
    fn m2_late_regular_epoch_vests_from_publication() {
        let mut c = setup();
        let cid = open_qk(&mut c, "", 100, 100); // [100, 200]
        let share = 100 * ONE;
        let root = leaf_hash(&c, cid, 0, &STAKER1, share).unwrap();
        c.m.height = 150;
        c.run(
            PUBLISHER,
            0,
            &encode_publish(cid, 100, 200, 100, share, root, [1; 32]),
            publish_epoch,
        )
        .unwrap();
        let got = decode_u128_ret(
            &c.run(
                ATTACKER,
                0,
                &encode_claimable(cid, 0, STAKER1, share),
                claimable,
            )
            .unwrap(),
        );
        assert_eq!(got, 0);
        let mut c = setup();
        let cid = open_qk(&mut c, "", 100, 20);
        c.m.height = 120;
        let root = leaf_hash(&c, cid, 0, &STAKER1, share).unwrap();
        assert_eq!(
            c.run(
                PUBLISHER,
                0,
                &encode_publish(cid, 100, 120, 100, share, root, [1; 32]),
                publish_epoch
            ),
            Err(Error::InvalidArgument)
        );
    }

    #[test]
    fn l3_top_up_rejected_after_end_height() {
        let mut c = setup();
        let cid = open_qk(&mut c, "", 100, 20); // ends at 120, nothing published
        let mut tu = Vec::new();
        tu.extend_from_slice(&cid.to_le_bytes());
        tu.extend_from_slice(&ONE.to_le_bytes());
        c.approve(QK_TOKEN, CREATOR, CONTRACT, ONE);
        c.m.height = 119;
        c.run(CREATOR, 0, &tu, top_up).unwrap();
        c.m.height = 120;
        assert_eq!(c.run(CREATOR, 0, &tu, top_up), Err(Error::InvalidState));
    }

    // ----- Delta re-review fix D-1 -----

    fn d1_fund(c: &mut Chain, amount: u128) {
        let mut tu = 0u64.to_le_bytes().to_vec();
        tu.extend_from_slice(&amount.to_le_bytes());
        c.run(CREATOR, amount, &tu, top_up).unwrap();
    }

    fn d1_publish(c: &mut Chain, start: u64, end: u64, amount: u128) -> Result<Vec<u8>> {
        let camp = load_campaign(c, 0).unwrap();
        let root = if amount == 0 {
            ZERO
        } else {
            leaf_hash(c, 0, camp.epoch_count, &ATTACKER, amount).unwrap()
        };
        let now = c.m.height;
        c.run(
            PUBLISHER,
            0,
            &encode_publish(0, start, end, now, amount, root, [9; 32]),
            publish_epoch,
        )
    }

    fn d1_claimable(c: &mut Chain, eid: u64, amount: u128) -> u128 {
        decode_u128_ret(
            &c.run(
                ATTACKER,
                0,
                &encode_claimable(0, eid, ATTACKER, amount),
                claimable,
            )
            .unwrap(),
        )
    }

    #[test]
    fn d1_campaign_zero_one_block_drain_is_impossible() {
        let mut c = setup();
        let pool = 100 * ONE;
        d1_fund(&mut c, pool);
        let now = c.m.height;
        let before = load_campaign(&c, 0).unwrap();

        // The reviewed drain: the whole pool, vesting in one block.
        for end in [now + 1, now + MIN_VEST_BLOCKS - 1] {
            for amount in [pool, 1, 0] {
                assert_eq!(
                    d1_publish(&mut c, now, end, amount),
                    Err(Error::InvalidArgument)
                );
            }
        }
        // A longer window still cannot allocate the whole pool or one unit over the cap.
        for len in [MIN_VEST_BLOCKS, 1_440, DEFAULT_MAX_EPOCH_BLOCKS] {
            assert_eq!(
                d1_publish(&mut c, now, now + len, pool),
                Err(Error::Insufficient)
            );
            let cap = pool * u128::from(len) / u128::from(FEE_POOL_REFERENCE_BLOCKS);
            assert_eq!(
                d1_publish(&mut c, now, now + len, cap + 1),
                Err(Error::Insufficient)
            );
        }
        assert_eq!(
            load_campaign(&c, 0).unwrap(),
            before,
            "failed calls change nothing"
        );

        // The maximum share of the shortest window is accepted and streams slowly.
        let end = now + MIN_VEST_BLOCKS;
        let cap = pool * u128::from(MIN_VEST_BLOCKS) / u128::from(FEE_POOL_REFERENCE_BLOCKS);
        d1_publish(&mut c, now, end, cap).unwrap();
        assert_eq!(d1_claimable(&mut c, 0, cap), 0);
        c.m.height = now + 1;
        let one_block = d1_claimable(&mut c, 0, cap);
        assert_eq!(one_block, cap / u128::from(MIN_VEST_BLOCKS));
        assert!(one_block <= pool / u128::from(FEE_POOL_REFERENCE_BLOCKS));
        let claimed = c
            .run(ATTACKER, 0, &encode_claim(0, 0, cap, &[]), claim)
            .unwrap();
        assert_eq!(decode_u128_ret(&claimed), one_block);
        c.m.height = end - 1;
        let at_mid = d1_claimable(&mut c, 0, cap);
        assert!(at_mid < cap);
        c.m.height = end;
        // One block's share was already claimed.
        assert_eq!(d1_claimable(&mut c, 0, cap), cap - one_block);
        assert_eq!(load_campaign(&c, 0).unwrap().accounted_budget, cap);
    }

    #[test]
    fn d1_campaign_zero_late_and_prepublished_epochs_stay_bounded() {
        let mut c = setup();
        let pool = 100 * ONE;
        d1_fund(&mut c, pool);
        let start = c.m.height;

        // A late epoch declared over a full day, with only 120 blocks left, is limited by
        // the 120 blocks that remain after publication.
        let now = start + DEFAULT_MAX_EPOCH_BLOCKS - MIN_VEST_BLOCKS;
        c.m.height = now;
        let end = now + MIN_VEST_BLOCKS;
        let late_cap = pool * u128::from(MIN_VEST_BLOCKS) / u128::from(FEE_POOL_REFERENCE_BLOCKS);
        assert_eq!(
            d1_publish(&mut c, start, end, late_cap + 1),
            Err(Error::Insufficient)
        );
        assert_eq!(
            d1_publish(&mut c, start, end - 1, 0),
            Err(Error::InvalidArgument)
        );
        d1_publish(&mut c, start, end, late_cap).unwrap();

        // Publishing many future epochs in the same block does not release them early.
        let mut shares = vec![late_cap];
        let mut next = end;
        for _ in 0..5 {
            let camp = load_campaign(&c, 0).unwrap();
            let available = camp.total_funded - camp.accounted_budget;
            let cap = available / 2;
            assert_eq!(
                d1_publish(&mut c, next, next + DEFAULT_MAX_EPOCH_BLOCKS, cap + 1),
                Err(Error::Insufficient)
            );
            d1_publish(&mut c, next, next + DEFAULT_MAX_EPOCH_BLOCKS, cap).unwrap();
            shares.push(cap);
            next += DEFAULT_MAX_EPOCH_BLOCKS;
        }
        c.m.height = now + 1;
        let mut total = 0;
        for (i, share) in shares.iter().enumerate() {
            total += d1_claimable(&mut c, i as u64, *share);
            if i > 0 {
                assert_eq!(d1_claimable(&mut c, i as u64, *share), 0);
            }
        }
        assert!(total <= pool / u128::from(FEE_POOL_REFERENCE_BLOCKS));
    }

    #[test]
    fn d1_campaign_zero_cap_holds_for_large_max_epoch_and_u128_max() {
        let mut c = Chain::new(CONTRACT);
        c.fund(CREATOR, 100 * ONE);
        let mut args = encode_init(PUBLISHER, 0, 0, 10, 1000);
        args.extend_from_slice(&50_000u64.to_le_bytes());
        c.run(CREATOR, 0, &args, init).unwrap();
        let pool = 100 * ONE;
        d1_fund(&mut c, pool);
        let now = c.m.height;
        assert_eq!(
            d1_publish(&mut c, now, now + 50_000, pool / 2 + 1),
            Err(Error::Insufficient)
        );
        d1_publish(&mut c, now, now + 50_000, pool / 2).unwrap();

        assert_eq!(
            fee_pool_epoch_cap(u128::MAX, 0, u64::MAX, 0, u64::MAX).unwrap(),
            u128::MAX / 2
        );
        assert_eq!(fee_pool_epoch_cap(1, 0, 2_880, 0, 2_880).unwrap(), 0);
        assert_eq!(fee_pool_epoch_cap(100, 0, 10, 10, 2_880).unwrap(), 0);
    }

    proptest::proptest! {
        #[test]
        fn vested_is_monotonic_and_bounded(
            share in 1u128..1_000_000_000_000_000_000_000_000u128,
            start in 0u64..100_000u64,
            dur in 1u64..100_000u64,
            d1 in 0u64..100_000u64,
            d2 in 0u64..100_000u64,
        ) {
            let end = start + dur;
            let (h1, h2) = if d1 <= d2 { (start + d1, start + d2) } else { (start + d2, start + d1) };
            let v1 = vested_amount(share, start, end, h1).unwrap();
            let v2 = vested_amount(share, start, end, h2).unwrap();
            proptest::prop_assert!(v1 <= v2);
            proptest::prop_assert!(v2 <= share);
            proptest::prop_assert_eq!(vested_amount(share, start, end, start).unwrap(), 0);
            proptest::prop_assert_eq!(vested_amount(share, start, end, end).unwrap(), share);
            proptest::prop_assert_eq!(vested_amount(share, start, end, end + 500).unwrap(), share);
        }
    }
}
