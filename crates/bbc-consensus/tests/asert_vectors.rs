//! BCH aserti3-2d reference vectors (all 12 runs), checked through our integer ASERT, then
//! "ported" to BBC's 30 s / 2 h parameters.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]

use bbc_consensus::difficulty::{AsertAnchor, asert_raw, next_target};
use bbc_types::U256;

const BCH_SPACING: u64 = 600;
const BCH_HALF_LIFE: u64 = 172_800;

fn bch_pow_limit() -> U256 {
    U256::MAX >> 32
}

/// Bitcoin `SetCompact` (no negative / overflow cases appear in the vectors).
fn from_compact(bits: u32) -> U256 {
    let size = bits >> 24;
    let word = U256::from(bits & 0x007f_ffff);
    if size <= 3 {
        word >> (8 * (3 - size) as usize)
    } else {
        word << (8 * (size - 3) as usize)
    }
}

/// Bitcoin `GetCompact`.
fn to_compact(t: U256) -> u32 {
    let mut size = (t.bit_len() as u32).div_ceil(8);
    let mut compact: u32 = if size <= 3 {
        (t.to::<u64>() << (8 * (3 - size))) as u32
    } else {
        (t >> (8 * (size - 3) as usize)).to::<u64>() as u32
    };
    if compact & 0x0080_0000 != 0 {
        compact >>= 8;
        size += 1;
    }
    compact | (size << 24)
}

struct Run {
    name: String,
    anchor_height: i128,
    anchor_parent_time: i128,
    anchor_bits: u32,
    rows: Vec<(i128, i128, u32)>,
}

fn parse(name: &str, text: &str) -> Run {
    let mut r = Run {
        name: name.to_string(),
        anchor_height: 0,
        anchor_parent_time: 0,
        anchor_bits: 0,
        rows: vec![],
    };
    for line in text.lines() {
        let l = line.trim();
        if let Some(v) = l.strip_prefix("##   anchor height:") {
            r.anchor_height = v.trim().parse().unwrap();
        } else if let Some(v) = l.strip_prefix("##   anchor parent time:") {
            r.anchor_parent_time = v.trim().parse().unwrap();
        } else if let Some(v) = l.strip_prefix("##   anchor nBits:") {
            r.anchor_bits = u32::from_str_radix(v.trim().trim_start_matches("0x"), 16).unwrap();
        } else if !l.is_empty() && !l.starts_with('#') {
            let f: Vec<&str> = l.split_whitespace().collect();
            r.rows.push((
                f[1].parse().unwrap(),
                f[2].parse().unwrap(),
                u32::from_str_radix(f[3].trim_start_matches("0x"), 16).unwrap(),
            ));
        }
    }
    r
}

fn runs() -> Vec<Run> {
    macro_rules! run {
        ($n:literal) => {
            parse($n, include_str!(concat!("vectors/aserti3-2d/", $n)))
        };
    }
    vec![
        run!("run01"),
        run!("run02"),
        run!("run03"),
        run!("run04"),
        run!("run05"),
        run!("run06"),
        run!("run07"),
        run!("run08"),
        run!("run09"),
        run!("run10"),
        run!("run11"),
        run!("run12"),
    ]
}

#[test]
fn compact_roundtrip_sanity() {
    for bits in [0x1d00ffffu32, 0x1802aee8, 0x1a2b3c4d, 0x01010000] {
        assert_eq!(to_compact(from_compact(bits)), bits);
    }
}

#[test]
fn bch_aserti3_2d_reference_vectors() {
    let mut checked = 0usize;
    for run in runs() {
        assert!(!run.rows.is_empty(), "{} empty", run.name);
        let anchor_target = from_compact(run.anchor_bits);
        for (i, &(h, t, want)) in run.rows.iter().enumerate() {
            let got = asert_raw(
                anchor_target,
                t - run.anchor_parent_time,
                h - run.anchor_height,
                BCH_SPACING,
                BCH_HALF_LIFE,
                bch_pow_limit(),
            )
            .unwrap();
            assert_eq!(
                to_compact(got),
                want,
                "{} row {} (height {h}, time {t})",
                run.name,
                i + 1
            );
            checked += 1;
        }
    }
    // All rows of all 12 runs.
    assert!(checked > 10_000, "only {checked} rows");
}

/// Port to BBC parameters: scaling every time by 1/20 (600 s -> 30 s) and the half-life to
/// 8,640 s gives bit-identical exponents wherever the time difference is a multiple of 20,
/// so the same expected targets must come out. This checks the function is genuinely
/// parameter-generic (no hidden 600 s / 2-day constants).
#[test]
fn bch_vectors_ported_to_30s_spacing() {
    let mut checked = 0usize;
    for run in runs() {
        let anchor_target = from_compact(run.anchor_bits);
        for &(h, t, want) in &run.rows {
            let td = t - run.anchor_parent_time;
            if td % 20 != 0 {
                continue;
            }
            let got = asert_raw(
                anchor_target,
                td / 20,
                h - run.anchor_height,
                30,
                BCH_HALF_LIFE / 20,
                bch_pow_limit(),
            )
            .unwrap();
            assert_eq!(to_compact(got), want, "{} height {h}", run.name);
            checked += 1;
        }
    }
    assert!(checked > 1_000, "only {checked} rows");
}

/// BBC's own parameters (30 s, 2 h half-life): pinned regression points derived from
/// the closed form 2^(-(schedule error)/half_life).
#[test]
fn bbc_parameters_closed_form_points() {
    let limit = U256::MAX >> 32;
    let a = AsertAnchor {
        height: 0,
        parent_time: 1_000_000 - 30,
        target: U256::from(1u8) << 200,
    };
    // n half-lives behind schedule => target * 2^n; ahead => / 2^n.
    for n in 0u64..8 {
        let late = next_target(&a, 1000, 1_000_000 + 1000 * 30 + n * 7200, 30, 7200, limit);
        assert_eq!(late, a.target << (n as usize));
        let early = next_target(&a, 1000, 1_000_000 + 1000 * 30 - n * 7200, 30, 7200, limit);
        assert_eq!(early, a.target >> (n as usize));
    }
}
