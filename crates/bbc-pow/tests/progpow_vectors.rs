//! ProgPoW 0.9.4 published test vectors (ifdefelse/ProgPOW `test-vectors.md` and README
//! "Example / Testcase", release 0.9.4), plus BBC-seed vectors we generated and pin.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use bbc_pow::ethash::SeedKind;
use bbc_pow::progpow::{
    self, BBC, EpochContext, Kiss99, SPEC_0_9_4, fill_mix, fnv1a, math, merge, prog_init,
};

fn h32(s: &str) -> [u8; 32] {
    let s = s.trim_start_matches("0x");
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn fnv1a_vectors() {
    assert_eq!(fnv1a(0x811C9DC5, 0xDDD0A47B), 0xD37EE61A);
    assert_eq!(fnv1a(0xD37EE61A, 0xEE304846), 0xDEDC7AD4);
    assert_eq!(fnv1a(0xDEDC7AD4, 0x00000000), 0xA9155BBC);
}

#[test]
fn kiss99_vectors() {
    let mut k = Kiss99 {
        z: 362436069,
        w: 521288629,
        jsr: 123456789,
        jcong: 380116160,
    };
    assert_eq!(k.next_u32(), 769445856);
    assert_eq!(k.next_u32(), 742012328);
    assert_eq!(k.next_u32(), 2121196314);
    assert_eq!(k.next_u32(), 2805620942);
    let mut last = 0;
    for _ in 4..100_000 {
        last = k.next_u32();
    }
    assert_eq!(last, 941074834);
}

#[test]
fn fill_mix_vectors() {
    let lane0: [u32; 32] = [
        0x10C02F0D, 0x99891C9E, 0xC59649A0, 0x43F0394D, 0x24D2BAE4, 0xC4E89D4C, 0x398AD25C,
        0xF5C0E467, 0x7A3302D6, 0xE6245C6C, 0x760726D3, 0x1F322EE7, 0x85405811, 0xC2F1E765,
        0xA0EB7045, 0xDA39E821, 0x79FC6A48, 0x089E401F, 0x8488779F, 0xD79E414F, 0x041A826B,
        0x313C0D79, 0x10125A3C, 0x3F4BDFAC, 0xA7352F36, 0x7E70CB54, 0x3B0BB37D, 0x74A3E24A,
        0xCC37236A, 0xA442B311, 0x955AB27A, 0x6D175B7E,
    ];
    let lane13: [u32; 32] = [
        0x4E46D05D, 0x2E77E734, 0x2C479399, 0x70712177, 0xA75D7FF5, 0xBEF18D17, 0x8D42252E,
        0x35B4FA0E, 0x462C850A, 0x2DD2B5D5, 0x5F32B5EC, 0xED5D9EED, 0xF9E2685E, 0x1F29DC8E,
        0xA78F098B, 0x86A8687B, 0xEA7A10E7, 0xBE732B9D, 0x4EEBCB60, 0x94DD7D97, 0x39A425E9,
        0xC0E782BF, 0xBA7B870F, 0x4823FF60, 0xF97A5A1C, 0xB00BCAF4, 0x02D0F8C4, 0x28399214,
        0xB4CCB32D, 0x83A09132, 0x27EA8279, 0x3837DDA3,
    ];
    assert_eq!(fill_mix(0xEE304846DDD0A47B, 0), lane0);
    assert_eq!(fill_mix(0xEE304846DDD0A47B, 13), lane13);
}

#[test]
fn prog_init_vector_block_30000() {
    let (rnd, dst, src) = prog_init(600);
    let want_src = [
        0x1A, 0x1E, 0x01, 0x13, 0x0B, 0x15, 0x0F, 0x12, 0x03, 0x11, 0x1F, 0x10, 0x1C, 0x04, 0x16,
        0x17, 0x02, 0x0D, 0x1D, 0x18, 0x0A, 0x0C, 0x05, 0x14, 0x07, 0x08, 0x0E, 0x1B, 0x06, 0x19,
        0x09, 0x00,
    ];
    let want_dst = [
        0x00, 0x04, 0x1B, 0x1A, 0x0D, 0x0F, 0x11, 0x07, 0x0E, 0x08, 0x09, 0x0C, 0x03, 0x0A, 0x01,
        0x0B, 0x06, 0x10, 0x1C, 0x1F, 0x02, 0x13, 0x1E, 0x16, 0x1D, 0x05, 0x18, 0x12, 0x19, 0x17,
        0x15, 0x14,
    ];
    assert_eq!(src, want_src);
    assert_eq!(dst, want_dst);
    assert_eq!(
        rnd,
        Kiss99 {
            z: 0x6535921C,
            w: 0x29345B16,
            jsr: 0xC0DD7F78,
            jcong: 0x1165D7EB
        }
    );
}

#[test]
fn merge_vectors() {
    assert_eq!(merge(0x3B0BB37D, 0xA0212004, 0x9BD26AB0), 0x3CA34321);
    assert_eq!(merge(0x10C02F0D, 0x870FA227, 0xD4F45515), 0x91C1326A);
    assert_eq!(merge(0x24D2BAE4, 0x0FFB4C9B, 0x7FDBC2F2), 0x2EDDD94C);
    assert_eq!(merge(0xDA39E821, 0x089C4008, 0x8B6CD8C3), 0x8A81E396);
}

#[test]
fn math_vectors() {
    let v: [(u32, u32, u32, u32); 12] = [
        (0x8626BB1F, 0xBBDFBC4E, 0x883E5B49, 0x4206776D),
        (0x3F4BDFAC, 0xD79E414F, 0x36B71236, 0x4C5CB214),
        (0x6D175B7E, 0xC4E89D4C, 0x944ECABB, 0x53E9023F),
        (0x2EDDD94C, 0x7E70CB54, 0x3F472A85, 0x2EDDD94C),
        (0x61AE0E62, 0xe0596b32, 0x3F472A85, 0x61AE0E62),
        (0x8A81E396, 0x3F4BDFAC, 0xCEC46E67, 0x1E3968A8),
        (0x8A81E396, 0x7E70CB54, 0xDBE71FF7, 0x1E3968A8),
        (0xA7352F36, 0xA0EB7045, 0x59E7B9D8, 0xA0212004),
        (0xC89805AF, 0x64291E2F, 0x1BDC84A9, 0xECB91FAF),
        (0x760726D3, 0x79FC6A48, 0xC675CAC5, 0x0FFB4C9B),
        (0x75551D43, 0x3383BA34, 0x2863AD31, 0x00000003),
        (0xEA260841, 0xE92C44B7, 0xF83FFE7D, 0x0000001B),
    ];
    for (a, b, r, want) in v {
        assert_eq!(math(a, b, r), want, "math({a:#x},{b:#x},{r:#x})");
    }
}

struct V {
    block: u64,
    nonce: u64,
    hash_init: &'static str,
    mix: &'static str,
    fin: &'static str,
}

const HEADER: &str = "ffeeddccbbaa9988776655443322110000112233445566778899aabbccddeeff";

// test-vectors.md "progPowHash" (ProgPoW 0.9.4).
const SPEC_VECTORS: [V; 8] = [
    V {
        block: 0,
        nonce: 0x123456789abcdef0,
        hash_init: "ee304846ddd0a47b98179e96b60ec5ceeae2727834367e593de780e3e6d1892f",
        mix: "c2e883b6876ec4cc514b9cea269f343095619faf9f2edcafb3fcf6928fa58141",
        fin: "fa70fbf9979f80ec3db2c3f118a5e683fcf5f54ea7edc41b0b5d336508694cb8",
    },
    V {
        block: 0,
        nonce: 1,
        hash_init: "c69d81127f23e360ee0e7ca302fdc1f9e25a772a3728ec48be074a3d398e7677",
        mix: "ab94222a9736b2c93282fbf6e7217f792f87504033a83eb5501beb24f0d235e7",
        fin: "1260d102572f6ab9840556e8766ba670b511bcf768767b0ab05af45ea9fbad8d",
    },
    V {
        block: 49,
        nonce: 0x123456789abcdef0,
        hash_init: "ee304846ddd0a47b98179e96b60ec5ceeae2727834367e593de780e3e6d1892f",
        mix: "a0e00c15ccff10aefeeef6ca28260807fdd7f2daaff7948b15857e3a65908f09",
        fin: "a66465873e0674e95ac58efba116458342b3252abeb47874adaf139843ef79bb",
    },
    V {
        block: 49,
        nonce: 1,
        hash_init: "c69d81127f23e360ee0e7ca302fdc1f9e25a772a3728ec48be074a3d398e7677",
        mix: "1704a993e5a8603615b964990253896681da83ddd10c0e6e8fee2f273fa2a961",
        fin: "528dff2f543825030a8e0943013de7bc6a4b7c203c7398607811176b03ce70f4",
    },
    V {
        block: 14999,
        nonce: 0x123456789abcdef0,
        hash_init: "ee304846ddd0a47b98179e96b60ec5ceeae2727834367e593de780e3e6d1892f",
        mix: "fbbed3db6316658244eef0a897a901fdb40956de9439cf15a74582427443d3bc",
        fin: "caaa67746a4a26c102580851c4f8542f455cd97c6f2749de216c4425504d53c4",
    },
    V {
        block: 14999,
        nonce: 1,
        hash_init: "c69d81127f23e360ee0e7ca302fdc1f9e25a772a3728ec48be074a3d398e7677",
        mix: "0a66b4d37962836650099ad914d2688ffb5dc8688424256cf177c3e7b3f85e88",
        fin: "4bd39ef9155cfd42f0ebb486ee7097d08f793147a9d157027db3d188770ac29d",
    },
    V {
        block: 30000,
        nonce: 0x123456789abcdef0,
        hash_init: "ee304846ddd0a47b98179e96b60ec5ceeae2727834367e593de780e3e6d1892f",
        mix: "493c13e9807440571511b561132834bbd558dddaa3b70c09515080a6a1aff6d0",
        fin: "46b72b75f238bea3fcfd227e0027dc173dceaa1fb71744bd3d5e030ed2fed053",
    },
    V {
        block: 30000,
        nonce: 1,
        hash_init: "c69d81127f23e360ee0e7ca302fdc1f9e25a772a3728ec48be074a3d398e7677",
        mix: "67ed6cc54b89262d1ac9c3f24ad0d2362cb703c1e23881713d0350ca3035e2ae",
        fin: "ad8fa791bfb2f474a3487d27075bf339d73e0e69d62ecab14166add94c8d0f92",
    },
];

#[test]
fn progpow_0_9_4_published_hash_vectors() {
    let header = h32(HEADER);
    for v in &SPEC_VECTORS {
        let r = progpow::evaluate(&SPEC_0_9_4, v.block, &header, v.nonce).unwrap();
        assert_eq!(
            hex(&r.hash_init),
            v.hash_init,
            "hash_init block {}",
            v.block
        );
        assert_eq!(
            hex(&r.mix_hash),
            v.mix,
            "mix block {} nonce {:#x}",
            v.block,
            v.nonce
        );
        assert_eq!(
            hex(&r.final_hash),
            v.fin,
            "final block {} nonce {:#x}",
            v.block,
            v.nonce
        );
    }
}

// BBC configuration (15,000-block epochs, BBC/v1/progpow-epoch-seed). Generated by this
// implementation after it passed every published vector above, then pinned: any change
// to the seed, epoch length or core breaks these.
const BBC_VECTORS: [V; 4] = [
    V {
        block: 0,
        nonce: 0x123456789abcdef0,
        hash_init: "ee304846ddd0a47b98179e96b60ec5ceeae2727834367e593de780e3e6d1892f",
        mix: "090e9b992e583f1d3c00cbbb7863ff8457a4aa5efd56a0b813706d1d55c3a136",
        fin: "9f7c8b7a31014bb7ff1f58b8b022df169d4961541dfb98697bafd25779308fb8",
    },
    V {
        block: 49,
        nonce: 1,
        hash_init: "c69d81127f23e360ee0e7ca302fdc1f9e25a772a3728ec48be074a3d398e7677",
        mix: "7ff28e2f7bcb0e14864cd6afe24c71dc8da558d3638a71a656cfd834e067762d",
        fin: "5a77119c1e4a98815ffc9c092a3e3d3dc4ac07d61d101f3bdd159e78bd6a3eb9",
    },
    V {
        block: 14999,
        nonce: 0x123456789abcdef0,
        hash_init: "ee304846ddd0a47b98179e96b60ec5ceeae2727834367e593de780e3e6d1892f",
        mix: "d71d0f8555f55df6848b4d43cd4a7d52fce6d0c3b32ae05d78fa69ff1c3be0b2",
        fin: "ca4723bab0cab3e6ef3a4600e1639b08264c96717fdac74e36204a4566091e17",
    },
    V {
        block: 15000,
        nonce: 0x123456789abcdef0,
        hash_init: "ee304846ddd0a47b98179e96b60ec5ceeae2727834367e593de780e3e6d1892f",
        mix: "e32cd37ceda7445fa28905f77bdf5de7757f608d07e38bc02ec0145d2540285b",
        fin: "085742b81027b9425b076d73c0188fbb810ca4d8fe0c138f483323bf23094202",
    },
];

#[test]
fn progpow_bbc_seed_pinned_vectors() {
    let header = h32(HEADER);
    let mut failures = Vec::new();
    for v in &BBC_VECTORS {
        let r = progpow::evaluate(&BBC, v.block, &header, v.nonce).unwrap();
        assert_eq!(hex(&r.hash_init), v.hash_init);
        if hex(&r.mix_hash) != v.mix || hex(&r.final_hash) != v.fin {
            failures.push(format!(
                "block {} nonce {:#x}: mix {} final {}",
                v.block,
                v.nonce,
                hex(&r.mix_hash),
                hex(&r.final_hash)
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn bbc_dag_differs_from_ethash_dag() {
    let header = h32(HEADER);
    let a = progpow::evaluate(&SPEC_0_9_4, 0, &header, 1).unwrap();
    let b = progpow::evaluate(&BBC, 0, &header, 1).unwrap();
    assert_eq!(a.hash_init, b.hash_init); // same core
    assert_ne!(a.mix_hash, b.mix_hash); // different DAG
    // Epoch boundaries: BBC switches DAG at 15,000, Ethash at 30,000.
    assert_eq!(progpow::epoch_of(&BBC, 14_999).unwrap(), 0);
    assert_eq!(progpow::epoch_of(&BBC, 15_000).unwrap(), 1);
    assert_eq!(progpow::epoch_of(&SPEC_0_9_4, 15_000).unwrap(), 0);
}

#[test]
fn readme_padded_reading_differs() {
    // Documented alternative reading; must not silently equal the vector-conformant one.
    let header = h32(HEADER);
    let ctx = progpow::context_for(&SPEC_0_9_4, 0).unwrap();
    let a = progpow::hash_variant(&ctx, &progpow::V0_9_4, 0, &header, 1);
    let b = progpow::hash_variant(&ctx, &progpow::V0_9_4_README_PADDED, 0, &header, 1);
    assert_ne!(a.final_hash, b.final_hash);
}

#[test]
fn epoch_context_basics() {
    let ctx = EpochContext::build(SeedKind::Bbc, 0, progpow::DATASET_PARENTS).unwrap();
    assert_eq!(ctx.epoch(), 0);
    assert_eq!(ctx.num_entries(), (1_073_739_904u64 / 256) as u32);
}
