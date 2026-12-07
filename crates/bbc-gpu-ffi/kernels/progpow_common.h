/* Blazar Bot Chain ProgPoW 0.9.4 kernel helpers (BBC variant: published-vector reading,
 * no Keccak padding words, seed = hash_init[1] << 32 | hash_init[0], final pass absorbs
 * hash_init || digest). Written from the ProgPoW spec for this MIT repository; no code
 * copied from GPL miners. Compiles as CUDA C++, OpenCL C 1.2 and host C99; the including
 * file defines PP_FN, PP_U64, PP_U64C, PP_CONST, PP_GLOBAL and the PP_CLZ/PP_POPC/PP_MULHI
 * hooks plus PP_UNROLL (see the preludes in crates/bbc-miner-gpu/src/kernel.rs).
 * Every helper is checked on the CPU against bbc-pow (crates/bbc-miner-gpu/tests). */

#define PP_FNV_PRIME 0x01000193u
#define PP_FNV_OFFSET 0x811c9dc5u
#define PP_LANES 16u
#define PP_REGS 32u
#define PP_DAG_LOADS 4u
#define PP_CACHE_WORDS 4096u

PP_FN unsigned int pp_fnv1a(unsigned int h, unsigned int d) { return (h ^ d) * PP_FNV_PRIME; }
/* Ethash FNV (dataset generation). */
PP_FN unsigned int pp_fnv(unsigned int a, unsigned int b) { return (a * PP_FNV_PRIME) ^ b; }

PP_FN unsigned int pp_rotl(unsigned int x, unsigned int n) {
    n &= 31u;
    return n ? ((x << n) | (x >> (32u - n))) : x;
}
PP_FN unsigned int pp_rotr(unsigned int x, unsigned int n) {
    n &= 31u;
    return n ? ((x >> n) | (x << (32u - n))) : x;
}
PP_FN unsigned int pp_min(unsigned int a, unsigned int b) { return a < b ? a : b; }
PP_FN unsigned int pp_clz(unsigned int x) { return x == 0u ? 32u : (unsigned int)PP_CLZ(x); }
PP_FN unsigned int pp_popcount(unsigned int x) { return (unsigned int)PP_POPC(x); }
PP_FN unsigned int pp_mul_hi(unsigned int a, unsigned int b) { return PP_MULHI(a, b); }

/* KISS99 */
typedef struct { unsigned int z, w, jsr, jcong; } pp_kiss99_t;

PP_FN unsigned int pp_kiss99(pp_kiss99_t *st) {
    st->z = 36969u * (st->z & 65535u) + (st->z >> 16);
    st->w = 18000u * (st->w & 65535u) + (st->w >> 16);
    unsigned int mwc = (st->z << 16) + st->w;
    st->jsr ^= st->jsr << 17;
    st->jsr ^= st->jsr >> 13;
    st->jsr ^= st->jsr << 5;
    st->jcong = 69069u * st->jcong + 1234567u;
    return (mwc ^ st->jcong) + st->jsr;
}

/* Fill one lane's 32 registers from the per-hash seed. */
PP_FN void pp_fill_mix(PP_U64 seed, unsigned int lane, unsigned int *mix) {
    unsigned int h = PP_FNV_OFFSET;
    pp_kiss99_t st;
    h = pp_fnv1a(h, (unsigned int)seed);
    st.z = h;
    h = pp_fnv1a(h, (unsigned int)(seed >> 32));
    st.w = h;
    h = pp_fnv1a(h, lane);
    st.jsr = h;
    h = pp_fnv1a(h, lane);
    st.jcong = h;
    PP_UNROLL
    for (unsigned int i = 0u; i < PP_REGS; i++) mix[i] = pp_kiss99(&st);
}

/* Keccak-f[800], 22 rounds. */
PP_CONST unsigned int pp_rc800[22] = {
    0x00000001u, 0x00008082u, 0x0000808Au, 0x80008000u, 0x0000808Bu, 0x80000001u,
    0x80008081u, 0x00008009u, 0x0000008Au, 0x00000088u, 0x80008009u, 0x8000000Au,
    0x8000808Bu, 0x0000008Bu, 0x00008089u, 0x00008003u, 0x00008002u, 0x00000080u,
    0x0000800Au, 0x8000000Au, 0x80008081u, 0x00008080u};
/* rho offsets indexed by x + 5y. */
PP_CONST unsigned int pp_rho[25] = {0u, 1u, 62u, 28u, 27u, 36u, 44u, 6u, 55u, 20u, 3u, 10u, 43u,
                                    25u, 39u, 41u, 45u, 15u, 21u, 8u, 18u, 2u, 61u, 56u, 14u};

PP_FN void pp_keccak_f800(unsigned int *a) {
    unsigned int b[25];
    unsigned int c[5];
    for (unsigned int r = 0u; r < 22u; r++) {
        for (unsigned int x = 0u; x < 5u; x++)
            c[x] = a[x] ^ a[x + 5u] ^ a[x + 10u] ^ a[x + 15u] ^ a[x + 20u];
        for (unsigned int x = 0u; x < 5u; x++) {
            unsigned int d = c[(x + 4u) % 5u] ^ pp_rotl(c[(x + 1u) % 5u], 1u);
            for (unsigned int y = 0u; y < 25u; y += 5u) a[x + y] ^= d;
        }
        for (unsigned int x = 0u; x < 5u; x++)
            for (unsigned int y = 0u; y < 5u; y++)
                b[y + 5u * ((2u * x + 3u * y) % 5u)] = pp_rotl(a[x + 5u * y], pp_rho[x + 5u * y] % 32u);
        for (unsigned int y = 0u; y < 25u; y += 5u)
            for (unsigned int x = 0u; x < 5u; x++)
                a[x + y] = b[x + y] ^ ((~b[(x + 1u) % 5u + y]) & b[(x + 2u) % 5u + y]);
        a[0] ^= pp_rc800[r];
    }
}

/* hash_init = Keccak-f800(header || nonce) words 0..8 (no padding words, BBC/0.9.4 vectors). */
PP_FN void pp_hash_init(const unsigned int *header, PP_U64 nonce, unsigned int *out) {
    unsigned int st[25];
    for (unsigned int i = 0u; i < 25u; i++) st[i] = 0u;
    for (unsigned int i = 0u; i < 8u; i++) st[i] = header[i];
    st[8] = (unsigned int)nonce;
    st[9] = (unsigned int)(nonce >> 32);
    pp_keccak_f800(st);
    for (unsigned int i = 0u; i < 8u; i++) out[i] = st[i];
}

/* final = Keccak-f800(hash_init || digest) words 0..8 (0.9.4 Kik fix, no padding). */
PP_FN void pp_hash_final(const unsigned int *hash_init, const unsigned int *digest, unsigned int *out) {
    unsigned int st[25];
    for (unsigned int i = 0u; i < 25u; i++) st[i] = 0u;
    for (unsigned int i = 0u; i < 8u; i++) {
        st[i] = hash_init[i];
        st[8u + i] = digest[i];
    }
    pp_keccak_f800(st);
    for (unsigned int i = 0u; i < 8u; i++) out[i] = st[i];
}

/* The top 64 bits of the final hash read big-endian (the verifier compares the 32 bytes
 * big-endian; byte 0 is the low byte of word 0). Used for the on-GPU target prefilter;
 * every candidate is re-verified on the CPU by bbc-pow. */
PP_FN PP_U64 pp_final_hi64(const unsigned int *fin) {
    unsigned int a = fin[0], b = fin[1];
    unsigned int ba = (a >> 24) | ((a >> 8) & 0xff00u) | ((a << 8) & 0xff0000u) | (a << 24);
    unsigned int bb = (b >> 24) | ((b >> 8) & 0xff00u) | ((b << 8) & 0xff0000u) | (b << 24);
    return ((PP_U64)ba << 32) | (PP_U64)bb;
}

/* ---- Ethash dataset item (DAG generation), Keccak-f[1600] / legacy Keccak-512 ---- */
PP_CONST PP_U64 pp_rc1600[24] = {
    PP_U64C(0x0000000000000001), PP_U64C(0x0000000000008082), PP_U64C(0x800000000000808A), PP_U64C(0x8000000080008000),
    PP_U64C(0x000000000000808B), PP_U64C(0x0000000080000001), PP_U64C(0x8000000080008081), PP_U64C(0x8000000000008009),
    PP_U64C(0x000000000000008A), PP_U64C(0x0000000000000088), PP_U64C(0x0000000080008009), PP_U64C(0x000000008000000A),
    PP_U64C(0x000000008000808B), PP_U64C(0x800000000000008B), PP_U64C(0x8000000000008089), PP_U64C(0x8000000000008003),
    PP_U64C(0x8000000000008002), PP_U64C(0x8000000000000080), PP_U64C(0x000000000000800A), PP_U64C(0x800000008000000A),
    PP_U64C(0x8000000080008081), PP_U64C(0x8000000000008080), PP_U64C(0x0000000080000001), PP_U64C(0x8000000080008008)};

PP_FN PP_U64 pp_rotl64(PP_U64 x, unsigned int n) {
    n &= 63u;
    return n ? ((x << n) | (x >> (64u - n))) : x;
}

PP_FN void pp_keccak_f1600(PP_U64 *a) {
    PP_U64 b[25];
    PP_U64 c[5];
    for (unsigned int r = 0u; r < 24u; r++) {
        for (unsigned int x = 0u; x < 5u; x++)
            c[x] = a[x] ^ a[x + 5u] ^ a[x + 10u] ^ a[x + 15u] ^ a[x + 20u];
        for (unsigned int x = 0u; x < 5u; x++) {
            PP_U64 d = c[(x + 4u) % 5u] ^ pp_rotl64(c[(x + 1u) % 5u], 1u);
            for (unsigned int y = 0u; y < 25u; y += 5u) a[x + y] ^= d;
        }
        for (unsigned int x = 0u; x < 5u; x++)
            for (unsigned int y = 0u; y < 5u; y++)
                b[y + 5u * ((2u * x + 3u * y) % 5u)] = pp_rotl64(a[x + 5u * y], pp_rho[x + 5u * y]);
        for (unsigned int y = 0u; y < 25u; y += 5u)
            for (unsigned int x = 0u; x < 5u; x++)
                a[x + y] = b[x + y] ^ ((~b[(x + 1u) % 5u + y]) & b[(x + 2u) % 5u + y]);
        a[0] ^= pp_rc1600[r];
    }
}

/* Legacy Keccak-512 of one 64-byte item (16 LE words), in place. */
PP_FN void pp_keccak512_item(unsigned int *item) {
    PP_U64 st[25];
    for (unsigned int i = 0u; i < 25u; i++) st[i] = 0u;
    for (unsigned int i = 0u; i < 8u; i++)
        st[i] = (PP_U64)item[2u * i] | ((PP_U64)item[2u * i + 1u] << 32);
    st[8] = PP_U64C(0x8000000000000001); /* pad10*1 with Keccak (not SHA-3) domain byte 0x01 */
    pp_keccak_f1600(st);
    for (unsigned int i = 0u; i < 8u; i++) {
        item[2u * i] = (unsigned int)st[i];
        item[2u * i + 1u] = (unsigned int)(st[i] >> 32);
    }
}

#define PP_DATASET_PARENTS 512u

/* Ethash dataset item `index` from the light cache (n_items 64-byte items). Matches
 * bbc_pow::ethash::LightCache::dataset_item with 512 parents. */
PP_FN void pp_dataset_item(PP_GLOBAL const unsigned int *cache, unsigned int n_items,
                           unsigned int index, unsigned int *mix) {
    unsigned int start = index % n_items;
    for (unsigned int i = 0u; i < 16u; i++) mix[i] = cache[start * 16u + i];
    mix[0] ^= index;
    pp_keccak512_item(mix);
    for (unsigned int j = 0u; j < PP_DATASET_PARENTS; j++) {
        unsigned int parent = pp_fnv(index ^ j, mix[j % 16u]) % n_items;
        for (unsigned int k = 0u; k < 16u; k++) mix[k] = pp_fnv(mix[k], cache[parent * 16u + k]);
    }
    pp_keccak512_item(mix);
}
