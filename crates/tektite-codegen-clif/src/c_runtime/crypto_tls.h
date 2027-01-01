/* Tektite C11 Bridge for Post-Quantum / SSH Crypto & Streaming mTLS Primitives.
 * Wraps zero-lock thread-local `TkBuf` handles around audited constant-time Rust
 * primitives in `tektite-runtime-core` (`crypto_pq_ssh.rs`, `crypto_kdf_ed25519.rs`, `tls_client.rs`).
 */
extern int64_t tk_rt_crypto_random_raw(uint8_t* dst, int64_t nbytes);
extern int64_t tk_rt_crypto_ct_eq_raw(const uint8_t* a, int64_t a_len, const uint8_t* b, int64_t b_len);
extern int64_t tk_rt_crypto_sha256_raw(const uint8_t* src, int64_t src_len, uint8_t* dst);
extern int64_t tk_rt_crypto_sha512_raw(const uint8_t* src, int64_t src_len, uint8_t* dst);
extern int64_t tk_rt_crypto_sha3_256_raw(const uint8_t* src, int64_t src_len, uint8_t* dst);
extern int64_t tk_rt_crypto_hmac_sha256_raw(const uint8_t* key, int64_t key_len, const uint8_t* msg, int64_t msg_len, uint8_t* dst);
extern int64_t tk_rt_crypto_x25519_keygen_raw(uint8_t* sk_dst, uint8_t* pk_dst);
extern int64_t tk_rt_crypto_x25519_public_raw(const uint8_t* sk, int64_t sk_len, uint8_t* pk_dst);
extern int64_t tk_rt_crypto_x25519_dh_raw(const uint8_t* sk, int64_t sk_len, const uint8_t* pk, int64_t pk_len, uint8_t* ss_dst);
extern int64_t tk_rt_crypto_mlkem768_keygen_raw(uint8_t* dk_dst, uint8_t* ek_dst);
extern int64_t tk_rt_crypto_mlkem768_encaps_raw(const uint8_t* ek, int64_t ek_len, uint8_t* ct_dst, uint8_t* ss_dst);
extern int64_t tk_rt_crypto_mlkem768_decaps_raw(const uint8_t* dk, int64_t dk_len, const uint8_t* ct, int64_t ct_len, uint8_t* ss_dst);
extern int64_t tk_rt_crypto_ed25519_keygen_raw(uint8_t* seed_dst, uint8_t* pk_dst);
extern int64_t tk_rt_crypto_ed25519_public_raw(const uint8_t* seed, int64_t seed_len, uint8_t* pk_dst);
extern int64_t tk_rt_crypto_ed25519_sign_raw(const uint8_t* seed, int64_t seed_len, const uint8_t* msg, int64_t msg_len, uint8_t* sig_dst);
extern int64_t tk_rt_crypto_ed25519_verify_raw(const uint8_t* pk, int64_t pk_len, const uint8_t* msg, int64_t msg_len, const uint8_t* sig, int64_t sig_len);
extern int64_t tk_rt_crypto_p256_verify_raw(const uint8_t* pk, int64_t pk_len, const uint8_t* msg, int64_t msg_len, const uint8_t* sig, int64_t sig_len);
extern int64_t tk_rt_crypto_aead_seal_raw(int64_t alg, const uint8_t* key, int64_t key_len, const uint8_t* nonce, int64_t nonce_len, const uint8_t* aad, int64_t aad_len, const uint8_t* pt, int64_t pt_len, uint8_t* ct_dst);
extern int64_t tk_rt_crypto_aead_open_raw(int64_t alg, const uint8_t* key, int64_t key_len, const uint8_t* nonce, int64_t nonce_len, const uint8_t* aad, int64_t aad_len, const uint8_t* ct, int64_t ct_len, uint8_t* pt_dst);
extern int64_t tk_rt_crypto_chacha20_xor_raw(const uint8_t* key, int64_t key_len, const uint8_t* nonce, int64_t nonce_len, int64_t counter, const uint8_t* inp, int64_t in_len, uint8_t* out_dst);
extern int64_t tk_rt_crypto_poly1305_mac_raw(const uint8_t* key, int64_t key_len, const uint8_t* msg, int64_t msg_len, uint8_t* tag_dst);

extern int64_t tk_rt_tls_write_raw(int64_t handle, const uint8_t* src, int64_t len);
extern int64_t tk_rt_tls_read_raw(int64_t handle, uint8_t* dst, int64_t cap);

static TK_NOINLINE void tk_secure_zero(void* ptr, size_t n) {
    volatile uint64_t* p64 = (volatile uint64_t*)ptr;
    size_t i = 0;
    for (; i + 8 <= n; i += 8) p64[i >> 3] = 0ULL;
    volatile uint8_t* p8 = (volatile uint8_t*)ptr;
    for (; i < n; i++) p8[i] = 0;
}

static TK_NOINLINE int64_t tk_buf_append_checked(int64_t h, const uint8_t* src, int64_t n) {
    TkBuf* b = tk_buf_lookup(h);
    if (!b || n < 0 || b->len > INT64_MAX - n) return 0;
    if (b->len + n > b->cap) tk_buf_grow(b, b->len + n);
    if (n > 0) memcpy(b->ptr + b->len, src, (size_t)n);
    b->len += n;
    return 1;
}

TK_COLD_RT_DEF int64_t tk_crypto_random_buf(int64_t out_h, int64_t nbytes) {
    TkBuf* ob = tk_buf_lookup(out_h);
    if (!ob || nbytes < 0 || nbytes > (64LL << 20)) return 0;
    if (nbytes == 0) return 1;
    if (ob->len > INT64_MAX - nbytes) return 0;
    if (ob->len + nbytes > ob->cap) tk_buf_grow(ob, ob->len + nbytes);
    int64_t ok = tk_rt_crypto_random_raw(ob->ptr + ob->len, nbytes);
    if (ok == 1) ob->len += nbytes;
    return ok;
}

TK_COLD_RT_DEF int64_t tk_crypto_ct_eq_buf(int64_t a_h, int64_t b_h) {
    TkBuf* a = tk_buf_lookup(a_h);
    TkBuf* b = tk_buf_lookup(b_h);
    if (!a || !b) return 0;
    return tk_rt_crypto_ct_eq_raw(a->ptr, a->len, b->ptr, b->len);
}

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <cpuid.h>
#include <smmintrin.h>
#ifndef _mm_sha256rnds2_epu32
#define _mm_sha256rnds2_epu32(a, b, c) ((__m128i)__builtin_ia32_sha256rnds2((__v4si)(a), (__v4si)(b), (__v4si)(c)))
#endif
#ifndef _mm_sha256msg1_epu32
#define _mm_sha256msg1_epu32(a, b) ((__m128i)__builtin_ia32_sha256msg1((__v4si)(a), (__v4si)(b)))
#endif
#ifndef _mm_sha256msg2_epu32
#define _mm_sha256msg2_epu32(a, b) ((__m128i)__builtin_ia32_sha256msg2((__v4si)(a), (__v4si)(b)))
#endif

static int tk_cpu_has_shani(void) {
    static int cached = -1;
    if (__builtin_expect(cached >= 0, 1)) return cached;
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (!__get_cpuid(1, &eax, &ebx, &ecx, &edx) || ((ecx & (1U << 19)) == 0U)) {
        cached = 0;
        return 0;
    }
    if (__get_cpuid_max(0, NULL) < 7U) {
        cached = 0;
        return 0;
    }
    __cpuid_count(7, 0, eax, ebx, ecx, edx);
    cached = ((ebx & (1U << 29)) != 0U) ? 1 : 0;
    return cached;
}

#define TK_SHANI_COMPRESS_M128(state0, state1, msg0, msg1, msg2, msg3) do { \
    __m128i abef_save = (state0); \
    __m128i cdgh_save = (state1); \
    __m128i _m0 = (msg0), _m1 = (msg1), _m2 = (msg2), _m3 = (msg3), _msg, _tmp; \
    _msg = _mm_add_epi32(_m0, _mm_set_epi32((int)0xe9b5dba5U, (int)0xb5c0fbcfU, 0x71374491, 0x428a2f98)); \
    (state1) = _mm_sha256rnds2_epu32((state1), (state0), _msg); \
    _msg = _mm_shuffle_epi32(_msg, 0x0E); \
    (state0) = _mm_sha256rnds2_epu32((state0), (state1), _msg); \
    _msg = _mm_add_epi32(_m1, _mm_set_epi32((int)0xab1c5ed5U, (int)0x923f82a4U, 0x59f111f1, 0x3956c25b)); \
    (state1) = _mm_sha256rnds2_epu32((state1), (state0), _msg); \
    _msg = _mm_shuffle_epi32(_msg, 0x0E); \
    (state0) = _mm_sha256rnds2_epu32((state0), (state1), _msg); \
    _m0 = _mm_sha256msg1_epu32(_m0, _m1); \
    _msg = _mm_add_epi32(_m2, _mm_set_epi32(0x550c7dc3, 0x243185be, 0x12835b01, (int)0xd807aa98U)); \
    (state1) = _mm_sha256rnds2_epu32((state1), (state0), _msg); \
    _msg = _mm_shuffle_epi32(_msg, 0x0E); \
    (state0) = _mm_sha256rnds2_epu32((state0), (state1), _msg); \
    _m1 = _mm_sha256msg1_epu32(_m1, _m2); \
    _msg = _mm_add_epi32(_m3, _mm_set_epi32((int)0xc19bf174U, (int)0x9bdc06a7U, (int)0x80deb1feU, 0x72be5d74)); \
    (state1) = _mm_sha256rnds2_epu32((state1), (state0), _msg); \
    _tmp = _mm_alignr_epi8(_m3, _m2, 4); \
    _m0 = _mm_add_epi32(_m0, _tmp); \
    _m0 = _mm_sha256msg2_epu32(_m0, _m3); \
    _msg = _mm_shuffle_epi32(_msg, 0x0E); \
    (state0) = _mm_sha256rnds2_epu32((state0), (state1), _msg); \
    _m2 = _mm_sha256msg1_epu32(_m2, _m3); \
    _msg = _mm_add_epi32(_m0, _mm_set_epi32(0x240ca1cc, 0x0fc19dc6, (int)0xefbe4786U, (int)0xe49b69c1U)); \
    (state1) = _mm_sha256rnds2_epu32((state1), (state0), _msg); \
    _tmp = _mm_alignr_epi8(_m0, _m3, 4); \
    _m1 = _mm_add_epi32(_m1, _tmp); \
    _m1 = _mm_sha256msg2_epu32(_m1, _m0); \
    _msg = _mm_shuffle_epi32(_msg, 0x0E); \
    (state0) = _mm_sha256rnds2_epu32((state0), (state1), _msg); \
    _m3 = _mm_sha256msg1_epu32(_m3, _m0); \
    _msg = _mm_add_epi32(_m1, _mm_set_epi32(0x76f988da, 0x5cb0a9dc, 0x4a7484aa, 0x2de92c6f)); \
    (state1) = _mm_sha256rnds2_epu32((state1), (state0), _msg); \
    _tmp = _mm_alignr_epi8(_m1, _m0, 4); \
    _m2 = _mm_add_epi32(_m2, _tmp); \
    _m2 = _mm_sha256msg2_epu32(_m2, _m1); \
    _msg = _mm_shuffle_epi32(_msg, 0x0E); \
    (state0) = _mm_sha256rnds2_epu32((state0), (state1), _msg); \
    _m0 = _mm_sha256msg1_epu32(_m0, _m1); \
    _msg = _mm_add_epi32(_m2, _mm_set_epi32((int)0xbf597fc7U, (int)0xb00327c8U, (int)0xa831c66dU, (int)0x983e5152U)); \
    (state1) = _mm_sha256rnds2_epu32((state1), (state0), _msg); \
    _tmp = _mm_alignr_epi8(_m2, _m1, 4); \
    _m3 = _mm_add_epi32(_m3, _tmp); \
    _m3 = _mm_sha256msg2_epu32(_m3, _m2); \
    _msg = _mm_shuffle_epi32(_msg, 0x0E); \
    (state0) = _mm_sha256rnds2_epu32((state0), (state1), _msg); \
    _m1 = _mm_sha256msg1_epu32(_m1, _m2); \
    _msg = _mm_add_epi32(_m3, _mm_set_epi32(0x14292967, 0x06ca6351, (int)0xd5a79147U, (int)0xc6e00bf3U)); \
    (state1) = _mm_sha256rnds2_epu32((state1), (state0), _msg); \
    _tmp = _mm_alignr_epi8(_m3, _m2, 4); \
    _m0 = _mm_add_epi32(_m0, _tmp); \
    _m0 = _mm_sha256msg2_epu32(_m0, _m3); \
    _msg = _mm_shuffle_epi32(_msg, 0x0E); \
    (state0) = _mm_sha256rnds2_epu32((state0), (state1), _msg); \
    _m2 = _mm_sha256msg1_epu32(_m2, _m3); \
    _msg = _mm_add_epi32(_m0, _mm_set_epi32(0x53380d13, 0x4d2c6dfc, 0x2e1b2138, 0x27b70a85)); \
    (state1) = _mm_sha256rnds2_epu32((state1), (state0), _msg); \
    _tmp = _mm_alignr_epi8(_m0, _m3, 4); \
    _m1 = _mm_add_epi32(_m1, _tmp); \
    _m1 = _mm_sha256msg2_epu32(_m1, _m0); \
    _msg = _mm_shuffle_epi32(_msg, 0x0E); \
    (state0) = _mm_sha256rnds2_epu32((state0), (state1), _msg); \
    _m3 = _mm_sha256msg1_epu32(_m3, _m0); \
    _msg = _mm_add_epi32(_m1, _mm_set_epi32((int)0x92722c85U, (int)0x81c2c92eU, 0x766a0abb, 0x650a7354)); \
    (state1) = _mm_sha256rnds2_epu32((state1), (state0), _msg); \
    _tmp = _mm_alignr_epi8(_m1, _m0, 4); \
    _m2 = _mm_add_epi32(_m2, _tmp); \
    _m2 = _mm_sha256msg2_epu32(_m2, _m1); \
    _msg = _mm_shuffle_epi32(_msg, 0x0E); \
    (state0) = _mm_sha256rnds2_epu32((state0), (state1), _msg); \
    _m0 = _mm_sha256msg1_epu32(_m0, _m1); \
    _msg = _mm_add_epi32(_m2, _mm_set_epi32((int)0xc76c51a3U, (int)0xc24b8b70U, (int)0xa81a664bU, (int)0xa2bfe8a1U)); \
    (state1) = _mm_sha256rnds2_epu32((state1), (state0), _msg); \
    _tmp = _mm_alignr_epi8(_m2, _m1, 4); \
    _m3 = _mm_add_epi32(_m3, _tmp); \
    _m3 = _mm_sha256msg2_epu32(_m3, _m2); \
    _msg = _mm_shuffle_epi32(_msg, 0x0E); \
    (state0) = _mm_sha256rnds2_epu32((state0), (state1), _msg); \
    _m1 = _mm_sha256msg1_epu32(_m1, _m2); \
    _msg = _mm_add_epi32(_m3, _mm_set_epi32(0x106aa070, (int)0xf40e3585U, (int)0xd6990624U, (int)0xd192e819U)); \
    (state1) = _mm_sha256rnds2_epu32((state1), (state0), _msg); \
    _tmp = _mm_alignr_epi8(_m3, _m2, 4); \
    _m0 = _mm_add_epi32(_m0, _tmp); \
    _m0 = _mm_sha256msg2_epu32(_m0, _m3); \
    _msg = _mm_shuffle_epi32(_msg, 0x0E); \
    (state0) = _mm_sha256rnds2_epu32((state0), (state1), _msg); \
    _m2 = _mm_sha256msg1_epu32(_m2, _m3); \
    _msg = _mm_add_epi32(_m0, _mm_set_epi32(0x34b0bcb5, 0x2748774c, 0x1e376c08, 0x19a4c116)); \
    (state1) = _mm_sha256rnds2_epu32((state1), (state0), _msg); \
    _tmp = _mm_alignr_epi8(_m0, _m3, 4); \
    _m1 = _mm_add_epi32(_m1, _tmp); \
    _m1 = _mm_sha256msg2_epu32(_m1, _m0); \
    _msg = _mm_shuffle_epi32(_msg, 0x0E); \
    (state0) = _mm_sha256rnds2_epu32((state0), (state1), _msg); \
    _m3 = _mm_sha256msg1_epu32(_m3, _m0); \
    _msg = _mm_add_epi32(_m1, _mm_set_epi32(0x682e6ff3, 0x5b9cca4f, 0x4ed8aa4a, 0x391c0cb3)); \
    (state1) = _mm_sha256rnds2_epu32((state1), (state0), _msg); \
    _tmp = _mm_alignr_epi8(_m1, _m0, 4); \
    _m2 = _mm_add_epi32(_m2, _tmp); \
    _m2 = _mm_sha256msg2_epu32(_m2, _m1); \
    _msg = _mm_shuffle_epi32(_msg, 0x0E); \
    (state0) = _mm_sha256rnds2_epu32((state0), (state1), _msg); \
    _msg = _mm_add_epi32(_m2, _mm_set_epi32((int)0x8cc70208U, (int)0x84c87814U, 0x78a5636f, 0x748f82ee)); \
    (state1) = _mm_sha256rnds2_epu32((state1), (state0), _msg); \
    _tmp = _mm_alignr_epi8(_m2, _m1, 4); \
    _m3 = _mm_add_epi32(_m3, _tmp); \
    _m3 = _mm_sha256msg2_epu32(_m3, _m2); \
    _msg = _mm_shuffle_epi32(_msg, 0x0E); \
    (state0) = _mm_sha256rnds2_epu32((state0), (state1), _msg); \
    _msg = _mm_add_epi32(_m3, _mm_set_epi32((int)0xc67178f2U, (int)0xbef9a3f7U, (int)0xa4506cebU, (int)0x90befffaU)); \
    (state1) = _mm_sha256rnds2_epu32((state1), (state0), _msg); \
    _msg = _mm_shuffle_epi32(_msg, 0x0E); \
    (state0) = _mm_sha256rnds2_epu32((state0), (state1), _msg); \
    (state0) = _mm_add_epi32((state0), abef_save); \
    (state1) = _mm_add_epi32((state1), cdgh_save); \
} while (0)

static __attribute__((target("sha,sse4.1"))) void tk_sha256_shani_blocks(
    uint32_t state[8], const uint8_t* data, size_t nblocks
) {
    const __m128i MASK = _mm_set_epi64x(0x0c0d0e0f08090a0bLL, 0x0405060700010203LL);
    __m128i tmp = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i*)&state[0]), 0xB1);
    __m128i efgh = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i*)&state[4]), 0x1B);
    __m128i state0 = _mm_alignr_epi8(tmp, efgh, 8);
    __m128i state1 = _mm_blend_epi16(efgh, tmp, 0xF0);
    while (nblocks--) {
        __m128i msg0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data + 0)), MASK);
        __m128i msg1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data + 16)), MASK);
        __m128i msg2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data + 32)), MASK);
        __m128i msg3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data + 48)), MASK);
        TK_SHANI_COMPRESS_M128(state0, state1, msg0, msg1, msg2, msg3);
        data += 64;
    }
    tmp = _mm_shuffle_epi32(state0, 0x1B);
    state1 = _mm_shuffle_epi32(state1, 0xB1);
    _mm_storeu_si128((__m128i*)&state[0], _mm_blend_epi16(tmp, state1, 0xF0));
    _mm_storeu_si128((__m128i*)&state[4], _mm_alignr_epi8(state1, tmp, 8));
}

static void tk_sha256_shani_finish(uint32_t st[8], const uint8_t* tail, size_t rem, uint64_t total_bits, uint8_t out[32]) {
    uint8_t blk[128];
    memset(blk, 0, sizeof(blk));
    if (rem > 0) memcpy(blk, tail, rem);
    blk[rem] = 0x80;
    size_t nblk = (rem < 56) ? 1 : 2;
    size_t lpos = nblk * 64 - 8;
    for (int i = 0; i < 8; i++) {
        blk[lpos + (size_t)i] = (uint8_t)(total_bits >> (56 - i * 8));
    }
    tk_sha256_shani_blocks(st, blk, nblk);
    for (int i = 0; i < 8; i++) {
        uint32_t w = st[i];
        out[i * 4 + 0] = (uint8_t)(w >> 24);
        out[i * 4 + 1] = (uint8_t)(w >> 16);
        out[i * 4 + 2] = (uint8_t)(w >> 8);
        out[i * 4 + 3] = (uint8_t)(w);
    }
}

static inline int64_t tk_fast_sha256_raw(const uint8_t* ptr, int64_t len, uint8_t out[32]) {
    if (__builtin_expect(len >= 0 && tk_cpu_has_shani(), 1)) {
        uint32_t st[8] = {
            0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
            0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
        };
        size_t n = (size_t)len;
        size_t full = n >> 6;
        if (full > 0 && ptr) tk_sha256_shani_blocks(st, ptr, full);
        size_t rem = n & 63U;
        tk_sha256_shani_finish(st, ptr ? (ptr + (full << 6)) : NULL, rem, (uint64_t)n << 3, out);
        return 32;
    }
    return tk_rt_crypto_sha256_raw(ptr, len, out);
}

typedef struct {
    int64_t klen;
    uint8_t key[64];
    uint32_t ipad_s0[4];
    uint32_t ipad_s1[4];
    uint32_t opad_s0[4];
    uint32_t opad_s1[4];
} TkHmacKeyCache;
static TK_TLS TkHmacKeyCache tk_tls_hmac_cache;

static __attribute__((target("sha,sse4.1"))) void tk_hmac_sha256_shani_run(
    const uint8_t* key, int64_t klen, const uint8_t* msg, int64_t mlen, uint8_t out[32]
) {
    const __m128i MASK = _mm_set_epi64x(0x0c0d0e0f08090a0bLL, 0x0405060700010203LL);
    __m128i st0, st1, ost0, ost1;
    if (__builtin_expect(
            klen > 0 && klen <= 64 && key != NULL
            && tk_tls_hmac_cache.klen == klen
            && memcmp(tk_tls_hmac_cache.key, key, (size_t)klen) == 0,
            1)) {
        st0 = _mm_loadu_si128((const __m128i*)tk_tls_hmac_cache.ipad_s0);
        st1 = _mm_loadu_si128((const __m128i*)tk_tls_hmac_cache.ipad_s1);
        ost0 = _mm_loadu_si128((const __m128i*)tk_tls_hmac_cache.opad_s0);
        ost1 = _mm_loadu_si128((const __m128i*)tk_tls_hmac_cache.opad_s1);
    } else {
        uint8_t kblk[64];
        memset(kblk, 0, sizeof(kblk));
        if (klen > 64) {
            tk_fast_sha256_raw(key, klen, kblk);
        } else if (klen > 0 && key) {
            memcpy(kblk, key, (size_t)klen);
        }
        static const uint32_t iv[8] = {
            0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
            0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
        };
        __m128i iv_t = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i*)&iv[0]), 0xB1);
        __m128i iv_e = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i*)&iv[4]), 0x1B);
        st0 = _mm_alignr_epi8(iv_t, iv_e, 8);
        st1 = _mm_blend_epi16(iv_e, iv_t, 0xF0);
        ost0 = st0;
        ost1 = st1;
        __m128i x36 = _mm_set1_epi8(0x36);
        __m128i x5c = _mm_set1_epi8(0x5c);
        __m128i k0 = _mm_loadu_si128((const __m128i*)(kblk + 0));
        __m128i k1 = _mm_loadu_si128((const __m128i*)(kblk + 16));
        __m128i k2 = _mm_loadu_si128((const __m128i*)(kblk + 32));
        __m128i k3 = _mm_loadu_si128((const __m128i*)(kblk + 48));
        TK_SHANI_COMPRESS_M128(
            st0, st1,
            _mm_shuffle_epi8(_mm_xor_si128(k0, x36), MASK),
            _mm_shuffle_epi8(_mm_xor_si128(k1, x36), MASK),
            _mm_shuffle_epi8(_mm_xor_si128(k2, x36), MASK),
            _mm_shuffle_epi8(_mm_xor_si128(k3, x36), MASK)
        );
        TK_SHANI_COMPRESS_M128(
            ost0, ost1,
            _mm_shuffle_epi8(_mm_xor_si128(k0, x5c), MASK),
            _mm_shuffle_epi8(_mm_xor_si128(k1, x5c), MASK),
            _mm_shuffle_epi8(_mm_xor_si128(k2, x5c), MASK),
            _mm_shuffle_epi8(_mm_xor_si128(k3, x5c), MASK)
        );
        if (klen > 0 && klen <= 64 && key != NULL) {
            tk_tls_hmac_cache.klen = klen;
            memcpy(tk_tls_hmac_cache.key, key, (size_t)klen);
            _mm_storeu_si128((__m128i*)tk_tls_hmac_cache.ipad_s0, st0);
            _mm_storeu_si128((__m128i*)tk_tls_hmac_cache.ipad_s1, st1);
            _mm_storeu_si128((__m128i*)tk_tls_hmac_cache.opad_s0, ost0);
            _mm_storeu_si128((__m128i*)tk_tls_hmac_cache.opad_s1, ost1);
        }
        tk_secure_zero(kblk, sizeof(kblk));
    }
    size_t mn = (size_t)mlen;
    size_t full = mn >> 6;
    const uint8_t* p = msg;
    while (full--) {
        __m128i m0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(p + 0)), MASK);
        __m128i m1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(p + 16)), MASK);
        __m128i m2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(p + 32)), MASK);
        __m128i m3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(p + 48)), MASK);
        TK_SHANI_COMPRESS_M128(st0, st1, m0, m1, m2, m3);
        p += 64;
    }
    size_t rem = mn & 63U;
    uint64_t total_bits = ((uint64_t)mn + 64ULL) << 3;
    if (__builtin_expect(rem < 56U, 1)) {
        uint8_t blk[64];
        __m128i z = _mm_setzero_si128();
        _mm_storeu_si128((__m128i*)(blk + 0), z);
        _mm_storeu_si128((__m128i*)(blk + 16), z);
        _mm_storeu_si128((__m128i*)(blk + 32), z);
        _mm_storeu_si128((__m128i*)(blk + 48), z);
        if (rem > 0 && p) memcpy(blk, p, rem);
        blk[rem] = 0x80;
        uint64_t be_bits = __builtin_bswap64(total_bits);
        memcpy(blk + 56, &be_bits, 8);
        __m128i m0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(blk + 0)), MASK);
        __m128i m1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(blk + 16)), MASK);
        __m128i m2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(blk + 32)), MASK);
        __m128i m3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(blk + 48)), MASK);
        TK_SHANI_COMPRESS_M128(st0, st1, m0, m1, m2, m3);
    } else {
        uint8_t blk[128];
        memset(blk, 0, sizeof(blk));
        if (rem > 0 && p) memcpy(blk, p, rem);
        blk[rem] = 0x80;
        uint64_t be_bits = __builtin_bswap64(total_bits);
        memcpy(blk + 120, &be_bits, 8);
        for (int b = 0; b < 2; b++) {
            const uint8_t* bp = blk + b * 64;
            __m128i m0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(bp + 0)), MASK);
            __m128i m1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(bp + 16)), MASK);
            __m128i m2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(bp + 32)), MASK);
            __m128i m3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(bp + 48)), MASK);
            TK_SHANI_COMPRESS_M128(st0, st1, m0, m1, m2, m3);
        }
    }
    // Extract inner digest directly in XMM host-endian u32 lanes -> feed straight into outer block!
    __m128i t0 = _mm_shuffle_epi32(st0, 0x1B);
    __m128i t1 = _mm_shuffle_epi32(st1, 0xB1);
    __m128i in0 = _mm_blend_epi16(t0, t1, 0xF0);
    __m128i in1 = _mm_alignr_epi8(t1, t0, 8);
    __m128i in2 = _mm_set_epi32(0, 0, 0, (int)0x80000000U);
    __m128i in3 = _mm_set_epi32(768, 0, 0, 0);
    TK_SHANI_COMPRESS_M128(ost0, ost1, in0, in1, in2, in3);
    __m128i ot0 = _mm_shuffle_epi32(ost0, 0x1B);
    __m128i ot1 = _mm_shuffle_epi32(ost1, 0xB1);
    __m128i out0 = _mm_blend_epi16(ot0, ot1, 0xF0);
    __m128i out1 = _mm_alignr_epi8(ot1, ot0, 8);
    _mm_storeu_si128((__m128i*)(out + 0), _mm_shuffle_epi8(out0, MASK));
    _mm_storeu_si128((__m128i*)(out + 16), _mm_shuffle_epi8(out1, MASK));
}

static inline int64_t tk_fast_hmac_sha256_raw(
    const uint8_t* key, int64_t klen, const uint8_t* msg, int64_t mlen, uint8_t out[32]
) {
    if (__builtin_expect(klen < 0 || mlen < 0 || (klen > 0 && !key) || (mlen > 0 && !msg) || !out, 0)) {
        return 0;
    }
    if (__builtin_expect(tk_cpu_has_shani(), 1)) {
        tk_hmac_sha256_shani_run(key, klen, msg, mlen, out);
        return 32;
    }
    return tk_rt_crypto_hmac_sha256_raw(key, klen, msg, mlen, out);
}
#else
static inline int64_t tk_fast_sha256_raw(const uint8_t* ptr, int64_t len, uint8_t out[32]) {
    return tk_rt_crypto_sha256_raw(ptr, len, out);
}
static inline int64_t tk_fast_hmac_sha256_raw(
    const uint8_t* key, int64_t klen, const uint8_t* msg, int64_t mlen, uint8_t out[32]
) {
    return tk_rt_crypto_hmac_sha256_raw(key, klen, msg, mlen, out);
}
#endif

TK_COLD_RT_DEF int64_t tk_crypto_sha256_buf(int64_t in_h, int64_t out_h) {
    TkBuf* ib = tk_buf_lookup(in_h);
    if (!ib || !tk_buf_lookup(out_h)) return 0;
    uint8_t digest[32];
    int64_t ok = (tk_fast_sha256_raw(ib->ptr, ib->len, digest) == 32)
        ? tk_buf_append_checked(out_h, digest, 32)
        : 0;
    tk_secure_zero(digest, sizeof(digest));
    return ok == 1 ? 32 : 0;
}

TK_COLD_RT_DEF int64_t tk_crypto_sha256_range(int64_t in_h, int64_t off, int64_t len, int64_t out_h) {
    if (off < 0 || len < 0) return 0;
    TkBuf* ib = tk_buf_lookup(in_h);
    if (!ib || !tk_buf_lookup(out_h)) return 0;
    int64_t st = off < ib->len ? off : ib->len;
    int64_t avail = ib->len - st;
    int64_t n = len < avail ? len : avail;
    uint8_t digest[32];
    int64_t ok = (tk_fast_sha256_raw(ib->ptr ? (ib->ptr + st) : NULL, n, digest) == 32)
        ? tk_buf_append_checked(out_h, digest, 32)
        : 0;
    tk_secure_zero(digest, sizeof(digest));
    return ok == 1 ? 32 : 0;
}

TK_COLD_RT_DEF int64_t tk_buf_sha256_hex_range(int64_t in_h, int64_t off, int64_t len, int64_t out_h) {
    if (off < 0 || len < 0) return 0;
    TkBuf* ib = tk_buf_lookup(in_h);
    if (!ib || !tk_buf_lookup(out_h)) return 0;
    int64_t st = off < ib->len ? off : ib->len;
    int64_t avail = ib->len - st;
    int64_t n = len < avail ? len : avail;
    uint8_t digest[32];
    if (tk_fast_sha256_raw(ib->ptr ? (ib->ptr + st) : NULL, n, digest) != 32) {
        tk_secure_zero(digest, sizeof(digest));
        return 0;
    }
    static const char hx[17] = "0123456789abcdef";
    uint8_t hex[64];
    for (int i = 0; i < 32; i++) {
        hex[i * 2] = (uint8_t)hx[(digest[i] >> 4) & 15];
        hex[i * 2 + 1] = (uint8_t)hx[digest[i] & 15];
    }
    int64_t ok = tk_buf_append_checked(out_h, hex, 64);
    tk_secure_zero(digest, sizeof(digest));
    return ok == 1 ? 64 : 0;
}

TK_COLD_RT_DEF int64_t tk_crypto_hmac_sha256_range_raw_to_buf(
    const uint8_t* kp, int64_t kblen, int64_t koff, int64_t klen,
    const uint8_t* mp, int64_t mblen, int64_t moff, int64_t mlen,
    int64_t out_h
) {
    if (__builtin_expect(koff < 0 || klen < 0 || moff < 0 || mlen < 0, 0)) return 0;
    TkBuf* ob = tk_buf_lookup(out_h);
    if (__builtin_expect(!ob, 0)) return 0;
    int64_t kst = koff < kblen ? koff : kblen;
    int64_t kn = klen < (kblen - kst) ? klen : (kblen - kst);
    int64_t mst = moff < mblen ? moff : mblen;
    int64_t mn = mlen < (mblen - mst) ? mlen : (mblen - mst);
    if (__builtin_expect(ob->len > INT64_MAX - 32, 0)) return 0;
    if (__builtin_expect(ob->len + 32 > ob->cap, 0)) tk_buf_grow(ob, ob->len + 32);
    if (tk_fast_hmac_sha256_raw(
            kp ? (kp + kst) : NULL, kn,
            mp ? (mp + mst) : NULL, mn,
            ob->ptr + ob->len) == 32) {
        ob->len += 32;
        return 32;
    }
    return 0;
}

TK_COLD_RT_DEF int64_t tk_crypto_hmac_sha256_range(
    int64_t key_h, int64_t koff, int64_t klen,
    int64_t msg_h, int64_t moff, int64_t mlen,
    int64_t out_h
) {
    if (__builtin_expect(koff < 0 || klen < 0 || moff < 0 || mlen < 0, 0)) return 0;
    TkBuf* kb = tk_buf_lookup(key_h);
    TkBuf* mb = tk_buf_lookup(msg_h);
    TkBuf* ob = tk_buf_lookup(out_h);
    if (__builtin_expect(!kb || !mb || !ob, 0)) return 0;
    int64_t kst = koff < kb->len ? koff : kb->len;
    int64_t kn = klen < (kb->len - kst) ? klen : (kb->len - kst);
    int64_t mst = moff < mb->len ? moff : mb->len;
    int64_t mn = mlen < (mb->len - mst) ? mlen : (mb->len - mst);
    if (__builtin_expect(out_h != key_h && out_h != msg_h, 1)) {
        if (__builtin_expect(ob->len > INT64_MAX - 32, 0)) return 0;
        if (__builtin_expect(ob->len + 32 > ob->cap, 0)) tk_buf_grow(ob, ob->len + 32);
        if (tk_fast_hmac_sha256_raw(
                kb->ptr ? (kb->ptr + kst) : NULL, kn,
                mb->ptr ? (mb->ptr + mst) : NULL, mn,
                ob->ptr + ob->len) == 32) {
            ob->len += 32;
            return 32;
        }
        return 0;
    }
    uint8_t mac[32];
    int64_t ok = (tk_fast_hmac_sha256_raw(
                      kb->ptr ? (kb->ptr + kst) : NULL, kn,
                      mb->ptr ? (mb->ptr + mst) : NULL, mn,
                      mac) == 32)
        ? tk_buf_append_checked(out_h, mac, 32)
        : 0;
    tk_secure_zero(mac, sizeof(mac));
    return ok == 1 ? 32 : 0;
}

TK_COLD_RT_DEF int64_t tk_crypto_sha512_buf(int64_t in_h, int64_t out_h) {
    TkBuf* ib = tk_buf_lookup(in_h);
    if (!ib || !tk_buf_lookup(out_h)) return 0;
    uint8_t digest[64];
    int64_t ok = (tk_rt_crypto_sha512_raw(ib->ptr, ib->len, digest) == 64)
        ? tk_buf_append_checked(out_h, digest, 64)
        : 0;
    tk_secure_zero(digest, sizeof(digest));
    return ok == 1 ? 64 : 0;
}

TK_COLD_RT_DEF int64_t tk_crypto_sha3_256_buf(int64_t in_h, int64_t out_h) {
    TkBuf* ib = tk_buf_lookup(in_h);
    if (!ib || !tk_buf_lookup(out_h)) return 0;
    uint8_t digest[32];
    int64_t ok = (tk_rt_crypto_sha3_256_raw(ib->ptr, ib->len, digest) == 32)
        ? tk_buf_append_checked(out_h, digest, 32)
        : 0;
    tk_secure_zero(digest, sizeof(digest));
    return ok == 1 ? 32 : 0;
}

TK_COLD_RT_DEF int64_t tk_crypto_hmac_sha256_buf(int64_t key_h, int64_t msg_h, int64_t out_h) {
    TkBuf* kb = tk_buf_lookup(key_h);
    TkBuf* mb = tk_buf_lookup(msg_h);
    if (!kb || !mb || !tk_buf_lookup(out_h)) return 0;
    uint8_t mac[32];
    int64_t ok = (tk_fast_hmac_sha256_raw(kb->ptr, kb->len, mb->ptr, mb->len, mac) == 32)
        ? tk_buf_append_checked(out_h, mac, 32)
        : 0;
    tk_secure_zero(mac, sizeof(mac));
    return ok == 1 ? 32 : 0;
}

TK_COLD_RT_DEF int64_t tk_crypto_x25519_keygen(int64_t sk_h, int64_t pk_h) {
    if (!tk_buf_lookup(sk_h) || !tk_buf_lookup(pk_h)) return 0;
    uint8_t sk[32], pk[32];
    int64_t ok = 0;
    if (tk_rt_crypto_x25519_keygen_raw(sk, pk) == 1) {
        if (tk_buf_append_checked(sk_h, sk, 32) == 1 && tk_buf_append_checked(pk_h, pk, 32) == 1) {
            ok = 1;
        }
    }
    tk_secure_zero(sk, sizeof(sk));
    return ok;
}

TK_COLD_RT_DEF int64_t tk_crypto_x25519_public(int64_t sk_h, int64_t pk_h) {
    TkBuf* sb = tk_buf_lookup(sk_h);
    if (!sb || !tk_buf_lookup(pk_h)) return 0;
    uint8_t pk[32];
    if (tk_rt_crypto_x25519_public_raw(sb->ptr, sb->len, pk) != 1) return 0;
    return tk_buf_append_checked(pk_h, pk, 32);
}

TK_COLD_RT_DEF int64_t tk_crypto_x25519_dh(int64_t sk_h, int64_t peer_pk_h, int64_t ss_h) {
    TkBuf* sb = tk_buf_lookup(sk_h);
    TkBuf* pb = tk_buf_lookup(peer_pk_h);
    if (!sb || !pb || !tk_buf_lookup(ss_h)) return 0;
    uint8_t ss[32];
    int64_t ok = (tk_rt_crypto_x25519_dh_raw(sb->ptr, sb->len, pb->ptr, pb->len, ss) == 1)
        ? tk_buf_append_checked(ss_h, ss, 32)
        : 0;
    tk_secure_zero(ss, sizeof(ss));
    return ok;
}

TK_COLD_RT_DEF int64_t tk_crypto_mlkem768_keygen(int64_t dk_h, int64_t ek_h) {
    if (!tk_buf_lookup(dk_h) || !tk_buf_lookup(ek_h)) return 0;
    uint8_t dk[2400];
    uint8_t ek[1184];
    int64_t ok = 0;
    if (tk_rt_crypto_mlkem768_keygen_raw(dk, ek) == 1) {
        if (tk_buf_append_checked(dk_h, dk, 2400) == 1 && tk_buf_append_checked(ek_h, ek, 1184) == 1) {
            ok = 1;
        }
    }
    tk_secure_zero(dk, sizeof(dk));
    return ok;
}

TK_COLD_RT_DEF int64_t tk_crypto_mlkem768_encaps(int64_t ek_h, int64_t ct_h, int64_t ss_h) {
    TkBuf* eb = tk_buf_lookup(ek_h);
    if (!eb || !tk_buf_lookup(ct_h) || !tk_buf_lookup(ss_h)) return 0;
    uint8_t ct[1088];
    uint8_t ss[32];
    int64_t ok = 0;
    if (tk_rt_crypto_mlkem768_encaps_raw(eb->ptr, eb->len, ct, ss) == 1) {
        if (tk_buf_append_checked(ct_h, ct, 1088) == 1 && tk_buf_append_checked(ss_h, ss, 32) == 1) {
            ok = 1;
        }
    }
    tk_secure_zero(ss, sizeof(ss));
    return ok;
}

TK_COLD_RT_DEF int64_t tk_crypto_mlkem768_decaps(int64_t dk_h, int64_t ct_h, int64_t ss_h) {
    TkBuf* db = tk_buf_lookup(dk_h);
    TkBuf* cb = tk_buf_lookup(ct_h);
    if (!db || !cb || !tk_buf_lookup(ss_h)) return 0;
    uint8_t ss[32];
    int64_t ok = (tk_rt_crypto_mlkem768_decaps_raw(db->ptr, db->len, cb->ptr, cb->len, ss) == 1)
        ? tk_buf_append_checked(ss_h, ss, 32)
        : 0;
    tk_secure_zero(ss, sizeof(ss));
    return ok;
}

TK_COLD_RT_DEF int64_t tk_crypto_ed25519_keygen(int64_t seed_h, int64_t pk_h) {
    if (!tk_buf_lookup(seed_h) || !tk_buf_lookup(pk_h)) return 0;
    uint8_t seed[32], pk[32];
    int64_t ok = 0;
    if (tk_rt_crypto_ed25519_keygen_raw(seed, pk) == 1) {
        if (tk_buf_append_checked(seed_h, seed, 32) == 1 && tk_buf_append_checked(pk_h, pk, 32) == 1) {
            ok = 1;
        }
    }
    tk_secure_zero(seed, sizeof(seed));
    return ok;
}

TK_COLD_RT_DEF int64_t tk_crypto_ed25519_public(int64_t seed_h, int64_t pk_h) {
    TkBuf* sb = tk_buf_lookup(seed_h);
    if (!sb || !tk_buf_lookup(pk_h)) return 0;
    uint8_t pk[32];
    if (tk_rt_crypto_ed25519_public_raw(sb->ptr, sb->len, pk) != 1) return 0;
    return tk_buf_append_checked(pk_h, pk, 32);
}

TK_COLD_RT_DEF int64_t tk_crypto_ed25519_sign(int64_t seed_h, int64_t msg_h, int64_t sig_h) {
    TkBuf* sb = tk_buf_lookup(seed_h);
    TkBuf* mb = tk_buf_lookup(msg_h);
    if (!sb || !mb || !tk_buf_lookup(sig_h)) return 0;
    uint8_t sig[64];
    if (tk_rt_crypto_ed25519_sign_raw(sb->ptr, sb->len, mb->ptr, mb->len, sig) != 1) return 0;
    return tk_buf_append_checked(sig_h, sig, 64);
}

TK_COLD_RT_DEF int64_t tk_crypto_ed25519_verify(int64_t pk_h, int64_t msg_h, int64_t sig_h) {
    TkBuf* pb = tk_buf_lookup(pk_h);
    TkBuf* mb = tk_buf_lookup(msg_h);
    TkBuf* sg = tk_buf_lookup(sig_h);
    if (!pb || !mb || !sg) return 0;
    return tk_rt_crypto_ed25519_verify_raw(pb->ptr, pb->len, mb->ptr, mb->len, sg->ptr, sg->len);
}

TK_COLD_RT_DEF int64_t tk_crypto_p256_verify(int64_t pk_h, int64_t msg_h, int64_t sig_h) {
    TkBuf* pb = tk_buf_lookup(pk_h);
    TkBuf* mb = tk_buf_lookup(msg_h);
    TkBuf* sg = tk_buf_lookup(sig_h);
    if (!pb || !mb || !sg) return 0;
    return tk_rt_crypto_p256_verify_raw(pb->ptr, pb->len, mb->ptr, mb->len, sg->ptr, sg->len);
}

TK_COLD_RT_DEF int64_t tk_crypto_aead_seal(int64_t alg, int64_t key_h, int64_t nonce_h, int64_t aad_h, int64_t pt_h, int64_t ct_h) {
    TkBuf* kb = tk_buf_lookup(key_h);
    TkBuf* nb = tk_buf_lookup(nonce_h);
    TkBuf* ab = tk_buf_lookup(aad_h);
    TkBuf* pb = tk_buf_lookup(pt_h);
    TkBuf* cb = tk_buf_lookup(ct_h);
    if (!kb || !nb || !ab || !pb || !cb) return 0;
    if (cb == kb || cb == nb || cb == ab || cb == pb) return 0;
    if (pb->len > INT64_MAX - 16) return 0;
    int64_t out_len = pb->len + 16;
    if (cb->len > INT64_MAX - out_len) return 0;
    if (cb->len + out_len > cb->cap) tk_buf_grow(cb, cb->len + out_len);
    int64_t ok = tk_rt_crypto_aead_seal_raw(alg, kb->ptr, kb->len, nb->ptr, nb->len, ab->ptr, ab->len, pb->ptr, pb->len, cb->ptr + cb->len);
    if (ok == 1) cb->len += out_len;
    return ok;
}

TK_COLD_RT_DEF int64_t tk_crypto_aead_open(int64_t alg, int64_t key_h, int64_t nonce_h, int64_t aad_h, int64_t ct_h, int64_t pt_h) {
    TkBuf* kb = tk_buf_lookup(key_h);
    TkBuf* nb = tk_buf_lookup(nonce_h);
    TkBuf* ab = tk_buf_lookup(aad_h);
    TkBuf* cb = tk_buf_lookup(ct_h);
    TkBuf* pb = tk_buf_lookup(pt_h);
    if (!kb || !nb || !ab || !cb || !pb || cb->len < 16) return 0;
    if (pb == kb || pb == nb || pb == ab || pb == cb) return 0;
    int64_t out_len = cb->len - 16;
    if (pb->len > INT64_MAX - out_len) return 0;
    if (pb->len + out_len > pb->cap) tk_buf_grow(pb, pb->len + out_len);
    int64_t ok = tk_rt_crypto_aead_open_raw(alg, kb->ptr, kb->len, nb->ptr, nb->len, ab->ptr, ab->len, cb->ptr, cb->len, pb->ptr + pb->len);
    if (ok == 1) pb->len += out_len;
    return ok;
}

TK_COLD_RT_DEF int64_t tk_crypto_chacha20_xor(int64_t key_h, int64_t nonce_h, int64_t counter, int64_t in_h, int64_t out_h) {
    TkBuf* kb = tk_buf_lookup(key_h);
    TkBuf* nb = tk_buf_lookup(nonce_h);
    TkBuf* ib = tk_buf_lookup(in_h);
    TkBuf* ob = tk_buf_lookup(out_h);
    if (!kb || !nb || !ib || !ob) return 0;
    if (ob == kb || ob == nb || ob == ib) return 0;
    int64_t n = ib->len;
    if (ob->len > INT64_MAX - n) return 0;
    if (ob->len + n > ob->cap) tk_buf_grow(ob, ob->len + n);
    int64_t ok = tk_rt_crypto_chacha20_xor_raw(kb->ptr, kb->len, nb->ptr, nb->len, counter, ib->ptr, n, ob->ptr + ob->len);
    if (ok == 1) ob->len += n;
    return ok;
}

TK_COLD_RT_DEF int64_t tk_crypto_poly1305_mac(int64_t key_h, int64_t msg_h, int64_t tag_h) {
    TkBuf* kb = tk_buf_lookup(key_h);
    TkBuf* mb = tk_buf_lookup(msg_h);
    if (!kb || !mb || !tk_buf_lookup(tag_h)) return 0;
    uint8_t tag[16];
    int64_t ok = (tk_rt_crypto_poly1305_mac_raw(kb->ptr, kb->len, mb->ptr, mb->len, tag) == 1)
        ? tk_buf_append_checked(tag_h, tag, 16)
        : 0;
    tk_secure_zero(tag, sizeof(tag));
    return ok;
}

TK_COLD_RT_DEF int64_t tk_tls_write_buf(int64_t handle, int64_t buf_h, int64_t off, int64_t len) {
    TkBuf* b = tk_buf_lookup(buf_h);
    if (!b || off < 0 || len < 0 || off > b->len || len > b->len - off) return -1;
    if (len == 0) return 0;
    return tk_rt_tls_write_raw(handle, b->ptr + off, len);
}

TK_COLD_RT_DEF int64_t tk_tls_read_buf(int64_t handle, int64_t buf_h, int64_t max_bytes) {
    TkBuf* b = tk_buf_lookup(buf_h);
    if (!b || max_bytes <= 0) return -1;
    int64_t cap = max_bytes > (16LL << 20) ? (16LL << 20) : max_bytes;
    if (b->len > INT64_MAX - cap) return -1;
    if (b->len + cap > b->cap) tk_buf_grow(b, b->len + cap);
    int64_t n = tk_rt_tls_read_raw(handle, b->ptr + b->len, cap);
    if (n > 0) b->len += n;
    return n;
}
