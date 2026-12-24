// Lock-free C11 fast-path bridge into `libtektite_runtime.a`'s `STR_SLAB` & handle-backed `SVEC`.
// Enabled for `RuntimeTier::Full` binaries so `str_len`, `str_byte_at`, `str_eq`, `str_hash_i64`,
// `str_index_of`, `str_contains`, `str_starts_with`, `str_ends_with`, `str_slice`, `str_concat`,
// `str_to_i64`, `buf_push_str`, `svec_get`, and `svec_len` inline at `-O3` with zero FFI / RwLock!
#include <stdatomic.h>
#include <string.h>

typedef struct {
    const uint8_t* ptr;
    size_t len;
} TkRtStrView;

typedef struct {
    const int64_t* ptr;
    size_t len;
    uint32_t epoch;
    uint32_t alive;
} TkRtSvecView;

extern const TkRtStrView* _Atomic TK_RT_STR_CHUNKS[2048];
extern _Atomic size_t TK_RT_STR_LEN;
extern _Atomic uint64_t TK_RT_STR_FAST_OK;

extern const TkRtSvecView* _Atomic TK_RT_SVEC_CHUNKS[512];
extern _Atomic size_t TK_RT_SVEC_LEN;
extern _Atomic uint64_t TK_RT_SVEC_FAST_OK;

extern int64_t tk_rt_str_new_raw(const uint8_t* ptr, int64_t len);
extern int64_t tk_rt_str_len(int64_t id);
extern int64_t tk_rt_str_byte_at(int64_t id, int64_t idx);
extern int64_t tk_rt_str_eq(int64_t a, int64_t b);
extern int64_t tk_rt_str_hash_i64(int64_t id);
extern int64_t tk_rt_str_index_of(int64_t hay, int64_t pat);
extern int64_t tk_rt_str_contains(int64_t hay, int64_t pat);
extern int64_t tk_rt_str_starts_with(int64_t hay, int64_t pre);
extern int64_t tk_rt_str_ends_with(int64_t hay, int64_t suf);
extern int64_t tk_rt_str_slice(int64_t id, int64_t start, int64_t end);
extern int64_t tk_rt_str_concat(int64_t a, int64_t b);
extern int64_t tk_rt_str_to_i64(int64_t id, int64_t defv);
extern int64_t tk_rt_svec_get(int64_t id, int64_t idx);
extern int64_t tk_rt_svec_len(int64_t id);

TK_INLINE const uint8_t* tk_fstr_lookup(int64_t id, int64_t* out_len) {
    if (__builtin_expect(id <= 0, 0)) return NULL;
    if (__builtin_expect(atomic_load_explicit(&TK_RT_STR_FAST_OK, memory_order_acquire) == 0, 0)) {
        return NULL;
    }
    size_t idx = (size_t)(id - 1);
    size_t count = atomic_load_explicit(&TK_RT_STR_LEN, memory_order_acquire);
    if (__builtin_expect(idx >= count, 0)) return NULL;
    size_t cidx = idx >> 12;
    if (__builtin_expect(cidx >= 2048, 0)) return NULL;
    const TkRtStrView* chunk = atomic_load_explicit(&TK_RT_STR_CHUNKS[cidx], memory_order_acquire);
    if (__builtin_expect(!chunk, 0)) return NULL;
    TkRtStrView v = chunk[idx & 4095];
    if (__builtin_expect(!v.ptr, 0)) return NULL;
    *out_len = (int64_t)v.len;
    return v.ptr;
}

TK_INLINE int64_t tk_fstr_len(int64_t id) {
    int64_t len = 0;
    if (__builtin_expect(tk_fstr_lookup(id, &len) != NULL, 1)) return len;
    return tk_rt_str_len(id);
}

TK_INLINE int64_t tk_fstr_byte_at(int64_t id, int64_t idx) {
    if (__builtin_expect(idx < 0, 0)) return -1;
    int64_t len = 0;
    const uint8_t* p = tk_fstr_lookup(id, &len);
    if (__builtin_expect(p != NULL, 1)) {
        return __builtin_expect((uint64_t)idx < (uint64_t)len, 1) ? (int64_t)p[idx] : -1;
    }
    return tk_rt_str_byte_at(id, idx);
}

TK_INLINE int64_t tk_fstr_eq(int64_t a, int64_t b) {
    if (a == b && a > 0) return 1;
    int64_t la = 0, lb = 0;
    const uint8_t* pa = tk_fstr_lookup(a, &la);
    const uint8_t* pb = tk_fstr_lookup(b, &lb);
    if (__builtin_expect(pa != NULL && pb != NULL, 1)) {
        if (la != lb) return 0;
        return (la == 0 || memcmp(pa, pb, (size_t)la) == 0) ? 1 : 0;
    }
    return tk_rt_str_eq(a, b);
}

TK_INLINE int64_t tk_fstr_hash_i64(int64_t id) {
    int64_t len = 0;
    const uint8_t* p = tk_fstr_lookup(id, &len);
    if (__builtin_expect(p != NULL, 1)) {
        uint64_t h = 0xcbf29ce484222325ULL;
        for (int64_t i = 0; i < len; i++) {
            h ^= (uint64_t)p[i];
            h *= 0x00000100000001b3ULL;
        }
        h ^= h >> 33;
        h *= 0xff51afd7ed558ccdULL;
        h ^= h >> 33;
        h *= 0xc4ceb9fe1a85ec53ULL;
        h ^= h >> 33;
        return (int64_t)h;
    }
    return tk_rt_str_hash_i64(id);
}

static inline int64_t tk_fstr_index_of(int64_t hay, int64_t pat) {
    int64_t hl = 0, pl = 0;
    const uint8_t* hp = tk_fstr_lookup(hay, &hl);
    const uint8_t* pp = tk_fstr_lookup(pat, &pl);
    if (__builtin_expect(hp != NULL && pp != NULL, 1)) {
        if (pl == 0) return 0;
        if (pl > hl) return -1;
        const uint8_t* cur = hp;
        const uint8_t* limit = hp + (hl - pl) + 1;
        uint8_t first = pp[0];
        while (cur < limit) {
            const uint8_t* hit = (const uint8_t*)memchr(cur, first, (size_t)(limit - cur));
            if (!hit) return -1;
            if (pl == 1 || memcmp(hit + 1, pp + 1, (size_t)(pl - 1)) == 0) {
                return (int64_t)(hit - hp);
            }
            cur = hit + 1;
        }
        return -1;
    }
    return tk_rt_str_index_of(hay, pat);
}

TK_INLINE int64_t tk_fstr_contains(int64_t hay, int64_t pat) {
    return tk_fstr_index_of(hay, pat) >= 0 ? 1 : 0;
}

TK_INLINE int64_t tk_fstr_starts_with(int64_t hay, int64_t pre) {
    int64_t hl = 0, pl = 0;
    const uint8_t* hp = tk_fstr_lookup(hay, &hl);
    const uint8_t* pp = tk_fstr_lookup(pre, &pl);
    if (__builtin_expect(hp != NULL && pp != NULL, 1)) {
        return (pl <= hl && (pl == 0 || memcmp(hp, pp, (size_t)pl) == 0)) ? 1 : 0;
    }
    return tk_rt_str_starts_with(hay, pre);
}

TK_INLINE int64_t tk_fstr_ends_with(int64_t hay, int64_t suf) {
    int64_t hl = 0, sl = 0;
    const uint8_t* hp = tk_fstr_lookup(hay, &hl);
    const uint8_t* sp = tk_fstr_lookup(suf, &sl);
    if (__builtin_expect(hp != NULL && sp != NULL, 1)) {
        return (sl <= hl && (sl == 0 || memcmp(hp + hl - sl, sp, (size_t)sl) == 0)) ? 1 : 0;
    }
    return tk_rt_str_ends_with(hay, suf);
}

static inline int64_t tk_fstr_slice(int64_t id, int64_t start, int64_t end) {
    int64_t len = 0;
    const uint8_t* p = tk_fstr_lookup(id, &len);
    if (__builtin_expect(p != NULL, 1)) {
        int64_t a = start < 0 ? 0 : (start > len ? len : start);
        while (a > 0 && a < len && (p[a] & 0xC0U) == 0x80U) a--;
        int64_t b = end < a ? a : (end > len ? len : end);
        while (b > a && b < len && (p[b] & 0xC0U) == 0x80U) b--;
        if (a == 0 && b == len) return id;
        return tk_rt_str_new_raw(p + a, b - a);
    }
    return tk_rt_str_slice(id, start, end);
}

static inline int64_t tk_fstr_concat(int64_t a, int64_t b) {
    int64_t la = 0, lb = 0;
    const uint8_t* pa = tk_fstr_lookup(a, &la);
    const uint8_t* pb = tk_fstr_lookup(b, &lb);
    if (__builtin_expect(pa != NULL && pb != NULL, 1)) {
        if (la == 0) return b;
        if (lb == 0) return a;
        if (la + lb <= 256) {
            uint8_t tmp[256];
            memcpy(tmp, pa, (size_t)la);
            memcpy(tmp + la, pb, (size_t)lb);
            return tk_rt_str_new_raw(tmp, la + lb);
        }
    }
    return tk_rt_str_concat(a, b);
}

static inline int64_t tk_fstr_to_i64(int64_t id, int64_t defv) {
    int64_t len = 0;
    const uint8_t* p = tk_fstr_lookup(id, &len);
    if (__builtin_expect(p != NULL, 1)) {
        int64_t i = 0;
        while (i < len && (p[i] == ' ' || p[i] == '\t' || p[i] == '\n' || p[i] == '\r')) i++;
        int64_t end = len;
        while (end > i && (p[end - 1] == ' ' || p[end - 1] == '\t' || p[end - 1] == '\n' || p[end - 1] == '\r')) end--;
        if (i >= end) return defv;
        int neg = 0;
        if (p[i] == '-') { neg = 1; i++; }
        else if (p[i] == '+') { i++; }
        if (i >= end) return defv;
        uint64_t acc = 0;
        uint64_t lim = neg ? 9223372036854775808ULL : 9223372036854775807ULL;
        for (; i < end; i++) {
            uint8_t ch = p[i];
            if (ch < '0' || ch > '9') return defv;
            uint64_t d = (uint64_t)(ch - '0');
            if (acc > (lim - d) / 10ULL) return defv;
            acc = acc * 10ULL + d;
        }
        return neg ? (int64_t)(0ULL - acc) : (int64_t)acc;
    }
    return tk_rt_str_to_i64(id, defv);
}

TK_INLINE int64_t tk_fstr_svec_get(int64_t id, int64_t idx) {
#ifndef TK_MT
    uint64_t raw = (uint64_t)id;
    if (__builtin_expect((raw >> 56) == 5ULL && idx >= 0 &&
                         atomic_load_explicit(&TK_RT_SVEC_FAST_OK, memory_order_acquire) != 0, 1)) {
        size_t lo = (size_t)(raw & 0xFFFFFFFFULL);
        uint32_t epoch = (uint32_t)((raw >> 32) & 0x00FFFFFFULL);
        size_t sidx = lo - 1;
        if (__builtin_expect(lo > 0 && sidx < atomic_load_explicit(&TK_RT_SVEC_LEN, memory_order_acquire), 1)) {
            size_t cidx = sidx >> 10;
            if (__builtin_expect(cidx < 512, 1)) {
                const TkRtSvecView* chunk = atomic_load_explicit(&TK_RT_SVEC_CHUNKS[cidx], memory_order_acquire);
                if (__builtin_expect(chunk != NULL, 1)) {
                    TkRtSvecView v = chunk[sidx & 1023];
                    if (__builtin_expect(v.alive != 0 && v.epoch == epoch && (size_t)idx < v.len, 1)) {
                        return v.ptr[idx];
                    }
                }
            }
        }
    }
#endif
    return tk_rt_svec_get(id, idx);
}

TK_INLINE int64_t tk_fstr_svec_len(int64_t id) {
#ifndef TK_MT
    uint64_t raw = (uint64_t)id;
    if (__builtin_expect((raw >> 56) == 5ULL &&
                         atomic_load_explicit(&TK_RT_SVEC_FAST_OK, memory_order_acquire) != 0, 1)) {
        size_t lo = (size_t)(raw & 0xFFFFFFFFULL);
        uint32_t epoch = (uint32_t)((raw >> 32) & 0x00FFFFFFULL);
        size_t sidx = lo - 1;
        if (__builtin_expect(lo > 0 && sidx < atomic_load_explicit(&TK_RT_SVEC_LEN, memory_order_acquire), 1)) {
            size_t cidx = sidx >> 10;
            if (__builtin_expect(cidx < 512, 1)) {
                const TkRtSvecView* chunk = atomic_load_explicit(&TK_RT_SVEC_CHUNKS[cidx], memory_order_acquire);
                if (__builtin_expect(chunk != NULL, 1)) {
                    TkRtSvecView v = chunk[sidx & 1023];
                    if (__builtin_expect(v.alive != 0 && v.epoch == epoch, 1)) {
                        return (int64_t)v.len;
                    }
                }
            }
        }
    }
#endif
    return tk_rt_svec_len(id);
}
