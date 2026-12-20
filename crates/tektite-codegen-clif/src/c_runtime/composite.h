
// ============================================================================
// Zero-Lock Generational C11 Composite Types: struct (TkObj), enum (TkEnum),
// Vec<i64> (TkArr-backed), Map<i64,i64> (Fibonacci open-addressing), & RAII drop
// ============================================================================

// --- Zero-Lock Generational Struct (`TkObj`) with inline 8-field SBO (zero malloc!) ---
typedef struct {
    int64_t inline_fields[8];
    int64_t* ext;
    int64_t len;
    uint32_t gen;
    uint32_t alive;
} TkObj;

static TK_TLS TkObj* tk_obj_slots = NULL;
static TK_TLS uint32_t tk_obj_slot_cap = 0;
static TK_TLS uint32_t tk_obj_slot_used = 1;
static TK_TLS uint32_t* tk_obj_free_list = NULL;
static TK_TLS uint32_t tk_obj_free_len = 0;
static TK_TLS uint32_t tk_obj_free_cap = 0;

static inline TkObj* tk_obj_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    if (__builtin_expect(idx == 0 || idx >= tk_obj_slot_used || !tk_obj_slots, 0)) return NULL;
    TkObj* o = &tk_obj_slots[idx];
    if (__builtin_expect(!o->alive || o->gen != gen, 0)) return NULL;
    return o;
}

static TK_NOINLINE int64_t tk_obj_new(int64_t nfields) {
    int64_t n = nfields < 0 ? 0 : (nfields > 256 ? 256 : nfields);
    uint32_t idx, gen;
    if (tk_obj_free_len > 0) {
        idx = tk_obj_free_list[--tk_obj_free_len];
        gen = tk_obj_slots[idx].gen;
        if (gen == 0) gen = tk_tls_init_gen();
    } else {
        if (tk_obj_slot_used >= tk_obj_slot_cap) {
            uint32_t ncap = tk_obj_slot_cap ? (tk_obj_slot_cap * 2U) : 256U;
            if (ncap <= tk_obj_slot_cap || ncap > (1U << 24)) {
                fprintf(stderr, "tektite: struct handle table exhausted\n");
                exit(1);
            }
            TkObj* ns = (TkObj*)realloc(tk_obj_slots, (size_t)ncap * sizeof(TkObj));
            if (!ns) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
            memset(ns + tk_obj_slot_cap, 0, (size_t)(ncap - tk_obj_slot_cap) * sizeof(TkObj));
            tk_obj_slots = ns;
            tk_obj_slot_cap = ncap;
        }
        idx = tk_obj_slot_used++;
        gen = tk_tls_init_gen();
    }
    TkObj* o = &tk_obj_slots[idx];
    if (n <= 8) {
        memset(o->inline_fields, 0, sizeof(o->inline_fields));
        o->ext = NULL;
    } else {
        o->ext = (int64_t*)calloc((size_t)n, sizeof(int64_t));
        if (!o->ext) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    }
    o->len = n;
    o->gen = gen;
    o->alive = 1;
    tk_c11_live_handles++;
    return (int64_t)((((uint64_t)gen) << 32) | (uint64_t)idx);
}

static inline int64_t tk_obj_get(int64_t h, int64_t idx) {
    TkObj* o = tk_obj_lookup(h);
    if (__builtin_expect(o && (uint64_t)idx < (uint64_t)o->len, 1)) {
        return o->ext ? o->ext[idx] : o->inline_fields[idx];
    }
    return 0;
}

static inline int64_t tk_obj_set(int64_t h, int64_t idx, int64_t val) {
    TkObj* o = tk_obj_lookup(h);
    if (__builtin_expect(o && (uint64_t)idx < (uint64_t)o->len, 1)) {
        if (o->ext) o->ext[idx] = val; else o->inline_fields[idx] = val;
        return 0;
    }
    return -1;
}

static TK_NOINLINE int64_t tk_obj_free(int64_t h) {
    TkObj* o = tk_obj_lookup(h);
    if (!o) return 0;
    if (o->ext) { free(o->ext); o->ext = NULL; }
    o->len = 0;
    o->alive = 0;
    o->gen = (o->gen + 1U) ? (o->gen + 1U) : 1U;
    tk_c11_live_handles--;
    uint32_t idx = (uint32_t)((uint64_t)h & 0xFFFFFFFFULL);
    if (tk_obj_free_len >= tk_obj_free_cap) {
        uint32_t ncap = tk_obj_free_cap ? (tk_obj_free_cap * 2U) : 256U;
        uint32_t* nf = (uint32_t*)realloc(tk_obj_free_list, (size_t)ncap * sizeof(uint32_t));
        if (nf) { tk_obj_free_list = nf; tk_obj_free_cap = ncap; }
    }
    if (tk_obj_free_len < tk_obj_free_cap) tk_obj_free_list[tk_obj_free_len++] = idx;
    return 1;
}

// --- Zero-Lock Generational Enum (`TkEnum`, zero malloc!) ---
typedef struct {
    int64_t tag;
    int64_t fields[4];
    uint32_t gen;
    uint32_t alive;
} TkEnum;

static TK_TLS TkEnum* tk_enum_slots = NULL;
static TK_TLS uint32_t tk_enum_slot_cap = 0;
static TK_TLS uint32_t tk_enum_slot_used = 1;
static TK_TLS uint32_t* tk_enum_free_list = NULL;
static TK_TLS uint32_t tk_enum_free_len = 0;
static TK_TLS uint32_t tk_enum_free_cap = 0;

static inline TkEnum* tk_enum_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    if (__builtin_expect(idx == 0 || idx >= tk_enum_slot_used || !tk_enum_slots, 0)) return NULL;
    TkEnum* e = &tk_enum_slots[idx];
    if (__builtin_expect(!e->alive || e->gen != gen, 0)) return NULL;
    return e;
}

static TK_NOINLINE int64_t tk_enum_make(int64_t tag, int64_t a0, int64_t a1, int64_t a2) {
    uint32_t idx, gen;
    if (tk_enum_free_len > 0) {
        idx = tk_enum_free_list[--tk_enum_free_len];
        gen = tk_enum_slots[idx].gen;
        if (gen == 0) gen = tk_tls_init_gen();
    } else {
        if (tk_enum_slot_used >= tk_enum_slot_cap) {
            uint32_t ncap = tk_enum_slot_cap ? (tk_enum_slot_cap * 2U) : 256U;
            if (ncap <= tk_enum_slot_cap || ncap > (1U << 24)) {
                fprintf(stderr, "tektite: enum handle table exhausted\n");
                exit(1);
            }
            TkEnum* ns = (TkEnum*)realloc(tk_enum_slots, (size_t)ncap * sizeof(TkEnum));
            if (!ns) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
            memset(ns + tk_enum_slot_cap, 0, (size_t)(ncap - tk_enum_slot_cap) * sizeof(TkEnum));
            tk_enum_slots = ns;
            tk_enum_slot_cap = ncap;
        }
        idx = tk_enum_slot_used++;
        gen = tk_tls_init_gen();
    }
    TkEnum* e = &tk_enum_slots[idx];
    e->tag = tag;
    e->fields[0] = a0; e->fields[1] = a1; e->fields[2] = a2; e->fields[3] = 0;
    e->gen = gen;
    e->alive = 1;
    tk_c11_live_handles++;
    return (int64_t)((((uint64_t)gen) << 32) | (uint64_t)idx);
}

static inline int64_t tk_enum_tag(int64_t h) {
    TkEnum* e = tk_enum_lookup(h);
    return __builtin_expect(e != NULL, 1) ? e->tag : -1;
}

static inline int64_t tk_enum_field(int64_t h, int64_t idx) {
    TkEnum* e = tk_enum_lookup(h);
    if (__builtin_expect(e && (uint64_t)idx < 4ULL, 1)) return e->fields[idx];
    return 0;
}

static TK_NOINLINE int64_t tk_enum_free(int64_t h) {
    TkEnum* e = tk_enum_lookup(h);
    if (!e) return 0;
    e->alive = 0;
    e->gen = (e->gen + 1U) ? (e->gen + 1U) : 1U;
    tk_c11_live_handles--;
    uint32_t idx = (uint32_t)((uint64_t)h & 0xFFFFFFFFULL);
    if (tk_enum_free_len >= tk_enum_free_cap) {
        uint32_t ncap = tk_enum_free_cap ? (tk_enum_free_cap * 2U) : 256U;
        uint32_t* nf = (uint32_t*)realloc(tk_enum_free_list, (size_t)ncap * sizeof(uint32_t));
        if (nf) { tk_enum_free_list = nf; tk_enum_free_cap = ncap; }
    }
    if (tk_enum_free_len < tk_enum_free_cap) tk_enum_free_list[tk_enum_free_len++] = idx;
    return 1;
}

// --- Zero-Lock Generational `Vec<i64>` (backed by `TkArr`!) ---
static TK_NOINLINE int64_t tk_vec_new(void) {
    return tk_arr_new(16);
}

static TK_NOINLINE int64_t tk_vec_with_capacity(int64_t cap) {
    return tk_arr_new(cap > 16 ? cap : 16);
}

TK_INLINE int64_t tk_vec_push_ptr(TkArr* a, int64_t val) {
    if (__builtin_expect(!a, 0)) return -1;
    if (__builtin_expect(a->len >= a->cap, 0)) tk_arr_grow(a, a->len + 1);
    a->ptr[a->len++] = val;
    return a->len;
}

TK_INLINE int64_t tk_vec_push(int64_t h, int64_t val) {
    return tk_vec_push_ptr(tk_arr_lookup(h), val);
}

TK_INLINE int64_t tk_vec_get(int64_t h, int64_t idx) {
    return tk_arr_get(h, idx);
}

TK_INLINE int64_t tk_vec_set(int64_t h, int64_t idx, int64_t val) {
    TkArr* a = tk_arr_lookup(h);
    if (__builtin_expect(a && (uint64_t)idx < (uint64_t)a->len, 1)) {
        a->ptr[idx] = val;
        return 1;
    }
    return 0;
}

static inline int64_t tk_vec_len(int64_t h) {
    return tk_arr_len(h);
}

static inline int64_t tk_vec_sum(int64_t h) {
    TkArr* a = tk_arr_lookup(h);
    if (!a) return 0;
    const int64_t* restrict p = a->ptr;
    int64_t n = a->len;
    uint64_t s = 0;
    for (int64_t i = 0; i < n; i++) s += (uint64_t)p[i];
    return (int64_t)s;
}

static inline int64_t tk_vec_sum_f64_bits(int64_t h) {
    TkArr* a = tk_arr_lookup(h);
    if (!a) return 0;
    const int64_t* restrict p = a->ptr;
    int64_t n = a->len;
    double s = 0.0;
    for (int64_t i = 0; i < n; i++) s += tk_i64_to_f64_bits(p[i]);
    return tk_f64_to_bits(s);
}

static int tk_cmp_f64_bits(const void* a, const void* b) {
    double da = tk_i64_to_f64_bits(*(const int64_t*)a);
    double db = tk_i64_to_f64_bits(*(const int64_t*)b);
    int na = isnan(da);
    int nb = isnan(db);
    if (na || nb) return na ? (nb ? 0 : 1) : -1;
    if (da < db) return -1;
    if (da > db) return 1;
    return 0;
}

static TK_NOINLINE int64_t tk_vec_sort_f64(int64_t h) {
    TkArr* a = tk_arr_lookup(h);
    if (!a) return 0;
    if (a->len > 1) qsort(a->ptr, (size_t)a->len, sizeof(int64_t), tk_cmp_f64_bits);
    return a->len;
}

static TK_NOINLINE int64_t tk_vec_sort(int64_t h) {
    TkArr* a = tk_arr_lookup(h);
    if (!a) return 0;
    if (a->len > 1) qsort(a->ptr, (size_t)a->len, sizeof(int64_t), tk_cmp_i64);
    return a->len;
}

static inline int64_t tk_vec_pop(int64_t h) {
    TkArr* a = tk_arr_lookup(h);
    if (__builtin_expect(a && a->len > 0, 1)) return a->ptr[--a->len];
    return 0;
}

static TK_NOINLINE int64_t tk_vec_free(int64_t h) {
    if (!tk_arr_lookup(h)) return 0;
    tk_arr_free(h);
    return 1;
}

// --- Zero-Lock Generational Flat Open-Addressing `Map<i64, i64>` (`TkMap`) ---
// Interleaved 16-byte `{ key, val }` slots (4 slots per cache line, single `calloc`
// allocation with zero-page empty sentinel `0`, 1-multiply Fibonacci shift hash,
// and single-shift O(1) header slots for keys `0` and `INT64_MIN`).
#define TK_MAP_EMPTY 0LL
#define TK_MAP_TOMB  (-9223372036854775807LL - 1LL)

typedef struct {
    int64_t key;
    int64_t val;
} TkMapSlot;

typedef struct {
    TkMapSlot* slots;
    int64_t cap;
    int64_t len;
    int64_t used; // occupied + tombstones in `slots`
    int64_t grow_at;
    uint64_t mask;
    size_t mmap_len;
    uint32_t shift; // 64 - log2(cap)
    uint32_t gen;
    uint32_t alive;
    uint8_t has_empty_key;
    uint8_t has_tomb_key;
    uint8_t has_tombs;
    int64_t empty_key_val;
    int64_t tomb_key_val;
} TkMap;

static TK_TLS TkMap* tk_map_slots = NULL;
static TK_TLS uint32_t tk_map_slot_cap = 0;
static TK_TLS uint32_t tk_map_slot_used = 1;
static TK_TLS uint32_t* tk_map_free_list = NULL;
static TK_TLS uint32_t tk_map_free_len = 0;
static TK_TLS uint32_t tk_map_free_cap = 0;

TK_INLINE TkMap* tk_map_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    if (__builtin_expect(idx == 0 || idx >= tk_map_slot_used || !tk_map_slots, 0)) return NULL;
    TkMap* m = &tk_map_slots[idx];
    if (__builtin_expect(!m->alive || m->gen != gen, 0)) return NULL;
    return m;
}

TK_INLINE uint64_t tk_map_slot_idx(int64_t k, uint32_t shift) {
    return (((uint64_t)k) * 11400714819323198485ULL) >> shift;
}

static TK_COLD void tk_map_rehash(TkMap* m, int64_t new_cap) {
    if (new_cap < 16) new_cap = 16;
    if (new_cap > (1LL << 30)) { fprintf(stderr, "tektite: map limit exceeded\n"); exit(1); }
    size_t bytes = (size_t)new_cap * sizeof(TkMapSlot);
    size_t nmlen = 0;
    TkMapSlot* ns = (TkMapSlot*)tk_huge_mmap(bytes, &nmlen);
    if (!ns) {
        ns = (TkMapSlot*)calloc((size_t)new_cap, sizeof(TkMapSlot));
    }
    if (!ns) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    uint32_t shift = (uint32_t)(64 - __builtin_ctzll((uint64_t)new_cap));
    uint64_t mask = (uint64_t)(new_cap - 1);
    int64_t old_cap = m->cap;
    TkMapSlot* old_slots = m->slots;
    size_t old_mlen = m->mmap_len;
    for (int64_t i = 0; i < old_cap; i++) {
        int64_t k = old_slots[i].key;
        if (((uint64_t)k << 1) != 0ULL) {
            uint64_t pos = tk_map_slot_idx(k, shift);
            while (ns[pos].key != TK_MAP_EMPTY) pos = (pos + 1) & mask;
            ns[pos].key = k;
            ns[pos].val = old_slots[i].val;
        }
    }
#ifndef _WIN32
    if (old_mlen > 0) {
        munmap(old_slots, old_mlen);
    } else {
        free(old_slots);
    }
#else
    (void)old_mlen;
    free(old_slots);
#endif
    m->slots = ns;
    m->cap = new_cap;
    m->grow_at = (new_cap * 7) / 10;
    m->mask = mask;
    m->mmap_len = nmlen;
    m->shift = shift;
    m->has_tombs = 0;
    m->used = m->len - (int64_t)m->has_empty_key - (int64_t)m->has_tomb_key;
}

static TK_NOINLINE int64_t tk_map_with_capacity(int64_t cap) {
    uint32_t idx, gen;
    if (tk_map_free_len > 0) {
        idx = tk_map_free_list[--tk_map_free_len];
        gen = tk_map_slots[idx].gen;
        if (gen == 0) gen = tk_tls_init_gen();
    } else {
        if (tk_map_slot_used >= tk_map_slot_cap) {
            uint32_t ncap = tk_map_slot_cap ? (tk_map_slot_cap * 2U) : 128U;
            if (ncap <= tk_map_slot_cap || ncap > (1U << 24)) {
                fprintf(stderr, "tektite: map handle table exhausted\n");
                exit(1);
            }
            TkMap* ns = (TkMap*)realloc(tk_map_slots, (size_t)ncap * sizeof(TkMap));
            if (!ns) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
            memset(ns + tk_map_slot_cap, 0, (size_t)(ncap - tk_map_slot_cap) * sizeof(TkMap));
            tk_map_slots = ns;
            tk_map_slot_cap = ncap;
        }
        idx = tk_map_slot_used++;
        gen = tk_tls_init_gen();
    }
    TkMap* m = &tk_map_slots[idx];
    m->slots = NULL;
    m->cap = 0; m->len = 0; m->used = 0; m->grow_at = 0; m->mask = 0; m->mmap_len = 0; m->shift = 60;
    m->has_empty_key = 0; m->has_tomb_key = 0; m->has_tombs = 0;
    m->empty_key_val = 0; m->tomb_key_val = 0;
    int64_t capped = cap > (1LL << 28) ? (1LL << 28) : cap;
    int64_t need = (capped > 0) ? ((capped * 10) / 7 + 2) : 16;
    if (need > (1LL << 30)) need = (1LL << 30);
    int64_t target = 16;
    while (target < need && target < (1LL << 30)) target <<= 1;
    tk_map_rehash(m, target);
    m->gen = gen;
    m->alive = 1;
    tk_c11_live_handles++;
    return (int64_t)((((uint64_t)gen) << 32) | (uint64_t)idx);
}

static TK_NOINLINE int64_t tk_map_new(void) {
    return tk_map_with_capacity(8);
}

TK_INLINE int64_t tk_map_set_ptr(TkMap* m, int64_t k, int64_t v) {
    if (__builtin_expect(!m, 0)) return -1;
    if (__builtin_expect(((uint64_t)k << 1) == 0ULL, 0)) {
        if (k == TK_MAP_EMPTY) {
            if (!m->has_empty_key) { m->has_empty_key = 1; m->len++; }
            m->empty_key_val = v;
        } else {
            if (!m->has_tomb_key) { m->has_tomb_key = 1; m->len++; }
            m->tomb_key_val = v;
        }
        return m->len;
    }
    if (__builtin_expect(m->used + 1 >= m->grow_at, 0)) {
        int64_t table_len = m->len - (int64_t)m->has_empty_key - (int64_t)m->has_tomb_key;
        int64_t next_cap = (table_len * 2 >= m->cap) ? (m->cap * 2) : m->cap;
        tk_map_rehash(m, next_cap);
    }
    uint64_t mask = m->mask;
    uint64_t pos = tk_map_slot_idx(k, m->shift);
    TkMapSlot* slots = m->slots;
    if (__builtin_expect(!m->has_tombs, 1)) {
        for (;;) {
            int64_t sk = slots[pos].key;
            if (sk == TK_MAP_EMPTY) {
                slots[pos].key = k;
                slots[pos].val = v;
                m->len++;
                m->used++;
                return m->len;
            }
            if (sk == k) {
                slots[pos].val = v;
                return m->len;
            }
            pos = (pos + 1) & mask;
        }
    }
    int64_t first_tomb = -1;
    for (;;) {
        int64_t sk = slots[pos].key;
        if (sk == k) {
            slots[pos].val = v;
            return m->len;
        }
        if (sk == TK_MAP_EMPTY) {
            uint64_t dst = first_tomb >= 0 ? (uint64_t)first_tomb : pos;
            slots[dst].key = k;
            slots[dst].val = v;
            m->len++;
            if (first_tomb < 0) m->used++;
            return m->len;
        }
        if (sk == TK_MAP_TOMB && first_tomb < 0) first_tomb = (int64_t)pos;
        pos = (pos + 1) & mask;
    }
}

TK_INLINE int64_t tk_map_set(int64_t h, int64_t k, int64_t v) {
    return tk_map_set_ptr(tk_map_lookup(h), k, v);
}

TK_INLINE int64_t tk_map_get_ptr(const TkMap* m, int64_t k, int64_t def) {
    if (__builtin_expect(!m || m->len == 0, 0)) return def;
    if (__builtin_expect(((uint64_t)k << 1) == 0ULL, 0)) {
        if (k == TK_MAP_EMPTY) return m->has_empty_key ? m->empty_key_val : def;
        return m->has_tomb_key ? m->tomb_key_val : def;
    }
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t pos = tk_map_slot_idx(k, m->shift);
    const TkMapSlot* slots = m->slots;
    for (;;) {
        int64_t sk = slots[pos].key;
        if (sk == k) return slots[pos].val;
        if (sk == TK_MAP_EMPTY) return def;
        pos = (pos + 1) & mask;
    }
}

TK_INLINE int64_t tk_map_get(int64_t h, int64_t k, int64_t def) {
    return tk_map_get_ptr(tk_map_lookup(h), k, def);
}

TK_INLINE int64_t tk_map_has_ptr(const TkMap* m, int64_t k) {
    if (__builtin_expect(!m || m->len == 0, 0)) return 0;
    if (__builtin_expect(((uint64_t)k << 1) == 0ULL, 0)) {
        if (k == TK_MAP_EMPTY) return m->has_empty_key ? 1 : 0;
        return m->has_tomb_key ? 1 : 0;
    }
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t pos = tk_map_slot_idx(k, m->shift);
    const TkMapSlot* slots = m->slots;
    for (;;) {
        int64_t sk = slots[pos].key;
        if (sk == k) return 1;
        if (sk == TK_MAP_EMPTY) return 0;
        pos = (pos + 1) & mask;
    }
}

TK_INLINE int64_t tk_map_has(int64_t h, int64_t k) {
    return tk_map_has_ptr(tk_map_lookup(h), k);
}

TK_INLINE int64_t tk_map_del(int64_t h, int64_t k) {
    TkMap* m = tk_map_lookup(h);
    if (__builtin_expect(!m || m->len == 0, 0)) return 0;
    if (__builtin_expect(((uint64_t)k << 1) == 0ULL, 0)) {
        if (k == TK_MAP_EMPTY) {
            if (!m->has_empty_key) return 0;
            m->has_empty_key = 0; m->len--; return 1;
        }
        if (!m->has_tomb_key) return 0;
        m->has_tomb_key = 0; m->len--; return 1;
    }
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t pos = tk_map_slot_idx(k, m->shift);
    TkMapSlot* slots = m->slots;
    for (;;) {
        int64_t sk = slots[pos].key;
        if (sk == k) {
            slots[pos].key = TK_MAP_TOMB;
            m->len--;
            m->has_tombs = 1;
            return 1;
        }
        if (sk == TK_MAP_EMPTY) return 0;
        pos = (pos + 1) & mask;
    }
}

static inline int64_t tk_map_len(int64_t h) {
    TkMap* m = tk_map_lookup(h);
    return m ? m->len : 0;
}

static TK_NOINLINE int64_t tk_map_free(int64_t h) {
    TkMap* m = tk_map_lookup(h);
    if (!m) return 0;
#ifndef _WIN32
    if (m->mmap_len > 0) {
        munmap(m->slots, m->mmap_len);
    } else {
        free(m->slots);
    }
#else
    free(m->slots);
#endif
    m->slots = NULL;
    m->cap = 0; m->len = 0; m->used = 0; m->grow_at = 0; m->mask = 0; m->mmap_len = 0;
    m->has_empty_key = 0; m->has_tomb_key = 0; m->has_tombs = 0;
    m->alive = 0;
    m->gen = (m->gen + 1U) ? (m->gen + 1U) : 1U;
    tk_c11_live_handles--;
    uint32_t idx = (uint32_t)((uint64_t)h & 0xFFFFFFFFULL);
    if (tk_map_free_len >= tk_map_free_cap) {
        uint32_t ncap = tk_map_free_cap ? (tk_map_free_cap * 2U) : 128U;
        uint32_t* nf = (uint32_t*)realloc(tk_map_free_list, (size_t)ncap * sizeof(uint32_t));
        if (nf) { tk_map_free_list = nf; tk_map_free_cap = ncap; }
    }
    if (tk_map_free_len < tk_map_free_cap) tk_map_free_list[tk_map_free_len++] = idx;
    return 1;
}

typedef struct {
    int64_t* restrict data;
    int64_t len;
    int64_t cap;
    int64_t nfields;
    size_t mmap_len;
    uint32_t gen;
    uint32_t alive;
} TkSoa;

static TK_TLS TkSoa* tk_soa_slots = NULL;
static TK_TLS uint32_t tk_soa_slot_cap = 0;
static TK_TLS uint32_t tk_soa_slot_used = 1;
static TK_TLS uint32_t* tk_soa_free_list = NULL;
static TK_TLS uint32_t tk_soa_free_len = 0;
static TK_TLS uint32_t tk_soa_free_cap = 0;

TK_INLINE TkSoa* tk_soa_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    if (__builtin_expect(idx == 0 || idx >= tk_soa_slot_used || !tk_soa_slots, 0)) return NULL;
    TkSoa* s = &tk_soa_slots[idx];
    if (__builtin_expect(!s->alive || s->gen != gen, 0)) return NULL;
    return s;
}

static TK_NOINLINE void tk_soa_grow(TkSoa* s, int64_t need) {
    if (need < 0 || need > (1LL << 32)) { fprintf(stderr, "tektite: soa allocation limit exceeded\n"); exit(1); }
    int64_t ncap = s->cap > 0 ? s->cap : 16;
    while (ncap < need) {
        int64_t next = ncap * 2;
        if (next <= ncap) { ncap = need; break; }
        ncap = next;
    }
    int64_t nf = s->nfields;
    size_t nbytes = (size_t)nf * (size_t)ncap * sizeof(int64_t);
    size_t nmlen = 0;
    int64_t* nd = (int64_t*)tk_huge_mmap(nbytes, &nmlen);
    if (!nd) nd = (int64_t*)malloc(nbytes);
    if (!nd) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    if (s->len > 0 && s->data) {
        for (int64_t k = 0; k < nf; k++) {
            memcpy(nd + k * ncap, s->data + k * s->cap, (size_t)s->len * sizeof(int64_t));
        }
    }
#ifndef _WIN32
    if (s->mmap_len > 0) {
        munmap(s->data, s->mmap_len);
    } else {
        free(s->data);
    }
#else
    free(s->data);
#endif
    s->data = nd;
    s->cap = ncap;
    s->mmap_len = nmlen;
}

static TK_NOINLINE int64_t tk_soa_new(int64_t nfields, int64_t cap) {
    if (nfields < 1 || nfields > 4 || cap > (1LL << 32)) {
        fprintf(stderr, "tektite: soa allocation limit exceeded\n");
        exit(1);
    }
    int64_t c = cap > 16 ? cap : 16;
    size_t nbytes = (size_t)nfields * (size_t)c * sizeof(int64_t);
    size_t mlen = 0;
    int64_t* p = (int64_t*)tk_huge_mmap(nbytes, &mlen);
    if (!p) p = (int64_t*)malloc(nbytes);
    if (!p) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    uint32_t idx;
    uint32_t gen;
    if (tk_soa_free_len > 0) {
        idx = tk_soa_free_list[--tk_soa_free_len];
        gen = tk_soa_slots[idx].gen;
        if (gen == 0) gen = tk_tls_init_gen();
    } else {
        if (tk_soa_slot_used >= tk_soa_slot_cap) {
            uint32_t ncap = tk_soa_slot_cap ? (tk_soa_slot_cap * 2U) : 64U;
            if (ncap <= tk_soa_slot_cap || ncap > (1U << 24)) {
                fprintf(stderr, "tektite: soa handle table exhausted\n");
                exit(1);
            }
            TkSoa* ns = (TkSoa*)realloc(tk_soa_slots, (size_t)ncap * sizeof(TkSoa));
            if (!ns) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
            memset(ns + tk_soa_slot_cap, 0, (size_t)(ncap - tk_soa_slot_cap) * sizeof(TkSoa));
            tk_soa_slots = ns;
            tk_soa_slot_cap = ncap;
        }
        idx = tk_soa_slot_used++;
        gen = tk_tls_init_gen();
    }
    TkSoa* s = &tk_soa_slots[idx];
    s->data = p;
    s->len = 0;
    s->cap = c;
    s->nfields = nfields;
    s->mmap_len = mlen;
    s->gen = gen;
    s->alive = 1;
    tk_c11_live_handles++;
    return (int64_t)((((uint64_t)gen) << 32) | (uint64_t)idx);
}

TK_INLINE int64_t tk_soa_push1_ptr(TkSoa* restrict s, int64_t f0) {
    if (__builtin_expect(!s, 0)) return 0;
    if (__builtin_expect(s->len >= s->cap, 0)) tk_soa_grow(s, s->len + 1);
    int64_t idx = s->len++;
    s->data[idx] = f0;
    return idx + 1;
}

TK_INLINE int64_t tk_soa_push2_ptr(TkSoa* restrict s, int64_t f0, int64_t f1) {
    if (__builtin_expect(!s || s->nfields < 2, 0)) return 0;
    if (__builtin_expect(s->len >= s->cap, 0)) tk_soa_grow(s, s->len + 1);
    int64_t idx = s->len++;
    int64_t cap = s->cap;
    int64_t* restrict d = s->data;
    d[idx] = f0;
    d[cap + idx] = f1;
    return idx + 1;
}

TK_INLINE int64_t tk_soa_push3_ptr(TkSoa* restrict s, int64_t f0, int64_t f1, int64_t f2) {
    if (__builtin_expect(!s || s->nfields < 3, 0)) return 0;
    if (__builtin_expect(s->len >= s->cap, 0)) tk_soa_grow(s, s->len + 1);
    int64_t idx = s->len++;
    int64_t cap = s->cap;
    int64_t* restrict d = s->data;
    d[idx] = f0;
    d[cap + idx] = f1;
    d[2 * cap + idx] = f2;
    return idx + 1;
}

TK_INLINE int64_t tk_soa_push4_ptr(TkSoa* restrict s, int64_t f0, int64_t f1, int64_t f2, int64_t f3) {
    if (__builtin_expect(!s || s->nfields < 4, 0)) return 0;
    if (__builtin_expect(s->len >= s->cap, 0)) tk_soa_grow(s, s->len + 1);
    int64_t idx = s->len++;
    int64_t cap = s->cap;
    int64_t* restrict d = s->data;
    d[idx] = f0;
    d[cap + idx] = f1;
    d[2 * cap + idx] = f2;
    d[3 * cap + idx] = f3;
    return idx + 1;
}

TK_INLINE int64_t tk_soa_push1(int64_t h, int64_t f0) { return tk_soa_push1_ptr(tk_soa_lookup(h), f0); }
TK_INLINE int64_t tk_soa_push2(int64_t h, int64_t f0, int64_t f1) { return tk_soa_push2_ptr(tk_soa_lookup(h), f0, f1); }
TK_INLINE int64_t tk_soa_push3(int64_t h, int64_t f0, int64_t f1, int64_t f2) { return tk_soa_push3_ptr(tk_soa_lookup(h), f0, f1, f2); }
TK_INLINE int64_t tk_soa_push4(int64_t h, int64_t f0, int64_t f1, int64_t f2, int64_t f3) { return tk_soa_push4_ptr(tk_soa_lookup(h), f0, f1, f2, f3); }

TK_INLINE int64_t tk_soa_get(int64_t h, int64_t col, int64_t idx) {
    TkSoa* s = tk_soa_lookup(h);
    if (__builtin_expect(s && (uint64_t)col < (uint64_t)s->nfields && (uint64_t)idx < (uint64_t)s->len, 1)) {
        return s->data[col * s->cap + idx];
    }
    return 0;
}

TK_INLINE int64_t tk_soa_len(int64_t h) {
    TkSoa* s = tk_soa_lookup(h);
    return s ? s->len : 0;
}

static TK_NOINLINE int64_t tk_soa_free(int64_t h) {
    TkSoa* s = tk_soa_lookup(h);
    if (!s) return 0;
#ifndef _WIN32
    if (s->mmap_len > 0) {
        munmap(s->data, s->mmap_len);
    } else {
        free(s->data);
    }
#else
    free(s->data);
#endif
    s->data = NULL;
    s->len = 0; s->cap = 0; s->nfields = 0; s->mmap_len = 0;
    s->alive = 0;
    s->gen = (s->gen + 1U) ? (s->gen + 1U) : 1U;
    tk_c11_live_handles--;
    uint32_t idx = (uint32_t)((uint64_t)h & 0xFFFFFFFFULL);
    if (tk_soa_free_len >= tk_soa_free_cap) {
        uint32_t ncap = tk_soa_free_cap ? (tk_soa_free_cap * 2U) : 64U;
        uint32_t* nf = (uint32_t*)realloc(tk_soa_free_list, (size_t)ncap * sizeof(uint32_t));
        if (nf) { tk_soa_free_list = nf; tk_soa_free_cap = ncap; }
    }
    if (tk_soa_free_len < tk_soa_free_cap) tk_soa_free_list[tk_soa_free_len++] = idx;
    return 1;
}

// --- Zero-Lock Generational Content-Hashed `Map<Str, V>` (`TkSKeyMap`) ---
// Hashes and compares string keys by exact UTF-8 byte content (works identically under
// `TK_NATIVE_STR` zero-runtime arena AND `TK_HAS_RT_DROP` core/full runtime, and copies key
// bytes into SSO/heap slots so keys survive `str_arena_reset` safely!).
typedef struct {
    uint64_t hash;
    uint32_t len;
    uint8_t state; // 0 = empty, 1 = occupied, 2 = tombstone
    uint8_t is_heap;
    union {
        uint8_t inl[24];
        uint8_t* ptr;
    } key;
    int64_t val;
} TkSKeySlot;

typedef struct {
    TkSKeySlot* slots;
    int64_t cap;
    int64_t len;
    int64_t used;
    uint32_t gen;
    uint32_t alive;
} TkSKeyMap;

static TK_TLS TkSKeyMap* tk_skey_slots = NULL;
static TK_TLS uint32_t tk_skey_slot_cap = 0;
static TK_TLS uint32_t tk_skey_slot_used = 1;
static TK_TLS uint32_t* tk_skey_free_list = NULL;
static TK_TLS uint32_t tk_skey_free_len = 0;
static TK_TLS uint32_t tk_skey_free_cap = 0;

TK_INLINE TkSKeyMap* tk_skeymap_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    if (__builtin_expect(idx == 0 || idx >= tk_skey_slot_used || !tk_skey_slots, 0)) return NULL;
    TkSKeyMap* m = &tk_skey_slots[idx];
    if (__builtin_expect(!m->alive || m->gen != gen, 0)) return NULL;
    return m;
}

static inline uint64_t tk_skey_hash(const uint8_t* p, uint32_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (uint32_t i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h ? h : 1ULL;
}

static inline const uint8_t* tk_skey_slot_bytes(const TkSKeySlot* s) {
    return s->is_heap ? s->key.ptr : s->key.inl;
}

static inline void tk_skey_slot_free_key(TkSKeySlot* s) {
    if (s->is_heap && s->key.ptr) {
        free(s->key.ptr);
        s->key.ptr = NULL;
        s->is_heap = 0;
    }
}

static inline void tk_skey_slot_set_key(TkSKeySlot* s, const uint8_t* p, uint32_t len, uint64_t hash) {
    s->hash = hash;
    s->len = len;
    s->state = 1;
    if (len <= 24U) {
        s->is_heap = 0;
        if (len > 0) memcpy(s->key.inl, p, len);
    } else {
        uint8_t* cp = (uint8_t*)malloc(len);
        if (!cp) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
        memcpy(cp, p, len);
        s->is_heap = 1;
        s->key.ptr = cp;
    }
}

static inline const uint8_t* tk_skey_fetch_bytes(int64_t str_id, uint8_t stack_buf[256], uint8_t** heap_out, uint32_t* len_out) {
    *heap_out = NULL;
#ifdef TK_NATIVE_STR
    (void)stack_buf;
    int64_t n = 0;
    const uint8_t* p = tk_cstr_ptr(str_id, &n);
    *len_out = n > 0 ? (uint32_t)n : 0U;
    return p ? p : (const uint8_t*)"";
#elif defined(TK_HAS_RT_DROP)
    int64_t n = tk_rt_str_copy_to_buf(str_id, NULL, 0);
    if (n <= 0) { *len_out = 0U; return (const uint8_t*)""; }
    *len_out = (uint32_t)n;
    if (n <= 256) {
        tk_rt_str_copy_to_buf(str_id, stack_buf, n);
        return stack_buf;
    }
    uint8_t* hb = (uint8_t*)malloc((size_t)n);
    if (!hb) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    tk_rt_str_copy_to_buf(str_id, hb, n);
    *heap_out = hb;
    return hb;
#else
    (void)str_id; (void)stack_buf; *len_out = 0U; return (const uint8_t*)"";
#endif
}

static TK_NOINLINE void tk_skeymap_rehash(TkSKeyMap* m, int64_t new_cap) {
    if (new_cap < 16) new_cap = 16;
    if (new_cap > (1LL << 28)) { fprintf(stderr, "tektite: map limit exceeded\n"); exit(1); }
    TkSKeySlot* ns = (TkSKeySlot*)calloc((size_t)new_cap, sizeof(TkSKeySlot));
    if (!ns) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    uint64_t mask = (uint64_t)(new_cap - 1);
    for (int64_t i = 0; i < m->cap; i++) {
        if (m->slots[i].state == 1) {
            uint64_t pos = m->slots[i].hash & mask;
            while (ns[pos].state != 0) pos = (pos + 1) & mask;
            ns[pos] = m->slots[i];
        }
    }
    free(m->slots);
    m->slots = ns;
    m->cap = new_cap;
    m->used = m->len;
}

static TK_NOINLINE int64_t tk_skeymap_with_capacity(int64_t cap) {
    uint32_t idx, gen;
    if (tk_skey_free_len > 0) {
        idx = tk_skey_free_list[--tk_skey_free_len];
        gen = tk_skey_slots[idx].gen;
        if (gen == 0) gen = tk_tls_init_gen();
    } else {
        if (tk_skey_slot_used >= tk_skey_slot_cap) {
            uint32_t ncap = tk_skey_slot_cap ? (tk_skey_slot_cap * 2U) : 64U;
            if (ncap <= tk_skey_slot_cap || ncap > (1U << 24)) {
                fprintf(stderr, "tektite: skey map handle table exhausted\n");
                exit(1);
            }
            TkSKeyMap* ns = (TkSKeyMap*)realloc(tk_skey_slots, (size_t)ncap * sizeof(TkSKeyMap));
            if (!ns) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
            memset(ns + tk_skey_slot_cap, 0, (size_t)(ncap - tk_skey_slot_cap) * sizeof(TkSKeyMap));
            tk_skey_slots = ns;
            tk_skey_slot_cap = ncap;
        }
        idx = tk_skey_slot_used++;
        gen = tk_tls_init_gen();
    }
    int64_t capped = cap > (1LL << 27) ? (1LL << 27) : cap;
    int64_t need = capped > 0 ? (capped * 2) : 16;
    int64_t p2 = 16;
    while (p2 < need && p2 < (1LL << 28)) p2 <<= 1;
    TkSKeyMap* m = &tk_skey_slots[idx];
    m->slots = (TkSKeySlot*)calloc((size_t)p2, sizeof(TkSKeySlot));
    if (!m->slots) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    m->cap = p2;
    m->len = 0;
    m->used = 0;
    m->gen = gen;
    m->alive = 1;
    tk_c11_live_handles++;
    return (int64_t)((((uint64_t)gen) << 32) | (uint64_t)idx);
}

static TK_NOINLINE int64_t tk_skeymap_new(void) {
    return tk_skeymap_with_capacity(16);
}

static TK_NOINLINE int64_t tk_skeymap_set(int64_t h, int64_t key_id, int64_t val) {
    TkSKeyMap* m = tk_skeymap_lookup(h);
    if (!m) return 0;
    if ((m->used + 1) * 10 >= m->cap * 7) {
        tk_skeymap_rehash(m, m->len * 2 >= m->cap ? m->cap * 2 : m->cap);
    }
    uint8_t sbuf[256];
    uint8_t* hbuf = NULL;
    uint32_t klen = 0;
    const uint8_t* kp = tk_skey_fetch_bytes(key_id, sbuf, &hbuf, &klen);
    uint64_t kh = tk_skey_hash(kp, klen);
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t pos = kh & mask;
    int64_t first_tomb = -1;
    for (;;) {
        TkSKeySlot* s = &m->slots[pos];
        if (s->state == 0) {
            TkSKeySlot* dst = (first_tomb >= 0) ? &m->slots[first_tomb] : s;
            if (first_tomb < 0) m->used++;
            tk_skey_slot_set_key(dst, kp, klen, kh);
            dst->val = val;
            m->len++;
            if (hbuf) free(hbuf);
            return m->len;
        }
        if (s->state == 2) {
            if (first_tomb < 0) first_tomb = (int64_t)pos;
        } else if (s->hash == kh && s->len == klen && (klen == 0 || memcmp(tk_skey_slot_bytes(s), kp, klen) == 0)) {
            s->val = val;
            if (hbuf) free(hbuf);
            return m->len;
        }
        pos = (pos + 1) & mask;
    }
}

static TK_NOINLINE int64_t tk_skeymap_get(int64_t h, int64_t key_id) {
    TkSKeyMap* m = tk_skeymap_lookup(h);
    if (!m || m->len == 0) return 0;
    uint8_t sbuf[256];
    uint8_t* hbuf = NULL;
    uint32_t klen = 0;
    const uint8_t* kp = tk_skey_fetch_bytes(key_id, sbuf, &hbuf, &klen);
    uint64_t kh = tk_skey_hash(kp, klen);
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t pos = kh & mask;
    for (;;) {
        TkSKeySlot* s = &m->slots[pos];
        if (s->state == 0) { if (hbuf) free(hbuf); return 0; }
        if (s->state == 1 && s->hash == kh && s->len == klen && (klen == 0 || memcmp(tk_skey_slot_bytes(s), kp, klen) == 0)) {
            int64_t v = s->val;
            if (hbuf) free(hbuf);
            return v;
        }
        pos = (pos + 1) & mask;
    }
}

static TK_NOINLINE int64_t tk_skeymap_has(int64_t h, int64_t key_id) {
    TkSKeyMap* m = tk_skeymap_lookup(h);
    if (!m || m->len == 0) return 0;
    uint8_t sbuf[256];
    uint8_t* hbuf = NULL;
    uint32_t klen = 0;
    const uint8_t* kp = tk_skey_fetch_bytes(key_id, sbuf, &hbuf, &klen);
    uint64_t kh = tk_skey_hash(kp, klen);
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t pos = kh & mask;
    for (;;) {
        TkSKeySlot* s = &m->slots[pos];
        if (s->state == 0) { if (hbuf) free(hbuf); return 0; }
        if (s->state == 1 && s->hash == kh && s->len == klen && (klen == 0 || memcmp(tk_skey_slot_bytes(s), kp, klen) == 0)) {
            if (hbuf) free(hbuf);
            return 1;
        }
        pos = (pos + 1) & mask;
    }
}

static TK_NOINLINE int64_t tk_skeymap_del(int64_t h, int64_t key_id) {
    TkSKeyMap* m = tk_skeymap_lookup(h);
    if (!m || m->len == 0) return 0;
    uint8_t sbuf[256];
    uint8_t* hbuf = NULL;
    uint32_t klen = 0;
    const uint8_t* kp = tk_skey_fetch_bytes(key_id, sbuf, &hbuf, &klen);
    uint64_t kh = tk_skey_hash(kp, klen);
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t pos = kh & mask;
    for (;;) {
        TkSKeySlot* s = &m->slots[pos];
        if (s->state == 0) { if (hbuf) free(hbuf); return 0; }
        if (s->state == 1 && s->hash == kh && s->len == klen && (klen == 0 || memcmp(tk_skey_slot_bytes(s), kp, klen) == 0)) {
            tk_skey_slot_free_key(s);
            s->state = 2;
            m->len--;
            if (hbuf) free(hbuf);
            return 1;
        }
        pos = (pos + 1) & mask;
    }
}

static inline int64_t tk_skeymap_len(int64_t h) {
    TkSKeyMap* m = tk_skeymap_lookup(h);
    return m ? m->len : 0;
}

static TK_NOINLINE int64_t tk_skeymap_free(int64_t h) {
    TkSKeyMap* m = tk_skeymap_lookup(h);
    if (!m) return 0;
    for (int64_t i = 0; i < m->cap; i++) {
        if (m->slots[i].state == 1) tk_skey_slot_free_key(&m->slots[i]);
    }
    free(m->slots);
    m->slots = NULL; m->cap = 0; m->len = 0; m->used = 0;
    m->alive = 0;
    m->gen = (m->gen + 1U) ? (m->gen + 1U) : 1U;
    tk_c11_live_handles--;
    uint32_t idx = (uint32_t)((uint64_t)h & 0xFFFFFFFFULL);
    if (tk_skey_free_len >= tk_skey_free_cap) {
        uint32_t ncap = tk_skey_free_cap ? (tk_skey_free_cap * 2U) : 64U;
        uint32_t* nf = (uint32_t*)realloc(tk_skey_free_list, (size_t)ncap * sizeof(uint32_t));
        if (nf) { tk_skey_free_list = nf; tk_skey_free_cap = ncap; }
    }
    if (tk_skey_free_len < tk_skey_free_cap) tk_skey_free_list[tk_skey_free_len++] = idx;
    return 1;
}

static TK_NOINLINE int64_t tk_drop_handle(int64_t kind, int64_t id) {
    if (id == 0) return 0;
    switch (kind) {
        case 1: return tk_vec_free(id);
        case 2: return tk_map_free(id);
        case 4: return tk_obj_free(id);
        case 5: return tk_enum_free(id);
        case 8: return tk_buf_free(id);
        case 9: return tk_arr_free(id);
        case 10: return tk_skeymap_free(id);
        case 11: return tk_soa_free(id);
#ifdef TK_HAS_RT_DROP
        default: return tk_rt_drop_handle(kind, id);
#else
        default: return 0;
#endif
    }
}

static TK_NOINLINE int64_t tk_live_handles(void) {
#ifdef TK_HAS_RT_DROP
    return tk_c11_live_handles + tk_rt_live_handles();
#else
    return tk_c11_live_handles;
#endif
}

#define TK_HAS_COMPOSITE 1
static TK_NOINLINE void tk_composite_tls_cleanup(void) {
    if (tk_obj_slots) {
        for (uint32_t i = 1; i < tk_obj_slot_used; i++) {
            if (tk_obj_slots[i].alive && tk_obj_slots[i].ext) free(tk_obj_slots[i].ext);
        }
        free(tk_obj_slots); tk_obj_slots = NULL; tk_obj_slot_cap = 0; tk_obj_slot_used = 1;
    }
    if (tk_obj_free_list) { free(tk_obj_free_list); tk_obj_free_list = NULL; tk_obj_free_len = 0; tk_obj_free_cap = 0; }
    if (tk_enum_slots) { free(tk_enum_slots); tk_enum_slots = NULL; tk_enum_slot_cap = 0; tk_enum_slot_used = 1; }
    if (tk_enum_free_list) { free(tk_enum_free_list); tk_enum_free_list = NULL; tk_enum_free_len = 0; tk_enum_free_cap = 0; }
    if (tk_map_slots) {
        for (uint32_t i = 1; i < tk_map_slot_used; i++) {
            if (tk_map_slots[i].alive && tk_map_slots[i].slots) free(tk_map_slots[i].slots);
        }
        free(tk_map_slots); tk_map_slots = NULL; tk_map_slot_cap = 0; tk_map_slot_used = 1;
    }
    if (tk_map_free_list) { free(tk_map_free_list); tk_map_free_list = NULL; tk_map_free_len = 0; tk_map_free_cap = 0; }
    if (tk_soa_slots) {
        for (uint32_t i = 1; i < tk_soa_slot_used; i++) {
            if (tk_soa_slots[i].alive && tk_soa_slots[i].data) {
#ifndef _WIN32
                if (tk_soa_slots[i].mmap_len > 0) munmap(tk_soa_slots[i].data, tk_soa_slots[i].mmap_len);
                else free(tk_soa_slots[i].data);
#else
                free(tk_soa_slots[i].data);
#endif
            }
        }
        free(tk_soa_slots); tk_soa_slots = NULL; tk_soa_slot_cap = 0; tk_soa_slot_used = 1;
    }
    if (tk_soa_free_list) { free(tk_soa_free_list); tk_soa_free_list = NULL; tk_soa_free_len = 0; tk_soa_free_cap = 0; }
    if (tk_skey_slots) {
        for (uint32_t i = 1; i < tk_skey_slot_used; i++) {
            if (tk_skey_slots[i].alive && tk_skey_slots[i].slots) {
                for (int64_t j = 0; j < tk_skey_slots[i].cap; j++) {
                    if (tk_skey_slots[i].slots[j].state == 1) tk_skey_slot_free_key(&tk_skey_slots[i].slots[j]);
                }
                free(tk_skey_slots[i].slots);
            }
        }
        free(tk_skey_slots); tk_skey_slots = NULL; tk_skey_slot_cap = 0; tk_skey_slot_used = 1;
    }
    if (tk_skey_free_list) { free(tk_skey_free_list); tk_skey_free_list = NULL; tk_skey_free_len = 0; tk_skey_free_cap = 0; }
}
