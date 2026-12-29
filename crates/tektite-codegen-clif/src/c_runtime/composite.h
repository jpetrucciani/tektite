
// ============================================================================
// Zero-Lock Generational C11 Composite Types: struct (TkObj), enum (TkEnum),
// Vec<i64> (TkArr-backed), Map<i64,i64> (16-way SIMD SwissTable), & RAII drop
// ============================================================================

#ifndef TK_COMPOSITE_SELECTIVE
#define TK_NEED_OBJ 1
#define TK_NEED_ENUM 1
#define TK_NEED_VEC 1
#define TK_NEED_MAP 1
#define TK_NEED_SOA 1
#define TK_NEED_SKEYMAP 1
#endif

#ifdef TK_NEED_OBJ
// --- Zero-Lock Generational Struct (`TkObj`) with inline 8-field SBO (zero malloc!) ---
typedef struct {
    int64_t inline_fields[8];
    int64_t* ext;
    int64_t len;
#ifdef TK_MT
    _Atomic uint64_t state;
#else
    uint32_t gen;
    uint32_t alive;
#endif
} TkObj;

#ifdef TK_MT
typedef struct {
    TkObj* _Atomic chunks[1024];
    _Atomic uint32_t used;
    uint32_t cap;
    _Atomic uint32_t remote_free_head;
} TkMtObjTable;
TK_GLOBAL(TK_TLS uint64_t tk_obj_local_gen, 1ULL);
TK_GLOBAL(_Atomic uint64_t tk_obj_cross_gen, 0ULL);
TK_GLOBAL_NOINIT(TkMtObjTable* _Atomic tk_mt_obj_tables[4096]);
TK_GLOBAL(TK_TLS TkMtObjTable* tk_tls_obj_tbl, NULL);

TK_TINY_INLINE uint64_t tk_obj_table_gen_load(void) {
    return tk_obj_local_gen + atomic_load_explicit(&tk_obj_cross_gen, memory_order_acquire);
}
static inline void tk_obj_table_gen_bump_local(void) { tk_obj_local_gen++; }
static inline void tk_obj_table_gen_bump_cross(void) {
    atomic_fetch_add_explicit(&tk_obj_cross_gen, 1ULL, memory_order_release);
}
static TK_NOINLINE void tk_mt_obj_retire(void* p, uint32_t* free_head) {
    TkMtObjTable* tbl = (TkMtObjTable*)p;
    uint32_t rhead = atomic_exchange_explicit(&tbl->remote_free_head, 0U, memory_order_acquire);
    if (rhead != 0U) {
        if (*free_head == 0U) {
            *free_head = rhead;
        } else {
            uint32_t tail = rhead;
            for (;;) {
                TkObj* chunk = atomic_load_explicit(&tbl->chunks[tail >> 10], memory_order_relaxed);
                TkObj* to = &chunk[tail & 1023U];
                uint32_t nxt = (uint32_t)to->len;
                if (nxt == 0U) { to->len = (int64_t)(*free_head); break; }
                tail = nxt;
            }
            *free_head = rhead;
        }
    }
}
static TK_NOINLINE void tk_mt_obj_shutdown(uint32_t tid, void* p) {
    TkMtObjTable* tbl = (TkMtObjTable*)p;
    if (tid > 0U && tid < 4096U) {
        atomic_store_explicit(&tk_mt_obj_tables[tid], NULL, memory_order_release);
    }
    uint32_t used = atomic_load_explicit(&tbl->used, memory_order_relaxed);
    uint32_t nchunks = (used + 1023U) >> 10;
    if (nchunks > 1024U) nchunks = 1024U;
    for (uint32_t c = 0; c < nchunks; c++) {
        TkObj* chunk = atomic_load_explicit(&tbl->chunks[c], memory_order_relaxed);
        if (!chunk) continue;
        uint32_t start = (c == 0U) ? 1U : 0U;
        uint32_t end = ((c + 1U) << 10) <= used ? 1024U : (used & 1023U);
        for (uint32_t j = start; j < end; j++) {
            uint64_t ost = atomic_load_explicit(&chunk[j].state, memory_order_relaxed);
            if (((uint32_t)ost) != 0U && chunk[j].ext) free(chunk[j].ext);
        }
        free(chunk);
    }
    free(tbl);
}
static TK_NOINLINE TkMtObjTable* tk_mt_ensure_obj_tbl(void) {
    if (__builtin_expect(tk_tls_obj_tbl != NULL, 1)) return tk_tls_obj_tbl;
    TkMtThreadState* st = tk_mt_ensure_state();
    if (st->comp_tbl[0]) {
        tk_tls_obj_tbl = (TkMtObjTable*)st->comp_tbl[0];
        return tk_tls_obj_tbl;
    }
    TkMtObjTable* tbl = (TkMtObjTable*)calloc(1, sizeof(TkMtObjTable));
    if (!tbl) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    atomic_init(&tbl->used, 1U);
    atomic_init(&tbl->remote_free_head, 0U);
    tbl->cap = 0U;
    st->comp_tbl[0] = tbl;
    st->comp_retire_fn[0] = tk_mt_obj_retire;
    st->comp_shutdown_fn[0] = tk_mt_obj_shutdown;
    tk_tls_obj_tbl = tbl;
    atomic_store_explicit(&tk_mt_obj_tables[st->tid], tbl, memory_order_release);
    return tbl;
}

static inline TkObj* tk_obj_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    uint32_t owner_tid = gen >> 20;
    if (__builtin_expect(idx == 0U || owner_tid == 0U || owner_tid >= 4096U, 0)) return NULL;
    TkMtObjTable* tbl = __builtin_expect(owner_tid == tk_tls_tid && tk_tls_obj_tbl != NULL, 1)
        ? tk_tls_obj_tbl
        : atomic_load_explicit(&tk_mt_obj_tables[owner_tid], memory_order_acquire);
    if (__builtin_expect(!tbl || idx >= atomic_load_explicit(&tbl->used, memory_order_acquire), 0)) return NULL;
    uint32_t cidx = idx >> 10;
    if (__builtin_expect(cidx >= 1024U, 0)) return NULL;
    TkObj* chunk = atomic_load_explicit(&tbl->chunks[cidx], memory_order_acquire);
    if (__builtin_expect(!chunk, 0)) return NULL;
    TkObj* o = &chunk[idx & 1023U];
    if (__builtin_expect(atomic_load_explicit(&o->state, memory_order_acquire) != ((((uint64_t)gen) << 32) | 1ULL), 0)) return NULL;
    return o;
}

static TK_COLD TkObj* tk_obj_lookup_cold(int64_t h) { return tk_obj_lookup(h); }

static TK_NOINLINE int64_t tk_obj_new(int64_t nfields) {
    int64_t n = nfields < 0 ? 0 : (nfields > 256 ? 256 : nfields);
    TkMtObjTable* tbl = tk_mt_ensure_obj_tbl();
    TkMtThreadState* st = tk_tls_state;
    uint32_t idx, gen;
    TkObj* o;
    int is_new = 0;
    uint32_t cur = 0U;
    if (st->comp_free_head[0] == 0U &&
        atomic_load_explicit(&tbl->remote_free_head, memory_order_relaxed) != 0U) {
        st->comp_free_head[0] = atomic_exchange_explicit(&tbl->remote_free_head, 0U, memory_order_acquire);
    }
    if (st->comp_free_head[0] != 0U) {
        idx = st->comp_free_head[0];
        TkObj* chunk = atomic_load_explicit(&tbl->chunks[idx >> 10], memory_order_relaxed);
        o = &chunk[idx & 1023U];
        st->comp_free_head[0] = (uint32_t)o->len;
        gen = (uint32_t)(atomic_load_explicit(&o->state, memory_order_relaxed) >> 32);
        if ((gen >> 20) != tk_tls_tid || (gen & 0xFFFFFU) == 0U) gen = tk_tls_tid_prefix;
    } else {
        cur = atomic_load_explicit(&tbl->used, memory_order_relaxed);
        if (cur >= tbl->cap) {
            uint32_t cidx = cur >> 10;
            if (cidx >= 1024U) {
                fprintf(stderr, "tektite: struct handle table exhausted\n");
                exit(1);
            }
            TkObj* nchunk = (TkObj*)calloc(1024U, sizeof(TkObj));
            if (!nchunk) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
            atomic_store_explicit(&tbl->chunks[cidx], nchunk, memory_order_release);
            tbl->cap = (cidx + 1U) << 10;
        }
        idx = cur;
        gen = tk_tls_tid_prefix;
        TkObj* chunk = atomic_load_explicit(&tbl->chunks[idx >> 10], memory_order_relaxed);
        o = &chunk[idx & 1023U];
        is_new = 1;
    }
    if (n <= 8) {
        memset(o->inline_fields, 0, sizeof(o->inline_fields));
        o->ext = NULL;
    } else {
        o->ext = (int64_t*)calloc((size_t)n, sizeof(int64_t));
        if (!o->ext) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    }
    o->len = n;
    st->local_allocs++;
    atomic_store_explicit(&o->state, (((uint64_t)gen) << 32) | 1ULL, memory_order_release);
    if (is_new) {
        atomic_store_explicit(&tbl->used, cur + 1U, memory_order_release);
    }
    tk_c11_live_handles++;
    return (int64_t)((((uint64_t)gen) << 32) | (uint64_t)idx);
}
#else
TK_GLOBAL(TK_TLS TkObj* tk_obj_slots, NULL);
TK_GLOBAL(TK_TLS uint32_t tk_obj_slot_cap, 0);
TK_GLOBAL(TK_TLS uint32_t tk_obj_slot_used, 1);
TK_GLOBAL(TK_TLS uint32_t* tk_obj_free_list, NULL);
TK_GLOBAL(TK_TLS uint32_t tk_obj_free_len, 0);
TK_GLOBAL(TK_TLS uint32_t tk_obj_free_cap, 0);
TK_GLOBAL(TK_TLS uint64_t tk_obj_table_gen, 1ULL);

TK_TINY_INLINE uint64_t tk_obj_table_gen_load(void) { return tk_obj_table_gen; }
static inline void tk_obj_table_gen_bump(void) { tk_obj_table_gen++; }

static inline TkObj* tk_obj_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    if (__builtin_expect(idx == 0 || idx >= tk_obj_slot_used || !tk_obj_slots, 0)) return NULL;
    TkObj* o = &tk_obj_slots[idx];
    if (__builtin_expect(!o->alive || o->gen != gen, 0)) return NULL;
    return o;
}

static TK_COLD TkObj* tk_obj_lookup_cold(int64_t h) { return tk_obj_lookup(h); }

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
            tk_obj_table_gen_bump();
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
#endif

TK_TINY_INLINE int64_t* tk_obj_fields_ptr(TkObj* o) {
    return o ? (o->ext ? o->ext : o->inline_fields) : NULL;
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
    uint32_t idx = (uint32_t)((uint64_t)h & 0xFFFFFFFFULL);
#ifdef TK_MT
    uint32_t expected_gen = (uint32_t)((uint64_t)h >> 32);
    uint32_t owner_tid = expected_gen >> 20;
    uint32_t low = (expected_gen + 1U) & 0xFFFFFU;
    if (low == 0U) low = 1U;
    uint64_t dead_state = ((uint64_t)((owner_tid << 20) | low)) << 32;
    uint64_t cur = atomic_load_explicit(&o->state, memory_order_acquire);
    int claimed = 0;
    while (cur == ((((uint64_t)expected_gen) << 32) | 1ULL)) {
        if (atomic_compare_exchange_weak_explicit(
                &o->state, &cur, dead_state,
                memory_order_acq_rel, memory_order_acquire)) {
            claimed = 1;
            break;
        }
    }
    if (!claimed) return 0;
    if (o->ext) { free(o->ext); o->ext = NULL; }
    o->len = 0;
    tk_c11_live_handles--;
    if (owner_tid == tk_tls_tid) {
        tk_obj_table_gen_bump_local();
        TkMtThreadState* st = tk_tls_state;
        o->len = (int64_t)st->comp_free_head[0];
        st->comp_free_head[0] = idx;
        st->local_frees++;
    } else {
        tk_obj_table_gen_bump_cross();
        TkMtObjTable* otbl = atomic_load_explicit(&tk_mt_obj_tables[owner_tid], memory_order_acquire);
        if (otbl) {
            uint32_t head = atomic_load_explicit(&otbl->remote_free_head, memory_order_relaxed);
            do {
                o->len = (int64_t)head;
            } while (!atomic_compare_exchange_weak_explicit(
                &otbl->remote_free_head, &head, idx,
                memory_order_acq_rel, memory_order_relaxed));
        }
        TkMtThreadState* ost = atomic_load_explicit(&tk_mt_thread_states[owner_tid], memory_order_acquire);
        if (ost) {
            int64_t after = atomic_fetch_sub_explicit(&ost->orphan_live, 1LL, memory_order_acq_rel) - 1LL;
            if (after == 0LL) {
                tk_mt_retire_state(ost);
            }
        }
    }
#else
    if (o->ext) { free(o->ext); o->ext = NULL; }
    o->len = 0;
    o->alive = 0;
    tk_obj_table_gen_bump();
    o->gen = (o->gen + 1U) ? (o->gen + 1U) : 1U;
    tk_c11_live_handles--;
    if (tk_obj_free_len >= tk_obj_free_cap) {
        uint32_t ncap = tk_obj_free_cap ? (tk_obj_free_cap * 2U) : 256U;
        uint32_t* nf = (uint32_t*)realloc(tk_obj_free_list, (size_t)ncap * sizeof(uint32_t));
        if (nf) { tk_obj_free_list = nf; tk_obj_free_cap = ncap; }
    }
    if (tk_obj_free_len < tk_obj_free_cap) tk_obj_free_list[tk_obj_free_len++] = idx;
#endif
    return 1;
}
#endif // TK_NEED_OBJ

#ifdef TK_NEED_ENUM
// --- Zero-Lock Generational Enum (`TkEnum`, zero malloc!) ---
typedef struct {
    int64_t tag;
    int64_t fields[4];
#ifdef TK_MT
    _Atomic uint64_t state;
#else
    uint32_t gen;
    uint32_t alive;
#endif
} TkEnum;

#ifdef TK_MT
typedef struct {
    TkEnum* _Atomic chunks[1024];
    _Atomic uint32_t used;
    uint32_t cap;
    _Atomic uint32_t remote_free_head;
} TkMtEnumTable;
TK_GLOBAL_NOINIT(TkMtEnumTable* _Atomic tk_mt_enum_tables[4096]);
TK_GLOBAL(TK_TLS TkMtEnumTable* tk_tls_enum_tbl, NULL);

static TK_NOINLINE void tk_mt_enum_retire(void* p, uint32_t* free_head) {
    TkMtEnumTable* tbl = (TkMtEnumTable*)p;
    uint32_t rhead = atomic_exchange_explicit(&tbl->remote_free_head, 0U, memory_order_acquire);
    if (rhead != 0U) {
        if (*free_head == 0U) {
            *free_head = rhead;
        } else {
            uint32_t tail = rhead;
            for (;;) {
                TkEnum* chunk = atomic_load_explicit(&tbl->chunks[tail >> 10], memory_order_relaxed);
                TkEnum* te = &chunk[tail & 1023U];
                uint32_t nxt = (uint32_t)te->tag;
                if (nxt == 0U) { te->tag = (int64_t)(*free_head); break; }
                tail = nxt;
            }
            *free_head = rhead;
        }
    }
}

static TK_NOINLINE void tk_mt_enum_shutdown(uint32_t tid, void* p) {
    TkMtEnumTable* tbl = (TkMtEnumTable*)p;
    if (tid > 0U && tid < 4096U) {
        atomic_store_explicit(&tk_mt_enum_tables[tid], NULL, memory_order_release);
    }
    uint32_t used = atomic_load_explicit(&tbl->used, memory_order_relaxed);
    uint32_t nchunks = (used + 1023U) >> 10;
    if (nchunks > 1024U) nchunks = 1024U;
    for (uint32_t c = 0; c < nchunks; c++) {
        TkEnum* chunk = atomic_load_explicit(&tbl->chunks[c], memory_order_relaxed);
        if (chunk) free(chunk);
    }
    free(tbl);
}

static TK_NOINLINE TkMtEnumTable* tk_mt_ensure_enum_tbl(void) {
    if (__builtin_expect(tk_tls_enum_tbl != NULL, 1)) return tk_tls_enum_tbl;
    TkMtThreadState* st = tk_mt_ensure_state();
    if (st->comp_tbl[1]) {
        tk_tls_enum_tbl = (TkMtEnumTable*)st->comp_tbl[1];
        return tk_tls_enum_tbl;
    }
    TkMtEnumTable* tbl = (TkMtEnumTable*)calloc(1, sizeof(TkMtEnumTable));
    if (!tbl) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    atomic_init(&tbl->used, 1U);
    atomic_init(&tbl->remote_free_head, 0U);
    tbl->cap = 0U;
    st->comp_tbl[1] = tbl;
    st->comp_retire_fn[1] = tk_mt_enum_retire;
    st->comp_shutdown_fn[1] = tk_mt_enum_shutdown;
    tk_tls_enum_tbl = tbl;
    atomic_store_explicit(&tk_mt_enum_tables[st->tid], tbl, memory_order_release);
    return tbl;
}

static inline TkEnum* tk_enum_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    uint32_t owner_tid = gen >> 20;
    if (__builtin_expect(idx == 0U || owner_tid == 0U || owner_tid >= 4096U, 0)) return NULL;
    TkMtEnumTable* tbl = __builtin_expect(owner_tid == tk_tls_tid && tk_tls_enum_tbl != NULL, 1)
        ? tk_tls_enum_tbl
        : atomic_load_explicit(&tk_mt_enum_tables[owner_tid], memory_order_acquire);
    if (__builtin_expect(!tbl || idx >= atomic_load_explicit(&tbl->used, memory_order_acquire), 0)) return NULL;
    uint32_t cidx = idx >> 10;
    if (__builtin_expect(cidx >= 1024U, 0)) return NULL;
    TkEnum* chunk = atomic_load_explicit(&tbl->chunks[cidx], memory_order_acquire);
    if (__builtin_expect(!chunk, 0)) return NULL;
    TkEnum* e = &chunk[idx & 1023U];
    if (__builtin_expect(atomic_load_explicit(&e->state, memory_order_acquire) != ((((uint64_t)gen) << 32) | 1ULL), 0)) return NULL;
    return e;
}

static TK_NOINLINE int64_t tk_enum_make(int64_t tag, int64_t a0, int64_t a1, int64_t a2) {
    TkMtEnumTable* tbl = tk_mt_ensure_enum_tbl();
    TkMtThreadState* st = tk_tls_state;
    uint32_t idx, gen;
    TkEnum* e;
    int is_new = 0;
    uint32_t cur = 0U;
    if (st->comp_free_head[1] == 0U &&
        atomic_load_explicit(&tbl->remote_free_head, memory_order_relaxed) != 0U) {
        st->comp_free_head[1] = atomic_exchange_explicit(&tbl->remote_free_head, 0U, memory_order_acquire);
    }
    if (st->comp_free_head[1] != 0U) {
        idx = st->comp_free_head[1];
        TkEnum* chunk = atomic_load_explicit(&tbl->chunks[idx >> 10], memory_order_relaxed);
        e = &chunk[idx & 1023U];
        st->comp_free_head[1] = (uint32_t)e->tag;
        gen = (uint32_t)(atomic_load_explicit(&e->state, memory_order_relaxed) >> 32);
        if ((gen >> 20) != tk_tls_tid || (gen & 0xFFFFFU) == 0U) gen = tk_tls_tid_prefix;
    } else {
        cur = atomic_load_explicit(&tbl->used, memory_order_relaxed);
        if (cur >= tbl->cap) {
            uint32_t cidx = cur >> 10;
            if (cidx >= 1024U) {
                fprintf(stderr, "tektite: enum handle table exhausted\n");
                exit(1);
            }
            TkEnum* nchunk = (TkEnum*)calloc(1024U, sizeof(TkEnum));
            if (!nchunk) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
            atomic_store_explicit(&tbl->chunks[cidx], nchunk, memory_order_release);
            tbl->cap = (cidx + 1U) << 10;
        }
        idx = cur;
        gen = tk_tls_tid_prefix;
        TkEnum* chunk = atomic_load_explicit(&tbl->chunks[idx >> 10], memory_order_relaxed);
        e = &chunk[idx & 1023U];
        is_new = 1;
    }
    e->tag = tag;
    e->fields[0] = a0; e->fields[1] = a1; e->fields[2] = a2; e->fields[3] = 0;
    st->local_allocs++;
    atomic_store_explicit(&e->state, (((uint64_t)gen) << 32) | 1ULL, memory_order_release);
    if (is_new) {
        atomic_store_explicit(&tbl->used, cur + 1U, memory_order_release);
    }
    tk_c11_live_handles++;
    return (int64_t)((((uint64_t)gen) << 32) | (uint64_t)idx);
}
#else
TK_GLOBAL(TK_TLS TkEnum* tk_enum_slots, NULL);
TK_GLOBAL(TK_TLS uint32_t tk_enum_slot_cap, 0);
TK_GLOBAL(TK_TLS uint32_t tk_enum_slot_used, 1);
TK_GLOBAL(TK_TLS uint32_t* tk_enum_free_list, NULL);
TK_GLOBAL(TK_TLS uint32_t tk_enum_free_len, 0);
TK_GLOBAL(TK_TLS uint32_t tk_enum_free_cap, 0);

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
#endif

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
    uint32_t idx = (uint32_t)((uint64_t)h & 0xFFFFFFFFULL);
#ifdef TK_MT
    uint32_t expected_gen = (uint32_t)((uint64_t)h >> 32);
    uint32_t owner_tid = expected_gen >> 20;
    uint32_t low = (expected_gen + 1U) & 0xFFFFFU;
    if (low == 0U) low = 1U;
    uint64_t dead_state = ((uint64_t)((owner_tid << 20) | low)) << 32;
    uint64_t cur = atomic_load_explicit(&e->state, memory_order_acquire);
    int claimed = 0;
    while (cur == ((((uint64_t)expected_gen) << 32) | 1ULL)) {
        if (atomic_compare_exchange_weak_explicit(
                &e->state, &cur, dead_state,
                memory_order_acq_rel, memory_order_acquire)) {
            claimed = 1;
            break;
        }
    }
    if (!claimed) return 0;
    tk_c11_live_handles--;
    if (owner_tid == tk_tls_tid) {
        TkMtThreadState* st = tk_tls_state;
        e->tag = (int64_t)st->comp_free_head[1];
        st->comp_free_head[1] = idx;
        st->local_frees++;
    } else {
        TkMtEnumTable* otbl = atomic_load_explicit(&tk_mt_enum_tables[owner_tid], memory_order_acquire);
        if (otbl) {
            uint32_t head = atomic_load_explicit(&otbl->remote_free_head, memory_order_relaxed);
            do {
                e->tag = (int64_t)head;
            } while (!atomic_compare_exchange_weak_explicit(
                &otbl->remote_free_head, &head, idx,
                memory_order_acq_rel, memory_order_relaxed));
        }
        TkMtThreadState* ost = atomic_load_explicit(&tk_mt_thread_states[owner_tid], memory_order_acquire);
        if (ost) {
            int64_t after = atomic_fetch_sub_explicit(&ost->orphan_live, 1LL, memory_order_acq_rel) - 1LL;
            if (after == 0LL) {
                tk_mt_retire_state(ost);
            }
        }
    }
#else
    e->alive = 0;
    e->gen = (e->gen + 1U) ? (e->gen + 1U) : 1U;
    tk_c11_live_handles--;
    if (tk_enum_free_len >= tk_enum_free_cap) {
        uint32_t ncap = tk_enum_free_cap ? (tk_enum_free_cap * 2U) : 256U;
        uint32_t* nf = (uint32_t*)realloc(tk_enum_free_list, (size_t)ncap * sizeof(uint32_t));
        if (nf) { tk_enum_free_list = nf; tk_enum_free_cap = ncap; }
    }
    if (tk_enum_free_len < tk_enum_free_cap) tk_enum_free_list[tk_enum_free_len++] = idx;
#endif
    return 1;
}
#endif // TK_NEED_ENUM

#ifdef TK_NEED_VEC
// --- Zero-Lock Generational `Vec<i64>` (backed by `TkArr`!) ---
static TK_NOINLINE int64_t tk_vec_new(void) {
    return tk_arr_new(16);
}

static TK_NOINLINE int64_t tk_vec_with_capacity(int64_t cap) {
    return tk_arr_new(cap > 16 ? cap : 16);
}

TK_HOT_INLINE int64_t tk_vec_push_ptr(TkArr* a, int64_t val) {
    if (__builtin_expect(a && a->len < a->cap, 1)) {
        a->ptr[a->len++] = val;
        return a->len;
    }
    if (!a) return -1;
    return tk_arr_push_ptr_slow(a, val);
}

TK_INLINE int64_t tk_vec_push(int64_t h, int64_t val) {
    return tk_vec_push_ptr(tk_arr_lookup(h), val);
}

TK_HOT_INLINE int64_t tk_vec_get(int64_t h, int64_t idx) {
    return tk_arr_get(h, idx);
}

TK_HOT_INLINE int64_t tk_vec_set(int64_t h, int64_t idx, int64_t val) {
    TkArr* a = tk_arr_lookup(h);
    if (__builtin_expect(a && (uint64_t)idx < (uint64_t)a->len, 1)) {
        a->ptr[idx] = val;
        return 1;
    }
    return 0;
}

TK_HOT_INLINE int64_t tk_vec_len(int64_t h) {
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
#endif // TK_NEED_VEC

#ifdef TK_NEED_MAP
#if defined(__SSE2__) && (defined(__clang__) || defined(__GNUC__))
typedef char tk_v16i8 __attribute__((vector_size(16)));
typedef char tk_v16i8_u __attribute__((vector_size(16), aligned(1)));
#define TK_MAP_VEC_SSE2 1
#elif defined(__SSE2__) && !defined(TK_HAS_SIMD_H)
#include <emmintrin.h>
#endif
// --- Zero-Lock Generational 16-Way SIMD SwissTable `Map<i64, i64>` (`TkMap`) ---
// Single contiguous `ctrl` + `slots` allocation (`tk_huge_mmap` / `calloc`) with zero-page
// empty ctrl byte (`0x00`), tombstone (`0x01`), and occupied tag (`0x80 | h2`) so every
// `int64_t` key (including `0` and `INT64_MIN`) lives directly in the table with zero
// sentinel branches and 87.5% max load factor.
// Uses locality-preserving + Fibonacci high-bit mixing so dense/sequential integer keys
// stream through L1/L2 cache with zero probe chains while high-stride/sparse/power-of-2
// keys receive full 64-bit Fibonacci dispersion.
#define TK_SWISS_EMPTY 0x00U
#define TK_SWISS_TOMB  0x01U

typedef struct {
    int64_t key;
    int64_t val;
} TkMapSlot;

typedef struct {
    uint8_t* ctrl;
    TkMapSlot* slots;
    uint64_t mask;
    int64_t cap;
    int64_t len;
    int64_t used; // occupied + tombstones in `ctrl`
    int64_t grow_at;
    size_t mmap_len;
    uint32_t shift; // 64 - log2(cap)
    uint8_t has_tombs;
#ifdef TK_MT
    _Atomic uint64_t state;
#else
    uint32_t gen;
    uint32_t alive;
#endif
} TkMap;

#ifdef TK_MT
typedef struct {
    TkMap* _Atomic chunks[1024];
    _Atomic uint32_t used;
    uint32_t cap;
    _Atomic uint32_t remote_free_head;
} TkMtMapTable;
TK_GLOBAL_NOINIT(TkMtMapTable* _Atomic tk_mt_map_tables[4096]);
TK_GLOBAL(TK_TLS TkMtMapTable* tk_tls_map_tbl, NULL);

static TK_NOINLINE void tk_mt_map_retire(void* p, uint32_t* free_head) {
    TkMtMapTable* tbl = (TkMtMapTable*)p;
    uint32_t rhead = atomic_exchange_explicit(&tbl->remote_free_head, 0U, memory_order_acquire);
    if (rhead != 0U) {
        if (*free_head == 0U) {
            *free_head = rhead;
        } else {
            uint32_t tail = rhead;
            for (;;) {
                TkMap* chunk = atomic_load_explicit(&tbl->chunks[tail >> 10], memory_order_relaxed);
                TkMap* tm = &chunk[tail & 1023U];
                uint32_t nxt = (uint32_t)tm->len;
                if (nxt == 0U) { tm->len = (int64_t)(*free_head); break; }
                tail = nxt;
            }
            *free_head = rhead;
        }
    }
}

static TK_NOINLINE void tk_mt_map_shutdown(uint32_t tid, void* p) {
    TkMtMapTable* tbl = (TkMtMapTable*)p;
    if (tid > 0U && tid < 4096U) {
        atomic_store_explicit(&tk_mt_map_tables[tid], NULL, memory_order_release);
    }
    uint32_t used = atomic_load_explicit(&tbl->used, memory_order_relaxed);
    uint32_t nchunks = (used + 1023U) >> 10;
    if (nchunks > 1024U) nchunks = 1024U;
    for (uint32_t c = 0; c < nchunks; c++) {
        TkMap* chunk = atomic_load_explicit(&tbl->chunks[c], memory_order_relaxed);
        if (!chunk) continue;
        uint32_t start = (c == 0U) ? 1U : 0U;
        uint32_t end = ((c + 1U) << 10) <= used ? 1024U : (used & 1023U);
        for (uint32_t j = start; j < end; j++) {
            uint64_t mst = atomic_load_explicit(&chunk[j].state, memory_order_relaxed);
            if (((uint32_t)mst) != 0U && chunk[j].ctrl) {
#ifndef _WIN32
                if (chunk[j].mmap_len > 0) munmap(chunk[j].ctrl, chunk[j].mmap_len);
                else free(chunk[j].ctrl);
#else
                free(chunk[j].ctrl);
#endif
            }
        }
        free(chunk);
    }
    free(tbl);
}

static TK_NOINLINE TkMtMapTable* tk_mt_ensure_map_tbl(void) {
    if (__builtin_expect(tk_tls_map_tbl != NULL, 1)) return tk_tls_map_tbl;
    TkMtThreadState* st = tk_mt_ensure_state();
    if (st->comp_tbl[2]) {
        tk_tls_map_tbl = (TkMtMapTable*)st->comp_tbl[2];
        return tk_tls_map_tbl;
    }
    TkMtMapTable* tbl = (TkMtMapTable*)calloc(1, sizeof(TkMtMapTable));
    if (!tbl) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    atomic_init(&tbl->used, 1U);
    atomic_init(&tbl->remote_free_head, 0U);
    tbl->cap = 0U;
    st->comp_tbl[2] = tbl;
    st->comp_retire_fn[2] = tk_mt_map_retire;
    st->comp_shutdown_fn[2] = tk_mt_map_shutdown;
    tk_tls_map_tbl = tbl;
    atomic_store_explicit(&tk_mt_map_tables[st->tid], tbl, memory_order_release);
    return tbl;
}

TK_INLINE TkMap* tk_map_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    uint32_t owner_tid = gen >> 20;
    if (__builtin_expect(idx == 0U || owner_tid == 0U || owner_tid >= 4096U, 0)) return NULL;
    TkMtMapTable* tbl = __builtin_expect(owner_tid == tk_tls_tid && tk_tls_map_tbl != NULL, 1)
        ? tk_tls_map_tbl
        : atomic_load_explicit(&tk_mt_map_tables[owner_tid], memory_order_acquire);
    if (__builtin_expect(!tbl || idx >= atomic_load_explicit(&tbl->used, memory_order_acquire), 0)) return NULL;
    uint32_t cidx = idx >> 10;
    if (__builtin_expect(cidx >= 1024U, 0)) return NULL;
    TkMap* chunk = atomic_load_explicit(&tbl->chunks[cidx], memory_order_acquire);
    if (__builtin_expect(!chunk, 0)) return NULL;
    TkMap* m = &chunk[idx & 1023U];
    if (__builtin_expect(atomic_load_explicit(&m->state, memory_order_acquire) != ((((uint64_t)gen) << 32) | 1ULL), 0)) return NULL;
    return m;
}
#else
TK_GLOBAL(TK_TLS TkMap* tk_map_slots, NULL);
TK_GLOBAL(TK_TLS uint32_t tk_map_slot_cap, 0);
TK_GLOBAL(TK_TLS uint32_t tk_map_slot_used, 1);
TK_GLOBAL(TK_TLS uint32_t* tk_map_free_list, NULL);
TK_GLOBAL(TK_TLS uint32_t tk_map_free_len, 0);
TK_GLOBAL(TK_TLS uint32_t tk_map_free_cap, 0);

TK_INLINE TkMap* tk_map_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    if (__builtin_expect(idx == 0 || idx >= tk_map_slot_used || !tk_map_slots, 0)) return NULL;
    TkMap* m = &tk_map_slots[idx];
    if (__builtin_expect(!m->alive || m->gen != gen, 0)) return NULL;
    return m;
}
#endif

TK_INLINE uint64_t tk_map_pos_h2(int64_t k, uint32_t shift, uint64_t mask, uint8_t* out_h2) {
    uint64_t u = (uint64_t)k;
    uint64_t hi = u >> (64U - shift);
    uint64_t mixed = u ^ ((hi * 11400714819323198485ULL) >> shift);
    *out_h2 = (uint8_t)(0x80U | ((u ^ (u >> 7) ^ (u >> 14) ^ (u >> 28) ^ (u >> 42)) & 0x7FU));
    return (mixed & mask) & ~15ULL;
}

TK_INLINE uint32_t tk_map_match_avail(const uint8_t* p) {
#if defined(TK_MAP_VEC_SSE2)
    tk_v16i8 v = *(const tk_v16i8_u*)p;
    return (~(uint32_t)__builtin_ia32_pmovmskb128(v)) & 0xFFFFU;
#elif defined(__SSE2__)
    __m128i v = _mm_loadu_si128((const __m128i*)p);
    return (~(uint32_t)_mm_movemask_epi8(v)) & 0xFFFFU;
#else
    uint32_t mask = 0;
    for (uint32_t i = 0; i < 16U; i++) {
        if ((p[i] & 0x80U) == 0U) mask |= (1U << i);
    }
    return mask;
#endif
}

static TK_COLD void tk_map_rehash(TkMap* m, int64_t new_cap) {
    if (new_cap < 16) new_cap = 16;
    if (new_cap > (1LL << 30)) { fprintf(stderr, "tektite: map limit exceeded\n"); exit(1); }
    size_t ctrl_sz = (size_t)new_cap;
    size_t slots_off = (ctrl_sz + 63ULL) & ~63ULL;
    size_t total = slots_off + (size_t)new_cap * sizeof(TkMapSlot);
    size_t nmlen = 0;
    uint8_t* mem = (uint8_t*)tk_huge_mmap(total, &nmlen);
    if (!mem) {
        mem = (uint8_t*)calloc(1, total);
    }
    if (!mem) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    uint8_t* nctrl = mem;
    TkMapSlot* nslots = (TkMapSlot*)(mem + slots_off);
    uint32_t shift = (uint32_t)(64 - __builtin_ctzll((uint64_t)new_cap));
    uint64_t mask = (uint64_t)(new_cap - 1);
    int64_t old_cap = m->cap;
    uint8_t* old_ctrl = m->ctrl;
    TkMapSlot* old_slots = m->slots;
    size_t old_mlen = m->mmap_len;
    for (int64_t i = 0; i < old_cap; i++) {
        uint8_t c = old_ctrl[i];
        if ((c & 0x80U) != 0U) {
            int64_t k = old_slots[i].key;
            uint8_t new_h2;
            uint64_t pos = tk_map_pos_h2(k, shift, mask, &new_h2);
            for (uint64_t step = 0;;) {
                uint32_t empty = tk_map_match_avail(nctrl + pos);
                if (empty != 0U) {
                    uint64_t idx = pos + (uint32_t)__builtin_ctz(empty);
                    nctrl[idx] = new_h2;
                    nslots[idx].key = k;
                    nslots[idx].val = old_slots[i].val;
                    break;
                }
                step += 16ULL;
                pos = (pos + step) & mask;
            }
        }
    }
#ifndef _WIN32
    if (old_mlen > 0) {
        munmap(old_ctrl, old_mlen);
    } else {
        free(old_ctrl);
    }
#else
    (void)old_mlen;
    free(old_ctrl);
#endif
    m->ctrl = nctrl;
    m->slots = nslots;
    m->cap = new_cap;
    m->grow_at = (new_cap * 7) / 8;
    m->mask = mask;
    m->mmap_len = nmlen;
    m->shift = shift;
    m->has_tombs = 0;
    m->used = m->len;
}

static TK_NOINLINE int64_t tk_map_with_capacity(int64_t cap) {
    uint32_t idx, gen;
    TkMap* m;
#ifdef TK_MT
    TkMtMapTable* tbl = tk_mt_ensure_map_tbl();
    TkMtThreadState* st = tk_tls_state;
    int is_new = 0;
    uint32_t cur = 0U;
    if (st->comp_free_head[2] == 0U &&
        atomic_load_explicit(&tbl->remote_free_head, memory_order_relaxed) != 0U) {
        st->comp_free_head[2] = atomic_exchange_explicit(&tbl->remote_free_head, 0U, memory_order_acquire);
    }
    if (st->comp_free_head[2] != 0U) {
        idx = st->comp_free_head[2];
        TkMap* chunk = atomic_load_explicit(&tbl->chunks[idx >> 10], memory_order_relaxed);
        m = &chunk[idx & 1023U];
        st->comp_free_head[2] = (uint32_t)m->len;
        gen = (uint32_t)(atomic_load_explicit(&m->state, memory_order_relaxed) >> 32);
        if ((gen >> 20) != tk_tls_tid || (gen & 0xFFFFFU) == 0U) gen = tk_tls_tid_prefix;
    } else {
        cur = atomic_load_explicit(&tbl->used, memory_order_relaxed);
        if (cur >= tbl->cap) {
            uint32_t cidx = cur >> 10;
            if (cidx >= 1024U) {
                fprintf(stderr, "tektite: map handle table exhausted\n");
                exit(1);
            }
            TkMap* nchunk = (TkMap*)calloc(1024U, sizeof(TkMap));
            if (!nchunk) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
            atomic_store_explicit(&tbl->chunks[cidx], nchunk, memory_order_release);
            tbl->cap = (cidx + 1U) << 10;
        }
        idx = cur;
        gen = tk_tls_tid_prefix;
        TkMap* chunk = atomic_load_explicit(&tbl->chunks[idx >> 10], memory_order_relaxed);
        m = &chunk[idx & 1023U];
        is_new = 1;
    }
#else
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
    m = &tk_map_slots[idx];
#endif
    m->ctrl = NULL;
    m->slots = NULL;
    m->cap = 0; m->len = 0; m->used = 0; m->grow_at = 0; m->mask = 0; m->mmap_len = 0; m->shift = 60;
    m->has_tombs = 0;
    int64_t capped = cap > (1LL << 28) ? (1LL << 28) : cap;
    int64_t need = (capped > 0) ? ((capped * 8) / 7 + 16) : 16;
    if (need > (1LL << 30)) need = (1LL << 30);
    int64_t target = 16;
    while (target < need && target < (1LL << 30)) target <<= 1;
    tk_map_rehash(m, target);
#ifdef TK_MT
    st->local_allocs++;
    atomic_store_explicit(&m->state, (((uint64_t)gen) << 32) | 1ULL, memory_order_release);
    if (is_new) {
        atomic_store_explicit(&tbl->used, cur + 1U, memory_order_release);
    }
#else
    m->gen = gen;
    m->alive = 1;
#endif
    tk_c11_live_handles++;
    return (int64_t)((((uint64_t)gen) << 32) | (uint64_t)idx);
}

static TK_NOINLINE int64_t tk_map_new(void) {
    return tk_map_with_capacity(8);
}

TK_INLINE int64_t tk_map_set_ptr(TkMap* __restrict m, int64_t k, int64_t v) {
    if (__builtin_expect(!m, 0)) return -1;
    if (__builtin_expect(m->used + 1 >= m->grow_at, 0)) {
        int64_t next_cap = (m->len * 8 >= m->cap * 6) ? (m->cap * 2) : m->cap;
        tk_map_rehash(m, next_cap);
    }
    uint8_t h2;
    uint64_t mask = m->mask;
    uint64_t pos = tk_map_pos_h2(k, m->shift, mask, &h2);
    uint8_t* __restrict ctrl = m->ctrl;
    TkMapSlot* __restrict slots = m->slots;
#if defined(TK_MAP_VEC_SSE2)
    tk_v16i8 vh2 = (tk_v16i8){(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2};
#elif defined(__SSE2__)
    __m128i vh2 = _mm_set1_epi8((char)h2);
#endif
    if (__builtin_expect(!m->has_tombs, 1)) {
        for (uint64_t step = 0;;) {
#if defined(TK_MAP_VEC_SSE2)
            tk_v16i8 cv = *(const tk_v16i8_u*)(ctrl + pos);
            uint32_t match = (uint32_t)__builtin_ia32_pmovmskb128(cv == vh2);
#elif defined(__SSE2__)
            __m128i cv = _mm_loadu_si128((const __m128i*)(ctrl + pos));
            uint32_t match = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(cv, vh2));
#else
            uint32_t match = 0;
            for (uint32_t i = 0; i < 16U; i++) if (ctrl[pos + i] == h2) match |= (1U << i);
#endif
            while (match) {
                uint64_t idx = pos + (uint32_t)__builtin_ctz(match);
                if (__builtin_expect(slots[idx].key == k, 1)) {
                    slots[idx].val = v;
                    return m->len;
                }
                match &= match - 1U;
            }
#if defined(TK_MAP_VEC_SSE2)
            uint32_t empty = (~(uint32_t)__builtin_ia32_pmovmskb128(cv)) & 0xFFFFU;
#elif defined(__SSE2__)
            uint32_t empty = (~(uint32_t)_mm_movemask_epi8(cv)) & 0xFFFFU;
#else
            uint32_t empty = tk_map_match_avail(ctrl + pos);
#endif
            if (__builtin_expect(empty != 0U, 1)) {
                uint64_t idx = pos + (uint32_t)__builtin_ctz(empty);
                ctrl[idx] = h2;
                slots[idx].key = k;
                slots[idx].val = v;
                m->len++;
                m->used++;
                return m->len;
            }
            step += 16ULL;
            pos = (pos + step) & mask;
        }
    }
    int64_t first_avail = -1;
#if defined(TK_MAP_VEC_SSE2)
    tk_v16i8 vzero = (tk_v16i8){0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
#elif defined(__SSE2__)
    __m128i vzero = _mm_setzero_si128();
#endif
    for (uint64_t step = 0;;) {
#if defined(TK_MAP_VEC_SSE2)
        tk_v16i8 cv = *(const tk_v16i8_u*)(ctrl + pos);
        uint32_t match = (uint32_t)__builtin_ia32_pmovmskb128(cv == vh2);
#elif defined(__SSE2__)
        __m128i cv = _mm_loadu_si128((const __m128i*)(ctrl + pos));
        uint32_t match = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(cv, vh2));
#else
        uint32_t match = 0;
        for (uint32_t i = 0; i < 16U; i++) if (ctrl[pos + i] == h2) match |= (1U << i);
#endif
        while (match) {
            uint64_t idx = pos + (uint32_t)__builtin_ctz(match);
            if (slots[idx].key == k) {
                slots[idx].val = v;
                return m->len;
            }
            match &= match - 1U;
        }
        if (first_avail < 0) {
#if defined(TK_MAP_VEC_SSE2)
            uint32_t avail = (~(uint32_t)__builtin_ia32_pmovmskb128(cv)) & 0xFFFFU;
#elif defined(__SSE2__)
            uint32_t avail = (~(uint32_t)_mm_movemask_epi8(cv)) & 0xFFFFU;
#else
            uint32_t avail = tk_map_match_avail(ctrl + pos);
#endif
            if (avail != 0U) first_avail = (int64_t)(pos + (uint32_t)__builtin_ctz(avail));
        }
#if defined(TK_MAP_VEC_SSE2)
        uint32_t empty = (uint32_t)__builtin_ia32_pmovmskb128(cv == vzero);
#elif defined(__SSE2__)
        uint32_t empty = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(cv, vzero));
#else
        uint32_t empty = 0;
        for (uint32_t i = 0; i < 16U; i++) if (ctrl[pos + i] == TK_SWISS_EMPTY) empty |= (1U << i);
#endif
        if (empty != 0U) {
            uint64_t dst = first_avail >= 0
                ? (uint64_t)first_avail
                : (pos + (uint32_t)__builtin_ctz(empty));
            uint8_t prev = ctrl[dst];
            ctrl[dst] = h2;
            slots[dst].key = k;
            slots[dst].val = v;
            m->len++;
            if (prev == TK_SWISS_EMPTY) m->used++;
            return m->len;
        }
        step += 16ULL;
        pos = (pos + step) & mask;
    }
}

TK_INLINE int64_t tk_map_set(int64_t h, int64_t k, int64_t v) {
    return tk_map_set_ptr(tk_map_lookup(h), k, v);
}

TK_INLINE int64_t tk_map_get_ptr(const TkMap* __restrict m, int64_t k, int64_t def) {
    if (__builtin_expect(!m || m->len == 0, 0)) return def;
    uint8_t h2;
    uint64_t mask = m->mask;
    uint64_t pos = tk_map_pos_h2(k, m->shift, mask, &h2);
    const uint8_t* __restrict ctrl = m->ctrl;
    const TkMapSlot* __restrict slots = m->slots;
#if defined(TK_MAP_VEC_SSE2)
    tk_v16i8 vh2 = (tk_v16i8){(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2};
    tk_v16i8 vzero = (tk_v16i8){0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
#elif defined(__SSE2__)
    __m128i vh2 = _mm_set1_epi8((char)h2);
    __m128i vzero = _mm_setzero_si128();
#endif
    for (uint64_t step = 0;;) {
#if defined(TK_MAP_VEC_SSE2)
        tk_v16i8 cv = *(const tk_v16i8_u*)(ctrl + pos);
        uint32_t match = (uint32_t)__builtin_ia32_pmovmskb128(cv == vh2);
#elif defined(__SSE2__)
        __m128i cv = _mm_loadu_si128((const __m128i*)(ctrl + pos));
        uint32_t match = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(cv, vh2));
#else
        uint32_t match = 0;
        for (uint32_t i = 0; i < 16U; i++) if (ctrl[pos + i] == h2) match |= (1U << i);
#endif
        while (match) {
            uint64_t idx = pos + (uint32_t)__builtin_ctz(match);
            if (__builtin_expect(slots[idx].key == k, 1)) return slots[idx].val;
            match &= match - 1U;
        }
#if defined(TK_MAP_VEC_SSE2)
        if (__builtin_expect(__builtin_ia32_pmovmskb128(cv == vzero) != 0, 1)) return def;
#elif defined(__SSE2__)
        if (__builtin_expect(_mm_movemask_epi8(_mm_cmpeq_epi8(cv, vzero)) != 0, 1)) return def;
#else
        uint32_t empty = 0;
        for (uint32_t i = 0; i < 16U; i++) if (ctrl[pos + i] == TK_SWISS_EMPTY) empty |= (1U << i);
        if (__builtin_expect(empty != 0U, 1)) return def;
#endif
        step += 16ULL;
        pos = (pos + step) & mask;
    }
}

TK_INLINE int64_t tk_map_get(int64_t h, int64_t k, int64_t def) {
    return tk_map_get_ptr(tk_map_lookup(h), k, def);
}

TK_INLINE int64_t tk_map_has_ptr(const TkMap* __restrict m, int64_t k) {
    if (__builtin_expect(!m || m->len == 0, 0)) return 0;
    uint8_t h2;
    uint64_t mask = m->mask;
    uint64_t pos = tk_map_pos_h2(k, m->shift, mask, &h2);
    const uint8_t* __restrict ctrl = m->ctrl;
    const TkMapSlot* __restrict slots = m->slots;
#if defined(TK_MAP_VEC_SSE2)
    tk_v16i8 vh2 = (tk_v16i8){(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2};
    tk_v16i8 vzero = (tk_v16i8){0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
#elif defined(__SSE2__)
    __m128i vh2 = _mm_set1_epi8((char)h2);
    __m128i vzero = _mm_setzero_si128();
#endif
    for (uint64_t step = 0;;) {
#if defined(TK_MAP_VEC_SSE2)
        tk_v16i8 cv = *(const tk_v16i8_u*)(ctrl + pos);
        uint32_t match = (uint32_t)__builtin_ia32_pmovmskb128(cv == vh2);
#elif defined(__SSE2__)
        __m128i cv = _mm_loadu_si128((const __m128i*)(ctrl + pos));
        uint32_t match = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(cv, vh2));
#else
        uint32_t match = 0;
        for (uint32_t i = 0; i < 16U; i++) if (ctrl[pos + i] == h2) match |= (1U << i);
#endif
        while (match) {
            uint64_t idx = pos + (uint32_t)__builtin_ctz(match);
            if (__builtin_expect(slots[idx].key == k, 1)) return 1;
            match &= match - 1U;
        }
#if defined(TK_MAP_VEC_SSE2)
        if (__builtin_expect(__builtin_ia32_pmovmskb128(cv == vzero) != 0, 1)) return 0;
#elif defined(__SSE2__)
        if (__builtin_expect(_mm_movemask_epi8(_mm_cmpeq_epi8(cv, vzero)) != 0, 1)) return 0;
#else
        uint32_t empty = 0;
        for (uint32_t i = 0; i < 16U; i++) if (ctrl[pos + i] == TK_SWISS_EMPTY) empty |= (1U << i);
        if (__builtin_expect(empty != 0U, 1)) return 0;
#endif
        step += 16ULL;
        pos = (pos + step) & mask;
    }
}

TK_INLINE int64_t tk_map_has(int64_t h, int64_t k) {
    return tk_map_has_ptr(tk_map_lookup(h), k);
}

TK_INLINE int64_t tk_map_del(int64_t h, int64_t k) {
    TkMap* m = tk_map_lookup(h);
    if (__builtin_expect(!m || m->len == 0, 0)) return 0;
    uint8_t h2;
    uint64_t mask = m->mask;
    uint64_t pos = tk_map_pos_h2(k, m->shift, mask, &h2);
    uint8_t* __restrict ctrl = m->ctrl;
    TkMapSlot* __restrict slots = m->slots;
#if defined(TK_MAP_VEC_SSE2)
    tk_v16i8 vh2 = (tk_v16i8){(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2,(char)h2};
    tk_v16i8 vzero = (tk_v16i8){0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
#elif defined(__SSE2__)
    __m128i vh2 = _mm_set1_epi8((char)h2);
    __m128i vzero = _mm_setzero_si128();
#endif
    for (uint64_t step = 0;;) {
#if defined(TK_MAP_VEC_SSE2)
        tk_v16i8 cv = *(const tk_v16i8_u*)(ctrl + pos);
        uint32_t match = (uint32_t)__builtin_ia32_pmovmskb128(cv == vh2);
        uint32_t empty = (uint32_t)__builtin_ia32_pmovmskb128(cv == vzero);
#elif defined(__SSE2__)
        __m128i cv = _mm_loadu_si128((const __m128i*)(ctrl + pos));
        uint32_t match = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(cv, vh2));
        uint32_t empty = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(cv, vzero));
#else
        uint32_t match = 0, empty = 0;
        for (uint32_t i = 0; i < 16U; i++) {
            if (ctrl[pos + i] == h2) match |= (1U << i);
            if (ctrl[pos + i] == TK_SWISS_EMPTY) empty |= (1U << i);
        }
#endif
        while (match) {
            uint64_t idx = pos + (uint32_t)__builtin_ctz(match);
            if (slots[idx].key == k) {
                if (empty != 0U) {
                    ctrl[idx] = TK_SWISS_EMPTY;
                    m->used--;
                } else {
                    ctrl[idx] = TK_SWISS_TOMB;
                    m->has_tombs = 1;
                }
                m->len--;
                return 1;
            }
            match &= match - 1U;
        }
        if (empty != 0U) return 0;
        step += 16ULL;
        pos = (pos + step) & mask;
    }
}

static inline int64_t tk_map_len(int64_t h) {
    TkMap* m = tk_map_lookup(h);
    return m ? m->len : 0;
}

static TK_NOINLINE int64_t tk_map_free(int64_t h) {
    TkMap* m = tk_map_lookup(h);
    if (!m) return 0;
    uint32_t idx = (uint32_t)((uint64_t)h & 0xFFFFFFFFULL);
#ifdef TK_MT
    uint32_t expected_gen = (uint32_t)((uint64_t)h >> 32);
    uint32_t owner_tid = expected_gen >> 20;
    uint32_t low = (expected_gen + 1U) & 0xFFFFFU;
    if (low == 0U) low = 1U;
    uint64_t dead_state = ((uint64_t)((owner_tid << 20) | low)) << 32;
    uint64_t cur = atomic_load_explicit(&m->state, memory_order_acquire);
    int claimed = 0;
    while (cur == ((((uint64_t)expected_gen) << 32) | 1ULL)) {
        if (atomic_compare_exchange_weak_explicit(
                &m->state, &cur, dead_state,
                memory_order_acq_rel, memory_order_acquire)) {
            claimed = 1;
            break;
        }
    }
    if (!claimed) return 0;
#ifndef _WIN32
    if (m->mmap_len > 0) { munmap(m->ctrl, m->mmap_len); } else { free(m->ctrl); }
#else
    free(m->ctrl);
#endif
    m->ctrl = NULL; m->slots = NULL;
    m->cap = 0; m->len = 0; m->used = 0; m->grow_at = 0; m->mask = 0; m->mmap_len = 0;
    m->has_tombs = 0;
    tk_c11_live_handles--;
    if (owner_tid == tk_tls_tid) {
        TkMtThreadState* st = tk_tls_state;
        m->len = (int64_t)st->comp_free_head[2];
        st->comp_free_head[2] = idx;
        st->local_frees++;
    } else {
        TkMtMapTable* otbl = atomic_load_explicit(&tk_mt_map_tables[owner_tid], memory_order_acquire);
        if (otbl) {
            uint32_t head = atomic_load_explicit(&otbl->remote_free_head, memory_order_relaxed);
            do {
                m->len = (int64_t)head;
            } while (!atomic_compare_exchange_weak_explicit(
                &otbl->remote_free_head, &head, idx,
                memory_order_acq_rel, memory_order_relaxed));
        }
        TkMtThreadState* ost = atomic_load_explicit(&tk_mt_thread_states[owner_tid], memory_order_acquire);
        if (ost) {
            int64_t after = atomic_fetch_sub_explicit(&ost->orphan_live, 1LL, memory_order_acq_rel) - 1LL;
            if (after == 0LL) {
                tk_mt_retire_state(ost);
            }
        }
    }
#else
#ifndef _WIN32
    if (m->mmap_len > 0) {
        munmap(m->ctrl, m->mmap_len);
    } else {
        free(m->ctrl);
    }
#else
    free(m->ctrl);
#endif
    m->ctrl = NULL;
    m->slots = NULL;
    m->cap = 0; m->len = 0; m->used = 0; m->grow_at = 0; m->mask = 0; m->mmap_len = 0;
    m->has_tombs = 0;
    m->alive = 0;
    m->gen = (m->gen + 1U) ? (m->gen + 1U) : 1U;
    tk_c11_live_handles--;
    if (tk_map_free_len >= tk_map_free_cap) {
        uint32_t ncap = tk_map_free_cap ? (tk_map_free_cap * 2U) : 128U;
        uint32_t* nf = (uint32_t*)realloc(tk_map_free_list, (size_t)ncap * sizeof(uint32_t));
        if (nf) { tk_map_free_list = nf; tk_map_free_cap = ncap; }
    }
    if (tk_map_free_len < tk_map_free_cap) tk_map_free_list[tk_map_free_len++] = idx;
#endif
    return 1;
}
#endif // TK_NEED_MAP

#ifdef TK_NEED_SOA
typedef struct {
    int64_t* restrict data;
    int64_t len;
    int64_t cap;
    int64_t nfields;
    size_t mmap_len;
#ifdef TK_MT
    _Atomic uint64_t state;
#else
    uint32_t gen;
    uint32_t alive;
#endif
} TkSoa;

#ifdef TK_MT
typedef struct {
    TkSoa* _Atomic chunks[1024];
    _Atomic uint32_t used;
    uint32_t cap;
    _Atomic uint32_t remote_free_head;
} TkMtSoaTable;
TK_GLOBAL_NOINIT(TkMtSoaTable* _Atomic tk_mt_soa_tables[4096]);
TK_GLOBAL(TK_TLS TkMtSoaTable* tk_tls_soa_tbl, NULL);

static TK_NOINLINE void tk_mt_soa_retire(void* p, uint32_t* free_head) {
    TkMtSoaTable* tbl = (TkMtSoaTable*)p;
    uint32_t rhead = atomic_exchange_explicit(&tbl->remote_free_head, 0U, memory_order_acquire);
    if (rhead != 0U) {
        if (*free_head == 0U) {
            *free_head = rhead;
        } else {
            uint32_t tail = rhead;
            for (;;) {
                TkSoa* chunk = atomic_load_explicit(&tbl->chunks[tail >> 10], memory_order_relaxed);
                TkSoa* ts = &chunk[tail & 1023U];
                uint32_t nxt = (uint32_t)ts->len;
                if (nxt == 0U) { ts->len = (int64_t)(*free_head); break; }
                tail = nxt;
            }
            *free_head = rhead;
        }
    }
}

static TK_NOINLINE void tk_mt_soa_shutdown(uint32_t tid, void* p) {
    TkMtSoaTable* tbl = (TkMtSoaTable*)p;
    if (tid > 0U && tid < 4096U) {
        atomic_store_explicit(&tk_mt_soa_tables[tid], NULL, memory_order_release);
    }
    uint32_t used = atomic_load_explicit(&tbl->used, memory_order_relaxed);
    uint32_t nchunks = (used + 1023U) >> 10;
    if (nchunks > 1024U) nchunks = 1024U;
    for (uint32_t c = 0; c < nchunks; c++) {
        TkSoa* chunk = atomic_load_explicit(&tbl->chunks[c], memory_order_relaxed);
        if (!chunk) continue;
        uint32_t start = (c == 0U) ? 1U : 0U;
        uint32_t end = ((c + 1U) << 10) <= used ? 1024U : (used & 1023U);
        for (uint32_t j = start; j < end; j++) {
            uint64_t sst = atomic_load_explicit(&chunk[j].state, memory_order_relaxed);
            if (((uint32_t)sst) != 0U && chunk[j].data) {
#ifndef _WIN32
                if (chunk[j].mmap_len > 0) munmap(chunk[j].data, chunk[j].mmap_len);
                else free(chunk[j].data);
#else
                free(chunk[j].data);
#endif
            }
        }
        free(chunk);
    }
    free(tbl);
}

static TK_NOINLINE TkMtSoaTable* tk_mt_ensure_soa_tbl(void) {
    if (__builtin_expect(tk_tls_soa_tbl != NULL, 1)) return tk_tls_soa_tbl;
    TkMtThreadState* st = tk_mt_ensure_state();
    if (st->comp_tbl[4]) {
        tk_tls_soa_tbl = (TkMtSoaTable*)st->comp_tbl[4];
        return tk_tls_soa_tbl;
    }
    TkMtSoaTable* tbl = (TkMtSoaTable*)calloc(1, sizeof(TkMtSoaTable));
    if (!tbl) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    atomic_init(&tbl->used, 1U);
    atomic_init(&tbl->remote_free_head, 0U);
    tbl->cap = 0U;
    st->comp_tbl[4] = tbl;
    st->comp_retire_fn[4] = tk_mt_soa_retire;
    st->comp_shutdown_fn[4] = tk_mt_soa_shutdown;
    tk_tls_soa_tbl = tbl;
    atomic_store_explicit(&tk_mt_soa_tables[st->tid], tbl, memory_order_release);
    return tbl;
}

TK_INLINE TkSoa* tk_soa_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    uint32_t owner_tid = gen >> 20;
    if (__builtin_expect(idx == 0U || owner_tid == 0U || owner_tid >= 4096U, 0)) return NULL;
    TkMtSoaTable* tbl = __builtin_expect(owner_tid == tk_tls_tid && tk_tls_soa_tbl != NULL, 1)
        ? tk_tls_soa_tbl
        : atomic_load_explicit(&tk_mt_soa_tables[owner_tid], memory_order_acquire);
    if (__builtin_expect(!tbl || idx >= atomic_load_explicit(&tbl->used, memory_order_acquire), 0)) return NULL;
    uint32_t cidx = idx >> 10;
    if (__builtin_expect(cidx >= 1024U, 0)) return NULL;
    TkSoa* chunk = atomic_load_explicit(&tbl->chunks[cidx], memory_order_acquire);
    if (__builtin_expect(!chunk, 0)) return NULL;
    TkSoa* s = &chunk[idx & 1023U];
    if (__builtin_expect(atomic_load_explicit(&s->state, memory_order_acquire) != ((((uint64_t)gen) << 32) | 1ULL), 0)) return NULL;
    return s;
}
#else
TK_GLOBAL(TK_TLS TkSoa* tk_soa_slots, NULL);
TK_GLOBAL(TK_TLS uint32_t tk_soa_slot_cap, 0);
TK_GLOBAL(TK_TLS uint32_t tk_soa_slot_used, 1);
TK_GLOBAL(TK_TLS uint32_t* tk_soa_free_list, NULL);
TK_GLOBAL(TK_TLS uint32_t tk_soa_free_len, 0);
TK_GLOBAL(TK_TLS uint32_t tk_soa_free_cap, 0);

TK_INLINE TkSoa* tk_soa_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    if (__builtin_expect(idx == 0 || idx >= tk_soa_slot_used || !tk_soa_slots, 0)) return NULL;
    TkSoa* s = &tk_soa_slots[idx];
    if (__builtin_expect(!s->alive || s->gen != gen, 0)) return NULL;
    return s;
}
#endif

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
    TkSoa* s;
#ifdef TK_MT
    TkMtSoaTable* tbl = tk_mt_ensure_soa_tbl();
    TkMtThreadState* st = tk_tls_state;
    int is_new = 0;
    uint32_t cur = 0U;
    if (st->comp_free_head[4] == 0U &&
        atomic_load_explicit(&tbl->remote_free_head, memory_order_relaxed) != 0U) {
        st->comp_free_head[4] = atomic_exchange_explicit(&tbl->remote_free_head, 0U, memory_order_acquire);
    }
    if (st->comp_free_head[4] != 0U) {
        idx = st->comp_free_head[4];
        TkSoa* chunk = atomic_load_explicit(&tbl->chunks[idx >> 10], memory_order_relaxed);
        s = &chunk[idx & 1023U];
        st->comp_free_head[4] = (uint32_t)s->len;
        gen = (uint32_t)(atomic_load_explicit(&s->state, memory_order_relaxed) >> 32);
        if ((gen >> 20) != tk_tls_tid || (gen & 0xFFFFFU) == 0U) gen = tk_tls_tid_prefix;
    } else {
        cur = atomic_load_explicit(&tbl->used, memory_order_relaxed);
        if (cur >= tbl->cap) {
            uint32_t cidx = cur >> 10;
            if (cidx >= 1024U) {
                fprintf(stderr, "tektite: soa handle table exhausted\n");
                exit(1);
            }
            TkSoa* nchunk = (TkSoa*)calloc(1024U, sizeof(TkSoa));
            if (!nchunk) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
            atomic_store_explicit(&tbl->chunks[cidx], nchunk, memory_order_release);
            tbl->cap = (cidx + 1U) << 10;
        }
        idx = cur;
        gen = tk_tls_tid_prefix;
        TkSoa* chunk = atomic_load_explicit(&tbl->chunks[idx >> 10], memory_order_relaxed);
        s = &chunk[idx & 1023U];
        is_new = 1;
    }
#else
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
    s = &tk_soa_slots[idx];
#endif
    s->data = p;
    s->len = 0;
    s->cap = c;
    s->nfields = nfields;
    s->mmap_len = mlen;
#ifdef TK_MT
    st->local_allocs++;
    atomic_store_explicit(&s->state, (((uint64_t)gen) << 32) | 1ULL, memory_order_release);
    if (is_new) {
        atomic_store_explicit(&tbl->used, cur + 1U, memory_order_release);
    }
#else
    s->gen = gen;
    s->alive = 1;
#endif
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
    uint32_t idx = (uint32_t)((uint64_t)h & 0xFFFFFFFFULL);
#ifdef TK_MT
    uint32_t expected_gen = (uint32_t)((uint64_t)h >> 32);
    uint32_t owner_tid = expected_gen >> 20;
    uint32_t low = (expected_gen + 1U) & 0xFFFFFU;
    if (low == 0U) low = 1U;
    uint64_t dead_state = ((uint64_t)((owner_tid << 20) | low)) << 32;
    uint64_t cur = atomic_load_explicit(&s->state, memory_order_acquire);
    int claimed = 0;
    while (cur == ((((uint64_t)expected_gen) << 32) | 1ULL)) {
        if (atomic_compare_exchange_weak_explicit(
                &s->state, &cur, dead_state,
                memory_order_acq_rel, memory_order_acquire)) {
            claimed = 1;
            break;
        }
    }
    if (!claimed) return 0;
#ifndef _WIN32
    if (s->mmap_len > 0) { munmap(s->data, s->mmap_len); } else { free(s->data); }
#else
    free(s->data);
#endif
    s->data = NULL;
    s->len = 0; s->cap = 0; s->nfields = 0; s->mmap_len = 0;
    tk_c11_live_handles--;
    if (owner_tid == tk_tls_tid) {
        TkMtThreadState* st = tk_tls_state;
        s->len = (int64_t)st->comp_free_head[4];
        st->comp_free_head[4] = idx;
        st->local_frees++;
    } else {
        TkMtSoaTable* otbl = atomic_load_explicit(&tk_mt_soa_tables[owner_tid], memory_order_acquire);
        if (otbl) {
            uint32_t head = atomic_load_explicit(&otbl->remote_free_head, memory_order_relaxed);
            do {
                s->len = (int64_t)head;
            } while (!atomic_compare_exchange_weak_explicit(
                &otbl->remote_free_head, &head, idx,
                memory_order_acq_rel, memory_order_relaxed));
        }
        TkMtThreadState* ost = atomic_load_explicit(&tk_mt_thread_states[owner_tid], memory_order_acquire);
        if (ost) {
            int64_t after = atomic_fetch_sub_explicit(&ost->orphan_live, 1LL, memory_order_acq_rel) - 1LL;
            if (after == 0LL) {
                tk_mt_retire_state(ost);
            }
        }
    }
#else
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
    if (tk_soa_free_len >= tk_soa_free_cap) {
        uint32_t ncap = tk_soa_free_cap ? (tk_soa_free_cap * 2U) : 64U;
        uint32_t* nf = (uint32_t*)realloc(tk_soa_free_list, (size_t)ncap * sizeof(uint32_t));
        if (nf) { tk_soa_free_list = nf; tk_soa_free_cap = ncap; }
    }
    if (tk_soa_free_len < tk_soa_free_cap) tk_soa_free_list[tk_soa_free_len++] = idx;
#endif
    return 1;
}
#endif // TK_NEED_SOA

#ifdef TK_NEED_SKEYMAP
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
#ifdef TK_MT
    _Atomic uint64_t state;
#else
    uint32_t gen;
    uint32_t alive;
#endif
} TkSKeyMap;

static inline void tk_skey_slot_free_key(TkSKeySlot* s);

#ifdef TK_MT
typedef struct {
    TkSKeyMap* _Atomic chunks[1024];
    _Atomic uint32_t used;
    uint32_t cap;
    _Atomic uint32_t remote_free_head;
} TkMtSkeyTable;
TK_GLOBAL_NOINIT(TkMtSkeyTable* _Atomic tk_mt_skey_tables[4096]);
TK_GLOBAL(TK_TLS TkMtSkeyTable* tk_tls_skey_tbl, NULL);

static TK_NOINLINE void tk_mt_skey_retire(void* p, uint32_t* free_head) {
    TkMtSkeyTable* tbl = (TkMtSkeyTable*)p;
    uint32_t rhead = atomic_exchange_explicit(&tbl->remote_free_head, 0U, memory_order_acquire);
    if (rhead != 0U) {
        if (*free_head == 0U) {
            *free_head = rhead;
        } else {
            uint32_t tail = rhead;
            for (;;) {
                TkSKeyMap* chunk = atomic_load_explicit(&tbl->chunks[tail >> 10], memory_order_relaxed);
                TkSKeyMap* tm = &chunk[tail & 1023U];
                uint32_t nxt = (uint32_t)tm->len;
                if (nxt == 0U) { tm->len = (int64_t)(*free_head); break; }
                tail = nxt;
            }
            *free_head = rhead;
        }
    }
}

static TK_NOINLINE void tk_mt_skey_shutdown(uint32_t tid, void* p) {
    TkMtSkeyTable* tbl = (TkMtSkeyTable*)p;
    if (tid > 0U && tid < 4096U) {
        atomic_store_explicit(&tk_mt_skey_tables[tid], NULL, memory_order_release);
    }
    uint32_t used = atomic_load_explicit(&tbl->used, memory_order_relaxed);
    uint32_t nchunks = (used + 1023U) >> 10;
    if (nchunks > 1024U) nchunks = 1024U;
    for (uint32_t c = 0; c < nchunks; c++) {
        TkSKeyMap* chunk = atomic_load_explicit(&tbl->chunks[c], memory_order_relaxed);
        if (!chunk) continue;
        uint32_t start = (c == 0U) ? 1U : 0U;
        uint32_t end = ((c + 1U) << 10) <= used ? 1024U : (used & 1023U);
        for (uint32_t j = start; j < end; j++) {
            uint64_t mst = atomic_load_explicit(&chunk[j].state, memory_order_relaxed);
            if (((uint32_t)mst) != 0U && chunk[j].slots) {
                for (int64_t k = 0; k < chunk[j].cap; k++) {
                    if (chunk[j].slots[k].state == 1) tk_skey_slot_free_key(&chunk[j].slots[k]);
                }
                free(chunk[j].slots);
            }
        }
        free(chunk);
    }
    free(tbl);
}

static TK_NOINLINE TkMtSkeyTable* tk_mt_ensure_skey_tbl(void) {
    if (__builtin_expect(tk_tls_skey_tbl != NULL, 1)) return tk_tls_skey_tbl;
    TkMtThreadState* st = tk_mt_ensure_state();
    if (st->comp_tbl[3]) {
        tk_tls_skey_tbl = (TkMtSkeyTable*)st->comp_tbl[3];
        return tk_tls_skey_tbl;
    }
    TkMtSkeyTable* tbl = (TkMtSkeyTable*)calloc(1, sizeof(TkMtSkeyTable));
    if (!tbl) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    atomic_init(&tbl->used, 1U);
    atomic_init(&tbl->remote_free_head, 0U);
    tbl->cap = 0U;
    st->comp_tbl[3] = tbl;
    st->comp_retire_fn[3] = tk_mt_skey_retire;
    st->comp_shutdown_fn[3] = tk_mt_skey_shutdown;
    tk_tls_skey_tbl = tbl;
    atomic_store_explicit(&tk_mt_skey_tables[st->tid], tbl, memory_order_release);
    return tbl;
}

TK_INLINE TkSKeyMap* tk_skeymap_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    uint32_t owner_tid = gen >> 20;
    if (__builtin_expect(idx == 0U || owner_tid == 0U || owner_tid >= 4096U, 0)) return NULL;
    TkMtSkeyTable* tbl = __builtin_expect(owner_tid == tk_tls_tid && tk_tls_skey_tbl != NULL, 1)
        ? tk_tls_skey_tbl
        : atomic_load_explicit(&tk_mt_skey_tables[owner_tid], memory_order_acquire);
    if (__builtin_expect(!tbl || idx >= atomic_load_explicit(&tbl->used, memory_order_acquire), 0)) return NULL;
    uint32_t cidx = idx >> 10;
    if (__builtin_expect(cidx >= 1024U, 0)) return NULL;
    TkSKeyMap* chunk = atomic_load_explicit(&tbl->chunks[cidx], memory_order_acquire);
    if (__builtin_expect(!chunk, 0)) return NULL;
    TkSKeyMap* m = &chunk[idx & 1023U];
    if (__builtin_expect(atomic_load_explicit(&m->state, memory_order_acquire) != ((((uint64_t)gen) << 32) | 1ULL), 0)) return NULL;
    return m;
}
#else
TK_GLOBAL(TK_TLS TkSKeyMap* tk_skey_slots, NULL);
TK_GLOBAL(TK_TLS uint32_t tk_skey_slot_cap, 0);
TK_GLOBAL(TK_TLS uint32_t tk_skey_slot_used, 1);
TK_GLOBAL(TK_TLS uint32_t* tk_skey_free_list, NULL);
TK_GLOBAL(TK_TLS uint32_t tk_skey_free_len, 0);
TK_GLOBAL(TK_TLS uint32_t tk_skey_free_cap, 0);

TK_INLINE TkSKeyMap* tk_skeymap_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    if (__builtin_expect(idx == 0 || idx >= tk_skey_slot_used || !tk_skey_slots, 0)) return NULL;
    TkSKeyMap* m = &tk_skey_slots[idx];
    if (__builtin_expect(!m->alive || m->gen != gen, 0)) return NULL;
    return m;
}
#endif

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
    TkSKeyMap* m;
#ifdef TK_MT
    TkMtSkeyTable* tbl = tk_mt_ensure_skey_tbl();
    TkMtThreadState* st = tk_tls_state;
    int is_new = 0;
    uint32_t cur = 0U;
    if (st->comp_free_head[3] == 0U &&
        atomic_load_explicit(&tbl->remote_free_head, memory_order_relaxed) != 0U) {
        st->comp_free_head[3] = atomic_exchange_explicit(&tbl->remote_free_head, 0U, memory_order_acquire);
    }
    if (st->comp_free_head[3] != 0U) {
        idx = st->comp_free_head[3];
        TkSKeyMap* chunk = atomic_load_explicit(&tbl->chunks[idx >> 10], memory_order_relaxed);
        m = &chunk[idx & 1023U];
        st->comp_free_head[3] = (uint32_t)m->len;
        gen = (uint32_t)(atomic_load_explicit(&m->state, memory_order_relaxed) >> 32);
        if ((gen >> 20) != tk_tls_tid || (gen & 0xFFFFFU) == 0U) gen = tk_tls_tid_prefix;
    } else {
        cur = atomic_load_explicit(&tbl->used, memory_order_relaxed);
        if (cur >= tbl->cap) {
            uint32_t cidx = cur >> 10;
            if (cidx >= 1024U) {
                fprintf(stderr, "tektite: skey map handle table exhausted\n");
                exit(1);
            }
            TkSKeyMap* nchunk = (TkSKeyMap*)calloc(1024U, sizeof(TkSKeyMap));
            if (!nchunk) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
            atomic_store_explicit(&tbl->chunks[cidx], nchunk, memory_order_release);
            tbl->cap = (cidx + 1U) << 10;
        }
        idx = cur;
        gen = tk_tls_tid_prefix;
        TkSKeyMap* chunk = atomic_load_explicit(&tbl->chunks[idx >> 10], memory_order_relaxed);
        m = &chunk[idx & 1023U];
        is_new = 1;
    }
#else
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
    m = &tk_skey_slots[idx];
#endif
    int64_t capped = cap > (1LL << 27) ? (1LL << 27) : cap;
    int64_t need = capped > 0 ? (capped * 2) : 16;
    int64_t p2 = 16;
    while (p2 < need && p2 < (1LL << 28)) p2 <<= 1;
    m->slots = (TkSKeySlot*)calloc((size_t)p2, sizeof(TkSKeySlot));
    if (!m->slots) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    m->cap = p2;
    m->len = 0;
    m->used = 0;
#ifdef TK_MT
    st->local_allocs++;
    atomic_store_explicit(&m->state, (((uint64_t)gen) << 32) | 1ULL, memory_order_release);
    if (is_new) {
        atomic_store_explicit(&tbl->used, cur + 1U, memory_order_release);
    }
#else
    m->gen = gen;
    m->alive = 1;
#endif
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
    uint32_t idx = (uint32_t)((uint64_t)h & 0xFFFFFFFFULL);
#ifdef TK_MT
    uint32_t expected_gen = (uint32_t)((uint64_t)h >> 32);
    uint32_t owner_tid = expected_gen >> 20;
    uint32_t low = (expected_gen + 1U) & 0xFFFFFU;
    if (low == 0U) low = 1U;
    uint64_t dead_state = ((uint64_t)((owner_tid << 20) | low)) << 32;
    uint64_t cur = atomic_load_explicit(&m->state, memory_order_acquire);
    int claimed = 0;
    while (cur == ((((uint64_t)expected_gen) << 32) | 1ULL)) {
        if (atomic_compare_exchange_weak_explicit(
                &m->state, &cur, dead_state,
                memory_order_acq_rel, memory_order_acquire)) {
            claimed = 1;
            break;
        }
    }
    if (!claimed) return 0;
    for (int64_t i = 0; i < m->cap; i++) {
        if (m->slots[i].state == 1) tk_skey_slot_free_key(&m->slots[i]);
    }
    free(m->slots);
    m->slots = NULL; m->cap = 0; m->len = 0; m->used = 0;
    tk_c11_live_handles--;
    if (owner_tid == tk_tls_tid) {
        TkMtThreadState* st = tk_tls_state;
        m->len = (int64_t)st->comp_free_head[3];
        st->comp_free_head[3] = idx;
        st->local_frees++;
    } else {
        TkMtSkeyTable* otbl = atomic_load_explicit(&tk_mt_skey_tables[owner_tid], memory_order_acquire);
        if (otbl) {
            uint32_t head = atomic_load_explicit(&otbl->remote_free_head, memory_order_relaxed);
            do {
                m->len = (int64_t)head;
            } while (!atomic_compare_exchange_weak_explicit(
                &otbl->remote_free_head, &head, idx,
                memory_order_acq_rel, memory_order_relaxed));
        }
        TkMtThreadState* ost = atomic_load_explicit(&tk_mt_thread_states[owner_tid], memory_order_acquire);
        if (ost) {
            int64_t after = atomic_fetch_sub_explicit(&ost->orphan_live, 1LL, memory_order_acq_rel) - 1LL;
            if (after == 0LL) {
                tk_mt_retire_state(ost);
            }
        }
    }
#else
    for (int64_t i = 0; i < m->cap; i++) {
        if (m->slots[i].state == 1) tk_skey_slot_free_key(&m->slots[i]);
    }
    free(m->slots);
    m->slots = NULL; m->cap = 0; m->len = 0; m->used = 0;
    m->alive = 0;
    m->gen = (m->gen + 1U) ? (m->gen + 1U) : 1U;
    tk_c11_live_handles--;
    if (tk_skey_free_len >= tk_skey_free_cap) {
        uint32_t ncap = tk_skey_free_cap ? (tk_skey_free_cap * 2U) : 64U;
        uint32_t* nf = (uint32_t*)realloc(tk_skey_free_list, (size_t)ncap * sizeof(uint32_t));
        if (nf) { tk_skey_free_list = nf; tk_skey_free_cap = ncap; }
    }
    if (tk_skey_free_len < tk_skey_free_cap) tk_skey_free_list[tk_skey_free_len++] = idx;
#endif
    return 1;
}
#endif // TK_NEED_SKEYMAP

static TK_NOINLINE int64_t tk_drop_handle(int64_t kind, int64_t id) {
    if (id == 0) return 0;
    switch (kind) {
#ifdef TK_NEED_VEC
        case 1: return tk_vec_free(id);
#endif
#ifdef TK_NEED_MAP
        case 2: return tk_map_free(id);
#endif
#ifdef TK_NEED_OBJ
        case 4: return tk_obj_free(id);
#endif
#ifdef TK_NEED_ENUM
        case 5: return tk_enum_free(id);
#endif
        case 8: return tk_buf_free(id);
        case 9: return tk_arr_free(id);
#ifdef TK_NEED_SKEYMAP
        case 10: return tk_skeymap_free(id);
#endif
#ifdef TK_NEED_SOA
        case 11: return tk_soa_free(id);
#endif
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

/* Lightweight internal high-water-mark introspection (0 overhead on hot paths):
   0 = live handles, 1 = buf slot HWM, 2 = arr slot HWM, 3 = slab bytes,
   4 = med-pool chunk bytes, 5 = MT thread-state count, 6 = obj slot HWM,
   7 = enum slot HWM, 8 = map slot HWM, 9 = skeymap slot HWM. */
static TK_NOINLINE int64_t tk_mem_stats(int64_t which) {
    if (which == 0) return tk_live_handles();
#ifdef TK_MT
    int64_t acc = 0;
    tk_mt_retire_spin_lock();
    for (TkMtThreadState* st = tk_mt_all_states; st != NULL; st = st->next_all) {
        if (which == 1 && st->buf_tbl) {
            uint32_t u = atomic_load_explicit(&st->buf_tbl->used, memory_order_acquire);
            if (u > 1U) acc += (int64_t)(u - 1U);
        } else if (which == 2 && st->arr_tbl) {
            uint32_t u = atomic_load_explicit(&st->arr_tbl->used, memory_order_acquire);
            if (u > 1U) acc += (int64_t)(u - 1U);
        } else if (which == 3) {
            acc += (int64_t)st->slab_len * 65536LL;
        } else if (which == 4) {
            acc += (int64_t)st->med_chunk_len * (int64_t)TK_POOL_MED_CHUNK_BYTES;
        } else if (which == 5) {
            acc += 1;
        }
#ifdef TK_NEED_OBJ
        else if (which == 6 && st->comp_tbl[0]) {
            uint32_t u = atomic_load_explicit(&((TkMtObjTable*)st->comp_tbl[0])->used, memory_order_acquire);
            if (u > 1U) acc += (int64_t)(u - 1U);
        }
#endif
#ifdef TK_NEED_ENUM
        else if (which == 7 && st->comp_tbl[1]) {
            uint32_t u = atomic_load_explicit(&((TkMtEnumTable*)st->comp_tbl[1])->used, memory_order_acquire);
            if (u > 1U) acc += (int64_t)(u - 1U);
        }
#endif
#ifdef TK_NEED_MAP
        else if (which == 8 && st->comp_tbl[2]) {
            uint32_t u = atomic_load_explicit(&((TkMtMapTable*)st->comp_tbl[2])->used, memory_order_acquire);
            if (u > 1U) acc += (int64_t)(u - 1U);
        }
#endif
#ifdef TK_NEED_SKEYMAP
        else if (which == 9 && st->comp_tbl[3]) {
            uint32_t u = atomic_load_explicit(&((TkMtSkeyTable*)st->comp_tbl[3])->used, memory_order_acquire);
            if (u > 1U) acc += (int64_t)(u - 1U);
        }
#endif
#ifdef TK_NEED_SOA
        else if (which == 10 && st->comp_tbl[4]) {
            uint32_t u = atomic_load_explicit(&((TkMtSoaTable*)st->comp_tbl[4])->used, memory_order_acquire);
            if (u > 1U) acc += (int64_t)(u - 1U);
        }
#endif
    }
    tk_mt_retire_spin_unlock();
    return acc;
#else
    if (which == 1) return tk_buf_slot_used > 1U ? (int64_t)(tk_buf_slot_used - 1U) : 0;
    if (which == 2) return tk_arr_slot_used > 1U ? (int64_t)(tk_arr_slot_used - 1U) : 0;
    if (which == 3) return (int64_t)tk_tls_slab_len * 65536LL;
    if (which == 4) return (int64_t)tk_tls_med_chunk_len * (int64_t)TK_POOL_MED_CHUNK_BYTES;
    if (which == 5) return 1;
#ifdef TK_NEED_OBJ
    if (which == 6) return tk_obj_slot_used > 1U ? (int64_t)(tk_obj_slot_used - 1U) : 0;
#endif
#ifdef TK_NEED_ENUM
    if (which == 7) return tk_enum_slot_used > 1U ? (int64_t)(tk_enum_slot_used - 1U) : 0;
#endif
#ifdef TK_NEED_MAP
    if (which == 8) return tk_map_slot_used > 1U ? (int64_t)(tk_map_slot_used - 1U) : 0;
#endif
#ifdef TK_NEED_SKEYMAP
    if (which == 9) return tk_skey_slot_used > 1U ? (int64_t)(tk_skey_slot_used - 1U) : 0;
#endif
#ifdef TK_NEED_SOA
    if (which == 10) return tk_soa_slot_used > 1U ? (int64_t)(tk_soa_slot_used - 1U) : 0;
#endif
    return 0;
#endif
}

#define TK_HAS_COMPOSITE 1
static TK_NOINLINE void tk_composite_tls_cleanup(void) {
#ifdef TK_NEED_OBJ
#ifdef TK_MT
    tk_tls_obj_tbl = NULL;
#else
    if (tk_obj_slots) {
        for (uint32_t i = 1; i < tk_obj_slot_used; i++) {
            if (tk_obj_slots[i].alive && tk_obj_slots[i].ext) free(tk_obj_slots[i].ext);
        }
        free(tk_obj_slots); tk_obj_slots = NULL; tk_obj_slot_cap = 0; tk_obj_slot_used = 1;
    }
    if (tk_obj_free_list) { free(tk_obj_free_list); tk_obj_free_list = NULL; tk_obj_free_len = 0; tk_obj_free_cap = 0; }
#endif
#endif
#ifdef TK_NEED_ENUM
#ifdef TK_MT
    tk_tls_enum_tbl = NULL;
#else
    if (tk_enum_slots) { free(tk_enum_slots); tk_enum_slots = NULL; tk_enum_slot_cap = 0; tk_enum_slot_used = 1; }
    if (tk_enum_free_list) { free(tk_enum_free_list); tk_enum_free_list = NULL; tk_enum_free_len = 0; tk_enum_free_cap = 0; }
#endif
#endif
#ifdef TK_NEED_MAP
#ifdef TK_MT
    tk_tls_map_tbl = NULL;
#else
    if (tk_map_slots) {
        for (uint32_t i = 1; i < tk_map_slot_used; i++) {
            if (tk_map_slots[i].alive && tk_map_slots[i].ctrl) {
#ifndef _WIN32
                if (tk_map_slots[i].mmap_len > 0) munmap(tk_map_slots[i].ctrl, tk_map_slots[i].mmap_len);
                else free(tk_map_slots[i].ctrl);
#else
                free(tk_map_slots[i].ctrl);
#endif
            }
        }
        free(tk_map_slots); tk_map_slots = NULL; tk_map_slot_cap = 0; tk_map_slot_used = 1;
    }
    if (tk_map_free_list) { free(tk_map_free_list); tk_map_free_list = NULL; tk_map_free_len = 0; tk_map_free_cap = 0; }
#endif
#endif
#ifdef TK_NEED_SOA
#ifdef TK_MT
    tk_tls_soa_tbl = NULL;
#else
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
#endif
#endif
#ifdef TK_NEED_SKEYMAP
#ifdef TK_MT
    tk_tls_skey_tbl = NULL;
#else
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
#endif
#endif
}
