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
extern _Atomic uint64_t TK_RT_CSTR_FAST_OK;

typedef struct {
    TkRtStrView* _Atomic chunks[512];
    _Atomic size_t len;
} TkMtCstrTable;

extern TkRtStrView* _Atomic TK_RT_CSTR_CHUNKS[2048];
extern _Atomic size_t TK_RT_CSTR_LEN;
extern TkMtCstrTable* _Atomic TK_RT_MTCSTR_TABLES[4096];

extern const TkRtSvecView* _Atomic TK_RT_SVEC_CHUNKS[512];
extern _Atomic size_t TK_RT_SVEC_LEN;
extern _Atomic uint64_t TK_RT_SVEC_FAST_OK;

extern int64_t tk_rt_str_new_raw(const uint8_t* ptr, int64_t len);
extern int64_t tk_rt_str_new_utf8(const uint8_t* ptr, int64_t len);
extern int64_t tk_rt_str_free(int64_t id);
extern int64_t tk_rt_str_arena_mark(void);
extern int64_t tk_rt_str_arena_reset(int64_t mark);
extern int64_t tk_rt_str_persist(int64_t id);
extern int64_t tk_rt_str_intern(const uint8_t* ptr, size_t len);
extern int64_t tk_rt_str_copy_to_buf(int64_t id, uint8_t* dst, int64_t cap);
#ifdef TK_HAS_FULL_RUNTIME
extern int64_t tk_rt_regex_find_bounds(int64_t re_id, int64_t text, int64_t start);
extern int64_t tk_rt_regex_find_bounds_raw(int64_t re_id, const uint8_t* ptr, int64_t len, int64_t start);
extern int64_t tk_rt_regex_is_match(int64_t re_id, int64_t text);
extern int64_t tk_rt_regex_is_match_raw(int64_t re_id, const uint8_t* ptr, int64_t len);
extern int64_t tk_rt_sqlite_bind_str(int64_t stmt_id, int64_t idx, int64_t val_id);
extern int64_t tk_rt_sqlite_bind_str_raw(int64_t stmt_id, int64_t idx, const uint8_t* ptr, int64_t len);
typedef struct {
    int32_t kind;
    int32_t idx;
    int64_t val;
    const uint8_t* ptr;
} TkSqlBindOp;
extern int64_t tk_rt_sqlite_exec_bound(int64_t stmt_id, const TkSqlBindOp* ops, int64_t n_ops, int64_t do_reset);
extern int64_t tk_rt_sqlite_query_json_bound(int64_t stmt_id, const TkSqlBindOp* ops, int64_t n_ops, int64_t do_reset);
#endif
extern int64_t tk_rt_str_len(int64_t id);
extern int64_t tk_rt_str_byte_at(int64_t id, int64_t idx);
extern int64_t tk_rt_str_eq(int64_t a, int64_t b);
extern int64_t tk_rt_str_cmp(int64_t a, int64_t b);
extern int64_t tk_rt_str_from_f64_bits(int64_t bits);
extern int64_t tk_rt_str_to_f64_bits(int64_t id, int64_t def_bits);
extern int64_t tk_rt_str_replace(int64_t id, int64_t from, int64_t to);
extern int64_t tk_rt_str_hash_i64(int64_t id);
extern int64_t tk_rt_str_index_of(int64_t hay, int64_t pat);
extern int64_t tk_rt_str_contains(int64_t hay, int64_t pat);
extern int64_t tk_rt_str_count(int64_t hay, int64_t pat);
extern int64_t tk_rt_str_starts_with(int64_t hay, int64_t pre);
extern int64_t tk_rt_str_ends_with(int64_t hay, int64_t suf);
extern int64_t tk_rt_str_slice(int64_t id, int64_t start, int64_t end);
extern int64_t tk_rt_str_concat(int64_t a, int64_t b);
extern int64_t tk_rt_str_to_i64(int64_t id, int64_t defv);
extern int64_t tk_rt_str_from_i64(int64_t n);
extern int64_t tk_rt_str_trim(int64_t id);
extern int64_t tk_rt_str_to_lower(int64_t id);
extern int64_t tk_rt_str_to_upper(int64_t id);
extern int64_t tk_rt_str_split_count(int64_t id, int64_t sep);
extern int64_t tk_rt_str_split_get(int64_t id, int64_t sep, int64_t idx);
extern int64_t tk_rt_svec_get(int64_t id, int64_t idx);
extern int64_t tk_rt_svec_len(int64_t id);
extern int64_t tk_rt_stdout_write(int64_t s);
extern int64_t tk_rt_stdout_flush(void);

#define TK_FCSTR_TAG_SHIFT 56
#define TK_FCSTR_TAG 0x7EULL
#define TK_FCSTR_TAG_MASK (TK_FCSTR_TAG << TK_FCSTR_TAG_SHIFT)
#define TK_MTCSTR_TAG 0x7DULL
#define TK_MTCSTR_TAG_MASK (TK_MTCSTR_TAG << TK_FCSTR_TAG_SHIFT)
#define TK_FCSTR_BLOCK_SIZE 65536ULL
#define TK_FCSTR_MAX_BYTES (64ULL << 20)

typedef struct TkFcstrLargeNode {
    void* ptr;
    size_t len;
    struct TkFcstrLargeNode* next;
} TkFcstrLargeNode;

TK_GLOBAL_NOINIT(TkRtStrView* tk_fcstr_chunks[2048]);
TK_GLOBAL(size_t tk_fcstr_len, 0);
TK_GLOBAL_NOINIT(uint8_t* tk_fcstr_blocks[1024]);
TK_GLOBAL(size_t tk_fcstr_block_count, 0);
TK_GLOBAL(uint8_t* tk_fcstr_cur_block, NULL);
TK_GLOBAL(size_t tk_fcstr_cur_used, 0);
TK_GLOBAL(size_t tk_fcstr_total_bytes, 0);
TK_GLOBAL(size_t tk_fcstr_owned_top_slot, 0);
TK_GLOBAL(int tk_fcstr_atexit_reg, 0);
TK_GLOBAL(int64_t tk_fcstr_empty_id, 0);
TK_GLOBAL(TkFcstrLargeNode* tk_fcstr_large_head, NULL);

typedef struct {
    size_t len;
    size_t block_count;
    size_t cur_used;
    TkFcstrLargeNode* large_head;
} TkFStrMark;

typedef struct {
    TkFStrMark fm;
    int64_t rt_mark;
    uint64_t gen;
} TkFStrUserMark;

#define TK_ST_UMARK_TAG 0x2000000000000000ULL
#define TK_MT_UMARK_TAG 0x1000000000000000ULL
#define TK_UMARK_TAG_MASK 0x3000000000000000ULL
#define TK_UMARK_IDX_MASK 0x00FFFFFFULL
#define TK_UMARK_GEN_MASK 0x0000000FFFFFFFFFULL
TK_GLOBAL(TkFStrUserMark* tk_fstr_umarks, NULL);
TK_GLOBAL(size_t tk_fstr_umark_depth, 0);
TK_GLOBAL(size_t tk_fstr_umark_cap, 0);
TK_GLOBAL(uint64_t tk_fstr_umark_seq, 0ULL);

#ifdef TK_MT
typedef struct TkMtCstrAllocNode {
    void* ptr;
    struct TkMtCstrAllocNode* next;
} TkMtCstrAllocNode;

typedef struct {
    size_t mt_len;
    size_t block_count;
    size_t cur_used;
    TkFcstrLargeNode* large_head;
    int64_t rt_mark;
    uint64_t gen;
} TkMtFStrUserMark;

typedef struct TkMtCstrArena {
    uint8_t** blocks;
    size_t block_count;
    size_t block_cap;
    uint8_t* cur_block;
    size_t cur_used;
    size_t total_bytes;
    TkFcstrLargeNode* large_head;
    TkMtFStrUserMark* umarks;
    size_t umark_depth;
    size_t umark_cap;
    uint64_t umark_seq;
    struct TkMtCstrArena* next;
} TkMtCstrArena;

TK_GLOBAL(_Atomic uint32_t tk_mtcstr_tid_ctr, 0U);
TK_GLOBAL(_Atomic int tk_mtcstr_atexit_reg, 0);
TK_GLOBAL(TkMtCstrAllocNode* _Atomic tk_mtcstr_alloc_head, NULL);
TK_GLOBAL(TkMtCstrArena* _Atomic tk_mtcstr_arena_head, NULL);
TK_GLOBAL(TK_TLS uint32_t tk_mtcstr_tid, 0U);
TK_GLOBAL(TK_TLS TkMtCstrTable* tk_mtcstr_tbl, NULL);
TK_GLOBAL(TK_TLS size_t tk_mtcstr_len, 0);
TK_GLOBAL(TK_TLS TkMtCstrArena* tk_mtcstr_arena, NULL);

static void tk_mtcstr_track_ptr(void* p) {
    TkMtCstrAllocNode* node = (TkMtCstrAllocNode*)malloc(sizeof(TkMtCstrAllocNode));
    if (!node) return;
    node->ptr = p;
    TkMtCstrAllocNode* head = atomic_load_explicit(&tk_mtcstr_alloc_head, memory_order_relaxed);
    do {
        node->next = head;
    } while (!atomic_compare_exchange_weak_explicit(
        &tk_mtcstr_alloc_head, &head, node, memory_order_release, memory_order_relaxed));
}

static void tk_mtcstr_cleanup(void) {
    for (size_t i = 0; i < 4096; i++) {
        atomic_store_explicit(&TK_RT_MTCSTR_TABLES[i], NULL, memory_order_relaxed);
    }
    TkMtCstrArena* ar = atomic_exchange_explicit(&tk_mtcstr_arena_head, NULL, memory_order_acquire);
    while (ar) {
        TkMtCstrArena* next_ar = ar->next;
        TkFcstrLargeNode* ln = ar->large_head;
        while (ln) {
            TkFcstrLargeNode* nx = ln->next;
            free(ln->ptr);
            free(ln);
            ln = nx;
        }
        for (size_t i = 0; i < ar->block_count; i++) {
            free(ar->blocks[i]);
        }
        free(ar->blocks);
        free(ar->umarks);
        free(ar);
        ar = next_ar;
    }
    TkMtCstrAllocNode* cur = atomic_exchange_explicit(&tk_mtcstr_alloc_head, NULL, memory_order_acquire);
    while (cur) {
        TkMtCstrAllocNode* next = cur->next;
        free(cur->ptr);
        free(cur);
        cur = next;
    }
}

static TK_NOINLINE TkMtCstrArena* tk_mtcstr_ensure_arena(void) {
    if (__builtin_expect(tk_mtcstr_arena != NULL, 1)) return tk_mtcstr_arena;
    if (atomic_exchange_explicit(&tk_mtcstr_atexit_reg, 1, memory_order_acq_rel) == 0) {
        atexit(tk_mtcstr_cleanup);
    }
    TkMtCstrArena* ar = (TkMtCstrArena*)calloc(1, sizeof(TkMtCstrArena));
    if (!ar) return NULL;
    TkMtCstrArena* head = atomic_load_explicit(&tk_mtcstr_arena_head, memory_order_relaxed);
    do {
        ar->next = head;
    } while (!atomic_compare_exchange_weak_explicit(
        &tk_mtcstr_arena_head, &head, ar, memory_order_release, memory_order_relaxed));
    tk_mtcstr_arena = ar;
    return ar;
}

static TK_NOINLINE TkMtCstrTable* tk_mtcstr_ensure_tbl(void) {
    if (__builtin_expect(tk_mtcstr_tbl != NULL, 1)) return tk_mtcstr_tbl;
    if (!tk_mtcstr_ensure_arena()) return NULL;
    uint32_t tid = atomic_fetch_add_explicit(&tk_mtcstr_tid_ctr, 1U, memory_order_relaxed) + 1U;
    if (tid >= 4096U) return NULL;
    TkMtCstrTable* tbl = (TkMtCstrTable*)calloc(1, sizeof(TkMtCstrTable));
    if (!tbl) return NULL;
    tk_mtcstr_track_ptr(tbl);
    tk_mtcstr_tid = tid;
    tk_mtcstr_tbl = tbl;
    atomic_store_explicit(&TK_RT_MTCSTR_TABLES[tid], tbl, memory_order_release);
    return tbl;
}

static TK_NOINLINE TkRtStrView* tk_mtcstr_alloc_chunk(TkMtCstrTable* tbl, size_t cidx) {
    TkRtStrView* ch = (TkRtStrView*)calloc(4096, sizeof(TkRtStrView));
    if (!ch) return NULL;
    tk_mtcstr_track_ptr(ch);
    atomic_store_explicit(&tbl->chunks[cidx], ch, memory_order_release);
    return ch;
}

static TK_NOINLINE uint8_t* tk_mtcstr_alloc_block(TkMtCstrArena* ar) {
    if (ar->total_bytes >= TK_FCSTR_MAX_BYTES) return NULL;
    if (ar->block_count >= ar->block_cap) {
        size_t ncap = ar->block_cap ? ar->block_cap * 2 : 16;
        uint8_t** nb = (uint8_t**)realloc(ar->blocks, ncap * sizeof(uint8_t*));
        if (!nb) return NULL;
        ar->blocks = nb;
        ar->block_cap = ncap;
    }
    uint8_t* blk = (uint8_t*)malloc(TK_FCSTR_BLOCK_SIZE);
    if (!blk) return NULL;
    ar->blocks[ar->block_count++] = blk;
    ar->cur_block = blk;
    ar->cur_used = 0;
    ar->total_bytes += TK_FCSTR_BLOCK_SIZE;
    return blk;
}

static inline int64_t tk_mtcstr_new_view(const uint8_t* ptr, int64_t len) {
    if (len < 0 || tk_mtcstr_len >= (512ULL * 4096ULL - 4)) return tk_rt_str_new_utf8(ptr, len);
    TkMtCstrTable* tbl = tk_mtcstr_ensure_tbl();
    if (!tbl) return tk_rt_str_new_utf8(ptr, len);
    size_t idx = tk_mtcstr_len;
    size_t cidx = idx >> 12;
    TkRtStrView* ch = atomic_load_explicit(&tbl->chunks[cidx], memory_order_relaxed);
    if (__builtin_expect(!ch, 0)) {
        ch = tk_mtcstr_alloc_chunk(tbl, cidx);
        if (!ch) return tk_rt_str_new_utf8(ptr, len);
    }
    ch[idx & 4095].ptr = ptr ? ptr : (const uint8_t*)"";
    ch[idx & 4095].len = (size_t)len;
    tk_mtcstr_len = idx + 1;
    atomic_store_explicit(&tbl->len, idx + 1, memory_order_release);
    return (int64_t)(TK_MTCSTR_TAG_MASK | (((uint64_t)tk_mtcstr_tid) << 32) | (uint64_t)(idx + 1));
}

static inline int64_t tk_mtcstr_new_utf8(const uint8_t* ptr, int64_t len) {
    if (len < 0 || len > (16LL << 20) || (len > 0 && !ptr) || tk_mtcstr_len >= (512ULL * 4096ULL - 4)) {
        return tk_rt_str_new_utf8(ptr, len);
    }
    if (len == 0) return tk_mtcstr_new_view((const uint8_t*)"", 0);
    TkMtCstrTable* tbl = tk_mtcstr_ensure_tbl();
    TkMtCstrArena* ar = tk_mtcstr_arena;
    if (!tbl || !ar) return tk_rt_str_new_utf8(ptr, len);
    size_t n = (size_t)len;
    uint8_t* dst = NULL;
    int is_large = 0;
    if (__builtin_expect(n <= 4096, 1)) {
        if (__builtin_expect(!ar->cur_block || ar->cur_used + n > TK_FCSTR_BLOCK_SIZE, 0)) {
            if (!tk_mtcstr_alloc_block(ar)) return tk_rt_str_new_utf8(ptr, len);
        }
        dst = ar->cur_block + ar->cur_used;
        memcpy(dst, ptr, n);
        ar->cur_used += n;
    } else {
        if (ar->total_bytes + n > TK_FCSTR_MAX_BYTES) return tk_rt_str_new_utf8(ptr, len);
        dst = (uint8_t*)malloc(n);
        if (!dst) return tk_rt_str_new_utf8(ptr, len);
        TkFcstrLargeNode* node = (TkFcstrLargeNode*)malloc(sizeof(TkFcstrLargeNode));
        if (!node) {
            free(dst);
            return tk_rt_str_new_utf8(ptr, len);
        }
        memcpy(dst, ptr, n);
        node->ptr = dst;
        node->len = n;
        node->next = ar->large_head;
        ar->large_head = node;
        ar->total_bytes += n;
        is_large = 1;
    }
    size_t idx = tk_mtcstr_len;
    size_t cidx = idx >> 12;
    TkRtStrView* ch = atomic_load_explicit(&tbl->chunks[cidx], memory_order_relaxed);
    if (__builtin_expect(!ch, 0)) {
        ch = tk_mtcstr_alloc_chunk(tbl, cidx);
        if (!ch) {
            if (is_large) {
                TkFcstrLargeNode* ln = ar->large_head;
                ar->large_head = ln->next;
                if (ar->total_bytes >= ln->len) ar->total_bytes -= ln->len;
                free(ln->ptr);
                free(ln);
            }
            return tk_rt_str_new_utf8(ptr, len);
        }
    }
    ch[idx & 4095].ptr = dst;
    ch[idx & 4095].len = n;
    tk_mtcstr_len = idx + 1;
    atomic_store_explicit(&tbl->len, idx + 1, memory_order_release);
    return (int64_t)(TK_MTCSTR_TAG_MASK | (((uint64_t)tk_mtcstr_tid) << 32) | (uint64_t)(idx + 1));
}
#endif

static void tk_fcstr_cleanup(void) {
    TkFcstrLargeNode* ln = tk_fcstr_large_head;
    tk_fcstr_large_head = NULL;
    while (ln) {
        TkFcstrLargeNode* nx = ln->next;
        free(ln->ptr);
        free(ln);
        ln = nx;
    }
    for (size_t i = 0; i < tk_fcstr_block_count; i++) {
        free(tk_fcstr_blocks[i]);
        tk_fcstr_blocks[i] = NULL;
    }
    tk_fcstr_block_count = 0;
    tk_fcstr_cur_block = NULL;
    tk_fcstr_cur_used = 0;
    for (size_t i = 0; i < 2048; i++) {
        if (tk_fcstr_chunks[i]) {
            atomic_store_explicit(&TK_RT_CSTR_CHUNKS[i], NULL, memory_order_relaxed);
            free(tk_fcstr_chunks[i]);
            tk_fcstr_chunks[i] = NULL;
        }
    }
    atomic_store_explicit(&TK_RT_CSTR_LEN, 0, memory_order_relaxed);
    tk_fcstr_len = 0;
    free(tk_fstr_umarks);
    tk_fstr_umarks = NULL;
    tk_fstr_umark_depth = 0;
    tk_fstr_umark_cap = 0;
}

static TK_NOINLINE TkRtStrView* tk_fcstr_alloc_chunk(size_t cidx) {
    if (!tk_fcstr_atexit_reg) {
        tk_fcstr_atexit_reg = 1;
        atexit(tk_fcstr_cleanup);
    }
    TkRtStrView* ch = (TkRtStrView*)calloc(4096, sizeof(TkRtStrView));
    if (!ch) return NULL;
    tk_fcstr_chunks[cidx] = ch;
    atomic_store_explicit(&TK_RT_CSTR_CHUNKS[cidx], ch, memory_order_release);
    return ch;
}

static TK_NOINLINE uint8_t* tk_fcstr_alloc_block(void) {
    if (tk_fcstr_block_count >= 1024 || tk_fcstr_total_bytes >= TK_FCSTR_MAX_BYTES) return NULL;
    if (!tk_fcstr_atexit_reg) {
        tk_fcstr_atexit_reg = 1;
        atexit(tk_fcstr_cleanup);
    }
    uint8_t* blk = (uint8_t*)malloc(TK_FCSTR_BLOCK_SIZE);
    if (!blk) return NULL;
    tk_fcstr_blocks[tk_fcstr_block_count++] = blk;
    tk_fcstr_cur_block = blk;
    tk_fcstr_cur_used = 0;
    tk_fcstr_total_bytes += TK_FCSTR_BLOCK_SIZE;
    return blk;
}

#ifdef TK_MT
TK_TINY_INLINE int tk_fcstr_can_alloc(void) {
    return atomic_load_explicit(&tk_mt_spawned, memory_order_relaxed) == 0U;
}
#else
TK_TINY_INLINE int tk_fcstr_can_alloc(void) { return 1; }
#endif

static inline int64_t tk_fstr_new_view(const uint8_t* ptr, int64_t len) {
    if (__builtin_expect(
            tk_fcstr_can_alloc() && len >= 0 && tk_fcstr_len < (2048ULL * 4096ULL - 4) &&
                atomic_load_explicit(&TK_RT_CSTR_FAST_OK, memory_order_relaxed) != 0,
            1)) {
        if (len == 0 && tk_fcstr_empty_id != 0) return tk_fcstr_empty_id;
        size_t idx = tk_fcstr_len;
        size_t cidx = idx >> 12;
        TkRtStrView* ch = tk_fcstr_chunks[cidx];
        if (__builtin_expect(!ch, 0)) {
            ch = tk_fcstr_alloc_chunk(cidx);
            if (!ch) return tk_rt_str_new_utf8(ptr, len);
        }
        ch[idx & 4095].ptr = ptr ? ptr : (const uint8_t*)"";
        ch[idx & 4095].len = (size_t)len;
        tk_fcstr_len = idx + 1;
        atomic_store_explicit(&TK_RT_CSTR_LEN, idx + 1, memory_order_release);
        int64_t id = (int64_t)(TK_FCSTR_TAG_MASK | (uint64_t)(idx + 1));
        if (len == 0) tk_fcstr_empty_id = id;
        return id;
    }
#ifdef TK_MT
    if (atomic_load_explicit(&TK_RT_CSTR_FAST_OK, memory_order_relaxed) != 0) {
        return tk_mtcstr_new_view(ptr, len);
    }
#endif
    return tk_rt_str_new_utf8(ptr, len);
}

static TK_NOINLINE int64_t tk_fcstr_new_large_utf8(const uint8_t* ptr, int64_t len) {
    if (len <= 0 || !ptr) return tk_rt_str_new_utf8(ptr, len);
    size_t n = (size_t)len;
    if (tk_fcstr_total_bytes + n > TK_FCSTR_MAX_BYTES) return tk_rt_str_new_utf8(ptr, len);
    uint8_t* heap = (uint8_t*)malloc(n);
    if (!heap) return tk_rt_str_new_utf8(ptr, len);
    TkFcstrLargeNode* node = (TkFcstrLargeNode*)malloc(sizeof(TkFcstrLargeNode));
    if (!node) {
        free(heap);
        return tk_rt_str_new_utf8(ptr, len);
    }
    if (!tk_fcstr_atexit_reg) {
        tk_fcstr_atexit_reg = 1;
        atexit(tk_fcstr_cleanup);
    }
    memcpy(heap, ptr, n);
    node->ptr = heap;
    node->len = n;
    node->next = tk_fcstr_large_head;
    tk_fcstr_large_head = node;
    tk_fcstr_total_bytes += n;
    size_t idx = tk_fcstr_len;
    size_t cidx = idx >> 12;
    TkRtStrView* ch = tk_fcstr_chunks[cidx];
    if (__builtin_expect(!ch, 0)) {
        ch = tk_fcstr_alloc_chunk(cidx);
        if (!ch) return tk_rt_str_new_utf8(ptr, len);
    }
    ch[idx & 4095].ptr = heap;
    ch[idx & 4095].len = n;
    tk_fcstr_len = idx + 1;
    tk_fcstr_owned_top_slot = 0;
    atomic_store_explicit(&TK_RT_CSTR_LEN, idx + 1, memory_order_release);
    return (int64_t)(TK_FCSTR_TAG_MASK | (uint64_t)(idx + 1));
}

static inline int64_t tk_fstr_new_utf8(const uint8_t* ptr, int64_t len) {
    if (__builtin_expect(
            tk_fcstr_can_alloc() && len >= 0 && len <= (16LL << 20) && (len == 0 || ptr != NULL) &&
                tk_fcstr_len < (2048ULL * 4096ULL - 4) &&
                atomic_load_explicit(&TK_RT_CSTR_FAST_OK, memory_order_relaxed) != 0,
            1)) {
        if (len == 0) return tk_fstr_new_view((const uint8_t*)"", 0);
        if (__builtin_expect(len > 4096, 0)) {
            return tk_fcstr_new_large_utf8(ptr, len);
        }
        size_t n = (size_t)len;
        if (__builtin_expect(!tk_fcstr_cur_block || tk_fcstr_cur_used + n > TK_FCSTR_BLOCK_SIZE, 0)) {
            if (!tk_fcstr_alloc_block()) return tk_rt_str_new_utf8(ptr, len);
        }
        uint8_t* dst = tk_fcstr_cur_block + tk_fcstr_cur_used;
        memcpy(dst, ptr, n);
        tk_fcstr_cur_used += n;
        size_t idx = tk_fcstr_len;
        size_t cidx = idx >> 12;
        TkRtStrView* ch = tk_fcstr_chunks[cidx];
        if (__builtin_expect(!ch, 0)) {
            ch = tk_fcstr_alloc_chunk(cidx);
            if (!ch) return tk_rt_str_new_utf8(ptr, len);
        }
        ch[idx & 4095].ptr = dst;
        ch[idx & 4095].len = n;
        tk_fcstr_len = idx + 1;
        tk_fcstr_owned_top_slot = idx + 1;
        atomic_store_explicit(&TK_RT_CSTR_LEN, idx + 1, memory_order_release);
        return (int64_t)(TK_FCSTR_TAG_MASK | (uint64_t)(idx + 1));
    }
#ifdef TK_MT
    if (atomic_load_explicit(&TK_RT_CSTR_FAST_OK, memory_order_relaxed) != 0) {
        return tk_mtcstr_new_utf8(ptr, len);
    }
#endif
    return tk_rt_str_new_utf8(ptr, len);
}

TK_INLINE TkFStrMark tk_fstr_arena_mark(void) {
    TkFStrMark m = { tk_fcstr_len, tk_fcstr_block_count, tk_fcstr_cur_used, tk_fcstr_large_head };
    return m;
}

TK_INLINE void tk_fstr_arena_reset(TkFStrMark m) {
    if (!tk_fcstr_can_alloc()) { (void)m; return; }
    if (__builtin_expect(
            tk_fcstr_len == m.len && tk_fcstr_block_count == m.block_count && tk_fcstr_large_head == m.large_head,
            1)) {
        tk_fcstr_cur_used = m.cur_used;
        return;
    }
    if (__builtin_expect(tk_fcstr_len >= m.len && tk_fcstr_block_count >= m.block_count, 1)) {
        if (__builtin_expect(tk_fcstr_large_head != m.large_head, 0)) {
            while (tk_fcstr_large_head && tk_fcstr_large_head != m.large_head) {
                TkFcstrLargeNode* ln = tk_fcstr_large_head;
                tk_fcstr_large_head = ln->next;
                if (tk_fcstr_total_bytes >= ln->len) {
                    tk_fcstr_total_bytes -= ln->len;
                }
                free(ln->ptr);
                free(ln);
            }
        }
        if (__builtin_expect(tk_fcstr_block_count > m.block_count, 0)) {
            while (tk_fcstr_block_count > m.block_count) {
                size_t bi = --tk_fcstr_block_count;
                free(tk_fcstr_blocks[bi]);
                tk_fcstr_blocks[bi] = NULL;
                if (tk_fcstr_total_bytes >= TK_FCSTR_BLOCK_SIZE) {
                    tk_fcstr_total_bytes -= TK_FCSTR_BLOCK_SIZE;
                }
            }
            tk_fcstr_cur_block = m.block_count > 0 ? tk_fcstr_blocks[m.block_count - 1] : NULL;
        }
        tk_fcstr_cur_used = m.cur_used;
        tk_fcstr_len = m.len;
        tk_fcstr_owned_top_slot = 0;
        if (tk_fcstr_empty_id != 0) {
            size_t eslot = (size_t)((uint64_t)tk_fcstr_empty_id & 0x00FFFFFFFFFFFFFFULL);
            if (eslot > m.len) tk_fcstr_empty_id = 0;
        }
        atomic_store_explicit(&TK_RT_CSTR_LEN, m.len, memory_order_release);
    }
}

static inline int64_t tk_fstr_user_arena_mark(void) {
    if (tk_fcstr_can_alloc()) {
        int64_t rt_m = tk_rt_str_arena_mark();
        if (__builtin_expect(tk_fstr_umark_depth >= tk_fstr_umark_cap, 0)) {
            if (!tk_fcstr_atexit_reg) {
                tk_fcstr_atexit_reg = 1;
                atexit(tk_fcstr_cleanup);
            }
            size_t ncap = tk_fstr_umark_cap ? tk_fstr_umark_cap * 2 : 64;
            if (ncap > (size_t)TK_UMARK_IDX_MASK) ncap = (size_t)TK_UMARK_IDX_MASK;
            if (tk_fstr_umark_depth < ncap) {
                TkFStrUserMark* nm = (TkFStrUserMark*)realloc(tk_fstr_umarks, ncap * sizeof(TkFStrUserMark));
                if (!nm) return rt_m;
                tk_fstr_umarks = nm;
                tk_fstr_umark_cap = ncap;
            } else {
                return rt_m;
            }
        }
        uint64_t seq = ++tk_fstr_umark_seq;
        uint64_t gen = (seq & TK_UMARK_GEN_MASK);
        if (gen == 0ULL) gen = 1ULL;
        size_t idx = tk_fstr_umark_depth++;
        tk_fstr_umarks[idx].fm = tk_fstr_arena_mark();
        tk_fstr_umarks[idx].rt_mark = rt_m;
        tk_fstr_umarks[idx].gen = gen;
        return (int64_t)(TK_ST_UMARK_TAG | (gen << 24) | ((uint64_t)idx & TK_UMARK_IDX_MASK));
    }
#ifdef TK_MT
    {
        int64_t rt_m = tk_rt_str_arena_mark();
        TkMtCstrArena* ar = tk_mtcstr_ensure_arena();
        if (!ar) return rt_m;
        if (__builtin_expect(ar->umark_depth >= ar->umark_cap, 0)) {
            size_t ncap = ar->umark_cap ? ar->umark_cap * 2 : 64;
            if (ncap > (size_t)TK_UMARK_IDX_MASK) ncap = (size_t)TK_UMARK_IDX_MASK;
            if (ar->umark_depth < ncap) {
                TkMtFStrUserMark* nm = (TkMtFStrUserMark*)realloc(ar->umarks, ncap * sizeof(TkMtFStrUserMark));
                if (!nm) return rt_m;
                ar->umarks = nm;
                ar->umark_cap = ncap;
            } else {
                return rt_m;
            }
        }
        uint64_t seq = ++ar->umark_seq;
        uint64_t gen = (seq & TK_UMARK_GEN_MASK);
        if (gen == 0ULL) gen = 1ULL;
        size_t idx = ar->umark_depth++;
        ar->umarks[idx].mt_len = tk_mtcstr_len;
        ar->umarks[idx].block_count = ar->block_count;
        ar->umarks[idx].cur_used = ar->cur_used;
        ar->umarks[idx].large_head = ar->large_head;
        ar->umarks[idx].rt_mark = rt_m;
        ar->umarks[idx].gen = gen;
        return (int64_t)(TK_MT_UMARK_TAG | (gen << 24) | ((uint64_t)idx & TK_UMARK_IDX_MASK));
    }
#else
    return tk_rt_str_arena_mark();
#endif
}

static inline int64_t tk_fstr_user_arena_reset(int64_t mark) {
    uint64_t umark = (uint64_t)mark;
    if ((umark & TK_UMARK_TAG_MASK) == TK_ST_UMARK_TAG) {
        if (!tk_fcstr_can_alloc()) return 0;
        size_t idx = (size_t)(umark & TK_UMARK_IDX_MASK);
        uint64_t gen = (umark >> 24) & TK_UMARK_GEN_MASK;
        if (gen != 0ULL && idx < tk_fstr_umark_depth && tk_fstr_umarks[idx].gen == gen) {
            TkFStrUserMark um = tk_fstr_umarks[idx];
            tk_fstr_umark_depth = idx;
            tk_fstr_arena_reset(um.fm);
            return tk_rt_str_arena_reset(um.rt_mark);
        }
        return 0;
    }
#ifdef TK_MT
    if ((umark & TK_UMARK_TAG_MASK) == TK_MT_UMARK_TAG) {
        TkMtCstrArena* ar = tk_mtcstr_arena;
        size_t idx = (size_t)(umark & TK_UMARK_IDX_MASK);
        uint64_t gen = (umark >> 24) & TK_UMARK_GEN_MASK;
        if (ar && gen != 0ULL && idx < ar->umark_depth && ar->umarks[idx].gen == gen) {
            TkMtFStrUserMark um = ar->umarks[idx];
            ar->umark_depth = idx;
            if (tk_mtcstr_len >= um.mt_len && ar->block_count >= um.block_count) {
                if (__builtin_expect(ar->large_head != um.large_head, 0)) {
                    while (ar->large_head && ar->large_head != um.large_head) {
                        TkFcstrLargeNode* ln = ar->large_head;
                        ar->large_head = ln->next;
                        if (ar->total_bytes >= ln->len) {
                            ar->total_bytes -= ln->len;
                        }
                        free(ln->ptr);
                        free(ln);
                    }
                }
                if (__builtin_expect(ar->block_count > um.block_count, 0)) {
                    while (ar->block_count > um.block_count) {
                        size_t bi = --ar->block_count;
                        free(ar->blocks[bi]);
                        ar->blocks[bi] = NULL;
                        if (ar->total_bytes >= TK_FCSTR_BLOCK_SIZE) {
                            ar->total_bytes -= TK_FCSTR_BLOCK_SIZE;
                        }
                    }
                    ar->cur_block = um.block_count > 0 ? ar->blocks[um.block_count - 1] : NULL;
                }
                ar->cur_used = um.cur_used;
                tk_mtcstr_len = um.mt_len;
                if (tk_mtcstr_tbl) {
                    atomic_store_explicit(&tk_mtcstr_tbl->len, um.mt_len, memory_order_release);
                }
            }
            return tk_rt_str_arena_reset(um.rt_mark);
        }
        return 0;
    }
#endif
    return tk_rt_str_arena_reset(mark);
}

static inline int64_t tk_fstr_free(int64_t id) {
    uint64_t tag = (uint64_t)id >> TK_FCSTR_TAG_SHIFT;
    if (__builtin_expect(tag == TK_FCSTR_TAG, 1)) {
        if (tk_fcstr_can_alloc()) {
            if (id == tk_fcstr_empty_id) return 1;
            size_t slot = (size_t)((uint64_t)id & 0x00FFFFFFFFFFFFFFULL);
            if (slot > 0 && slot == tk_fcstr_len) {
                size_t idx = slot - 1;
                TkRtStrView* ch = tk_fcstr_chunks[idx >> 12];
                if (ch) {
                    TkRtStrView v = ch[idx & 4095];
                    if (slot == tk_fcstr_owned_top_slot && tk_fcstr_cur_block && v.len <= tk_fcstr_cur_used &&
                        v.ptr == tk_fcstr_cur_block + (tk_fcstr_cur_used - v.len)) {
                        tk_fcstr_cur_used -= v.len;
                        tk_fcstr_owned_top_slot = 0;
                    }
                    ch[idx & 4095].ptr = NULL;
                    ch[idx & 4095].len = 0;
                }
                tk_fcstr_len = idx;
                atomic_store_explicit(&TK_RT_CSTR_LEN, idx, memory_order_release);
            }
        }
        return 1;
    }
    if (tag == TK_MTCSTR_TAG) {
#ifdef TK_MT
        uint32_t tid = (uint32_t)(((uint64_t)id >> 32) & 0xFFFULL);
        size_t slot = (size_t)((uint64_t)id & 0xFFFFFFFFULL);
        if (tid > 0U && tid < 4096U && slot > 0) {
            TkMtCstrTable* tbl = (tid == tk_mtcstr_tid && tk_mtcstr_tbl != NULL)
                ? tk_mtcstr_tbl
                : atomic_load_explicit(&TK_RT_MTCSTR_TABLES[tid], memory_order_acquire);
            if (tbl) {
                size_t idx = slot - 1;
                size_t count = (tid == tk_mtcstr_tid)
                    ? tk_mtcstr_len
                    : atomic_load_explicit(&tbl->len, memory_order_acquire);
                size_t cidx = idx >> 12;
                if (idx < count && cidx < 512) {
                    TkRtStrView* ch = atomic_load_explicit(&tbl->chunks[cidx], memory_order_acquire);
                    if (ch) {
                        ch[idx & 4095].ptr = NULL;
                        ch[idx & 4095].len = 0;
                    }
                }
            }
        }
#endif
        return 1;
    }
    return tk_rt_str_free(id);
}

TK_HOT_INLINE const uint8_t* tk_fstr_lookup(int64_t id, int64_t* out_len) {
    if (__builtin_expect(id <= 0, 0)) return NULL;
    uint64_t tag = (uint64_t)id >> TK_FCSTR_TAG_SHIFT;
    if (__builtin_expect(tag == TK_FCSTR_TAG, 1)) {
        size_t slot = (size_t)((uint64_t)id & 0x00FFFFFFFFFFFFFFULL);
        if (__builtin_expect(slot == 0 || slot > tk_fcstr_len, 0)) return NULL;
        size_t idx = slot - 1;
        const TkRtStrView* chunk = tk_fcstr_chunks[idx >> 12];
        if (__builtin_expect(!chunk, 0)) return NULL;
        TkRtStrView v = chunk[idx & 4095];
        if (__builtin_expect(!v.ptr, 0)) return NULL;
        *out_len = (int64_t)v.len;
        return v.ptr;
    }
#ifdef TK_MT
    if (tag == TK_MTCSTR_TAG) {
        uint32_t tid = (uint32_t)(((uint64_t)id >> 32) & 0xFFFULL);
        size_t slot = (size_t)((uint64_t)id & 0xFFFFFFFFULL);
        if (__builtin_expect(tid == 0U || tid >= 4096U || slot == 0, 0)) return NULL;
        TkMtCstrTable* tbl = __builtin_expect(tid == tk_mtcstr_tid && tk_mtcstr_tbl != NULL, 1)
            ? tk_mtcstr_tbl
            : atomic_load_explicit(&TK_RT_MTCSTR_TABLES[tid], memory_order_acquire);
        if (__builtin_expect(!tbl, 0)) return NULL;
        size_t idx = slot - 1;
        size_t count = __builtin_expect(tid == tk_mtcstr_tid, 1)
            ? tk_mtcstr_len
            : atomic_load_explicit(&tbl->len, memory_order_acquire);
        if (__builtin_expect(idx >= count, 0)) return NULL;
        size_t cidx = idx >> 12;
        if (__builtin_expect(cidx >= 512, 0)) return NULL;
        const TkRtStrView* chunk = atomic_load_explicit(&tbl->chunks[cidx], memory_order_acquire);
        if (__builtin_expect(!chunk, 0)) return NULL;
        TkRtStrView v = chunk[idx & 4095];
        if (__builtin_expect(!v.ptr, 0)) return NULL;
        *out_len = (int64_t)v.len;
        return v.ptr;
    }
#endif
    if (__builtin_expect(atomic_load_explicit(&TK_RT_STR_FAST_OK, memory_order_acquire) == 0, 0)) {
        return NULL;
    }
    if (__builtin_expect(((uint64_t)id >> 32) != 0, 0)) return NULL;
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

#ifdef TK_HAS_FULL_RUNTIME
TK_INLINE int64_t tk_fstr_regex_find_bounds(int64_t re_id, int64_t text, int64_t start) {
    int64_t len = 0;
    const uint8_t* p = tk_fstr_lookup(text, &len);
    if (__builtin_expect(p != NULL, 1)) {
        return tk_rt_regex_find_bounds_raw(re_id, p, len, start);
    }
    return tk_rt_regex_find_bounds(re_id, text, start);
}

TK_INLINE int64_t tk_fstr_regex_is_match(int64_t re_id, int64_t text) {
    int64_t len = 0;
    const uint8_t* p = tk_fstr_lookup(text, &len);
    if (__builtin_expect(p != NULL, 1)) {
        return tk_rt_regex_is_match_raw(re_id, p, len);
    }
    return tk_rt_regex_is_match(re_id, text);
}

TK_INLINE int64_t tk_fstr_sqlite_bind_str(int64_t stmt_id, int64_t idx, int64_t val_id) {
    int64_t len = 0;
    const uint8_t* p = tk_fstr_lookup(val_id, &len);
    if (__builtin_expect(p != NULL, 1)) {
        return tk_rt_sqlite_bind_str_raw(stmt_id, idx, p, len);
    }
    return tk_rt_sqlite_bind_str(stmt_id, idx, val_id);
}
#endif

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

TK_INLINE int64_t tk_fstr_cmp(int64_t a, int64_t b) {
    if (a == b && a > 0) return 0;
    int64_t la = 0, lb = 0;
    const uint8_t* pa = tk_fstr_lookup(a, &la);
    const uint8_t* pb = tk_fstr_lookup(b, &lb);
    if (__builtin_expect(pa != NULL && pb != NULL, 1)) {
        int64_t mn = la < lb ? la : lb;
        int c = mn > 0 ? memcmp(pa, pb, (size_t)mn) : 0;
        if (c != 0) return c < 0 ? -1 : 1;
        return la < lb ? -1 : (la > lb ? 1 : 0);
    }
    return tk_rt_str_cmp(a, b);
}

static inline int64_t tk_fstr_from_f64_bits(int64_t bits) {
    double d = 0.0;
    memcpy(&d, &bits, 8);
    if (d != d) return tk_fstr_new_utf8((const uint8_t*)"NaN", 3);
    char buf[48];
    int n = snprintf(buf, sizeof(buf), "%.15g", d);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        char* endp = NULL;
        double rt = strtod(buf, &endp);
        if (rt == d) return tk_fstr_new_utf8((const uint8_t*)buf, (int64_t)n);
    }
    n = snprintf(buf, sizeof(buf), "%.17g", d);
    if (n < 0) n = 0;
    if ((size_t)n >= sizeof(buf)) n = (int)(sizeof(buf) - 1);
    return tk_fstr_new_utf8((const uint8_t*)buf, (int64_t)n);
}

static inline int64_t tk_fstr_to_f64_bits(int64_t id, int64_t def_bits) {
    int64_t len = 0;
    const uint8_t* p = tk_fstr_lookup(id, &len);
    if (__builtin_expect(p != NULL, 1)) {
        int64_t start = 0;
        int64_t end = len;
        while (start < end && (p[start] == ' ' || p[start] == '\t' || p[start] == '\n' || p[start] == '\r')) start++;
        while (end > start && (p[end - 1] == ' ' || p[end - 1] == '\t' || p[end - 1] == '\n' || p[end - 1] == '\r')) end--;
        int64_t tlen = end - start;
        if (tlen <= 0 || tlen >= 127) return def_bits;
        char tmp[128];
        memcpy(tmp, p + start, (size_t)tlen);
        tmp[tlen] = '\0';
        char* ep = NULL;
        double d = strtod(tmp, &ep);
        if (!ep || ep != tmp + tlen) return def_bits;
        int64_t out = 0;
        memcpy(&out, &d, 8);
        return out;
    }
    return tk_rt_str_to_f64_bits(id, def_bits);
}

static inline int64_t tk_fstr_replace(int64_t id, int64_t from, int64_t to) {
    int64_t sl = 0, fl = 0, tl = 0;
    const uint8_t* sp = tk_fstr_lookup(id, &sl);
    const uint8_t* fp = tk_fstr_lookup(from, &fl);
    const uint8_t* tp = tk_fstr_lookup(to, &tl);
    if (__builtin_expect(sp != NULL && fp != NULL && tp != NULL, 1)) {
        if (fl <= 0 || fl > sl) return id;
        const uint8_t* first_hit = NULL;
        const uint8_t* cur = sp;
        const uint8_t* end = sp + sl;
        uint8_t f0 = fp[0];
        while (cur + fl <= end) {
            const uint8_t* h = (const uint8_t*)memchr(cur, f0, (size_t)(end - fl - cur + 1));
            if (!h) break;
            if (fl == 1 || memcmp(h + 1, fp + 1, (size_t)(fl - 1)) == 0) {
                first_hit = h;
                break;
            }
            cur = h + 1;
        }
        if (!first_hit) return id;
#ifndef TK_MT
        // Zero-copy direct-to-arena fast path when output cannot exceed `sl` bytes (`tl <= fl`).
        if (__builtin_expect(
                tl <= fl && sl <= 4096 && tk_fcstr_len < (2048ULL * 4096ULL - 4) &&
                    atomic_load_explicit(&TK_RT_CSTR_FAST_OK, memory_order_relaxed) != 0,
                1)) {
            size_t max_n = (size_t)sl;
            if (__builtin_expect(!tk_fcstr_cur_block || tk_fcstr_cur_used + max_n > TK_FCSTR_BLOCK_SIZE, 0)) {
                if (!tk_fcstr_alloc_block()) goto replace_slow;
            }
            uint8_t* dst = tk_fcstr_cur_block + tk_fcstr_cur_used;
            size_t olen = 0;
            cur = sp;
            const uint8_t* hit = first_hit;
            while (hit) {
                size_t pre = (size_t)(hit - cur);
                if (pre > 0) { memcpy(dst + olen, cur, pre); olen += pre; }
                if (tl > 0) { memcpy(dst + olen, tp, (size_t)tl); olen += (size_t)tl; }
                cur = hit + fl;
                hit = NULL;
                const uint8_t* scan = cur;
                while (scan + fl <= end) {
                    const uint8_t* h = (const uint8_t*)memchr(scan, f0, (size_t)(end - fl - scan + 1));
                    if (!h) break;
                    if (fl == 1 || memcmp(h + 1, fp + 1, (size_t)(fl - 1)) == 0) {
                        hit = h;
                        break;
                    }
                    scan = h + 1;
                }
            }
            size_t tail = (size_t)(end - cur);
            if (tail > 0) { memcpy(dst + olen, cur, tail); olen += tail; }
            tk_fcstr_cur_used += olen;
            size_t idx = tk_fcstr_len;
            size_t cidx = idx >> 12;
            TkRtStrView* ch = tk_fcstr_chunks[cidx];
            if (__builtin_expect(!ch, 0)) {
                ch = tk_fcstr_alloc_chunk(cidx);
                if (!ch) return tk_rt_str_new_utf8(dst, (int64_t)olen);
            }
            ch[idx & 4095].ptr = dst;
            ch[idx & 4095].len = olen;
            tk_fcstr_len = idx + 1;
            tk_fcstr_owned_top_slot = idx + 1;
            atomic_store_explicit(&TK_RT_CSTR_LEN, idx + 1, memory_order_release);
            return (int64_t)(TK_FCSTR_TAG_MASK | (uint64_t)(idx + 1));
        }
    replace_slow:;
#endif
        size_t cap = (size_t)sl + (size_t)(tl > fl ? (tl - fl) * 4 : 0) + 32;
        uint8_t stack_buf[512];
        uint8_t* out = (cap <= sizeof(stack_buf)) ? stack_buf : (uint8_t*)malloc(cap);
        if (!out) return tk_rt_str_replace(id, from, to);
        size_t olen = 0;
        cur = sp;
        const uint8_t* hit = first_hit;
        while (hit) {
            size_t pre = (size_t)(hit - cur);
            size_t need = olen + pre + (size_t)tl;
            if (need > cap) {
                size_t ncap = cap * 2;
                while (ncap < need) ncap *= 2;
                uint8_t* np = (out == stack_buf) ? (uint8_t*)malloc(ncap) : (uint8_t*)realloc(out, ncap);
                if (!np) { if (out != stack_buf) free(out); return tk_rt_str_replace(id, from, to); }
                if (out == stack_buf && olen > 0) memcpy(np, stack_buf, olen);
                out = np;
                cap = ncap;
            }
            if (pre > 0) { memcpy(out + olen, cur, pre); olen += pre; }
            if (tl > 0) { memcpy(out + olen, tp, (size_t)tl); olen += (size_t)tl; }
            cur = hit + fl;
            hit = NULL;
            const uint8_t* scan = cur;
            while (scan + fl <= end) {
                const uint8_t* h = (const uint8_t*)memchr(scan, f0, (size_t)(end - fl - scan + 1));
                if (!h) break;
                if (fl == 1 || memcmp(h + 1, fp + 1, (size_t)(fl - 1)) == 0) {
                    hit = h;
                    break;
                }
                scan = h + 1;
            }
        }
        size_t tail = (size_t)(end - cur);
        if (tail > 0) {
            size_t need = olen + tail;
            if (need > cap) {
                uint8_t* np = (out == stack_buf) ? (uint8_t*)malloc(need) : (uint8_t*)realloc(out, need);
                if (!np) { if (out != stack_buf) free(out); return tk_rt_str_replace(id, from, to); }
                if (out == stack_buf && olen > 0) memcpy(np, stack_buf, olen);
                out = np;
            }
            memcpy(out + olen, cur, tail);
            olen += tail;
        }
        int64_t res = tk_fstr_new_utf8(olen > 0 ? out : (const uint8_t*)"", (int64_t)olen);
        if (out != stack_buf) free(out);
        return res;
    }
    return tk_rt_str_replace(id, from, to);
}

static inline int64_t tk_fstr_hash_i64(int64_t id) {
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

static inline int64_t tk_fstr_count(int64_t hay, int64_t pat) {
    int64_t hl = 0, pl = 0;
    const uint8_t* hp = tk_fstr_lookup(hay, &hl);
    const uint8_t* pp = tk_fstr_lookup(pat, &pl);
    if (__builtin_expect(hp != NULL && pp != NULL, 1)) {
        if (pl <= 0 || pl > hl) return 0;
        int64_t cnt = 0;
        const uint8_t* cur = hp;
        const uint8_t* end = hp + hl;
        uint8_t first = pp[0];
        while (cur + pl <= end) {
            const uint8_t* hit = (const uint8_t*)memchr(cur, first, (size_t)(end - pl - cur + 1));
            if (!hit) break;
            if (pl == 1 || memcmp(hit + 1, pp + 1, (size_t)(pl - 1)) == 0) {
                cnt++;
                cur = hit + pl;
            } else {
                cur = hit + 1;
            }
        }
        return cnt;
    }
    return tk_rt_str_count(hay, pat);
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
        if (((uint64_t)id >> TK_FCSTR_TAG_SHIFT) == TK_FCSTR_TAG) {
            return tk_fstr_new_view(p + a, b - a);
        }
        return tk_fstr_new_utf8(p + a, b - a);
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
            return tk_fstr_new_utf8(tmp, la + lb);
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

static inline int64_t tk_fstr_svec_get_raw(int64_t id, int64_t idx) {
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
    return 0;
}

static inline int64_t tk_fstr_svec_get(int64_t id, int64_t idx) {
#ifndef TK_MT
    int64_t h = tk_fstr_svec_get_raw(id, idx);
    if (__builtin_expect(h != 0, 1)) {
        int64_t sl = 0;
        const uint8_t* sp = tk_fstr_lookup(h, &sl);
        if (__builtin_expect(sp != NULL, 1)) {
            return tk_fstr_new_utf8(sp, sl);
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

static inline int64_t tk_fstr_trim(int64_t id) {
    int64_t len = 0;
    const uint8_t* p = tk_fstr_lookup(id, &len);
    if (__builtin_expect(p != NULL, 1)) {
        int64_t a = 0, b = len;
        while (a < b && (p[a] == ' ' || p[a] == '\t' || p[a] == '\n' || p[a] == '\r' || p[a] == '\v' || p[a] == '\f')) a++;
        while (b > a && (p[b - 1] == ' ' || p[b - 1] == '\t' || p[b - 1] == '\n' || p[b - 1] == '\r' || p[b - 1] == '\v' || p[b - 1] == '\f')) b--;
        if (a < b && (p[a] >= 0x80 || p[b - 1] >= 0x80)) return tk_rt_str_trim(id);
        if (a == 0 && b == len) return id;
        if (((uint64_t)id >> TK_FCSTR_TAG_SHIFT) == TK_FCSTR_TAG) {
            return tk_fstr_new_view(p + a, b - a);
        }
        return tk_fstr_new_utf8(p + a, b - a);
    }
    return tk_rt_str_trim(id);
}

static inline int64_t tk_fstr_to_lower(int64_t id) {
    int64_t len = 0;
    const uint8_t* p = tk_fstr_lookup(id, &len);
    if (__builtin_expect(p != NULL, 1)) {
        if (__builtin_expect(len == 0, 0)) return id;
#ifndef TK_MT
        // Zero-copy direct-to-arena ASCII lowercase with 16-byte SIMD vector path!
        if (__builtin_expect(
                len <= 4096 && tk_fcstr_len < (2048ULL * 4096ULL - 4) &&
                    atomic_load_explicit(&TK_RT_CSTR_FAST_OK, memory_order_relaxed) != 0,
                1)) {
            size_t n = (size_t)len;
            if (__builtin_expect(!tk_fcstr_cur_block || tk_fcstr_cur_used + n > TK_FCSTR_BLOCK_SIZE, 0)) {
                if (!tk_fcstr_alloc_block()) goto lower_fallback;
            }
            uint8_t* dst = tk_fcstr_cur_block + tk_fcstr_cur_used;
            size_t i = 0;
            uint8_t high_or = 0;
#if defined(__GNUC__) || defined(__clang__)
            typedef uint8_t tk_u8x16 __attribute__((vector_size(16)));
            tk_u8x16 v_a = { 'A','A','A','A','A','A','A','A','A','A','A','A','A','A','A','A' };
            tk_u8x16 v_z = { 'Z','Z','Z','Z','Z','Z','Z','Z','Z','Z','Z','Z','Z','Z','Z','Z' };
            tk_u8x16 v_32 = { 32,32,32,32,32,32,32,32,32,32,32,32,32,32,32,32 };
            tk_u8x16 v_hi = { 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 };
            for (; i + 16 <= n; i += 16) {
                tk_u8x16 v;
                memcpy(&v, p + i, 16);
                v_hi |= v;
                tk_u8x16 mask = (v >= v_a) & (v <= v_z);
                tk_u8x16 outv = v | (mask & v_32);
                memcpy(dst + i, &outv, 16);
            }
            uint8_t hi_arr[16];
            memcpy(hi_arr, &v_hi, 16);
            for (int k = 0; k < 16; k++) high_or |= hi_arr[k];
#endif
            for (; i < n; i++) {
                uint8_t c = p[i];
                high_or |= c;
                dst[i] = (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32) : c;
            }
            if (__builtin_expect((high_or & 0x80U) != 0U, 0)) return tk_rt_str_to_lower(id);
            tk_fcstr_cur_used += n;
            size_t idx = tk_fcstr_len;
            size_t cidx = idx >> 12;
            TkRtStrView* ch = tk_fcstr_chunks[cidx];
            if (__builtin_expect(!ch, 0)) {
                ch = tk_fcstr_alloc_chunk(cidx);
                if (!ch) return tk_rt_str_new_utf8(dst, len);
            }
            ch[idx & 4095].ptr = dst;
            ch[idx & 4095].len = n;
            tk_fcstr_len = idx + 1;
            tk_fcstr_owned_top_slot = idx + 1;
            atomic_store_explicit(&TK_RT_CSTR_LEN, idx + 1, memory_order_release);
            return (int64_t)(TK_FCSTR_TAG_MASK | (uint64_t)(idx + 1));
        }
    lower_fallback:;
#endif
        if (__builtin_expect(len <= 256, 1)) {
            uint8_t tmp[256];
            int changed = 0;
            for (int64_t i = 0; i < len; i++) {
                uint8_t c = p[i];
                if (__builtin_expect(c >= 0x80, 0)) return tk_rt_str_to_lower(id);
                if (c >= 'A' && c <= 'Z') {
                    tmp[i] = (uint8_t)(c + 32);
                    changed = 1;
                } else {
                    tmp[i] = c;
                }
            }
            if (!changed) return id;
            return tk_fstr_new_utf8(tmp, len);
        }
        int changed = 0;
        for (int64_t i = 0; i < len; i++) {
            uint8_t c = p[i];
            if (c >= 0x80) return tk_rt_str_to_lower(id);
            if (c >= 'A' && c <= 'Z') changed = 1;
        }
        if (!changed) return id;
    }
    return tk_rt_str_to_lower(id);
}

static inline int64_t tk_fstr_to_upper(int64_t id) {
    int64_t len = 0;
    const uint8_t* p = tk_fstr_lookup(id, &len);
    if (__builtin_expect(p != NULL, 1)) {
        if (__builtin_expect(len == 0, 0)) return id;
#ifndef TK_MT
        if (__builtin_expect(
                len <= 4096 && tk_fcstr_len < (2048ULL * 4096ULL - 4) &&
                    atomic_load_explicit(&TK_RT_CSTR_FAST_OK, memory_order_relaxed) != 0,
                1)) {
            size_t n = (size_t)len;
            if (__builtin_expect(!tk_fcstr_cur_block || tk_fcstr_cur_used + n > TK_FCSTR_BLOCK_SIZE, 0)) {
                if (!tk_fcstr_alloc_block()) goto upper_fallback;
            }
            uint8_t* dst = tk_fcstr_cur_block + tk_fcstr_cur_used;
            size_t i = 0;
            uint8_t high_or = 0;
#if defined(__GNUC__) || defined(__clang__)
            typedef uint8_t tk_u8x16 __attribute__((vector_size(16)));
            tk_u8x16 v_a = { 'a','a','a','a','a','a','a','a','a','a','a','a','a','a','a','a' };
            tk_u8x16 v_z = { 'z','z','z','z','z','z','z','z','z','z','z','z','z','z','z','z' };
            tk_u8x16 v_32 = { 32,32,32,32,32,32,32,32,32,32,32,32,32,32,32,32 };
            tk_u8x16 v_hi = { 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 };
            for (; i + 16 <= n; i += 16) {
                tk_u8x16 v;
                memcpy(&v, p + i, 16);
                v_hi |= v;
                tk_u8x16 mask = (v >= v_a) & (v <= v_z);
                tk_u8x16 outv = v ^ (mask & v_32);
                memcpy(dst + i, &outv, 16);
            }
            uint8_t hi_arr[16];
            memcpy(hi_arr, &v_hi, 16);
            for (int k = 0; k < 16; k++) high_or |= hi_arr[k];
#endif
            for (; i < n; i++) {
                uint8_t c = p[i];
                high_or |= c;
                dst[i] = (c >= 'a' && c <= 'z') ? (uint8_t)(c - 32) : c;
            }
            if (__builtin_expect((high_or & 0x80U) != 0U, 0)) return tk_rt_str_to_upper(id);
            tk_fcstr_cur_used += n;
            size_t idx = tk_fcstr_len;
            size_t cidx = idx >> 12;
            TkRtStrView* ch = tk_fcstr_chunks[cidx];
            if (__builtin_expect(!ch, 0)) {
                ch = tk_fcstr_alloc_chunk(cidx);
                if (!ch) return tk_rt_str_new_utf8(dst, len);
            }
            ch[idx & 4095].ptr = dst;
            ch[idx & 4095].len = n;
            tk_fcstr_len = idx + 1;
            tk_fcstr_owned_top_slot = idx + 1;
            atomic_store_explicit(&TK_RT_CSTR_LEN, idx + 1, memory_order_release);
            return (int64_t)(TK_FCSTR_TAG_MASK | (uint64_t)(idx + 1));
        }
    upper_fallback:;
#endif
        if (__builtin_expect(len <= 256, 1)) {
            uint8_t tmp[256];
            int changed = 0;
            for (int64_t i = 0; i < len; i++) {
                uint8_t c = p[i];
                if (__builtin_expect(c >= 0x80, 0)) return tk_rt_str_to_upper(id);
                if (c >= 'a' && c <= 'z') {
                    tmp[i] = (uint8_t)(c - 32);
                    changed = 1;
                } else {
                    tmp[i] = c;
                }
            }
            if (!changed) return id;
            return tk_fstr_new_utf8(tmp, len);
        }
        int changed = 0;
        for (int64_t i = 0; i < len; i++) {
            uint8_t c = p[i];
            if (c >= 0x80) return tk_rt_str_to_upper(id);
            if (c >= 'a' && c <= 'z') changed = 1;
        }
        if (!changed) return id;
    }
    return tk_rt_str_to_upper(id);
}

static inline int64_t tk_fstr_from_i64(int64_t n) {
    uint8_t tmp[24];
    int pos = 24;
    int neg = n < 0;
    uint64_t v = neg ? (0ULL - (uint64_t)n) : (uint64_t)n;
    static const char D2[201] =
        "0001020304050607080910111213141516171819"
        "2021222324252627282930313233343536373839"
        "4041424344454647484950515253545556575859"
        "6061626364656667686970717273747576777879"
        "8081828384858687888990919293949596979899";
    while (v >= 100ULL) {
        size_t d = (size_t)((v % 100ULL) * 2ULL);
        v /= 100ULL;
        tmp[--pos] = (uint8_t)D2[d + 1];
        tmp[--pos] = (uint8_t)D2[d];
    }
    if (v < 10ULL) {
        tmp[--pos] = (uint8_t)('0' + (uint8_t)v);
    } else {
        size_t d = (size_t)(v * 2ULL);
        tmp[--pos] = (uint8_t)D2[d + 1];
        tmp[--pos] = (uint8_t)D2[d];
    }
    if (neg) tmp[--pos] = (uint8_t)'-';
    return tk_fstr_new_utf8(tmp + pos, 24 - pos);
}

static inline int64_t tk_fstr_split_count(int64_t id, int64_t sep) {
    int64_t sl = 0, dl = 0;
    const uint8_t* sp = tk_fstr_lookup(id, &sl);
    const uint8_t* dp = tk_fstr_lookup(sep, &dl);
    if (__builtin_expect(sp != NULL && dp != NULL, 1)) {
        if (sl == 0) return 0;
        if (dl == 0) return 1;
        if (dl > sl) return 1;
        int64_t cnt = 1;
        const uint8_t* cur = sp;
        const uint8_t* end = sp + sl;
        uint8_t first = dp[0];
        while (cur + dl <= end) {
            const uint8_t* hit = (const uint8_t*)memchr(cur, first, (size_t)(end - dl - cur + 1));
            if (!hit) break;
            if (dl == 1 || memcmp(hit + 1, dp + 1, (size_t)(dl - 1)) == 0) {
                cnt++;
                cur = hit + dl;
            } else {
                cur = hit + 1;
            }
        }
        return cnt;
    }
    return tk_rt_str_split_count(id, sep);
}

static inline int64_t tk_fstr_split_get(int64_t id, int64_t sep, int64_t idx) {
    if (idx < 0) return tk_fstr_new_utf8((const uint8_t*)"", 0);
    int64_t sl = 0, dl = 0;
    const uint8_t* sp = tk_fstr_lookup(id, &sl);
    const uint8_t* dp = tk_fstr_lookup(sep, &dl);
    if (__builtin_expect(sp != NULL && dp != NULL, 1)) {
        int is_cstr = (((uint64_t)id >> TK_FCSTR_TAG_SHIFT) == TK_FCSTR_TAG);
        if (dl == 0) return idx == 0 ? id : tk_fstr_new_utf8((const uint8_t*)"", 0);
        int64_t cur_idx = 0;
        const uint8_t* seg_start = sp;
        const uint8_t* scan = sp;
        const uint8_t* end = sp + sl;
        uint8_t first = dp[0];
        while (scan + dl <= end) {
            const uint8_t* hit = (const uint8_t*)memchr(scan, first, (size_t)(end - dl - scan + 1));
            if (!hit) break;
            if (dl == 1 || memcmp(hit + 1, dp + 1, (size_t)(dl - 1)) == 0) {
                if (cur_idx == idx) {
                    if (seg_start == sp && hit == end) return id;
                    return is_cstr ? tk_fstr_new_view(seg_start, (int64_t)(hit - seg_start))
                                   : tk_fstr_new_utf8(seg_start, (int64_t)(hit - seg_start));
                }
                cur_idx++;
                seg_start = hit + dl;
                scan = seg_start;
            } else {
                scan = hit + 1;
            }
        }
        if (cur_idx == idx) {
            if (seg_start == sp) return id;
            return is_cstr ? tk_fstr_new_view(seg_start, (int64_t)(end - seg_start))
                           : tk_fstr_new_utf8(seg_start, (int64_t)(end - seg_start));
        }
        return tk_fstr_new_utf8((const uint8_t*)"", 0);
    }
    return tk_rt_str_split_get(id, sep, idx);
}

// Thread-local stack-based pure-C11 string builder (`sbuf_*`) for `RuntimeTier::Full`:
// supports arbitrarily nested `f"..."` / `sbuf_begin()` frames, zero FFI per push,
// and 1 single `tk_rt_str_new_utf8` allocation on `sbuf_finish()`.
TK_GLOBAL(TK_TLS uint8_t* tk_fsbuf_data, NULL);
TK_GLOBAL(TK_TLS size_t tk_fsbuf_len, 0);
TK_GLOBAL(TK_TLS size_t tk_fsbuf_cap, 0);
TK_GLOBAL(TK_TLS size_t* tk_fsbuf_starts, NULL);
TK_GLOBAL(TK_TLS size_t tk_fsbuf_depth, 0);
TK_GLOBAL(TK_TLS size_t tk_fsbuf_starts_cap, 0);

static TK_NOINLINE void tk_fsbuf_grow(size_t need) {
    size_t ncap = tk_fsbuf_cap ? tk_fsbuf_cap : 256;
    while (ncap < need) ncap *= 2;
    uint8_t* np = (uint8_t*)realloc(tk_fsbuf_data, ncap);
    if (!np) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    tk_fsbuf_data = np;
    tk_fsbuf_cap = ncap;
}

static TK_NOINLINE void tk_fsbuf_grow_starts(void) {
    size_t ncap = tk_fsbuf_starts_cap ? tk_fsbuf_starts_cap * 2 : 16;
    size_t* np = (size_t*)realloc(tk_fsbuf_starts, ncap * sizeof(size_t));
    if (!np) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    tk_fsbuf_starts = np;
    tk_fsbuf_starts_cap = ncap;
}

TK_INLINE void tk_fsbuf_append_raw(const uint8_t* p, size_t n) {
    if (n == 0) return;
    if (__builtin_expect(tk_fsbuf_len + n > tk_fsbuf_cap, 0)) tk_fsbuf_grow(tk_fsbuf_len + n);
    memcpy(tk_fsbuf_data + tk_fsbuf_len, p, n);
    tk_fsbuf_len += n;
}

TK_INLINE size_t tk_fsbuf_cur_start(void) {
    return tk_fsbuf_depth > 0 ? tk_fsbuf_starts[tk_fsbuf_depth - 1] : 0;
}

TK_INLINE int64_t tk_fsbuf_begin(void) {
    if (__builtin_expect(tk_fsbuf_depth >= tk_fsbuf_starts_cap, 0)) tk_fsbuf_grow_starts();
    tk_fsbuf_starts[tk_fsbuf_depth++] = tk_fsbuf_len;
    return 0;
}

static inline int64_t tk_fsbuf_push_str(int64_t s) {
    int64_t len = 0;
    const uint8_t* p = tk_fstr_lookup(s, &len);
    if (__builtin_expect(p != NULL, 1)) {
        tk_fsbuf_append_raw(p, (size_t)len);
        return (int64_t)(tk_fsbuf_len - tk_fsbuf_cur_start());
    }
    int64_t n = tk_rt_str_copy_to_buf(s, NULL, 0);
    if (n > 0) {
        if (tk_fsbuf_len + (size_t)n > tk_fsbuf_cap) tk_fsbuf_grow(tk_fsbuf_len + (size_t)n);
        tk_rt_str_copy_to_buf(s, tk_fsbuf_data + tk_fsbuf_len, n);
        tk_fsbuf_len += (size_t)n;
    }
    return (int64_t)(tk_fsbuf_len - tk_fsbuf_cur_start());
}

static inline int64_t tk_fsbuf_push_i64(int64_t n) {
    if (__builtin_expect(tk_fsbuf_len + 24 > tk_fsbuf_cap, 0)) tk_fsbuf_grow(tk_fsbuf_len + 24);
    uint8_t tmp[24];
    int pos = 24;
    int neg = n < 0;
    uint64_t v = neg ? (0ULL - (uint64_t)n) : (uint64_t)n;
    static const char D2[201] =
        "0001020304050607080910111213141516171819"
        "2021222324252627282930313233343536373839"
        "4041424344454647484950515253545556575859"
        "6061626364656667686970717273747576777879"
        "8081828384858687888990919293949596979899";
    while (v >= 100ULL) {
        size_t d = (size_t)((v % 100ULL) * 2ULL);
        v /= 100ULL;
        tmp[--pos] = (uint8_t)D2[d + 1];
        tmp[--pos] = (uint8_t)D2[d];
    }
    if (v < 10ULL) {
        tmp[--pos] = (uint8_t)('0' + (uint8_t)v);
    } else {
        size_t d = (size_t)(v * 2ULL);
        tmp[--pos] = (uint8_t)D2[d + 1];
        tmp[--pos] = (uint8_t)D2[d];
    }
    if (neg) tmp[--pos] = (uint8_t)'-';
    size_t cnt = (size_t)(24 - pos);
    memcpy(tk_fsbuf_data + tk_fsbuf_len, tmp + pos, cnt);
    tk_fsbuf_len += cnt;
    return (int64_t)(tk_fsbuf_len - tk_fsbuf_cur_start());
}

TK_INLINE int64_t tk_fsbuf_push_bool(int64_t b) {
    if (b) tk_fsbuf_append_raw((const uint8_t*)"true", 4);
    else tk_fsbuf_append_raw((const uint8_t*)"false", 5);
    return (int64_t)(tk_fsbuf_len - tk_fsbuf_cur_start());
}

static inline void tk_fsbuf_append_html_bytes(const uint8_t* p, int64_t len) {
    for (int64_t i = 0; i < len; i++) {
        uint8_t c = p[i];
        if (c == '&') tk_fsbuf_append_raw((const uint8_t*)"&amp;", 5);
        else if (c == '<') tk_fsbuf_append_raw((const uint8_t*)"&lt;", 4);
        else if (c == '>') tk_fsbuf_append_raw((const uint8_t*)"&gt;", 4);
        else if (c == '"') tk_fsbuf_append_raw((const uint8_t*)"&quot;", 6);
        else if (c == '\'') tk_fsbuf_append_raw((const uint8_t*)"&#39;", 5);
        else tk_fsbuf_append_raw(&c, 1);
    }
}

static inline int64_t tk_fsbuf_push_html_escape(int64_t s) {
    int64_t len = 0;
    const uint8_t* p = tk_fstr_lookup(s, &len);
    if (__builtin_expect(p != NULL, 1)) {
        tk_fsbuf_append_html_bytes(p, len);
        return (int64_t)(tk_fsbuf_len - tk_fsbuf_cur_start());
    }
    int64_t n = tk_rt_str_copy_to_buf(s, NULL, 0);
    if (n > 0) {
        uint8_t stack_buf[256];
        uint8_t* tmp = (n <= 256) ? stack_buf : (uint8_t*)malloc((size_t)n);
        if (tmp) {
            tk_rt_str_copy_to_buf(s, tmp, n);
            tk_fsbuf_append_html_bytes(tmp, n);
            if (tmp != stack_buf) free(tmp);
        }
    }
    return (int64_t)(tk_fsbuf_len - tk_fsbuf_cur_start());
}

TK_INLINE int64_t tk_fsbuf_push_svec(int64_t sv, int64_t idx) {
    int64_t h = tk_fstr_svec_get_raw(sv, idx);
    return tk_fsbuf_push_str(h != 0 ? h : tk_rt_svec_get(sv, idx));
}

TK_INLINE int64_t tk_fsbuf_push_svec_html(int64_t sv, int64_t idx) {
    int64_t h = tk_fstr_svec_get_raw(sv, idx);
    return tk_fsbuf_push_html_escape(h != 0 ? h : tk_rt_svec_get(sv, idx));
}

static inline int64_t tk_fsbuf_finish(void) {
    size_t start = tk_fsbuf_depth > 0 ? tk_fsbuf_starts[--tk_fsbuf_depth] : 0;
    size_t n = tk_fsbuf_len >= start ? (tk_fsbuf_len - start) : 0;
    const uint8_t* ptr = (n > 0 && tk_fsbuf_data) ? (tk_fsbuf_data + start) : (const uint8_t*)"";
    int64_t res = tk_fstr_new_utf8(ptr, (int64_t)n);
    tk_fsbuf_len = start;
    return res;
}

static inline int64_t tk_fsbuf_write_stdout(void) {
    size_t start = tk_fsbuf_depth > 0 ? tk_fsbuf_starts[--tk_fsbuf_depth] : 0;
    size_t n = tk_fsbuf_len >= start ? (tk_fsbuf_len - start) : 0;
    tk_fsbuf_len = start;
    if (n > 0 && tk_fsbuf_data) {
        size_t w = fwrite(tk_fsbuf_data + start, 1, n, stdout);
        return (int64_t)w;
    }
    return 0;
}

static inline int64_t tk_fstr_stdout_flush(void) {
    fflush(stdout);
    return tk_rt_stdout_flush();
}

static inline int64_t tk_fstr_persist(int64_t id) {
    uint64_t tag = (uint64_t)id >> TK_FCSTR_TAG_SHIFT;
    if (__builtin_expect(tag == TK_FCSTR_TAG || tag == TK_MTCSTR_TAG, 0)) {
        int64_t len = 0;
        const uint8_t* p = tk_fstr_lookup(id, &len);
        if (p) return tk_rt_str_intern(p, (size_t)len);
    }
    return tk_rt_str_persist(id);
}
