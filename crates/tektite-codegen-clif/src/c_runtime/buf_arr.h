#include <string.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/stat.h>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifdef TK_NEED_WINSOCK
#include <winsock2.h>
#include <ws2tcpip.h>
#endif
#include <windows.h>
#include <bcrypt.h>
#include <io.h>
#include <direct.h>

#elif defined(__wasm__)
#include <unistd.h>
#include <time.h>
#include <sys/types.h>
static inline int tk_wasm_munmap_noop(void* p, size_t l) { (void)p; (void)l; return 0; }
#ifndef munmap
#define munmap(p, l) tk_wasm_munmap_noop((p), (l))
#endif
extern void tk_wasm_io_write(int fd, const uint8_t* ptr, size_t len);
extern int64_t tk_wasm_vfs_read_buf(const char* path, uint8_t** out_ptr, int64_t* out_len);
extern int64_t tk_wasm_vfs_write_buf(const char* path, const uint8_t* ptr, int64_t len);
extern int64_t tk_wasm_vfs_mkdir(const char* path);
extern int64_t tk_wasm_vfs_rmdir(const char* path);
extern int64_t tk_wasm_vfs_create_excl(const char* path);
extern int64_t tk_wasm_vfs_readdir_typed(const char* path, uint8_t** out_ptr, int64_t* out_len, int64_t* out_cap);
#else
#include <unistd.h>
#include <time.h>
#ifdef TK_NEED_BUF_FS
#include <dirent.h>
#endif
#include <sys/mman.h>
#include <sys/types.h>
#include <sched.h>

#endif

#ifdef TK_HAS_RT_DROP
extern int64_t tk_rt_str_copy_to_buf(int64_t id, uint8_t* dst, int64_t cap);
extern int64_t tk_rt_stdout_flush(void);
#endif

TK_GLOBAL(TK_TLS int64_t tk_c11_live_handles, 0);

#ifdef TK_MT
#include <stdatomic.h>
#endif

typedef struct {
    uint8_t* ptr;
    int64_t len;
    int64_t cap;
    size_t mmap_len;
#ifdef TK_MT
    /* Upper 32 bits = gen ((owner_tid << 20) | seq), lower 32 bits = alive (0=dead, 1=live, 2=live+zeroed). */
    _Atomic uint64_t state;
#else
    uint32_t gen;
    uint32_t alive;
#endif
} TkBuf;

typedef struct {
    int64_t* restrict ptr;
    int64_t len;
    int64_t cap;
    size_t mmap_len;
#ifdef TK_MT
    _Atomic uint64_t state;
#else
    uint32_t gen;
    uint32_t alive;
#endif
} TkArr;

#ifdef TK_MT
static const TkBuf tk_empty_buf_sentinel = { NULL, 0, 0, 0, 0 };
static const TkArr tk_empty_arr_sentinel = { NULL, 0, 0, 0, 0 };

static inline void tk_buf_set_alive(TkBuf* b, uint32_t alive_val) {
    uint64_t s = atomic_load_explicit(&b->state, memory_order_relaxed);
    if ((uint32_t)s != alive_val) {
        atomic_store_explicit(&b->state, (s & ~0xFFFFFFFFULL) | (uint64_t)alive_val, memory_order_relaxed);
    }
}
static inline uint32_t tk_buf_get_alive(TkBuf* b) {
    return (uint32_t)atomic_load_explicit(&b->state, memory_order_relaxed);
}
#else
static const TkBuf tk_empty_buf_sentinel = { NULL, 0, 0, 0, 0, 0 };
static const TkArr tk_empty_arr_sentinel = { NULL, 0, 0, 0, 0, 0 };

static inline void tk_buf_set_alive(TkBuf* b, uint32_t alive_val) { b->alive = alive_val; }
static inline uint32_t tk_buf_get_alive(TkBuf* b) { return b->alive; }
#endif

static inline void* tk_huge_mmap(size_t bytes, size_t* out_mmap_len) {
#if defined(__linux__) && defined(MADV_HUGEPAGE) && !defined(__SANITIZE_ADDRESS__)
    if (bytes >= (2ULL << 20)) {
        const size_t H = (2ULL << 20);
        size_t mlen = (bytes + (H - 1ULL)) & ~(H - 1ULL);
        size_t raw_len = mlen + H;
        uint8_t* raw = (uint8_t*)mmap(NULL, raw_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (raw != MAP_FAILED) {
            uintptr_t a = ((uintptr_t)raw + (H - 1ULL)) & ~(uintptr_t)(H - 1ULL);
            size_t lead = (size_t)(a - (uintptr_t)raw);
            size_t trail = raw_len - lead - mlen;
            if (lead > 0) munmap(raw, lead);
            if (trail > 0) munmap((void*)(a + mlen), trail);
            (void)madvise((void*)a, mlen, MADV_HUGEPAGE);
            *out_mmap_len = mlen;
            return (void*)a;
        }
    }
#else
    (void)bytes;
#endif
    *out_mmap_len = 0;
    return NULL;
}

#define TK_SLAB_BASE ((size_t)1)
#define TK_SLAB_COUNT 3U
#define TK_POOL_CHUNK_BASE ((size_t)4)
#define TK_POOL_CHUNK_COUNT 10U
#define TK_SMALL_CLASSES (TK_SLAB_COUNT + TK_POOL_CHUNK_COUNT)
#define TK_POOL_BIG_BASE ((size_t)14)
#define TK_POOL_BIG_COUNT 3U
#define TK_POOL_MAX_TAG ((size_t)16)
#define TK_POOL_MED_CHUNK_BYTES (2ULL << 20)

#ifdef TK_MT
#define TK_MT_OWNER_ALIVE_BIT (1LL << 60)

TK_GLOBAL(TK_TLS uint64_t tk_buf_local_gen, 1ULL);
TK_GLOBAL(TK_TLS uint64_t tk_arr_local_gen, 1ULL);
TK_GLOBAL(_Atomic uint64_t tk_buf_cross_gen, 0ULL);
TK_GLOBAL(_Atomic uint64_t tk_arr_cross_gen, 0ULL);
TK_TINY_INLINE uint64_t tk_buf_table_gen_load(void) {
    return tk_buf_local_gen + atomic_load_explicit(&tk_buf_cross_gen, memory_order_acquire);
}
TK_TINY_INLINE uint64_t tk_arr_table_gen_load(void) {
    return tk_arr_local_gen + atomic_load_explicit(&tk_arr_cross_gen, memory_order_acquire);
}
static inline void tk_buf_table_gen_bump_local(void) { tk_buf_local_gen++; }
static inline void tk_arr_table_gen_bump_local(void) { tk_arr_local_gen++; }
static inline void tk_buf_table_gen_bump_cross(void) {
    atomic_fetch_add_explicit(&tk_buf_cross_gen, 1ULL, memory_order_release);
}
static inline void tk_arr_table_gen_bump_cross(void) {
    atomic_fetch_add_explicit(&tk_arr_cross_gen, 1ULL, memory_order_release);
}

typedef struct {
    TkBuf* _Atomic chunks[1024];
    _Atomic uint32_t used;
    uint32_t cap;
    /* Owner-thread-only non-atomic shadow of `used` and `chunks` so GCC can CSE/hoist
       thread-owned lookups across loops with zero atomics and zero data races. */
    uint32_t owner_used;
    TkBuf* owner_chunks[1024];
    /* Lock-free ABA-free MPSC intrusive stack of cross-thread freed slot indices (linked via dead `b->len`). */
    _Atomic uint32_t remote_free_head;
} TkMtBufTable;

typedef struct {
    TkArr* _Atomic chunks[1024];
    _Atomic uint32_t used;
    uint32_t cap;
    uint32_t owner_used;
    TkArr* owner_chunks[1024];
    _Atomic uint32_t remote_free_head;
} TkMtArrTable;

typedef struct TkMtThreadState {
    uint32_t tid;
    uint32_t _pad;
    /* MPSC intrusive remote-free stacks for the 13 power-of-2 small/medium classes (64 B..256 KiB). */
    void* _Atomic remote_fl[TK_SMALL_CLASSES];
    /* Split-counter owner/orphan liveness:
       starts at TK_MT_OWNER_ALIVE_BIT while owner runs; owner tracks local_allocs/local_frees
       with zero atomics; remote frees subtract 1 (acq_rel); unpooled owner exit adds
       (local_allocs - local_frees) - TK_MT_OWNER_ALIVE_BIT (acq_rel). Exactly one thread
       observes after == 0 and safely reclaims backings + retires this state for TID reuse. */
    _Atomic int64_t orphan_live;
    uint64_t local_allocs;
    uint64_t local_frees;
    uint8_t** slabs;
    uint32_t slab_len;
    uint32_t slab_cap;
    uint8_t* slab_cur;
    size_t slab_rem;
    uint8_t* med_chunks_inline[64];
    uint8_t** med_chunks_extra;
    uint32_t med_chunk_len;
    uint32_t med_extra_cap;
    uint8_t* med_cur;
    size_t med_rem;
    void* big_fl[TK_POOL_BIG_COUNT][4];
    uint32_t big_fl_len[TK_POOL_BIG_COUNT];
    void* small_fl[TK_SMALL_CLASSES];
    uint32_t buf_free_head;
    uint32_t arr_free_head;
#define TK_COMP_SLOTS 5U
    TkMtBufTable* buf_tbl;
    TkMtArrTable* arr_tbl;
    void* comp_tbl[TK_COMP_SLOTS];
    uint32_t comp_free_head[TK_COMP_SLOTS];
    void (*comp_retire_fn[TK_COMP_SLOTS])(void*, uint32_t*);
    void (*comp_shutdown_fn[TK_COMP_SLOTS])(uint32_t, void*);
    struct TkMtThreadState* next_retired;
    struct TkMtThreadState* next_all;
} TkMtThreadState;

TK_GLOBAL(_Atomic uint32_t tk_global_tid_counter, 0);
TK_GLOBAL_NOINIT(TkMtBufTable* _Atomic tk_mt_buf_tables[4096]);
TK_GLOBAL_NOINIT(TkMtArrTable* _Atomic tk_mt_arr_tables[4096]);
TK_GLOBAL_NOINIT(TkMtThreadState* _Atomic tk_mt_thread_states[4096]);
TK_GLOBAL(_Atomic uint32_t tk_mt_retire_lock, 0U);
TK_GLOBAL(TkMtThreadState* tk_mt_retired_states, NULL);
TK_GLOBAL(TkMtThreadState* tk_mt_all_states, NULL);
TK_GLOBAL(TK_TLS uint32_t tk_tls_tid, 0);
TK_GLOBAL(TK_TLS uint32_t tk_tls_tid_prefix, 0);
TK_GLOBAL(TK_TLS TkMtThreadState* tk_tls_state, NULL);
TK_GLOBAL(TK_TLS TkMtBufTable* tk_tls_buf_tbl, NULL);
TK_GLOBAL(TK_TLS TkMtArrTable* tk_tls_arr_tbl, NULL);

static inline void tk_mt_retire_spin_lock(void) {
    unsigned int sp = 0U;
    while (atomic_exchange_explicit(&tk_mt_retire_lock, 1U, memory_order_acquire) != 0U) {
        if (++sp < 16U) {
#if defined(__x86_64__) || defined(__i386__)
            __asm__ __volatile__("pause" ::: "memory");
#elif defined(__aarch64__) || defined(__arm__)
            __asm__ __volatile__("yield" ::: "memory");
#endif
        } else {
#ifndef _WIN32
            sched_yield();
#else
            Sleep(0);
#endif
        }
    }
}

static inline void tk_mt_retire_spin_unlock(void) {
    atomic_store_explicit(&tk_mt_retire_lock, 0U, memory_order_release);
}

static TK_NOINLINE TkMtThreadState* tk_mt_ensure_state(void) {
    if (__builtin_expect(tk_tls_state != NULL, 1)) return tk_tls_state;
    tk_mt_retire_spin_lock();
    TkMtThreadState* st = tk_mt_retired_states;
    if (st) {
        tk_mt_retired_states = st->next_retired;
        st->next_retired = NULL;
        tk_mt_retire_spin_unlock();
        tk_tls_tid = st->tid;
        tk_tls_tid_prefix = (st->tid << 20) | 1U;
        tk_tls_state = st;
        tk_tls_buf_tbl = st->buf_tbl;
        tk_tls_arr_tbl = st->arr_tbl;
        return st;
    }
    uint32_t tid = 0U;
    for (uint32_t tries = 0; tries < 4096U; tries++) {
        uint32_t cand = (atomic_fetch_add_explicit(&tk_global_tid_counter, 1U, memory_order_relaxed) + 1U) & 0xFFFU;
        if (cand == 0U) cand = 1U;
        if (atomic_load_explicit(&tk_mt_thread_states[cand], memory_order_acquire) == NULL) {
            tid = cand;
            break;
        }
    }
    if (tid == 0U) {
        tid = (atomic_fetch_add_explicit(&tk_global_tid_counter, 1U, memory_order_relaxed) + 1U) & 0xFFFU;
        if (tid == 0U) tid = 1U;
    }
    st = (TkMtThreadState*)calloc(1, sizeof(TkMtThreadState));
    if (!st) {
        tk_mt_retire_spin_unlock();
        fprintf(stderr, "tektite: out of memory\n");
        exit(1);
    }
    st->tid = tid;
    atomic_init(&st->orphan_live, TK_MT_OWNER_ALIVE_BIT);
    st->next_all = tk_mt_all_states;
    tk_mt_all_states = st;
    atomic_store_explicit(&tk_mt_thread_states[tid], st, memory_order_release);
    tk_mt_retire_spin_unlock();
    tk_tls_tid = tid;
    tk_tls_tid_prefix = (tid << 20) | 1U;
    tk_tls_state = st;
    tk_tls_buf_tbl = NULL;
    tk_tls_arr_tbl = NULL;
    return st;
}

static TK_NOINLINE uint32_t tk_tls_ensure_tid(void) {
    if (__builtin_expect(tk_tls_tid != 0U, 1)) return tk_tls_tid;
    return tk_mt_ensure_state()->tid;
}

static inline uint32_t tk_tls_init_gen(void) {
    if (__builtin_expect(!tk_tls_tid_prefix, 0)) (void)tk_tls_ensure_tid();
    return tk_tls_tid_prefix;
}

static TK_NOINLINE void tk_mt_free_state_backings(TkMtThreadState* st) {
    for (uint32_t bcls = 0; bcls < TK_POOL_BIG_COUNT; bcls++) {
        for (uint32_t k = 0; k < st->big_fl_len[bcls]; k++) {
#ifndef _WIN32
            munmap(st->big_fl[bcls][k], 524288ULL << bcls);
#else
            free(st->big_fl[bcls][k]);
#endif
        }
        st->big_fl_len[bcls] = 0U;
    }
    for (uint32_t i = 0; i < st->med_chunk_len; i++) {
        uint8_t* ch = (i < 64U) ? st->med_chunks_inline[i] : st->med_chunks_extra[i - 64U];
        if (ch) {
#ifndef _WIN32
            munmap(ch, TK_POOL_MED_CHUNK_BYTES);
#else
            free(ch);
#endif
        }
    }
    if (st->med_chunks_extra) { free(st->med_chunks_extra); st->med_chunks_extra = NULL; st->med_extra_cap = 0U; }
    st->med_chunk_len = 0U;
    st->med_cur = NULL;
    st->med_rem = 0ULL;
    if (st->slabs) {
        for (uint32_t i = 0; i < st->slab_len; i++) free(st->slabs[i]);
        free(st->slabs);
        st->slabs = NULL;
        st->slab_len = 0U;
        st->slab_cap = 0U;
    }
    st->slab_cur = NULL;
    st->slab_rem = 0ULL;
    for (uint32_t ucls = 0; ucls < TK_SMALL_CLASSES; ucls++) {
        st->small_fl[ucls] = NULL;
        atomic_store_explicit(&st->remote_fl[ucls], NULL, memory_order_relaxed);
    }
}

static TK_NOINLINE void tk_mt_retire_state(TkMtThreadState* st) {
    /* Exclusive ownership is guaranteed because `orphan_live` reached 0 via acq_rel. */
    if (st->buf_tbl) {
        uint32_t rhead = atomic_exchange_explicit(&st->buf_tbl->remote_free_head, 0U, memory_order_acquire);
        if (rhead != 0U) {
            if (st->buf_free_head == 0U) {
                st->buf_free_head = rhead;
            } else {
                uint32_t tail = rhead;
                for (;;) {
                    TkBuf* tb = &st->buf_tbl->owner_chunks[tail >> 10][tail & 1023U];
                    uint32_t nxt = (uint32_t)tb->len;
                    if (nxt == 0U) { tb->len = (int64_t)st->buf_free_head; break; }
                    tail = nxt;
                }
                st->buf_free_head = rhead;
            }
        }
    }
    if (st->arr_tbl) {
        uint32_t rhead = atomic_exchange_explicit(&st->arr_tbl->remote_free_head, 0U, memory_order_acquire);
        if (rhead != 0U) {
            if (st->arr_free_head == 0U) {
                st->arr_free_head = rhead;
            } else {
                uint32_t tail = rhead;
                for (;;) {
                    TkArr* ta = &st->arr_tbl->owner_chunks[tail >> 10][tail & 1023U];
                    uint32_t nxt = (uint32_t)ta->len;
                    if (nxt == 0U) { ta->len = (int64_t)st->arr_free_head; break; }
                    tail = nxt;
                }
                st->arr_free_head = rhead;
            }
        }
    }
    for (uint32_t ci = 0; ci < TK_COMP_SLOTS; ci++) {
        if (st->comp_tbl[ci] && st->comp_retire_fn[ci]) {
            st->comp_retire_fn[ci](st->comp_tbl[ci], &st->comp_free_head[ci]);
        }
    }
    tk_mt_free_state_backings(st);
    st->local_allocs = 0ULL;
    st->local_frees = 0ULL;
    atomic_store_explicit(&st->orphan_live, TK_MT_OWNER_ALIVE_BIT, memory_order_release);
    tk_mt_retire_spin_lock();
    st->next_retired = tk_mt_retired_states;
    tk_mt_retired_states = st;
    tk_mt_retire_spin_unlock();
}

#if !defined(__SANITIZE_ADDRESS__)
static TK_NOINLINE uint8_t* tk_tls_slab_refill(TkMtThreadState* st, size_t bytes) {
    size_t chunk_sz = 65536ULL;
    if (bytes > chunk_sz) chunk_sz = bytes;
    uint8_t* slab = (uint8_t*)malloc(chunk_sz);
    if (!slab) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    if (st->slab_len >= st->slab_cap) {
        uint32_t ncap = st->slab_cap ? (st->slab_cap * 2U) : 16U;
        uint8_t** ns = (uint8_t**)realloc(st->slabs, (size_t)ncap * sizeof(uint8_t*));
        if (!ns) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
        st->slabs = ns;
        st->slab_cap = ncap;
    }
    st->slabs[st->slab_len++] = slab;
    st->slab_cur = slab + bytes;
    st->slab_rem = chunk_sz - bytes;
    return slab;
}

static TK_NOINLINE void* tk_tls_slab_pop_or_alloc(TkMtThreadState* st, uint32_t scls, size_t bsz) {
    void* remote = atomic_exchange_explicit(&st->remote_fl[scls], NULL, memory_order_acquire);
    if (remote != NULL) {
        st->small_fl[scls] = *(void**)remote;
        return remote;
    }
    if (__builtin_expect(bsz <= st->slab_rem, 1)) {
        uint8_t* p = st->slab_cur;
        st->slab_cur += bsz;
        st->slab_rem -= bsz;
        return p;
    }
    return tk_tls_slab_refill(st, bsz);
}

static TK_NOINLINE uint8_t* tk_tls_med_chunk_alloc(TkMtThreadState* st, size_t bytes) {
    if (__builtin_expect(bytes <= st->med_rem, 1)) {
        uint8_t* p = st->med_cur;
        st->med_cur += bytes;
        st->med_rem -= bytes;
        return p;
    }
#if !defined(_WIN32) && !defined(__wasm__)
    uint8_t* chunk = (uint8_t*)mmap(NULL, TK_POOL_MED_CHUNK_BYTES, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (chunk == MAP_FAILED) chunk = NULL;
#else
    uint8_t* chunk = (uint8_t*)malloc(TK_POOL_MED_CHUNK_BYTES);
#endif
    if (!chunk) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    if (st->med_chunk_len < 64U) {
        st->med_chunks_inline[st->med_chunk_len++] = chunk;
    } else {
        uint32_t eidx = st->med_chunk_len - 64U;
        if (eidx >= st->med_extra_cap) {
            uint32_t ncap = st->med_extra_cap ? (st->med_extra_cap * 2U) : 64U;
            uint8_t** ne = (uint8_t**)realloc(st->med_chunks_extra, (size_t)ncap * sizeof(uint8_t*));
            if (!ne) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
            st->med_chunks_extra = ne;
            st->med_extra_cap = ncap;
        }
        st->med_chunks_extra[eidx] = chunk;
        st->med_chunk_len++;
    }
    st->med_cur = chunk + bytes;
    st->med_rem = TK_POOL_MED_CHUNK_BYTES - bytes;
    return chunk;
}

static TK_NOINLINE void* tk_tls_med_pop_or_alloc(TkMtThreadState* st, uint32_t ucls, size_t bsz) {
    void* remote = atomic_exchange_explicit(&st->remote_fl[ucls], NULL, memory_order_acquire);
    if (remote != NULL) {
        st->small_fl[ucls] = *(void**)remote;
        return remote;
    }
    return tk_tls_med_chunk_alloc(st, bsz);
}
#endif

static inline void* tk_tls_pool_alloc(size_t nbytes, size_t* out_tag, size_t* out_cap_bytes) {
#if !defined(__SANITIZE_ADDRESS__)
    if (nbytes > 0ULL && nbytes <= (2ULL << 20)) {
        TkMtThreadState* st = tk_mt_ensure_state();
        if (nbytes <= 256ULL) {
            uint32_t scls = (nbytes <= 64ULL) ? 0U : ((nbytes <= 128ULL) ? 1U : 2U);
            size_t bsz = 64ULL << scls;
            void* p = st->small_fl[scls];
            if (__builtin_expect(p != NULL, 1)) {
                st->small_fl[scls] = *(void**)p;
            } else {
                p = tk_tls_slab_pop_or_alloc(st, scls, bsz);
            }
            *out_tag = TK_SLAB_BASE + (size_t)scls;
            *out_cap_bytes = bsz;
            return p;
        }
        uint32_t cls = 0U;
        size_t bsz = 512ULL;
        if (nbytes > 512ULL) {
            uint64_t v = (uint64_t)(nbytes - 1ULL);
            uint32_t msb = 63U - (uint32_t)__builtin_clzll(v);
            cls = msb - 8U;
            bsz = 512ULL << cls;
        }
        if (cls < TK_POOL_CHUNK_COUNT) {
            uint32_t ucls = TK_SLAB_COUNT + cls;
            void* p = st->small_fl[ucls];
            if (__builtin_expect(p != NULL, 1)) {
                st->small_fl[ucls] = *(void**)p;
            } else {
                p = tk_tls_med_pop_or_alloc(st, ucls, bsz);
            }
            *out_tag = TK_SLAB_BASE + (size_t)ucls;
            *out_cap_bytes = bsz;
            return p;
        }
        uint32_t bcls = cls - TK_POOL_CHUNK_COUNT;
        if (bcls < TK_POOL_BIG_COUNT) {
            void* p = NULL;
            if (st->big_fl_len[bcls] > 0U) {
                p = st->big_fl[bcls][--st->big_fl_len[bcls]];
            } else {
#if !defined(_WIN32) && !defined(__wasm__)
                void* m = mmap(NULL, bsz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                p = (m == MAP_FAILED) ? NULL : m;
#else
                p = malloc(bsz);
#endif
                if (!p) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
            }
            *out_tag = TK_POOL_BIG_BASE + (size_t)bcls;
            *out_cap_bytes = bsz;
            return p;
        }
    }
#else
    (void)nbytes;
#endif
    *out_tag = 0;
    *out_cap_bytes = nbytes;
    return NULL;
}

static inline void tk_buf_arr_release_backing(void* ptr, size_t mlen, uint32_t owner_tid, int same_owner) {
    if (!ptr) return;
    if (mlen >= TK_SLAB_BASE && mlen < TK_SLAB_BASE + TK_SMALL_CLASSES) {
        uint32_t ucls = (uint32_t)(mlen - TK_SLAB_BASE);
        if (same_owner) {
            TkMtThreadState* st = tk_tls_state;
            *(void**)ptr = st->small_fl[ucls];
            st->small_fl[ucls] = ptr;
        } else if (owner_tid > 0U && owner_tid < 4096U) {
            TkMtThreadState* ost = atomic_load_explicit(&tk_mt_thread_states[owner_tid], memory_order_acquire);
            if (ost) {
                void* head = atomic_load_explicit(&ost->remote_fl[ucls], memory_order_relaxed);
                do {
                    *(void**)ptr = head;
                } while (!atomic_compare_exchange_weak_explicit(
                    &ost->remote_fl[ucls], &head, ptr,
                    memory_order_acq_rel, memory_order_relaxed));
            }
        }
        return;
    }
    if (mlen >= TK_POOL_BIG_BASE && mlen <= TK_POOL_MAX_TAG) {
        uint32_t bcls = (uint32_t)(mlen - TK_POOL_BIG_BASE);
        if (same_owner && tk_tls_state && tk_tls_state->big_fl_len[bcls] < 4U) {
            tk_tls_state->big_fl[bcls][tk_tls_state->big_fl_len[bcls]++] = ptr;
        } else {
#if !defined(_WIN32) && !defined(__wasm__)
            munmap(ptr, 524288ULL << bcls);
#else
            free(ptr);
#endif
        }
        return;
    }
#if !defined(_WIN32) && !defined(__wasm__)
    if (mlen > TK_POOL_MAX_TAG) {
        munmap(ptr, mlen);
    } else {
        free(ptr);
    }
#else
    free(ptr);
#endif
}

static TK_NOINLINE TkMtBufTable* tk_mt_ensure_buf_tbl(void) {
    if (__builtin_expect(tk_tls_buf_tbl != NULL, 1)) return tk_tls_buf_tbl;
    TkMtThreadState* st = tk_mt_ensure_state();
    if (st->buf_tbl) {
        tk_tls_buf_tbl = st->buf_tbl;
        return st->buf_tbl;
    }
    TkMtBufTable* tbl = (TkMtBufTable*)calloc(1, sizeof(TkMtBufTable));
    if (!tbl) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    atomic_init(&tbl->used, 1U);
    atomic_init(&tbl->remote_free_head, 0U);
    tbl->owner_used = 1U;
    tbl->cap = 0U;
    st->buf_tbl = tbl;
    tk_tls_buf_tbl = tbl;
    atomic_store_explicit(&tk_mt_buf_tables[st->tid], tbl, memory_order_release);
    return tbl;
}

static TK_NOINLINE TkMtArrTable* tk_mt_ensure_arr_tbl(void) {
    if (__builtin_expect(tk_tls_arr_tbl != NULL, 1)) return tk_tls_arr_tbl;
    TkMtThreadState* st = tk_mt_ensure_state();
    if (st->arr_tbl) {
        tk_tls_arr_tbl = st->arr_tbl;
        return st->arr_tbl;
    }
    TkMtArrTable* tbl = (TkMtArrTable*)calloc(1, sizeof(TkMtArrTable));
    if (!tbl) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    atomic_init(&tbl->used, 1U);
    atomic_init(&tbl->remote_free_head, 0U);
    tbl->owner_used = 1U;
    tbl->cap = 0U;
    st->arr_tbl = tbl;
    tk_tls_arr_tbl = tbl;
    atomic_store_explicit(&tk_mt_arr_tables[st->tid], tbl, memory_order_release);
    return tbl;
}

TK_HOT_INLINE TkBuf* tk_buf_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    uint32_t owner_tid = gen >> 20;
    if (__builtin_expect(idx == 0U || owner_tid == 0U || owner_tid >= 4096U, 0)) return NULL;
    if (__builtin_expect(owner_tid == tk_tls_tid && tk_tls_buf_tbl != NULL, 1)) {
        TkMtBufTable* tbl = tk_tls_buf_tbl;
        if (__builtin_expect(idx >= tbl->owner_used, 0)) return NULL;
        uint32_t cidx = idx >> 10;
        if (__builtin_expect(cidx >= 1024U, 0)) return NULL;
        TkBuf* chunk = tbl->owner_chunks[cidx];
        if (__builtin_expect(!chunk, 0)) return NULL;
        TkBuf* b = &chunk[idx & 1023U];
        uint64_t st_val = atomic_load_explicit(&b->state, memory_order_relaxed);
        if (__builtin_expect((st_val - (((uint64_t)gen) << 32) - 1ULL) >= 2ULL, 0)) return NULL;
        return b;
    }
    TkMtBufTable* tbl = atomic_load_explicit(&tk_mt_buf_tables[owner_tid], memory_order_acquire);
    if (__builtin_expect(!tbl || idx >= atomic_load_explicit(&tbl->used, memory_order_acquire), 0)) return NULL;
    uint32_t cidx = idx >> 10;
    if (__builtin_expect(cidx >= 1024U, 0)) return NULL;
    TkBuf* chunk = atomic_load_explicit(&tbl->chunks[cidx], memory_order_acquire);
    if (__builtin_expect(!chunk, 0)) return NULL;
    TkBuf* b = &chunk[idx & 1023U];
    uint64_t st_val = atomic_load_explicit(&b->state, memory_order_acquire);
    if (__builtin_expect((st_val - (((uint64_t)gen) << 32) - 1ULL) >= 2ULL, 0)) return NULL;
    return b;
}

static TK_NOIPA int64_t tk_buf_alloc_slot(uint8_t* ptr, int64_t len, int64_t cap, size_t mmap_len) {
    TkMtBufTable* tbl = tk_mt_ensure_buf_tbl();
    TkMtThreadState* st = tk_tls_state;
    uint32_t idx;
    uint32_t gen;
    TkBuf* b;
    if (st->buf_free_head == 0U &&
        atomic_load_explicit(&tbl->remote_free_head, memory_order_relaxed) != 0U) {
        st->buf_free_head = atomic_exchange_explicit(&tbl->remote_free_head, 0U, memory_order_acquire);
    }
    if (st->buf_free_head != 0U) {
        idx = st->buf_free_head;
        TkBuf* chunk = tbl->owner_chunks[idx >> 10];
        b = &chunk[idx & 1023U];
        st->buf_free_head = (uint32_t)b->len;
        gen = (uint32_t)(atomic_load_explicit(&b->state, memory_order_relaxed) >> 32);
        if ((gen >> 20) != tk_tls_tid || (gen & 0xFFFFFU) == 0U) gen = tk_tls_tid_prefix;
        b->ptr = ptr;
        b->len = len;
        b->cap = cap;
        b->mmap_len = mmap_len;
        st->local_allocs++;
        atomic_store_explicit(&b->state, (((uint64_t)gen) << 32) | 1ULL, memory_order_release);
        tk_c11_live_handles++;
        return (int64_t)((((uint64_t)gen) << 32) | (uint64_t)idx);
    }
    uint32_t cur = tbl->owner_used;
    if (cur >= tbl->cap) {
        uint32_t cidx = cur >> 10;
        if (cidx >= 1024U) {
            fprintf(stderr, "tektite: buffer handle table exhausted\n");
            exit(1);
        }
        TkBuf* nchunk = (TkBuf*)calloc(1024U, sizeof(TkBuf));
        if (!nchunk) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
        tbl->owner_chunks[cidx] = nchunk;
        atomic_store_explicit(&tbl->chunks[cidx], nchunk, memory_order_release);
        tbl->cap = (cidx + 1U) << 10;
    }
    idx = cur;
    gen = tk_tls_tid_prefix;
    TkBuf* chunk = tbl->owner_chunks[idx >> 10];
    b = &chunk[idx & 1023U];
    b->ptr = ptr;
    b->len = len;
    b->cap = cap;
    b->mmap_len = mmap_len;
    st->local_allocs++;
    atomic_store_explicit(&b->state, (((uint64_t)gen) << 32) | 1ULL, memory_order_release);
    tbl->owner_used = cur + 1U;
    atomic_store_explicit(&tbl->used, cur + 1U, memory_order_release);
    tk_c11_live_handles++;
    return (int64_t)((((uint64_t)gen) << 32) | (uint64_t)idx);
}

TK_HOT_INLINE TkArr* tk_arr_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    uint32_t owner_tid = gen >> 20;
    if (__builtin_expect(idx == 0U || owner_tid == 0U || owner_tid >= 4096U, 0)) return NULL;
    if (__builtin_expect(owner_tid == tk_tls_tid && tk_tls_arr_tbl != NULL, 1)) {
        TkMtArrTable* tbl = tk_tls_arr_tbl;
        if (__builtin_expect(idx >= tbl->owner_used, 0)) return NULL;
        uint32_t cidx = idx >> 10;
        if (__builtin_expect(cidx >= 1024U, 0)) return NULL;
        TkArr* chunk = tbl->owner_chunks[cidx];
        if (__builtin_expect(!chunk, 0)) return NULL;
        TkArr* a = &chunk[idx & 1023U];
        uint64_t st_val = atomic_load_explicit(&a->state, memory_order_relaxed);
        if (__builtin_expect(st_val != ((((uint64_t)gen) << 32) | 1ULL), 0)) return NULL;
        return a;
    }
    TkMtArrTable* tbl = atomic_load_explicit(&tk_mt_arr_tables[owner_tid], memory_order_acquire);
    if (__builtin_expect(!tbl || idx >= atomic_load_explicit(&tbl->used, memory_order_acquire), 0)) return NULL;
    uint32_t cidx = idx >> 10;
    if (__builtin_expect(cidx >= 1024U, 0)) return NULL;
    TkArr* chunk = atomic_load_explicit(&tbl->chunks[cidx], memory_order_acquire);
    if (__builtin_expect(!chunk, 0)) return NULL;
    TkArr* a = &chunk[idx & 1023U];
    uint64_t st_val = atomic_load_explicit(&a->state, memory_order_acquire);
    if (__builtin_expect(st_val != ((((uint64_t)gen) << 32) | 1ULL), 0)) return NULL;
    return a;
}

static TK_NOIPA int64_t tk_arr_alloc_slot(int64_t* ptr, int64_t len, int64_t cap, size_t mmap_len) {
    TkMtArrTable* tbl = tk_mt_ensure_arr_tbl();
    TkMtThreadState* st = tk_tls_state;
    uint32_t idx;
    uint32_t gen;
    TkArr* a;
    if (st->arr_free_head == 0U &&
        atomic_load_explicit(&tbl->remote_free_head, memory_order_relaxed) != 0U) {
        st->arr_free_head = atomic_exchange_explicit(&tbl->remote_free_head, 0U, memory_order_acquire);
    }
    if (st->arr_free_head != 0U) {
        idx = st->arr_free_head;
        TkArr* chunk = tbl->owner_chunks[idx >> 10];
        a = &chunk[idx & 1023U];
        st->arr_free_head = (uint32_t)a->len;
        gen = (uint32_t)(atomic_load_explicit(&a->state, memory_order_relaxed) >> 32);
        if ((gen >> 20) != tk_tls_tid || (gen & 0xFFFFFU) == 0U) gen = tk_tls_tid_prefix;
        a->ptr = ptr;
        a->len = len;
        a->cap = cap;
        a->mmap_len = mmap_len;
        st->local_allocs++;
        atomic_store_explicit(&a->state, (((uint64_t)gen) << 32) | 1ULL, memory_order_release);
        tk_c11_live_handles++;
        return (int64_t)((((uint64_t)gen) << 32) | (uint64_t)idx);
    }
    uint32_t cur = tbl->owner_used;
    if (cur >= tbl->cap) {
        uint32_t cidx = cur >> 10;
        if (cidx >= 1024U) {
            fprintf(stderr, "tektite: array handle table exhausted\n");
            exit(1);
        }
        TkArr* nchunk = (TkArr*)calloc(1024U, sizeof(TkArr));
        if (!nchunk) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
        tbl->owner_chunks[cidx] = nchunk;
        atomic_store_explicit(&tbl->chunks[cidx], nchunk, memory_order_release);
        tbl->cap = (cidx + 1U) << 10;
    }
    idx = cur;
    gen = tk_tls_tid_prefix;
    TkArr* chunk = tbl->owner_chunks[idx >> 10];
    a = &chunk[idx & 1023U];
    a->ptr = ptr;
    a->len = len;
    a->cap = cap;
    a->mmap_len = mmap_len;
    st->local_allocs++;
    atomic_store_explicit(&a->state, (((uint64_t)gen) << 32) | 1ULL, memory_order_release);
    tbl->owner_used = cur + 1U;
    atomic_store_explicit(&tbl->used, cur + 1U, memory_order_release);
    tk_c11_live_handles++;
    return (int64_t)((((uint64_t)gen) << 32) | (uint64_t)idx);
}
#else
TK_GLOBAL(TK_TLS uint8_t** tk_tls_slabs, NULL);
TK_GLOBAL(TK_TLS uint32_t tk_tls_slab_len, 0U);
TK_GLOBAL(TK_TLS uint32_t tk_tls_slab_cap, 0U);
TK_GLOBAL(TK_TLS uint8_t* tk_tls_slab_cur, NULL);
TK_GLOBAL(TK_TLS size_t tk_tls_slab_rem, 0ULL);
TK_GLOBAL_NOINIT(TK_TLS void* tk_tls_small_fl[TK_SMALL_CLASSES]);
TK_GLOBAL_NOINIT(TK_TLS uint8_t* tk_tls_med_chunks_inline[64]);
TK_GLOBAL(TK_TLS uint8_t** tk_tls_med_chunks_extra, NULL);
TK_GLOBAL(TK_TLS uint32_t tk_tls_med_chunk_len, 0U);
TK_GLOBAL(TK_TLS uint32_t tk_tls_med_extra_cap, 0U);
TK_GLOBAL(TK_TLS uint8_t* tk_tls_med_cur, NULL);
TK_GLOBAL(TK_TLS size_t tk_tls_med_rem, 0ULL);
TK_GLOBAL_NOINIT(TK_TLS void* tk_tls_big_fl[TK_POOL_BIG_COUNT][4]);
TK_GLOBAL_NOINIT(TK_TLS uint32_t tk_tls_big_fl_len[TK_POOL_BIG_COUNT]);

#if !defined(__SANITIZE_ADDRESS__)
static TK_NOINLINE uint8_t* tk_tls_slab_refill(size_t bytes) {
    size_t chunk_sz = 65536ULL;
    if (bytes > chunk_sz) chunk_sz = bytes;
    uint8_t* slab = (uint8_t*)malloc(chunk_sz);
    if (!slab) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    if (tk_tls_slab_len >= tk_tls_slab_cap) {
        uint32_t ncap = tk_tls_slab_cap ? (tk_tls_slab_cap * 2U) : 16U;
        uint8_t** ns = (uint8_t**)realloc(tk_tls_slabs, (size_t)ncap * sizeof(uint8_t*));
        if (!ns) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
        tk_tls_slabs = ns;
        tk_tls_slab_cap = ncap;
    }
    tk_tls_slabs[tk_tls_slab_len++] = slab;
    tk_tls_slab_cur = slab + bytes;
    tk_tls_slab_rem = chunk_sz - bytes;
    return slab;
}

static inline uint8_t* tk_tls_slab_alloc_bytes(size_t bytes) {
    if (__builtin_expect(bytes <= tk_tls_slab_rem, 1)) {
        uint8_t* p = tk_tls_slab_cur;
        tk_tls_slab_cur += bytes;
        tk_tls_slab_rem -= bytes;
        return p;
    }
    return tk_tls_slab_refill(bytes);
}

static TK_NOINLINE uint8_t* tk_tls_med_chunk_alloc(size_t bytes) {
    if (__builtin_expect(bytes <= tk_tls_med_rem, 1)) {
        uint8_t* p = tk_tls_med_cur;
        tk_tls_med_cur += bytes;
        tk_tls_med_rem -= bytes;
        return p;
    }
#if !defined(_WIN32) && !defined(__wasm__)
    uint8_t* chunk = (uint8_t*)mmap(NULL, TK_POOL_MED_CHUNK_BYTES, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (chunk == MAP_FAILED) chunk = NULL;
#else
    uint8_t* chunk = (uint8_t*)malloc(TK_POOL_MED_CHUNK_BYTES);
#endif
    if (!chunk) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    if (tk_tls_med_chunk_len < 64U) {
        tk_tls_med_chunks_inline[tk_tls_med_chunk_len++] = chunk;
    } else {
        uint32_t eidx = tk_tls_med_chunk_len - 64U;
        if (eidx >= tk_tls_med_extra_cap) {
            uint32_t ncap = tk_tls_med_extra_cap ? (tk_tls_med_extra_cap * 2U) : 64U;
            uint8_t** ne = (uint8_t**)realloc(tk_tls_med_chunks_extra, (size_t)ncap * sizeof(uint8_t*));
            if (!ne) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
            tk_tls_med_chunks_extra = ne;
            tk_tls_med_extra_cap = ncap;
        }
        tk_tls_med_chunks_extra[eidx] = chunk;
        tk_tls_med_chunk_len++;
    }
    tk_tls_med_cur = chunk + bytes;
    tk_tls_med_rem = TK_POOL_MED_CHUNK_BYTES - bytes;
    return chunk;
}
#endif

static inline void* tk_tls_pool_alloc(size_t nbytes, size_t* out_tag, size_t* out_cap_bytes) {
#if !defined(__SANITIZE_ADDRESS__)
    if (nbytes > 0ULL && nbytes <= (2ULL << 20)) {
        if (nbytes <= 256ULL) {
            uint32_t scls = (nbytes <= 64ULL) ? 0U : ((nbytes <= 128ULL) ? 1U : 2U);
            size_t bsz = 64ULL << scls;
            void* p = tk_tls_small_fl[scls];
            if (__builtin_expect(p != NULL, 1)) {
                tk_tls_small_fl[scls] = *(void**)p;
            } else {
                p = tk_tls_slab_alloc_bytes(bsz);
            }
            *out_tag = TK_SLAB_BASE + (size_t)scls;
            *out_cap_bytes = bsz;
            return p;
        }
        uint32_t cls = 0U;
        size_t bsz = 512ULL;
        if (nbytes > 512ULL) {
            uint64_t v = (uint64_t)(nbytes - 1ULL);
            uint32_t msb = 63U - (uint32_t)__builtin_clzll(v);
            cls = msb - 8U;
            bsz = 512ULL << cls;
        }
        if (cls < TK_POOL_CHUNK_COUNT) {
            uint32_t ucls = TK_SLAB_COUNT + cls;
            void* p = tk_tls_small_fl[ucls];
            if (__builtin_expect(p != NULL, 1)) {
                tk_tls_small_fl[ucls] = *(void**)p;
            } else {
                p = tk_tls_med_chunk_alloc(bsz);
            }
            *out_tag = TK_SLAB_BASE + (size_t)ucls;
            *out_cap_bytes = bsz;
            return p;
        }
        uint32_t bcls = cls - TK_POOL_CHUNK_COUNT;
        if (bcls < TK_POOL_BIG_COUNT) {
            void* p = NULL;
            if (tk_tls_big_fl_len[bcls] > 0U) {
                p = tk_tls_big_fl[bcls][--tk_tls_big_fl_len[bcls]];
            } else {
#if !defined(_WIN32) && !defined(__wasm__)
                void* m = mmap(NULL, bsz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                p = (m == MAP_FAILED) ? NULL : m;
#else
                p = malloc(bsz);
#endif
                if (!p) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
            }
            *out_tag = TK_POOL_BIG_BASE + (size_t)bcls;
            *out_cap_bytes = bsz;
            return p;
        }
    }
#else
    (void)nbytes;
#endif
    *out_tag = 0;
    *out_cap_bytes = nbytes;
    return NULL;
}

static inline void tk_buf_arr_release_backing(void* ptr, size_t mlen, uint32_t owner_tid, int same_owner) {
    (void)owner_tid;
    if (!ptr) return;
    if (mlen >= TK_SLAB_BASE && mlen < TK_SLAB_BASE + TK_SMALL_CLASSES) {
        if (same_owner) {
            uint32_t ucls = (uint32_t)(mlen - TK_SLAB_BASE);
            *(void**)ptr = tk_tls_small_fl[ucls];
            tk_tls_small_fl[ucls] = ptr;
        }
        return;
    }
    if (mlen >= TK_POOL_BIG_BASE && mlen <= TK_POOL_MAX_TAG) {
        uint32_t bcls = (uint32_t)(mlen - TK_POOL_BIG_BASE);
        if (same_owner && tk_tls_big_fl_len[bcls] < 4U) {
            tk_tls_big_fl[bcls][tk_tls_big_fl_len[bcls]++] = ptr;
        } else {
#if !defined(_WIN32) && !defined(__wasm__)
            munmap(ptr, 524288ULL << bcls);
#else
            free(ptr);
#endif
        }
        return;
    }
#if !defined(_WIN32) && !defined(__wasm__)
    if (mlen > TK_POOL_MAX_TAG) {
        munmap(ptr, mlen);
    } else {
        free(ptr);
    }
#else
    free(ptr);
#endif
}

TK_GLOBAL(TK_TLS uint64_t tk_buf_table_gen, 1ULL);
TK_GLOBAL(TK_TLS uint64_t tk_arr_table_gen, 1ULL);
TK_TINY_INLINE uint64_t tk_buf_table_gen_load(void) { return tk_buf_table_gen; }
TK_TINY_INLINE uint64_t tk_arr_table_gen_load(void) { return tk_arr_table_gen; }
static inline void tk_buf_table_gen_bump(void) { tk_buf_table_gen++; }
static inline void tk_arr_table_gen_bump(void) { tk_arr_table_gen++; }
static inline uint32_t tk_tls_init_gen(void) { return 1U; }

TK_GLOBAL(TK_TLS TkBuf* tk_buf_slots, NULL);
TK_GLOBAL(TK_TLS uint32_t tk_buf_slot_cap, 0);
TK_GLOBAL(TK_TLS uint32_t tk_buf_slot_used, 1);
TK_GLOBAL(TK_TLS uint32_t tk_buf_free_head, 0U);

TK_GLOBAL(TK_TLS TkArr* tk_arr_slots, NULL);
TK_GLOBAL(TK_TLS uint32_t tk_arr_slot_cap, 0);
TK_GLOBAL(TK_TLS uint32_t tk_arr_slot_used, 1);
TK_GLOBAL(TK_TLS uint32_t tk_arr_free_head, 0U);

TK_HOT_INLINE TkBuf* tk_buf_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    if (__builtin_expect(idx == 0 || idx >= tk_buf_slot_used || !tk_buf_slots, 0)) return NULL;
    TkBuf* b = &tk_buf_slots[idx];
    if (__builtin_expect(!b->alive || b->gen != gen, 0)) return NULL;
    return b;
}

static TK_NOIPA int64_t tk_buf_alloc_slot(uint8_t* ptr, int64_t len, int64_t cap, size_t mmap_len) {
    uint32_t idx;
    uint32_t gen;
    if (tk_buf_free_head != 0U) {
        idx = tk_buf_free_head;
        tk_buf_free_head = (uint32_t)tk_buf_slots[idx].len;
        gen = tk_buf_slots[idx].gen;
        if (gen == 0) gen = 1;
    } else {
        if (tk_buf_slot_used >= tk_buf_slot_cap) {
            uint32_t ncap = tk_buf_slot_cap ? (tk_buf_slot_cap * 2U) : 256U;
            if (ncap <= tk_buf_slot_cap || ncap > (1U << 24)) {
                fprintf(stderr, "tektite: buffer handle table exhausted\n");
                exit(1);
            }
            TkBuf* ns = (TkBuf*)realloc(tk_buf_slots, (size_t)ncap * sizeof(TkBuf));
            if (!ns) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
            memset(ns + tk_buf_slot_cap, 0, (size_t)(ncap - tk_buf_slot_cap) * sizeof(TkBuf));
            tk_buf_slots = ns;
            tk_buf_slot_cap = ncap;
            tk_buf_table_gen_bump();
        }
        idx = tk_buf_slot_used++;
        gen = tk_tls_init_gen();
    }
    TkBuf* b = &tk_buf_slots[idx];
    b->ptr = ptr;
    b->len = len;
    b->cap = cap;
    b->mmap_len = mmap_len;
    b->gen = gen;
    b->alive = 1;
    tk_c11_live_handles++;
    return (int64_t)((((uint64_t)gen) << 32) | (uint64_t)idx);
}

TK_HOT_INLINE TkArr* tk_arr_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    if (__builtin_expect(idx == 0 || idx >= tk_arr_slot_used || !tk_arr_slots, 0)) return NULL;
    TkArr* a = &tk_arr_slots[idx];
    if (__builtin_expect(!a->alive || a->gen != gen, 0)) return NULL;
    return a;
}

static TK_NOIPA int64_t tk_arr_alloc_slot(int64_t* ptr, int64_t len, int64_t cap, size_t mmap_len) {
    uint32_t idx;
    uint32_t gen;
    if (tk_arr_free_head != 0U) {
        idx = tk_arr_free_head;
        tk_arr_free_head = (uint32_t)tk_arr_slots[idx].len;
        gen = tk_arr_slots[idx].gen;
        if (gen == 0) gen = 1;
    } else {
        if (tk_arr_slot_used >= tk_arr_slot_cap) {
            uint32_t ncap = tk_arr_slot_cap ? (tk_arr_slot_cap * 2U) : 256U;
            if (ncap <= tk_arr_slot_cap || ncap > (1U << 24)) {
                fprintf(stderr, "tektite: array handle table exhausted\n");
                exit(1);
            }
            TkArr* ns = (TkArr*)realloc(tk_arr_slots, (size_t)ncap * sizeof(TkArr));
            if (!ns) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
            memset(ns + tk_arr_slot_cap, 0, (size_t)(ncap - tk_arr_slot_cap) * sizeof(TkArr));
            tk_arr_slots = ns;
            tk_arr_slot_cap = ncap;
            tk_arr_table_gen_bump();
        }
        idx = tk_arr_slot_used++;
        gen = tk_tls_init_gen();
    }
    TkArr* a = &tk_arr_slots[idx];
    a->ptr = ptr;
    a->len = len;
    a->cap = cap;
    a->mmap_len = mmap_len;
    a->gen = gen;
    a->alive = 1;
    tk_c11_live_handles++;
    return (int64_t)((((uint64_t)gen) << 32) | (uint64_t)idx);
}
#endif

static TK_COLD TkBuf* tk_buf_lookup_cold(int64_t h) { return tk_buf_lookup(h); }
static TK_COLD TkArr* tk_arr_lookup_cold(int64_t h) { return tk_arr_lookup(h); }

/* Per-function hoisted TLS handle-table caches (collapses repeated %fs: TLS loads
   inside large VM dispatchers / hot loops into a single prologue load). */
#ifdef TK_MT
typedef struct { uint32_t tid; TkMtArrTable* tbl; } TkArrTblCache;
static inline TkArrTblCache tk_arr_tbl_cache_load(void) {
    TkArrTblCache c;
    c.tbl = tk_tls_arr_tbl ? tk_tls_arr_tbl : tk_mt_ensure_arr_tbl();
    c.tid = tk_tls_tid;
    return c;
}
TK_HOT_INLINE TkArr* tk_arr_lookup_c(TkArrTblCache c, int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    uint32_t owner_tid = gen >> 20;
    if (__builtin_expect(idx == 0U || owner_tid == 0U || owner_tid >= 4096U, 0)) return NULL;
    if (__builtin_expect(owner_tid == c.tid, 1)) {
        TkMtArrTable* tbl = c.tbl;
        if (__builtin_expect(idx >= tbl->owner_used, 0)) return NULL;
        uint32_t cidx = idx >> 10;
        if (__builtin_expect(cidx >= 1024U, 0)) return NULL;
        TkArr* chunk = tbl->owner_chunks[cidx];
        if (__builtin_expect(!chunk, 0)) return NULL;
        TkArr* a = &chunk[idx & 1023U];
        uint64_t st_val = atomic_load_explicit(&a->state, memory_order_relaxed);
        if (__builtin_expect(st_val != ((((uint64_t)gen) << 32) | 1ULL), 0)) return NULL;
        return a;
    }
    return tk_arr_lookup_cold(h);
}

typedef struct { uint32_t tid; TkMtBufTable* tbl; } TkBufTblCache;
static inline TkBufTblCache tk_buf_tbl_cache_load(void) {
    TkBufTblCache c;
    c.tbl = tk_tls_buf_tbl ? tk_tls_buf_tbl : tk_mt_ensure_buf_tbl();
    c.tid = tk_tls_tid;
    return c;
}
TK_HOT_INLINE TkBuf* tk_buf_lookup_c(TkBufTblCache c, int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    uint32_t owner_tid = gen >> 20;
    if (__builtin_expect(idx == 0U || owner_tid == 0U || owner_tid >= 4096U, 0)) return NULL;
    if (__builtin_expect(owner_tid == c.tid, 1)) {
        TkMtBufTable* tbl = c.tbl;
        if (__builtin_expect(idx >= tbl->owner_used, 0)) return NULL;
        uint32_t cidx = idx >> 10;
        if (__builtin_expect(cidx >= 1024U, 0)) return NULL;
        TkBuf* chunk = tbl->owner_chunks[cidx];
        if (__builtin_expect(!chunk, 0)) return NULL;
        TkBuf* b = &chunk[idx & 1023U];
        uint64_t st_val = atomic_load_explicit(&b->state, memory_order_relaxed);
        if (__builtin_expect((st_val - (((uint64_t)gen) << 32) - 1ULL) >= 2ULL, 0)) return NULL;
        return b;
    }
    return tk_buf_lookup_cold(h);
}
#else
typedef struct { TkArr** slots_p; uint32_t* used_p; } TkArrTblCache;
static inline TkArrTblCache tk_arr_tbl_cache_load(void) {
    TkArrTblCache c;
    c.slots_p = &tk_arr_slots;
    c.used_p = &tk_arr_slot_used;
    return c;
}
TK_HOT_INLINE TkArr* tk_arr_lookup_c(TkArrTblCache c, int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    TkArr* slots = *c.slots_p;
    if (__builtin_expect(idx == 0U || idx >= *c.used_p || !slots, 0)) return NULL;
    TkArr* a = &slots[idx];
    if (__builtin_expect(!a->alive || a->gen != gen, 0)) return NULL;
    return a;
}

typedef struct { TkBuf** slots_p; uint32_t* used_p; } TkBufTblCache;
static inline TkBufTblCache tk_buf_tbl_cache_load(void) {
    TkBufTblCache c;
    c.slots_p = &tk_buf_slots;
    c.used_p = &tk_buf_slot_used;
    return c;
}
TK_HOT_INLINE TkBuf* tk_buf_lookup_c(TkBufTblCache c, int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    TkBuf* slots = *c.slots_p;
    if (__builtin_expect(idx == 0U || idx >= *c.used_p || !slots, 0)) return NULL;
    TkBuf* b = &slots[idx];
    if (__builtin_expect(!b->alive || b->gen != gen, 0)) return NULL;
    return b;
}
#endif

static inline int64_t tk_ushr(int64_t x, int64_t n) {
    return (int64_t)((uint64_t)x >> ((uint64_t)n & 63ULL));
}

static inline int64_t tk_rotl32(int64_t x, int64_t n) {
    uint32_t v = (uint32_t)x;
    uint32_t s = (uint32_t)n & 31U;
    return (int64_t)(uint64_t)((v << s) | (v >> ((32U - s) & 31U)));
}

static inline int64_t tk_rotr32(int64_t x, int64_t n) {
    uint32_t v = (uint32_t)x;
    uint32_t s = (uint32_t)n & 31U;
    return (int64_t)(uint64_t)((v >> s) | (v << ((32U - s) & 31U)));
}

static inline int64_t tk_ctz64(int64_t x) {
    uint64_t v = (uint64_t)x;
    return v ? (int64_t)__builtin_ctzll(v) : 64LL;
}

static inline int64_t tk_clz64(int64_t x) {
    uint64_t v = (uint64_t)x;
    return v ? (int64_t)__builtin_clzll(v) : 64LL;
}

static inline int64_t tk_unix_time_ms(void) {
#ifdef _WIN32
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t t = (((uint64_t)ft.dwHighDateTime) << 32) | (uint64_t)ft.dwLowDateTime;
    return t >= 116444736000000000ULL ? (int64_t)((t - 116444736000000000ULL) / 10000ULL) : 0;
#else
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
#endif
}

static TK_NOINLINE int64_t tk_urandom_i64(void) {
    int64_t v = 0;
#ifdef _WIN32
    if (BCryptGenRandom(NULL, (PUCHAR)&v, (ULONG)sizeof(v), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0) {
        return v;
    }
    uint64_t x = (uint64_t)GetTickCount64() ^ ((uint64_t)(uintptr_t)&v << 13);
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    return (int64_t)(x * 0x2545F4914F6CDD1DULL);
#elif defined(__APPLE__)
    arc4random_buf(&v, sizeof(v));
    return v;
#else
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = read(fd, &v, sizeof(v));
        close(fd);
        if (n == (ssize_t)sizeof(v)) return v;
    }
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t x = (uint64_t)ts.tv_nsec ^ ((uint64_t)ts.tv_sec << 32) ^ (uint64_t)(uintptr_t)&ts;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    return (int64_t)(x * 0x2545F4914F6CDD1DULL);
#endif
}

#if defined(TK_HAS_RT_DROP) && defined(TK_NEED_BUF_FS)
static TK_NOINLINE int64_t tk_fs_rmdir(int64_t path_id) {
    char pbuf[4096];
    int64_t n = tk_rt_str_copy_to_buf(path_id, (uint8_t*)pbuf, (int64_t)sizeof(pbuf) - 1);
    if (n <= 0 || n >= (int64_t)sizeof(pbuf) || memchr(pbuf, 0, (size_t)n) != NULL) return 0;
    pbuf[n] = '\0';
#ifdef _WIN32
    return _rmdir(pbuf) == 0 ? 1 : 0;
#elif defined(__wasm__)
    return tk_wasm_vfs_rmdir(pbuf);
#else
    return rmdir(pbuf) == 0 ? 1 : 0;
#endif
}
#endif

static TK_NOIPA TK_COLD void tk_buf_grow(TkBuf* b, int64_t need) {
    if (need < 0 || need > (1LL << 38)) {
        fprintf(stderr, "tektite: buffer allocation limit exceeded\n");
        exit(1);
    }
    int64_t cap = b->cap > 0 ? b->cap : 64;
    while (cap < need) {
        int64_t next = cap < (1LL << 26) ? (cap * 2) : (cap + (1LL << 24));
        if (next <= cap) { cap = need; break; }
        cap = next;
    }
#ifdef TK_MT
    uint32_t owner_tid = (uint32_t)(atomic_load_explicit(&b->state, memory_order_relaxed) >> 32) >> 20;
    int same_owner = (owner_tid == tk_tls_tid);
#else
    uint32_t owner_tid = 0U;
    int same_owner = 1;
#endif
    size_t old_mlen = b->mmap_len;
    if (same_owner && (size_t)cap <= (2ULL << 20)) {
        size_t nmlen = 0;
        size_t act_bytes = (size_t)cap;
        uint8_t* np = (uint8_t*)tk_tls_pool_alloc((size_t)cap, &nmlen, &act_bytes);
        if (np) {
            if (b->len > 0) memcpy(np, b->ptr, (size_t)b->len);
            tk_buf_arr_release_backing(b->ptr, old_mlen, owner_tid, same_owner);
            b->ptr = np;
            b->cap = (int64_t)act_bytes;
            b->mmap_len = nmlen;
            tk_buf_set_alive(b, 1U);
            return;
        }
    }
    if (old_mlen != 0) {
        size_t nmlen = 0;
        uint8_t* np = (uint8_t*)tk_huge_mmap((size_t)cap, &nmlen);
        if (!np) np = (uint8_t*)malloc((size_t)cap);
        if (!np) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
        if (b->len > 0) memcpy(np, b->ptr, (size_t)b->len);
        tk_buf_arr_release_backing(b->ptr, old_mlen, owner_tid, same_owner);
        b->ptr = np;
        b->cap = cap;
        b->mmap_len = nmlen;
        tk_buf_set_alive(b, (nmlen > TK_POOL_MAX_TAG && b->len == 0) ? 2U : 1U);
        return;
    }
    uint8_t* np = (uint8_t*)realloc(b->ptr, (size_t)cap);
    if (!np) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    b->ptr = np;
    b->cap = cap;
    tk_buf_set_alive(b, 1U);
}

static TK_NOIPA int64_t tk_buf_new(int64_t cap) {
    if (cap > (1LL << 38)) { fprintf(stderr, "tektite: buffer allocation limit exceeded\n"); exit(1); }
    int64_t c = cap > 64 ? cap : 64;
    size_t mlen = 0;
    uint8_t* p = NULL;
    int known_zeroed = 0;
    if ((size_t)c <= (2ULL << 20)) {
        size_t act_bytes = (size_t)c;
        p = (uint8_t*)tk_tls_pool_alloc((size_t)c, &mlen, &act_bytes);
        if (p) {
            c = (int64_t)act_bytes;
        } else {
            p = (c >= 131072) ? (uint8_t*)calloc(1, (size_t)c) : (uint8_t*)malloc((size_t)c);
            if (!p) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
            if (c >= 131072) known_zeroed = 1;
        }
    } else {
        p = (uint8_t*)tk_huge_mmap((size_t)c, &mlen);
        if (p) {
            known_zeroed = 1;
        } else {
            p = (uint8_t*)calloc(1, (size_t)c);
            if (!p) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
            known_zeroed = 1;
        }
    }
    int64_t h = tk_buf_alloc_slot(p, 0, c, mlen);
    if (known_zeroed) {
        TkBuf* b = tk_buf_lookup(h);
        if (b) tk_buf_set_alive(b, 2U);
    }
    return h;
}

static TK_NOINLINE int64_t tk_buf_free(int64_t h) {
    TkBuf* b = tk_buf_lookup(h);
    if (!b) return 0;
#ifdef TK_MT
    uint32_t expected_gen = (uint32_t)((uint64_t)h >> 32);
    uint32_t owner_tid = expected_gen >> 20;
    uint32_t next_seq = (expected_gen + 1U) & 0xFFFFFU;
    if (next_seq == 0U) next_seq = 1U;
    uint64_t dead_state = ((uint64_t)((owner_tid << 20) | next_seq)) << 32;
    uint64_t cur = atomic_load_explicit(&b->state, memory_order_acquire);
    int claimed = 0;
    while ((uint32_t)(cur >> 32) == expected_gen && (uint32_t)cur != 0U) {
        if (atomic_compare_exchange_weak_explicit(
                &b->state, &cur, dead_state,
                memory_order_acq_rel, memory_order_acquire)) {
            claimed = 1;
            break;
        }
    }
    if (!claimed) return 0;
    int same_owner = (owner_tid == tk_tls_tid);
    uint8_t* ptr = b->ptr;
    size_t mlen = b->mmap_len;
    b->ptr = NULL;
    b->len = 0;
    b->cap = 0;
    b->mmap_len = 0;
    tk_buf_arr_release_backing(ptr, mlen, owner_tid, same_owner);
    tk_c11_live_handles--;
    uint32_t idx = (uint32_t)((uint64_t)h & 0xFFFFFFFFULL);
    if (same_owner) {
        tk_buf_table_gen_bump_local();
        TkMtThreadState* st = tk_tls_state;
        b->len = (int64_t)st->buf_free_head;
        st->buf_free_head = idx;
        st->local_frees++;
    } else {
        tk_buf_table_gen_bump_cross();
        TkMtBufTable* otbl = atomic_load_explicit(&tk_mt_buf_tables[owner_tid], memory_order_acquire);
        if (otbl) {
            uint32_t head = atomic_load_explicit(&otbl->remote_free_head, memory_order_relaxed);
            do {
                b->len = (int64_t)head;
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
    tk_buf_arr_release_backing(b->ptr, b->mmap_len, 0U, 1);
    b->ptr = NULL;
    b->len = 0;
    b->cap = 0;
    b->mmap_len = 0;
    b->alive = 0;
    tk_buf_table_gen_bump();
    b->gen = (b->gen + 1U) ? (b->gen + 1U) : 1U;
    tk_c11_live_handles--;
    uint32_t idx = (uint32_t)((uint64_t)h & 0xFFFFFFFFULL);
    b->len = (int64_t)tk_buf_free_head;
    tk_buf_free_head = idx;
#endif
    return 0;
}

TK_HOT_INLINE int64_t tk_buf_len(int64_t h) {
    TkBuf* b = tk_buf_lookup(h);
    return b ? b->len : 0;
}

TK_HOT_INLINE int64_t tk_buf_ptr(int64_t h) {
    TkBuf* b = tk_buf_lookup(h);
    return (b && b->ptr) ? (int64_t)(uintptr_t)b->ptr : 0;
}

static inline int64_t tk_buf_from_raw_ptr(int64_t ptr, int64_t len) {
    if (ptr == 0 || len <= 0) return tk_buf_new(16);
    int64_t h = tk_buf_new(len > 16 ? len : 16);
    TkBuf* b = tk_buf_lookup(h);
    if (b && b->ptr) {
        memcpy(b->ptr, (const void*)(uintptr_t)ptr, (size_t)len);
        b->len = len;
    }
    return h;
}

static inline int64_t tk_mem_alloc(int64_t size) {
    size_t n = size > 0 ? (size_t)size : 1U;
    void* p = malloc(n);
    return (int64_t)(uintptr_t)p;
}

static inline int64_t tk_mem_free(int64_t ptr) {
    if (ptr != 0) free((void*)(uintptr_t)ptr);
    return 0;
}

TK_HOT_INLINE int64_t tk_mem_load_u8(int64_t ptr) {
    if (!ptr) return 0;
    return (int64_t)(*(const uint8_t*)(uintptr_t)ptr);
}

TK_HOT_INLINE int64_t tk_mem_load_u16(int64_t ptr) {
    if (!ptr) return 0;
    uint16_t v = 0;
    memcpy(&v, (const void*)(uintptr_t)ptr, sizeof(v));
    return (int64_t)v;
}

TK_HOT_INLINE int64_t tk_mem_load_u32(int64_t ptr) {
    if (!ptr) return 0;
    uint32_t v = 0;
    memcpy(&v, (const void*)(uintptr_t)ptr, sizeof(v));
    return (int64_t)v;
}

TK_HOT_INLINE int64_t tk_mem_load_i32(int64_t ptr) {
    if (!ptr) return 0;
    int32_t v = 0;
    memcpy(&v, (const void*)(uintptr_t)ptr, sizeof(v));
    return (int64_t)v;
}

TK_HOT_INLINE int64_t tk_mem_load_i64(int64_t ptr) {
    if (!ptr) return 0;
    int64_t v = 0;
    memcpy(&v, (const void*)(uintptr_t)ptr, sizeof(v));
    return v;
}

TK_HOT_INLINE double tk_mem_load_f32(int64_t ptr) {
    if (!ptr) return 0.0;
    float v = 0.0f;
    memcpy(&v, (const void*)(uintptr_t)ptr, sizeof(v));
    return (double)v;
}

TK_HOT_INLINE double tk_mem_load_f64(int64_t ptr) {
    if (!ptr) return 0.0;
    double v = 0.0;
    memcpy(&v, (const void*)(uintptr_t)ptr, sizeof(v));
    return v;
}

TK_HOT_INLINE int64_t tk_mem_store_u8(int64_t ptr, int64_t val) {
    if (ptr) *(uint8_t*)(uintptr_t)ptr = (uint8_t)val;
    return 0;
}

TK_HOT_INLINE int64_t tk_mem_store_u32(int64_t ptr, int64_t val) {
    if (ptr) {
        uint32_t v = (uint32_t)val;
        memcpy((void*)(uintptr_t)ptr, &v, sizeof(v));
    }
    return 0;
}

TK_HOT_INLINE int64_t tk_mem_store_i64(int64_t ptr, int64_t val) {
    if (ptr) memcpy((void*)(uintptr_t)ptr, &val, sizeof(val));
    return 0;
}

TK_HOT_INLINE int64_t tk_mem_store_f64(int64_t ptr, double val) {
    if (ptr) memcpy((void*)(uintptr_t)ptr, &val, sizeof(val));
    return 0;
}

static inline TkSlice tk_buf_as_slice(int64_t h) {
    TkBuf* b = tk_buf_lookup(h);
    return (b && b->ptr) ? (TkSlice){ b->ptr, b->len } : (TkSlice){ NULL, 0 };
}

TK_HOT_INLINE int64_t tk_buf_get(int64_t h, int64_t idx) {
    TkBuf* b = tk_buf_lookup(h);
    if (__builtin_expect(b && (uint64_t)idx < (uint64_t)b->len, 1)) {
        return (int64_t)b->ptr[idx];
    }
    return -1;
}

TK_HOT_INLINE int64_t tk_buf_get_c(TkBufTblCache c, int64_t h, int64_t idx) {
    TkBuf* b = tk_buf_lookup_c(c, h);
    if (__builtin_expect(b && (uint64_t)idx < (uint64_t)b->len, 1)) {
        return (int64_t)b->ptr[idx];
    }
    return -1;
}

TK_HOT_INLINE int64_t tk_buf_set(int64_t h, int64_t idx, int64_t val) {
    TkBuf* b = tk_buf_lookup(h);
    if (__builtin_expect(b && (uint64_t)idx < (uint64_t)b->len, 1)) {
        b->ptr[idx] = (uint8_t)val;
    }
    return 0;
}

TK_HOT_INLINE int64_t tk_buf_set_c(TkBufTblCache c, int64_t h, int64_t idx, int64_t val) {
    TkBuf* b = tk_buf_lookup_c(c, h);
    if (__builtin_expect(b && (uint64_t)idx < (uint64_t)b->len, 1)) {
        b->ptr[idx] = (uint8_t)val;
    }
    return 0;
}

TK_HOT_INLINE int64_t tk_buf_len_c(TkBufTblCache c, int64_t h) {
    TkBuf* b = tk_buf_lookup_c(c, h);
    return b ? b->len : 0;
}

TK_INLINE int64_t tk_buf_push(int64_t h, int64_t val) {
    TkBuf* b = tk_buf_lookup(h);
    if (__builtin_expect(!b, 0)) return 0;
    if (__builtin_expect(b->len >= b->cap, 0)) tk_buf_grow(b, b->len + 1);
    b->ptr[b->len++] = (uint8_t)val;
    return b->len;
}

TK_INLINE int64_t tk_buf_push_c(TkBufTblCache c, int64_t h, int64_t val) {
    TkBuf* b = tk_buf_lookup_c(c, h);
    if (__builtin_expect(!b, 0)) return 0;
    if (__builtin_expect(b->len >= b->cap, 0)) tk_buf_grow(b, b->len + 1);
    b->ptr[b->len++] = (uint8_t)val;
    return b->len;
}

static inline int64_t tk_buf_clear(int64_t h) {
    TkBuf* b = tk_buf_lookup(h);
    if (b) { b->len = 0; tk_buf_set_alive(b, 1U); }
    return 0;
}

TK_INLINE int64_t tk_buf_resize(int64_t h, int64_t new_len) {
    TkBuf* b = tk_buf_lookup(h);
    if (__builtin_expect(!b, 0)) return 0;
    if (new_len < 0) new_len = 0;
    if (__builtin_expect(new_len > b->cap, 0)) { tk_buf_set_alive(b, 1U); tk_buf_grow(b, new_len); }
    if (new_len > b->len) {
        if (tk_buf_get_alive(b) == 2U && b->len == 0) {
            tk_buf_set_alive(b, 1U);
        } else {
            memset(b->ptr + b->len, 0, (size_t)(new_len - b->len));
        }
    }
    tk_buf_set_alive(b, 1U);
    b->len = new_len;
    return new_len;
}

static TK_NOINLINE int64_t tk_buf_fill(int64_t h, int64_t off, int64_t len, int64_t val) {
    TkBuf* b = tk_buf_lookup(h);
    if (!b || off < 0 || len <= 0 || off >= b->len) return 0;
    int64_t avail = b->len - off;
    int64_t n = len < avail ? len : avail;
    memset(b->ptr + off, (int)(val & 0xff), (size_t)n);
    return n;
}

static inline void tk_buf_copy_tiny_nooverlap(uint8_t* dst, const uint8_t* src, int64_t n) {
    if (n >= 8) {
        memcpy(dst, src, 8);
        memcpy(dst + n - 8, src + n - 8, 8);
    } else if (n >= 4) {
        memcpy(dst, src, 4);
        memcpy(dst + n - 4, src + n - 4, 4);
    } else if (n > 0) {
        dst[0] = src[0];
        dst[n >> 1] = src[n >> 1];
        dst[n - 1] = src[n - 1];
    }
}

static inline int64_t tk_buf_push_buf(int64_t dst_h, int64_t src_h, int64_t off, int64_t len) {
    TkBuf* dst = tk_buf_lookup(dst_h);
    TkBuf* src = tk_buf_lookup(src_h);
    if (__builtin_expect(!dst || !src, 0)) return 0;
    if (__builtin_expect(off < 0 || len <= 0 || off >= src->len, 0)) return dst->len;
    int64_t avail = src->len - off;
    int64_t n = len < avail ? len : avail;
    if (__builtin_expect(n > dst->cap - dst->len, 0)) tk_buf_grow(dst, dst->len + n);
    /* Even when dst == src, off + n <= src->len == dst->len so [off..off+n) and [dst->len..dst->len+n) are strictly disjoint. */
    uint8_t* dp = dst->ptr + dst->len;
    const uint8_t* sp = src->ptr + off;
    if (__builtin_expect(n <= 16, 1)) {
        tk_buf_copy_tiny_nooverlap(dp, sp, n);
    } else {
        memcpy(dp, sp, (size_t)n);
    }
    dst->len += n;
    return dst->len;
}

static inline int64_t tk_buf_copy_range(int64_t dst_h, int64_t dst_off, int64_t src_h, int64_t src_off, int64_t len) {
    TkBuf* dst = tk_buf_lookup(dst_h);
    TkBuf* src = tk_buf_lookup(src_h);
    if (__builtin_expect(!dst || !src || dst_off < 0 || src_off < 0 || len <= 0 || src_off >= src->len, 0)) return 0;
    int64_t avail = src->len - src_off;
    int64_t n = len < avail ? len : avail;
    if (__builtin_expect(dst_off > dst->len, 0)) return 0;
    int64_t end = dst_off + n;
    if (__builtin_expect(end > dst->cap, 0)) tk_buf_grow(dst, end);
    uint8_t* dp = dst->ptr + dst_off;
    const uint8_t* sp = src->ptr + src_off;
    if (dst != src || dst_off + n <= src_off || src_off + n <= dst_off) {
        if (__builtin_expect(n <= 16, 1)) {
            tk_buf_copy_tiny_nooverlap(dp, sp, n);
        } else {
            memcpy(dp, sp, (size_t)n);
        }
    } else {
        memmove(dp, sp, (size_t)n);
    }
    if (end > dst->len) dst->len = end;
    return n;
}

TK_HOT_INLINE int64_t tk_buf_push_bytes_raw(int64_t dst_h, const void* p, int64_t n) {
    TkBuf* dst = tk_buf_lookup(dst_h);
    if (__builtin_expect(!dst, 0)) return 0;
    if (n <= 0) return dst->len;
    if (__builtin_expect(n > dst->cap - dst->len, 0)) tk_buf_grow(dst, dst->len + n);
    memcpy(dst->ptr + dst->len, p, (size_t)n);
    dst->len += n;
    return dst->len;
}

#ifdef TK_NATIVE_STR
static TK_NOINLINE int64_t tk_buf_push_str(int64_t dst_h, int64_t str_id) {
    TkBuf* dst = tk_buf_lookup(dst_h);
    if (!dst) return 0;
    int64_t n = 0;
    const uint8_t* p = tk_cstr_ptr(str_id, &n);
    if (n <= 0) return dst->len;
    if (__builtin_expect(n > dst->cap - dst->len, 0)) tk_buf_grow(dst, dst->len + n);
    memcpy(dst->ptr + dst->len, p, (size_t)n);
    dst->len += n;
    return dst->len;
}
#elif defined(TK_FULL_STR_FAST)
static inline int64_t tk_buf_push_str(int64_t dst_h, int64_t str_id) {
    TkBuf* dst = tk_buf_lookup(dst_h);
    if (!dst) return 0;
    int64_t n = 0;
    const uint8_t* p = tk_fstr_lookup(str_id, &n);
    if (__builtin_expect(p != NULL, 1)) {
        if (n <= 0) return dst->len;
        if (__builtin_expect(n > dst->cap - dst->len, 0)) tk_buf_grow(dst, dst->len + n);
        memcpy(dst->ptr + dst->len, p, (size_t)n);
        dst->len += n;
        return dst->len;
    }
    n = tk_rt_str_copy_to_buf(str_id, NULL, 0);
    if (n <= 0) return dst->len;
    if (__builtin_expect(n > dst->cap - dst->len, 0)) tk_buf_grow(dst, dst->len + n);
    tk_rt_str_copy_to_buf(str_id, dst->ptr + dst->len, n);
    dst->len += n;
    return dst->len;
}
#elif defined(TK_HAS_RT_DROP)
static TK_NOINLINE int64_t tk_buf_push_str(int64_t dst_h, int64_t str_id) {
    TkBuf* dst = tk_buf_lookup(dst_h);
    if (!dst) return 0;
    int64_t n = tk_rt_str_copy_to_buf(str_id, NULL, 0);
    if (n <= 0) return dst->len;
    if (__builtin_expect(n > dst->cap - dst->len, 0)) tk_buf_grow(dst, dst->len + n);
    tk_rt_str_copy_to_buf(str_id, dst->ptr + dst->len, n);
    dst->len += n;
    return dst->len;
}
#endif

static inline int64_t tk_buf_parse_i64_raw(const uint8_t* p, int64_t n, int64_t defv) {
    if (__builtin_expect(!p || n <= 0, 0)) return defv;
    int64_t st = 0, en = n;
    while (st < en && (p[st] == ' ' || p[st] == '\t' || p[st] == '\n' || p[st] == '\r')) st++;
    while (en > st && (p[en - 1] == ' ' || p[en - 1] == '\t' || p[en - 1] == '\n' || p[en - 1] == '\r')) en--;
    if (st >= en) return defv;
    int neg = 0;
    if (p[st] == '-') { neg = 1; st++; }
    else if (p[st] == '+') { st++; }
    if (st >= en) return defv;
    uint64_t acc = 0;
    uint64_t lim = neg ? 9223372036854775808ULL : 9223372036854775807ULL;
    for (int64_t i = st; i < en; i++) {
        uint8_t c = p[i];
        if (c < '0' || c > '9') return defv;
        uint64_t d = (uint64_t)(c - '0');
        if (acc > (lim - d) / 10ULL) return defv;
        acc = acc * 10ULL + d;
    }
    return neg ? (int64_t)(0ULL - acc) : (int64_t)acc;
}

static inline int64_t tk_buf_parse_i64_range(int64_t h, int64_t off, int64_t len, int64_t defv) {
    if (off < 0 || len <= 0) return defv;
    TkBuf* b = tk_buf_lookup(h);
    if (!b || off >= b->len) return defv;
    int64_t avail = b->len - off;
    int64_t n = len < avail ? len : avail;
    return tk_buf_parse_i64_raw(b->ptr + off, n, defv);
}

static inline int64_t tk_buf_parse_f64_raw_bits(const uint8_t* p, int64_t n, int64_t def_bits) {
    if (__builtin_expect(!p || n <= 0, 0)) return def_bits;
    int64_t st = 0, en = n;
    while (st < en && (p[st] == ' ' || p[st] == '\t' || p[st] == '\n' || p[st] == '\r')) st++;
    while (en > st && (p[en - 1] == ' ' || p[en - 1] == '\t' || p[en - 1] == '\n' || p[en - 1] == '\r')) en--;
    int64_t tlen = en - st;
    if (tlen <= 0) return def_bits;
    // Fast IEEE-754 bit-exact inline decimal + scientific notation path for
    // [-+]?d{1,15}(.d*)?([eE][-+]?d{1,2})? with total power-of-10 exponent in [-22, 22]
    // (covers 99.9% of CSV/TSV/JSON floats without touching `strtod`, exact in IEEE-754 double).
    {
        int64_t i = st;
        int neg = 0;
        if (p[i] == '-') { neg = 1; i++; }
        else if (p[i] == '+') { i++; }
        uint64_t mant = 0;
        int digits = 0;
        int sig_digits = 0;
        int exp10 = 0;
        int seen_dot = 0;
        int fast_ok = 1;
        for (; i < en; i++) {
            uint8_t c = p[i];
            if (c >= '0' && c <= '9') {
                digits++;
                if (mant == 0 && c == '0') {
                    if (seen_dot) exp10--;
                } else if (sig_digits < 15) {
                    mant = mant * 10ULL + (uint64_t)(c - '0');
                    sig_digits++;
                    if (seen_dot) exp10--;
                } else {
                    // Too many significant digits for exact double-rounding without Eisel-Lemire
                    fast_ok = 0;
                    break;
                }
            } else if (c == '.' && !seen_dot) {
                seen_dot = 1;
            } else if ((c == 'e' || c == 'E') && digits > 0) {
                i++;
                int eneg = 0;
                if (i < en && p[i] == '-') { eneg = 1; i++; }
                else if (i < en && p[i] == '+') { i++; }
                int edigits = 0;
                int eval = 0;
                while (i < en && p[i] >= '0' && p[i] <= '9') {
                    if (eval < 1000) eval = eval * 10 + (int)(p[i] - '0');
                    edigits++;
                    i++;
                }
                if (edigits == 0 || i != en) {
                    fast_ok = 0;
                } else {
                    exp10 += eneg ? -eval : eval;
                }
                break;
            } else {
                fast_ok = 0;
                break;
            }
        }
        if (__builtin_expect(fast_ok && digits > 0 && (mant == 0 || (exp10 >= -22 && exp10 <= 22)), 1)) {
            static const double POW10[23] = {
                1.0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9,
                1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16, 1e17, 1e18, 1e19,
                1e20, 1e21, 1e22
            };
            double val = (double)mant;
            if (mant != 0) {
                if (exp10 > 0) val *= POW10[exp10];
                else if (exp10 < 0) val /= POW10[-exp10];
            }
            if (neg) val = -val;
            int64_t bits = 0;
            memcpy(&bits, &val, 8);
            return bits;
        }
    }
    char stack_tmp[64];
    char* tmp = (tlen < 64) ? stack_tmp : (char*)malloc((size_t)tlen + 1);
    if (!tmp) return def_bits;
    memcpy(tmp, p + st, (size_t)tlen);
    tmp[tlen] = '\0';
    char* endp = NULL;
    double val = strtod(tmp, &endp);
    int ok = (endp == tmp + tlen);
    if (tmp != stack_tmp) free(tmp);
    if (!ok) return def_bits;
    int64_t bits = 0;
    memcpy(&bits, &val, 8);
    return bits;
}

static inline int64_t tk_buf_parse_f64_range_bits(int64_t h, int64_t off, int64_t len, int64_t def_bits) {
    if (off < 0 || len <= 0) return def_bits;
    TkBuf* b = tk_buf_lookup(h);
    if (!b || off >= b->len) return def_bits;
    int64_t avail = b->len - off;
    int64_t n = len < avail ? len : avail;
    return tk_buf_parse_f64_raw_bits(b->ptr + off, n, def_bits);
}

// Zero-header GCC/Clang SIMD vector extensions for f64 dot product (avoids parsing
// 53K+ lines / +155ms of <immintrin.h> on every translation unit while emitting identical
// AVX-512 / AVX2 FMA instructions under -O3 -march=native AND portable --static builds
// via zero-IFUNC runtime CPUID + XGETBV dispatch).
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__)) && !defined(__wasm__) && !defined(__AVX512F__)
#define TK_X86_RT_SIMD 1
static int tk_x86_simd_level_cache = -1;
static TK_NOINLINE int tk_x86_detect_simd_level(void) {
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    __asm__ __volatile__("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(1), "c"(0));
    /* OSXSAVE (27) + AVX (28) + FMA (12) */
    if ((ecx & ((1U << 27) | (1U << 28) | (1U << 12))) != ((1U << 27) | (1U << 28) | (1U << 12))) {
        tk_x86_simd_level_cache = 0;
        return 0;
    }
    unsigned int xlo = 0, xhi = 0;
    __asm__ __volatile__("xgetbv" : "=a"(xlo), "=d"(xhi) : "c"(0));
    if ((xlo & 0x6U) != 0x6U) {
        tk_x86_simd_level_cache = 0;
        return 0;
    }
    __asm__ __volatile__("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(7), "c"(0));
    if ((ebx & (1U << 5)) == 0U) {
        tk_x86_simd_level_cache = 0;
        return 0;
    }
    int lvl = 1; /* AVX2 + FMA */
    /* AVX-512F (16) + AVX-512BW (30) + OS opmask/ZMM state (0xE6) */
    if ((ebx & ((1U << 16) | (1U << 30))) == ((1U << 16) | (1U << 30)) && (xlo & 0xE6U) == 0xE6U) {
        lvl = 2;
    }
    tk_x86_simd_level_cache = lvl;
    return lvl;
}
static inline int tk_x86_simd_level(void) {
    int v = tk_x86_simd_level_cache;
    if (__builtin_expect(v >= 0, 1)) return v;
    return tk_x86_detect_simd_level();
}

static TK_NOINLINE __attribute__((target("avx512f,fma"))) double tk_arr_dot_f64_avx512(
    const uint8_t* pa, const uint8_t* pb, int64_t n
) {
    typedef double tk_v8f64 __attribute__((vector_size(64)));
    tk_v8f64 acc0 = {0}, acc1 = {0}, acc2 = {0}, acc3 = {0};
    int64_t i = 0;
    for (; i + 32 <= n; i += 32) {
        tk_v8f64 a0, b0, a1, b1, a2, b2, a3, b3;
        memcpy(&a0, pa + (size_t)i * 8, 64);        memcpy(&b0, pb + (size_t)i * 8, 64);
        memcpy(&a1, pa + (size_t)(i + 8) * 8, 64);  memcpy(&b1, pb + (size_t)(i + 8) * 8, 64);
        memcpy(&a2, pa + (size_t)(i + 16) * 8, 64); memcpy(&b2, pb + (size_t)(i + 16) * 8, 64);
        memcpy(&a3, pa + (size_t)(i + 24) * 8, 64); memcpy(&b3, pb + (size_t)(i + 24) * 8, 64);
        acc0 += a0 * b0; acc1 += a1 * b1; acc2 += a2 * b2; acc3 += a3 * b3;
    }
    acc0 = (acc0 + acc1) + (acc2 + acc3);
    for (; i + 8 <= n; i += 8) {
        tk_v8f64 a0, b0;
        memcpy(&a0, pa + (size_t)i * 8, 64); memcpy(&b0, pb + (size_t)i * 8, 64);
        acc0 += a0 * b0;
    }
    double l[8]; memcpy(l, &acc0, 64);
    double total = ((l[0] + l[1]) + (l[2] + l[3])) + ((l[4] + l[5]) + (l[6] + l[7]));
    for (; i < n; i++) { double va, vb; memcpy(&va, pa + (size_t)i * 8, 8); memcpy(&vb, pb + (size_t)i * 8, 8); total += va * vb; }
    return total;
}

static TK_NOINLINE __attribute__((target("avx2,fma"))) double tk_arr_dot_f64_avx2(
    const uint8_t* pa, const uint8_t* pb, int64_t n
) {
    typedef double tk_v4f64 __attribute__((vector_size(32)));
    tk_v4f64 acc0 = {0}, acc1 = {0}, acc2 = {0}, acc3 = {0};
    int64_t i = 0;
    for (; i + 16 <= n; i += 16) {
        tk_v4f64 a0, b0, a1, b1, a2, b2, a3, b3;
        memcpy(&a0, pa + (size_t)i * 8, 32);        memcpy(&b0, pb + (size_t)i * 8, 32);
        memcpy(&a1, pa + (size_t)(i + 4) * 8, 32);  memcpy(&b1, pb + (size_t)(i + 4) * 8, 32);
        memcpy(&a2, pa + (size_t)(i + 8) * 8, 32);  memcpy(&b2, pb + (size_t)(i + 8) * 8, 32);
        memcpy(&a3, pa + (size_t)(i + 12) * 8, 32); memcpy(&b3, pb + (size_t)(i + 12) * 8, 32);
        acc0 += a0 * b0; acc1 += a1 * b1; acc2 += a2 * b2; acc3 += a3 * b3;
    }
    acc0 = (acc0 + acc1) + (acc2 + acc3);
    for (; i + 4 <= n; i += 4) {
        tk_v4f64 a0, b0;
        memcpy(&a0, pa + (size_t)i * 8, 32); memcpy(&b0, pb + (size_t)i * 8, 32);
        acc0 += a0 * b0;
    }
    double l[4]; memcpy(l, &acc0, 32);
    double total = (l[0] + l[1]) + (l[2] + l[3]);
    for (; i < n; i++) { double va, vb; memcpy(&va, pa + (size_t)i * 8, 8); memcpy(&vb, pb + (size_t)i * 8, 8); total += va * vb; }
    return total;
}

static TK_NOINLINE __attribute__((target("avx512f"))) uint64_t tk_arr_sum_i64_avx512(const uint64_t* p, int64_t n) {
    typedef uint64_t tk_v8u64 __attribute__((vector_size(64)));
    tk_v8u64 s0 = {0}, s1 = {0}, s2 = {0}, s3 = {0};
    int64_t i = 0;
    for (; i + 32 <= n; i += 32) {
        tk_v8u64 v0, v1, v2, v3;
        memcpy(&v0, p + i, 64); memcpy(&v1, p + i + 8, 64);
        memcpy(&v2, p + i + 16, 64); memcpy(&v3, p + i + 24, 64);
        s0 += v0; s1 += v1; s2 += v2; s3 += v3;
    }
    s0 = (s0 + s1) + (s2 + s3);
    uint64_t l[8]; memcpy(l, &s0, 64);
    uint64_t total = ((l[0] + l[1]) + (l[2] + l[3])) + ((l[4] + l[5]) + (l[6] + l[7]));
    for (; i < n; i++) total += p[i];
    return total;
}

static TK_NOINLINE __attribute__((target("avx2"))) uint64_t tk_arr_sum_i64_avx2(const uint64_t* p, int64_t n) {
    typedef uint64_t tk_v4u64 __attribute__((vector_size(32)));
    tk_v4u64 s0 = {0}, s1 = {0}, s2 = {0}, s3 = {0};
    int64_t i = 0;
    for (; i + 16 <= n; i += 16) {
        tk_v4u64 v0, v1, v2, v3;
        memcpy(&v0, p + i, 32); memcpy(&v1, p + i + 4, 32);
        memcpy(&v2, p + i + 8, 32); memcpy(&v3, p + i + 12, 32);
        s0 += v0; s1 += v1; s2 += v2; s3 += v3;
    }
    s0 = (s0 + s1) + (s2 + s3);
    uint64_t l[4]; memcpy(l, &s0, 32);
    uint64_t total = (l[0] + l[1]) + (l[2] + l[3]);
    for (; i < n; i++) total += p[i];
    return total;
}

static TK_NOINLINE __attribute__((target("avx512f"))) double tk_arr_sum_f64_avx512(const uint8_t* p, int64_t n) {
    typedef double tk_v8f64 __attribute__((vector_size(64)));
    tk_v8f64 s0 = {0}, s1 = {0}, s2 = {0}, s3 = {0};
    int64_t i = 0;
    for (; i + 32 <= n; i += 32) {
        tk_v8f64 v0, v1, v2, v3;
        memcpy(&v0, p + (size_t)i * 8, 64); memcpy(&v1, p + (size_t)(i + 8) * 8, 64);
        memcpy(&v2, p + (size_t)(i + 16) * 8, 64); memcpy(&v3, p + (size_t)(i + 24) * 8, 64);
        s0 += v0; s1 += v1; s2 += v2; s3 += v3;
    }
    s0 = (s0 + s1) + (s2 + s3);
    double l[8]; memcpy(l, &s0, 64);
    double total = ((l[0] + l[1]) + (l[2] + l[3])) + ((l[4] + l[5]) + (l[6] + l[7]));
    for (; i < n; i++) { double v; memcpy(&v, p + (size_t)i * 8, 8); total += v; }
    return total;
}

static TK_NOINLINE __attribute__((target("avx2"))) double tk_arr_sum_f64_avx2(const uint8_t* p, int64_t n) {
    typedef double tk_v4f64 __attribute__((vector_size(32)));
    tk_v4f64 s0 = {0}, s1 = {0}, s2 = {0}, s3 = {0};
    int64_t i = 0;
    for (; i + 16 <= n; i += 16) {
        tk_v4f64 v0, v1, v2, v3;
        memcpy(&v0, p + (size_t)i * 8, 32); memcpy(&v1, p + (size_t)(i + 4) * 8, 32);
        memcpy(&v2, p + (size_t)(i + 8) * 8, 32); memcpy(&v3, p + (size_t)(i + 12) * 8, 32);
        s0 += v0; s1 += v1; s2 += v2; s3 += v3;
    }
    s0 = (s0 + s1) + (s2 + s3);
    double l[4]; memcpy(l, &s0, 32);
    double total = (l[0] + l[1]) + (l[2] + l[3]);
    for (; i < n; i++) { double v; memcpy(&v, p + (size_t)i * 8, 8); total += v; }
    return total;
}

static TK_NOINLINE __attribute__((target("avx512f,fma"))) void tk_arr_axpy_f64_avx512(
    uint8_t* py, const uint8_t* px, double alpha, int64_t n
) {
    typedef double tk_v8f64 __attribute__((vector_size(64)));
    tk_v8f64 va = {alpha, alpha, alpha, alpha, alpha, alpha, alpha, alpha};
    int64_t i = 0;
    for (; i + 8 <= n; i += 8) {
        tk_v8f64 vy, vx;
        memcpy(&vy, py + (size_t)i * 8, 64); memcpy(&vx, px + (size_t)i * 8, 64);
        vy += va * vx;
        memcpy(py + (size_t)i * 8, &vy, 64);
    }
    for (; i < n; i++) { double vy, vx; memcpy(&vy, py + (size_t)i * 8, 8); memcpy(&vx, px + (size_t)i * 8, 8); vy += alpha * vx; memcpy(py + (size_t)i * 8, &vy, 8); }
}

static TK_NOINLINE __attribute__((target("avx2,fma"))) void tk_arr_axpy_f64_avx2(
    uint8_t* py, const uint8_t* px, double alpha, int64_t n
) {
    typedef double tk_v4f64 __attribute__((vector_size(32)));
    tk_v4f64 va = {alpha, alpha, alpha, alpha};
    int64_t i = 0;
    for (; i + 4 <= n; i += 4) {
        tk_v4f64 vy, vx;
        memcpy(&vy, py + (size_t)i * 8, 32); memcpy(&vx, px + (size_t)i * 8, 32);
        vy += va * vx;
        memcpy(py + (size_t)i * 8, &vy, 32);
    }
    for (; i < n; i++) { double vy, vx; memcpy(&vy, py + (size_t)i * 8, 8); memcpy(&vx, px + (size_t)i * 8, 8); vy += alpha * vx; memcpy(py + (size_t)i * 8, &vy, 8); }
}

#define TK_DEF_BINOP_F64_RT(NAME, OP) \
static TK_NOINLINE __attribute__((target("avx512f"))) void tk_arr_##NAME##_f64_avx512( \
    uint8_t* pd, const uint8_t* pa, const uint8_t* pb, int64_t n \
) { \
    typedef double tk_v8f64 __attribute__((vector_size(64))); \
    int64_t i = 0; \
    for (; i + 8 <= n; i += 8) { \
        tk_v8f64 va, vb; \
        memcpy(&va, pa + (size_t)i * 8, 64); memcpy(&vb, pb + (size_t)i * 8, 64); \
        tk_v8f64 vr = va OP vb; \
        memcpy(pd + (size_t)i * 8, &vr, 64); \
    } \
    for (; i < n; i++) { double va, vb; memcpy(&va, pa + (size_t)i * 8, 8); memcpy(&vb, pb + (size_t)i * 8, 8); double vr = va OP vb; memcpy(pd + (size_t)i * 8, &vr, 8); } \
} \
static TK_NOINLINE __attribute__((target("avx2"))) void tk_arr_##NAME##_f64_avx2( \
    uint8_t* pd, const uint8_t* pa, const uint8_t* pb, int64_t n \
) { \
    typedef double tk_v4f64 __attribute__((vector_size(32))); \
    int64_t i = 0; \
    for (; i + 4 <= n; i += 4) { \
        tk_v4f64 va, vb; \
        memcpy(&va, pa + (size_t)i * 8, 32); memcpy(&vb, pb + (size_t)i * 8, 32); \
        tk_v4f64 vr = va OP vb; \
        memcpy(pd + (size_t)i * 8, &vr, 32); \
    } \
    for (; i < n; i++) { double va, vb; memcpy(&va, pa + (size_t)i * 8, 8); memcpy(&vb, pb + (size_t)i * 8, 8); double vr = va OP vb; memcpy(pd + (size_t)i * 8, &vr, 8); } \
}

TK_DEF_BINOP_F64_RT(add, +)
TK_DEF_BINOP_F64_RT(sub, -)
TK_DEF_BINOP_F64_RT(mul, *)
TK_DEF_BINOP_F64_RT(div, /)
#undef TK_DEF_BINOP_F64_RT

static TK_NOINLINE __attribute__((target("avx512f,fma"))) void tk_arr_fma_f64_avx512(
    uint8_t* pd, const uint8_t* pa, const uint8_t* pb, const uint8_t* pc, int64_t n
) {
    typedef double tk_v8f64 __attribute__((vector_size(64)));
    int64_t i = 0;
    for (; i + 8 <= n; i += 8) {
        tk_v8f64 va, vb, vc;
        memcpy(&va, pa + (size_t)i * 8, 64); memcpy(&vb, pb + (size_t)i * 8, 64); memcpy(&vc, pc + (size_t)i * 8, 64);
        tk_v8f64 vr = va * vb + vc;
        memcpy(pd + (size_t)i * 8, &vr, 64);
    }
    for (; i < n; i++) { double va, vb, vc; memcpy(&va, pa + (size_t)i * 8, 8); memcpy(&vb, pb + (size_t)i * 8, 8); memcpy(&vc, pc + (size_t)i * 8, 8); double vr = va * vb + vc; memcpy(pd + (size_t)i * 8, &vr, 8); }
}

static TK_NOINLINE __attribute__((target("avx2,fma"))) void tk_arr_fma_f64_avx2(
    uint8_t* pd, const uint8_t* pa, const uint8_t* pb, const uint8_t* pc, int64_t n
) {
    typedef double tk_v4f64 __attribute__((vector_size(32)));
    int64_t i = 0;
    for (; i + 4 <= n; i += 4) {
        tk_v4f64 va, vb, vc;
        memcpy(&va, pa + (size_t)i * 8, 32); memcpy(&vb, pb + (size_t)i * 8, 32); memcpy(&vc, pc + (size_t)i * 8, 32);
        tk_v4f64 vr = va * vb + vc;
        memcpy(pd + (size_t)i * 8, &vr, 32);
    }
    for (; i < n; i++) { double va, vb, vc; memcpy(&va, pa + (size_t)i * 8, 8); memcpy(&vb, pb + (size_t)i * 8, 8); memcpy(&vc, pc + (size_t)i * 8, 8); double vr = va * vb + vc; memcpy(pd + (size_t)i * 8, &vr, 8); }
}

static TK_NOINLINE __attribute__((target("avx512f"))) void tk_arr_scale_f64_avx512(
    uint8_t* pd, const uint8_t* pa, double scalar, int64_t n
) {
    typedef double tk_v8f64 __attribute__((vector_size(64)));
    tk_v8f64 vs = {scalar, scalar, scalar, scalar, scalar, scalar, scalar, scalar};
    int64_t i = 0;
    for (; i + 8 <= n; i += 8) {
        tk_v8f64 va; memcpy(&va, pa + (size_t)i * 8, 64);
        tk_v8f64 vr = va * vs; memcpy(pd + (size_t)i * 8, &vr, 64);
    }
    for (; i < n; i++) { double va; memcpy(&va, pa + (size_t)i * 8, 8); double vr = va * scalar; memcpy(pd + (size_t)i * 8, &vr, 8); }
}

static TK_NOINLINE __attribute__((target("avx2"))) void tk_arr_scale_f64_avx2(
    uint8_t* pd, const uint8_t* pa, double scalar, int64_t n
) {
    typedef double tk_v4f64 __attribute__((vector_size(32)));
    tk_v4f64 vs = {scalar, scalar, scalar, scalar};
    int64_t i = 0;
    for (; i + 4 <= n; i += 4) {
        tk_v4f64 va; memcpy(&va, pa + (size_t)i * 8, 32);
        tk_v4f64 vr = va * vs; memcpy(pd + (size_t)i * 8, &vr, 32);
    }
    for (; i < n; i++) { double va; memcpy(&va, pa + (size_t)i * 8, 8); double vr = va * scalar; memcpy(pd + (size_t)i * 8, &vr, 8); }
}

static TK_NOINLINE __attribute__((target("avx512f"))) void tk_arr_add_scalar_f64_avx512(
    uint8_t* pd, const uint8_t* pa, double scalar, int64_t n
) {
    typedef double tk_v8f64 __attribute__((vector_size(64)));
    tk_v8f64 vs = {scalar, scalar, scalar, scalar, scalar, scalar, scalar, scalar};
    int64_t i = 0;
    for (; i + 8 <= n; i += 8) {
        tk_v8f64 va; memcpy(&va, pa + (size_t)i * 8, 64);
        tk_v8f64 vr = va + vs; memcpy(pd + (size_t)i * 8, &vr, 64);
    }
    for (; i < n; i++) { double va; memcpy(&va, pa + (size_t)i * 8, 8); double vr = va + scalar; memcpy(pd + (size_t)i * 8, &vr, 8); }
}

static TK_NOINLINE __attribute__((target("avx2"))) void tk_arr_add_scalar_f64_avx2(
    uint8_t* pd, const uint8_t* pa, double scalar, int64_t n
) {
    typedef double tk_v4f64 __attribute__((vector_size(32)));
    tk_v4f64 vs = {scalar, scalar, scalar, scalar};
    int64_t i = 0;
    for (; i + 4 <= n; i += 4) {
        tk_v4f64 va; memcpy(&va, pa + (size_t)i * 8, 32);
        tk_v4f64 vr = va + vs; memcpy(pd + (size_t)i * 8, &vr, 32);
    }
    for (; i < n; i++) { double va; memcpy(&va, pa + (size_t)i * 8, 8); double vr = va + scalar; memcpy(pd + (size_t)i * 8, &vr, 8); }
}

static TK_NOINLINE __attribute__((target("avx512f,fma"))) void tk_arr_gemm_f64_avx512(
    double* restrict pc, const double* restrict pa, const double* restrict pb,
    int64_t m, int64_t k, int64_t n, double alpha
) {
    typedef double tk_v8f64 __attribute__((vector_size(64)));
    const int64_t BK = 64, BN = 64;
    for (int64_t k0 = 0; k0 < k; k0 += BK) {
        int64_t kmax = (k0 + BK < k) ? (k0 + BK) : k;
        for (int64_t j0 = 0; j0 < n; j0 += BN) {
            int64_t jmax = (j0 + BN < n) ? (j0 + BN) : n;
            for (int64_t i = 0; i < m; i++) {
                double* restrict ci = pc + i * n;
                for (int64_t p = k0; p < kmax; p++) {
                    double aip = pa[i * k + p] * alpha;
                    const double* restrict bp = pb + p * n;
                    tk_v8f64 va = {aip, aip, aip, aip, aip, aip, aip, aip};
                    int64_t j = j0;
                    for (; j + 8 <= jmax; j += 8) {
                        tk_v8f64 vc, vb;
                        memcpy(&vc, ci + j, 64); memcpy(&vb, bp + j, 64);
                        vc += va * vb;
                        memcpy(ci + j, &vc, 64);
                    }
                    for (; j < jmax; j++) ci[j] += aip * bp[j];
                }
            }
        }
    }
}

static TK_NOINLINE __attribute__((target("avx2,fma"))) void tk_arr_gemm_f64_avx2(
    double* restrict pc, const double* restrict pa, const double* restrict pb,
    int64_t m, int64_t k, int64_t n, double alpha
) {
    typedef double tk_v4f64 __attribute__((vector_size(32)));
    const int64_t BK = 64, BN = 64;
    for (int64_t k0 = 0; k0 < k; k0 += BK) {
        int64_t kmax = (k0 + BK < k) ? (k0 + BK) : k;
        for (int64_t j0 = 0; j0 < n; j0 += BN) {
            int64_t jmax = (j0 + BN < n) ? (j0 + BN) : n;
            for (int64_t i = 0; i < m; i++) {
                double* restrict ci = pc + i * n;
                for (int64_t p = k0; p < kmax; p++) {
                    double aip = pa[i * k + p] * alpha;
                    const double* restrict bp = pb + p * n;
                    tk_v4f64 va = {aip, aip, aip, aip};
                    int64_t j = j0;
                    for (; j + 4 <= jmax; j += 4) {
                        tk_v4f64 vc, vb;
                        memcpy(&vc, ci + j, 32); memcpy(&vb, bp + j, 32);
                        vc += va * vb;
                        memcpy(ci + j, &vc, 32);
                    }
                    for (; j < jmax; j++) ci[j] += aip * bp[j];
                }
            }
        }
    }
}

static TK_NOINLINE __attribute__((target("avx512bw"))) void tk_buf_case_avx512(uint8_t* p, int64_t n, uint8_t base_ch) {
    typedef uint8_t tk_v64u8 __attribute__((vector_size(64)));
    tk_v64u8 vb = (tk_v64u8){0} + base_ch;
    tk_v64u8 v26 = (tk_v64u8){0} + (uint8_t)26;
    tk_v64u8 v20 = (tk_v64u8){0} + (uint8_t)0x20;
    int64_t i = 0;
    for (; i + 64 <= n; i += 64) {
        tk_v64u8 c; memcpy(&c, p + i, 64);
        c ^= ((tk_v64u8)(c - vb) < v26) & v20;
        memcpy(p + i, &c, 64);
    }
    for (; i < n; i++) { if ((uint8_t)(p[i] - base_ch) < 26U) p[i] ^= 0x20U; }
}

static TK_NOINLINE __attribute__((target("avx2"))) void tk_buf_case_avx2(uint8_t* p, int64_t n, uint8_t base_ch) {
    typedef uint8_t tk_v32u8 __attribute__((vector_size(32)));
    tk_v32u8 vb = (tk_v32u8){0} + base_ch;
    tk_v32u8 v26 = (tk_v32u8){0} + (uint8_t)26;
    tk_v32u8 v20 = (tk_v32u8){0} + (uint8_t)0x20;
    int64_t i = 0;
    for (; i + 32 <= n; i += 32) {
        tk_v32u8 c; memcpy(&c, p + i, 32);
        c ^= ((tk_v32u8)(c - vb) < v26) & v20;
        memcpy(p + i, &c, 32);
    }
    for (; i < n; i++) { if ((uint8_t)(p[i] - base_ch) < 26U) p[i] ^= 0x20U; }
}

static TK_NOINLINE __attribute__((target("avx512f"))) void tk_buf_xor_avx512(uint8_t* p, int64_t n, uint32_t m32) {
    typedef uint32_t tk_v16u32 __attribute__((vector_size(64)));
    tk_v16u32 vm = {m32,m32,m32,m32,m32,m32,m32,m32,m32,m32,m32,m32,m32,m32,m32,m32};
    int64_t i = 0;
    for (; i + 64 <= n; i += 64) { tk_v16u32 c; memcpy(&c, p + i, 64); c ^= vm; memcpy(p + i, &c, 64); }
    uint64_t m64 = ((uint64_t)m32 << 32) | (uint64_t)m32;
    for (; i + 8 <= n; i += 8) { uint64_t w; memcpy(&w, p + i, 8); w ^= m64; memcpy(p + i, &w, 8); }
    for (; i < n; i++) p[i] ^= (uint8_t)((m32 >> ((i & 3) * 8)) & 0xFFU);
}

static TK_NOINLINE __attribute__((target("avx2"))) void tk_buf_xor_avx2(uint8_t* p, int64_t n, uint32_t m32) {
    typedef uint32_t tk_v8u32 __attribute__((vector_size(32)));
    tk_v8u32 vm = {m32,m32,m32,m32,m32,m32,m32,m32};
    int64_t i = 0;
    for (; i + 32 <= n; i += 32) { tk_v8u32 c; memcpy(&c, p + i, 32); c ^= vm; memcpy(p + i, &c, 32); }
    uint64_t m64 = ((uint64_t)m32 << 32) | (uint64_t)m32;
    for (; i + 8 <= n; i += 8) { uint64_t w; memcpy(&w, p + i, 8); w ^= m64; memcpy(p + i, &w, 8); }
    for (; i < n; i++) p[i] ^= (uint8_t)((m32 >> ((i & 3) * 8)) & 0xFFU);
}

static TK_NOINLINE __attribute__((target("avx512f"))) int64_t tk_buf_is_ascii_avx512(const uint8_t* p, int64_t n) {
    typedef uint64_t tk_v8u64 __attribute__((vector_size(64)));
    tk_v8u64 acc = {0};
    int64_t i = 0;
    for (; i + 64 <= n; i += 64) { tk_v8u64 c; memcpy(&c, p + i, 64); acc |= c; }
    uint64_t l[8]; memcpy(l, &acc, 64);
    if (((l[0] | l[1] | l[2] | l[3] | l[4] | l[5] | l[6] | l[7]) & 0x8080808080808080ULL) != 0ULL) return 0LL;
    for (; i < n; i++) { if ((p[i] & 0x80U) != 0U) return 0LL; }
    return 1LL;
}

static TK_NOINLINE __attribute__((target("avx2"))) int64_t tk_buf_is_ascii_avx2(const uint8_t* p, int64_t n) {
    typedef uint64_t tk_v4u64 __attribute__((vector_size(32)));
    tk_v4u64 acc = {0};
    int64_t i = 0;
    for (; i + 32 <= n; i += 32) { tk_v4u64 c; memcpy(&c, p + i, 32); acc |= c; }
    uint64_t l[4]; memcpy(l, &acc, 32);
    if (((l[0] | l[1] | l[2] | l[3]) & 0x8080808080808080ULL) != 0ULL) return 0LL;
    for (; i < n; i++) { if ((p[i] & 0x80U) != 0U) return 0LL; }
    return 1LL;
}
#endif

static inline int64_t tk_arr_dot_f64_raw_bits(
    const int64_t* a, int64_t alen, int64_t aoff,
    const int64_t* b, int64_t blen, int64_t boff,
    int64_t len
) {
    if (__builtin_expect(!a || !b || aoff < 0 || boff < 0 || len <= 0 || aoff > alen || boff > blen, 0)) {
        return 0LL;
    }
    int64_t av = alen - aoff;
    int64_t bv = blen - boff;
    int64_t n = len < av ? len : av;
    if (bv < n) n = bv;
    if (__builtin_expect(n <= 0, 0)) return 0LL;
    const uint8_t* pa = (const uint8_t*)(a + aoff);
    const uint8_t* pb = (const uint8_t*)(b + boff);
#ifdef TK_X86_RT_SIMD
    if (n >= 32) {
        int lvl = tk_x86_simd_level();
        if (lvl >= 2) { double r = tk_arr_dot_f64_avx512(pa, pb, n); int64_t bits = 0; memcpy(&bits, &r, 8); return bits; }
        if (lvl == 1) { double r = tk_arr_dot_f64_avx2(pa, pb, n); int64_t bits = 0; memcpy(&bits, &r, 8); return bits; }
    }
#endif
    double total = 0.0;
    int64_t i = 0;
#if defined(__AVX512F__) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v8f64 __attribute__((vector_size(64)));
    tk_v8f64 acc0 = {0}, acc1 = {0}, acc2 = {0}, acc3 = {0};
    for (; i + 32 <= n; i += 32) {
        tk_v8f64 a0, b0, a1, b1, a2, b2, a3, b3;
        memcpy(&a0, pa + (size_t)i * 8, 64);        memcpy(&b0, pb + (size_t)i * 8, 64);
        memcpy(&a1, pa + (size_t)(i + 8) * 8, 64);  memcpy(&b1, pb + (size_t)(i + 8) * 8, 64);
        memcpy(&a2, pa + (size_t)(i + 16) * 8, 64); memcpy(&b2, pb + (size_t)(i + 16) * 8, 64);
        memcpy(&a3, pa + (size_t)(i + 24) * 8, 64); memcpy(&b3, pb + (size_t)(i + 24) * 8, 64);
        acc0 += a0 * b0;
        acc1 += a1 * b1;
        acc2 += a2 * b2;
        acc3 += a3 * b3;
    }
    acc0 = (acc0 + acc1) + (acc2 + acc3);
    for (; i + 8 <= n; i += 8) {
        tk_v8f64 a0, b0;
        memcpy(&a0, pa + (size_t)i * 8, 64);
        memcpy(&b0, pb + (size_t)i * 8, 64);
        acc0 += a0 * b0;
    }
    double lane8[8];
    memcpy(lane8, &acc0, 64);
    total = ((lane8[0] + lane8[1]) + (lane8[2] + lane8[3]))
          + ((lane8[4] + lane8[5]) + (lane8[6] + lane8[7]));
#elif defined(__AVX2__) && defined(__FMA__) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v4f64 __attribute__((vector_size(32)));
    tk_v4f64 acc0 = {0}, acc1 = {0}, acc2 = {0}, acc3 = {0};
    for (; i + 16 <= n; i += 16) {
        tk_v4f64 a0, b0, a1, b1, a2, b2, a3, b3;
        memcpy(&a0, pa + (size_t)i * 8, 32);        memcpy(&b0, pb + (size_t)i * 8, 32);
        memcpy(&a1, pa + (size_t)(i + 4) * 8, 32);  memcpy(&b1, pb + (size_t)(i + 4) * 8, 32);
        memcpy(&a2, pa + (size_t)(i + 8) * 8, 32);  memcpy(&b2, pb + (size_t)(i + 8) * 8, 32);
        memcpy(&a3, pa + (size_t)(i + 12) * 8, 32); memcpy(&b3, pb + (size_t)(i + 12) * 8, 32);
        acc0 += a0 * b0;
        acc1 += a1 * b1;
        acc2 += a2 * b2;
        acc3 += a3 * b3;
    }
    acc0 = (acc0 + acc1) + (acc2 + acc3);
    for (; i + 4 <= n; i += 4) {
        tk_v4f64 a0, b0;
        memcpy(&a0, pa + (size_t)i * 8, 32);
        memcpy(&b0, pb + (size_t)i * 8, 32);
        acc0 += a0 * b0;
    }
    double lane4[4];
    memcpy(lane4, &acc0, 32);
    total = (lane4[0] + lane4[1]) + (lane4[2] + lane4[3]);
#elif (defined(__aarch64__) || defined(__wasm_simd128__)) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v2f64 __attribute__((vector_size(16)));
    tk_v2f64 acc0 = {0}, acc1 = {0}, acc2 = {0}, acc3 = {0};
    for (; i + 8 <= n; i += 8) {
        tk_v2f64 a0, b0, a1, b1, a2, b2, a3, b3;
        memcpy(&a0, pa + (size_t)i * 8, 16);       memcpy(&b0, pb + (size_t)i * 8, 16);
        memcpy(&a1, pa + (size_t)(i + 2) * 8, 16); memcpy(&b1, pb + (size_t)(i + 2) * 8, 16);
        memcpy(&a2, pa + (size_t)(i + 4) * 8, 16); memcpy(&b2, pb + (size_t)(i + 4) * 8, 16);
        memcpy(&a3, pa + (size_t)(i + 6) * 8, 16); memcpy(&b3, pb + (size_t)(i + 6) * 8, 16);
        acc0 += a0 * b0;
        acc1 += a1 * b1;
        acc2 += a2 * b2;
        acc3 += a3 * b3;
    }
    acc0 = (acc0 + acc1) + (acc2 + acc3);
    for (; i + 2 <= n; i += 2) {
        tk_v2f64 a0, b0;
        memcpy(&a0, pa + (size_t)i * 8, 16);
        memcpy(&b0, pb + (size_t)i * 8, 16);
        acc0 += a0 * b0;
    }
    double lane2[2];
    memcpy(lane2, &acc0, 16);
    total = lane2[0] + lane2[1];
#else
    double s0 = 0.0, s1 = 0.0, s2 = 0.0, s3 = 0.0;
    for (; i + 4 <= n; i += 4) {
        double a0, b0, a1, b1, a2, b2, a3, b3;
        memcpy(&a0, pa + (size_t)i * 8, 8); memcpy(&b0, pb + (size_t)i * 8, 8);
        memcpy(&a1, pa + (size_t)(i + 1) * 8, 8); memcpy(&b1, pb + (size_t)(i + 1) * 8, 8);
        memcpy(&a2, pa + (size_t)(i + 2) * 8, 8); memcpy(&b2, pb + (size_t)(i + 2) * 8, 8);
        memcpy(&a3, pa + (size_t)(i + 3) * 8, 8); memcpy(&b3, pb + (size_t)(i + 3) * 8, 8);
        s0 += a0 * b0; s1 += a1 * b1; s2 += a2 * b2; s3 += a3 * b3;
    }
    total = (s0 + s1) + (s2 + s3);
#endif
    for (; i < n; i++) {
        double va, vb;
        memcpy(&va, pa + (size_t)i * 8, 8);
        memcpy(&vb, pb + (size_t)i * 8, 8);
        total += va * vb;
    }
    int64_t bits = 0;
    memcpy(&bits, &total, 8);
    return bits;
}

static inline int64_t tk_arr_dot_f64_range_bits(
    int64_t ah, int64_t aoff, int64_t bh, int64_t boff, int64_t len
) {
    TkArr* a = tk_arr_lookup(ah);
    TkArr* b = tk_arr_lookup(bh);
    if (__builtin_expect(!a || !b, 0)) return 0LL;
    return tk_arr_dot_f64_raw_bits(a->ptr, a->len, aoff, b->ptr, b->len, boff, len);
}

// ============================================================================
// Zero-Header SIMD Bulk Numeric Array Kernels (AVX-512 / AVX2 / NEON / WASM128)
// ============================================================================

static inline int64_t tk_arr_sum_i64(int64_t ah, int64_t off, int64_t len) {
    TkArr* a = tk_arr_lookup(ah);
    if (__builtin_expect(!a || off < 0 || len <= 0 || off >= a->len, 0)) return 0LL;
    int64_t avail = a->len - off;
    int64_t n = len < avail ? len : avail;
    const uint64_t* p = (const uint64_t*)(a->ptr + off);
#ifdef TK_X86_RT_SIMD
    if (n >= 32) {
        int lvl = tk_x86_simd_level();
        if (lvl >= 2) return (int64_t)tk_arr_sum_i64_avx512(p, n);
        if (lvl == 1) return (int64_t)tk_arr_sum_i64_avx2(p, n);
    }
#endif
    uint64_t total = 0ULL;
    int64_t i = 0;
#if defined(__AVX512F__) && (defined(__GNUC__) || defined(__clang__))
    typedef uint64_t tk_v8u64 __attribute__((vector_size(64)));
    tk_v8u64 s0 = {0}, s1 = {0}, s2 = {0}, s3 = {0};
    for (; i + 32 <= n; i += 32) {
        tk_v8u64 v0, v1, v2, v3;
        memcpy(&v0, p + i, 64);      memcpy(&v1, p + i + 8, 64);
        memcpy(&v2, p + i + 16, 64); memcpy(&v3, p + i + 24, 64);
        s0 += v0; s1 += v1; s2 += v2; s3 += v3;
    }
    s0 = (s0 + s1) + (s2 + s3);
    uint64_t lanes[8];
    memcpy(lanes, &s0, 64);
    total = ((lanes[0] + lanes[1]) + (lanes[2] + lanes[3]))
          + ((lanes[4] + lanes[5]) + (lanes[6] + lanes[7]));
#elif defined(__AVX2__) && (defined(__GNUC__) || defined(__clang__))
    typedef uint64_t tk_v4u64 __attribute__((vector_size(32)));
    tk_v4u64 s0 = {0}, s1 = {0}, s2 = {0}, s3 = {0};
    for (; i + 16 <= n; i += 16) {
        tk_v4u64 v0, v1, v2, v3;
        memcpy(&v0, p + i, 32);     memcpy(&v1, p + i + 4, 32);
        memcpy(&v2, p + i + 8, 32); memcpy(&v3, p + i + 12, 32);
        s0 += v0; s1 += v1; s2 += v2; s3 += v3;
    }
    s0 = (s0 + s1) + (s2 + s3);
    uint64_t lanes[4];
    memcpy(lanes, &s0, 32);
    total = (lanes[0] + lanes[1]) + (lanes[2] + lanes[3]);
#elif (defined(__aarch64__) || defined(__wasm_simd128__)) && (defined(__GNUC__) || defined(__clang__))
    typedef uint64_t tk_v2u64 __attribute__((vector_size(16)));
    tk_v2u64 s0 = {0}, s1 = {0}, s2 = {0}, s3 = {0};
    for (; i + 8 <= n; i += 8) {
        tk_v2u64 v0, v1, v2, v3;
        memcpy(&v0, p + i, 16);     memcpy(&v1, p + i + 2, 16);
        memcpy(&v2, p + i + 4, 16); memcpy(&v3, p + i + 6, 16);
        s0 += v0; s1 += v1; s2 += v2; s3 += v3;
    }
    s0 = (s0 + s1) + (s2 + s3);
    uint64_t lanes[2];
    memcpy(lanes, &s0, 16);
    total = lanes[0] + lanes[1];
#endif
    for (; i < n; i++) total += p[i];
    return (int64_t)total;
}

static inline int64_t tk_arr_min_i64(int64_t ah, int64_t off, int64_t len) {
    TkArr* a = tk_arr_lookup(ah);
    if (__builtin_expect(!a || off < 0 || len <= 0 || off >= a->len, 0)) return 0LL;
    int64_t avail = a->len - off;
    int64_t n = len < avail ? len : avail;
    const int64_t* p = a->ptr + off;
    int64_t m0 = p[0], m1 = p[0], m2 = p[0], m3 = p[0];
    int64_t i = 1;
    for (; i + 4 <= n; i += 4) {
        if (p[i] < m0) m0 = p[i];
        if (p[i + 1] < m1) m1 = p[i + 1];
        if (p[i + 2] < m2) m2 = p[i + 2];
        if (p[i + 3] < m3) m3 = p[i + 3];
    }
    int64_t mn = m0 < m1 ? m0 : m1;
    int64_t mn2 = m2 < m3 ? m2 : m3;
    if (mn2 < mn) mn = mn2;
    for (; i < n; i++) { if (p[i] < mn) mn = p[i]; }
    return mn;
}

static inline int64_t tk_arr_max_i64(int64_t ah, int64_t off, int64_t len) {
    TkArr* a = tk_arr_lookup(ah);
    if (__builtin_expect(!a || off < 0 || len <= 0 || off >= a->len, 0)) return 0LL;
    int64_t avail = a->len - off;
    int64_t n = len < avail ? len : avail;
    const int64_t* p = a->ptr + off;
    int64_t m0 = p[0], m1 = p[0], m2 = p[0], m3 = p[0];
    int64_t i = 1;
    for (; i + 4 <= n; i += 4) {
        if (p[i] > m0) m0 = p[i];
        if (p[i + 1] > m1) m1 = p[i + 1];
        if (p[i + 2] > m2) m2 = p[i + 2];
        if (p[i + 3] > m3) m3 = p[i + 3];
    }
    int64_t mx = m0 > m1 ? m0 : m1;
    int64_t mx2 = m2 > m3 ? m2 : m3;
    if (mx2 > mx) mx = mx2;
    for (; i < n; i++) { if (p[i] > mx) mx = p[i]; }
    return mx;
}

static inline double tk_arr_sum_f64(int64_t ah, int64_t off, int64_t len) {
    TkArr* a = tk_arr_lookup(ah);
    if (__builtin_expect(!a || off < 0 || len <= 0 || off >= a->len, 0)) return 0.0;
    int64_t avail = a->len - off;
    int64_t n = len < avail ? len : avail;
    const uint8_t* p = (const uint8_t*)(a->ptr + off);
#ifdef TK_X86_RT_SIMD
    if (n >= 32) {
        int lvl = tk_x86_simd_level();
        if (lvl >= 2) return tk_arr_sum_f64_avx512(p, n);
        if (lvl == 1) return tk_arr_sum_f64_avx2(p, n);
    }
#endif
    double total = 0.0;
    int64_t i = 0;
#if defined(__AVX512F__) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v8f64 __attribute__((vector_size(64)));
    tk_v8f64 s0 = {0}, s1 = {0}, s2 = {0}, s3 = {0};
    for (; i + 32 <= n; i += 32) {
        tk_v8f64 v0, v1, v2, v3;
        memcpy(&v0, p + (size_t)i * 8, 64);        memcpy(&v1, p + (size_t)(i + 8) * 8, 64);
        memcpy(&v2, p + (size_t)(i + 16) * 8, 64); memcpy(&v3, p + (size_t)(i + 24) * 8, 64);
        s0 += v0; s1 += v1; s2 += v2; s3 += v3;
    }
    s0 = (s0 + s1) + (s2 + s3);
    double lanes[8];
    memcpy(lanes, &s0, 64);
    total = ((lanes[0] + lanes[1]) + (lanes[2] + lanes[3]))
          + ((lanes[4] + lanes[5]) + (lanes[6] + lanes[7]));
#elif defined(__AVX2__) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v4f64 __attribute__((vector_size(32)));
    tk_v4f64 s0 = {0}, s1 = {0}, s2 = {0}, s3 = {0};
    for (; i + 16 <= n; i += 16) {
        tk_v4f64 v0, v1, v2, v3;
        memcpy(&v0, p + (size_t)i * 8, 32);       memcpy(&v1, p + (size_t)(i + 4) * 8, 32);
        memcpy(&v2, p + (size_t)(i + 8) * 8, 32); memcpy(&v3, p + (size_t)(i + 12) * 8, 32);
        s0 += v0; s1 += v1; s2 += v2; s3 += v3;
    }
    s0 = (s0 + s1) + (s2 + s3);
    double lanes[4];
    memcpy(lanes, &s0, 32);
    total = (lanes[0] + lanes[1]) + (lanes[2] + lanes[3]);
#elif (defined(__aarch64__) || defined(__wasm_simd128__)) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v2f64 __attribute__((vector_size(16)));
    tk_v2f64 s0 = {0}, s1 = {0}, s2 = {0}, s3 = {0};
    for (; i + 8 <= n; i += 8) {
        tk_v2f64 v0, v1, v2, v3;
        memcpy(&v0, p + (size_t)i * 8, 16);       memcpy(&v1, p + (size_t)(i + 2) * 8, 16);
        memcpy(&v2, p + (size_t)(i + 4) * 8, 16); memcpy(&v3, p + (size_t)(i + 6) * 8, 16);
        s0 += v0; s1 += v1; s2 += v2; s3 += v3;
    }
    s0 = (s0 + s1) + (s2 + s3);
    double lanes[2];
    memcpy(lanes, &s0, 16);
    total = lanes[0] + lanes[1];
#endif
    for (; i < n; i++) {
        double v;
        memcpy(&v, p + (size_t)i * 8, 8);
        total += v;
    }
    return total;
}

static inline int64_t tk_arr_axpy_f64(
    int64_t yh, int64_t yoff, double alpha, int64_t xh, int64_t xoff, int64_t len
) {
    TkArr* y = tk_arr_lookup(yh);
    TkArr* x = tk_arr_lookup(xh);
    if (__builtin_expect(!y || !x || yoff < 0 || xoff < 0 || len <= 0 || yoff >= y->len || xoff >= x->len, 0)) {
        return 0LL;
    }
    int64_t yv = y->len - yoff;
    int64_t xv = x->len - xoff;
    int64_t n = len < yv ? len : yv;
    if (xv < n) n = xv;
    uint8_t* py = (uint8_t*)(y->ptr + yoff);
    const uint8_t* px = (const uint8_t*)(x->ptr + xoff);
#ifdef TK_X86_RT_SIMD
    if (n >= 32) {
        int lvl = tk_x86_simd_level();
        if (lvl >= 2) { tk_arr_axpy_f64_avx512(py, px, alpha, n); return n; }
        if (lvl == 1) { tk_arr_axpy_f64_avx2(py, px, alpha, n); return n; }
    }
#endif
    int64_t i = 0;
#if defined(__AVX512F__) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v8f64 __attribute__((vector_size(64)));
    tk_v8f64 va = {alpha, alpha, alpha, alpha, alpha, alpha, alpha, alpha};
    for (; i + 8 <= n; i += 8) {
        tk_v8f64 vy, vx;
        memcpy(&vy, py + (size_t)i * 8, 64);
        memcpy(&vx, px + (size_t)i * 8, 64);
        vy += va * vx;
        memcpy(py + (size_t)i * 8, &vy, 64);
    }
#elif defined(__AVX2__) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v4f64 __attribute__((vector_size(32)));
    tk_v4f64 va = {alpha, alpha, alpha, alpha};
    for (; i + 4 <= n; i += 4) {
        tk_v4f64 vy, vx;
        memcpy(&vy, py + (size_t)i * 8, 32);
        memcpy(&vx, px + (size_t)i * 8, 32);
        vy += va * vx;
        memcpy(py + (size_t)i * 8, &vy, 32);
    }
#elif (defined(__aarch64__) || defined(__wasm_simd128__)) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v2f64 __attribute__((vector_size(16)));
    tk_v2f64 va = {alpha, alpha};
    for (; i + 2 <= n; i += 2) {
        tk_v2f64 vy, vx;
        memcpy(&vy, py + (size_t)i * 8, 16);
        memcpy(&vx, px + (size_t)i * 8, 16);
        vy += va * vx;
        memcpy(py + (size_t)i * 8, &vy, 16);
    }
#endif
    for (; i < n; i++) {
        double vy, vx;
        memcpy(&vy, py + (size_t)i * 8, 8);
        memcpy(&vx, px + (size_t)i * 8, 8);
        vy += alpha * vx;
        memcpy(py + (size_t)i * 8, &vy, 8);
    }
    return n;
}

static inline int64_t tk_arr_add_f64(
    int64_t dh, int64_t doff, int64_t ah, int64_t aoff, int64_t bh, int64_t boff, int64_t len
) {
    TkArr* d = tk_arr_lookup(dh);
    TkArr* a = tk_arr_lookup(ah);
    TkArr* b = tk_arr_lookup(bh);
    if (__builtin_expect(!d || !a || !b || doff < 0 || aoff < 0 || boff < 0 || len <= 0 || doff >= d->len || aoff >= a->len || boff >= b->len, 0)) {
        return 0LL;
    }
    int64_t n = len;
    if (d->len - doff < n) n = d->len - doff;
    if (a->len - aoff < n) n = a->len - aoff;
    if (b->len - boff < n) n = b->len - boff;
    uint8_t* pd = (uint8_t*)(d->ptr + doff);
    const uint8_t* pa = (const uint8_t*)(a->ptr + aoff);
    const uint8_t* pb = (const uint8_t*)(b->ptr + boff);
#ifdef TK_X86_RT_SIMD
    if (n >= 32) {
        int lvl = tk_x86_simd_level();
        if (lvl >= 2) { tk_arr_add_f64_avx512(pd, pa, pb, n); return n; }
        if (lvl == 1) { tk_arr_add_f64_avx2(pd, pa, pb, n); return n; }
    }
#endif
    int64_t i = 0;
#if defined(__AVX512F__) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v8f64 __attribute__((vector_size(64)));
    for (; i + 8 <= n; i += 8) {
        tk_v8f64 va, vb;
        memcpy(&va, pa + (size_t)i * 8, 64);
        memcpy(&vb, pb + (size_t)i * 8, 64);
        tk_v8f64 vr = va + vb;
        memcpy(pd + (size_t)i * 8, &vr, 64);
    }
#elif defined(__AVX2__) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v4f64 __attribute__((vector_size(32)));
    for (; i + 4 <= n; i += 4) {
        tk_v4f64 va, vb;
        memcpy(&va, pa + (size_t)i * 8, 32);
        memcpy(&vb, pb + (size_t)i * 8, 32);
        tk_v4f64 vr = va + vb;
        memcpy(pd + (size_t)i * 8, &vr, 32);
    }
#elif (defined(__aarch64__) || defined(__wasm_simd128__)) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v2f64 __attribute__((vector_size(16)));
    for (; i + 2 <= n; i += 2) {
        tk_v2f64 va, vb;
        memcpy(&va, pa + (size_t)i * 8, 16);
        memcpy(&vb, pb + (size_t)i * 8, 16);
        tk_v2f64 vr = va + vb;
        memcpy(pd + (size_t)i * 8, &vr, 16);
    }
#endif
    for (; i < n; i++) {
        double va, vb;
        memcpy(&va, pa + (size_t)i * 8, 8);
        memcpy(&vb, pb + (size_t)i * 8, 8);
        double vr = va + vb;
        memcpy(pd + (size_t)i * 8, &vr, 8);
    }
    return n;
}

static inline int64_t tk_arr_mul_f64(
    int64_t dh, int64_t doff, int64_t ah, int64_t aoff, int64_t bh, int64_t boff, int64_t len
) {
    TkArr* d = tk_arr_lookup(dh);
    TkArr* a = tk_arr_lookup(ah);
    TkArr* b = tk_arr_lookup(bh);
    if (__builtin_expect(!d || !a || !b || doff < 0 || aoff < 0 || boff < 0 || len <= 0 || doff >= d->len || aoff >= a->len || boff >= b->len, 0)) {
        return 0LL;
    }
    int64_t n = len;
    if (d->len - doff < n) n = d->len - doff;
    if (a->len - aoff < n) n = a->len - aoff;
    if (b->len - boff < n) n = b->len - boff;
    uint8_t* pd = (uint8_t*)(d->ptr + doff);
    const uint8_t* pa = (const uint8_t*)(a->ptr + aoff);
    const uint8_t* pb = (const uint8_t*)(b->ptr + boff);
#ifdef TK_X86_RT_SIMD
    if (n >= 32) {
        int lvl = tk_x86_simd_level();
        if (lvl >= 2) { tk_arr_mul_f64_avx512(pd, pa, pb, n); return n; }
        if (lvl == 1) { tk_arr_mul_f64_avx2(pd, pa, pb, n); return n; }
    }
#endif
    int64_t i = 0;
#if defined(__AVX512F__) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v8f64 __attribute__((vector_size(64)));
    for (; i + 8 <= n; i += 8) {
        tk_v8f64 va, vb;
        memcpy(&va, pa + (size_t)i * 8, 64);
        memcpy(&vb, pb + (size_t)i * 8, 64);
        tk_v8f64 vr = va * vb;
        memcpy(pd + (size_t)i * 8, &vr, 64);
    }
#elif defined(__AVX2__) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v4f64 __attribute__((vector_size(32)));
    for (; i + 4 <= n; i += 4) {
        tk_v4f64 va, vb;
        memcpy(&va, pa + (size_t)i * 8, 32);
        memcpy(&vb, pb + (size_t)i * 8, 32);
        tk_v4f64 vr = va * vb;
        memcpy(pd + (size_t)i * 8, &vr, 32);
    }
#elif (defined(__aarch64__) || defined(__wasm_simd128__)) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v2f64 __attribute__((vector_size(16)));
    for (; i + 2 <= n; i += 2) {
        tk_v2f64 va, vb;
        memcpy(&va, pa + (size_t)i * 8, 16);
        memcpy(&vb, pb + (size_t)i * 8, 16);
        tk_v2f64 vr = va * vb;
        memcpy(pd + (size_t)i * 8, &vr, 16);
    }
#endif
    for (; i < n; i++) {
        double va, vb;
        memcpy(&va, pa + (size_t)i * 8, 8);
        memcpy(&vb, pb + (size_t)i * 8, 8);
        double vr = va * vb;
        memcpy(pd + (size_t)i * 8, &vr, 8);
    }
    return n;
}

static TK_NOINLINE int64_t tk_arr_matmul_f64(
    int64_t ch, int64_t ah, int64_t bh, int64_t m, int64_t k, int64_t n
) {
    TkArr* c = tk_arr_lookup(ch);
    TkArr* a = tk_arr_lookup(ah);
    TkArr* b = tk_arr_lookup(bh);
    if (__builtin_expect(!c || !a || !b || m <= 0 || k <= 0 || n <= 0, 0)) return 0LL;
    if (m > a->len / k || k > b->len / n || m > c->len / n) return 0LL;
    double* restrict pc = (double*)c->ptr;
    const double* restrict pa = (const double*)a->ptr;
    const double* restrict pb = (const double*)b->ptr;
    memset(pc, 0, (size_t)(m * n) * sizeof(double));
#ifdef TK_X86_RT_SIMD
    if (m * k * n >= 256) {
        int lvl = tk_x86_simd_level();
        if (lvl >= 2) { tk_arr_gemm_f64_avx512(pc, pa, pb, m, k, n, 1.0); return m * n; }
        if (lvl == 1) { tk_arr_gemm_f64_avx2(pc, pa, pb, m, k, n, 1.0); return m * n; }
    }
#endif
    const int64_t BK = 64, BN = 64;
    for (int64_t k0 = 0; k0 < k; k0 += BK) {
        int64_t kmax = (k0 + BK < k) ? (k0 + BK) : k;
        for (int64_t j0 = 0; j0 < n; j0 += BN) {
            int64_t jmax = (j0 + BN < n) ? (j0 + BN) : n;
            for (int64_t i = 0; i < m; i++) {
                double* restrict ci = pc + i * n;
                for (int64_t p = k0; p < kmax; p++) {
                    double aip = pa[i * k + p];
                    const double* restrict bp = pb + p * n;
                    int64_t j = j0;
#if defined(__AVX512F__) && (defined(__GNUC__) || defined(__clang__))
                    typedef double tk_v8f64 __attribute__((vector_size(64)));
                    tk_v8f64 va = {aip, aip, aip, aip, aip, aip, aip, aip};
                    for (; j + 8 <= jmax; j += 8) {
                        tk_v8f64 vc, vb;
                        memcpy(&vc, ci + j, 64);
                        memcpy(&vb, bp + j, 64);
                        vc += va * vb;
                        memcpy(ci + j, &vc, 64);
                    }
#elif defined(__AVX2__) && (defined(__GNUC__) || defined(__clang__))
                    typedef double tk_v4f64 __attribute__((vector_size(32)));
                    tk_v4f64 va = {aip, aip, aip, aip};
                    for (; j + 4 <= jmax; j += 4) {
                        tk_v4f64 vc, vb;
                        memcpy(&vc, ci + j, 32);
                        memcpy(&vb, bp + j, 32);
                        vc += va * vb;
                        memcpy(ci + j, &vc, 32);
                    }
#elif (defined(__aarch64__) || defined(__wasm_simd128__)) && (defined(__GNUC__) || defined(__clang__))
                    typedef double tk_v2f64 __attribute__((vector_size(16)));
                    tk_v2f64 va = {aip, aip};
                    for (; j + 2 <= jmax; j += 2) {
                        tk_v2f64 vc, vb;
                        memcpy(&vc, ci + j, 16);
                        memcpy(&vb, bp + j, 16);
                        vc += va * vb;
                        memcpy(ci + j, &vc, 16);
                    }
#endif
                    for (; j < jmax; j++) {
                        ci[j] += aip * bp[j];
                    }
                }
            }
        }
    }
    return m * n;
}

static inline int64_t tk_arr_sub_f64(
    int64_t dh, int64_t doff, int64_t ah, int64_t aoff, int64_t bh, int64_t boff, int64_t len
) {
    TkArr* d = tk_arr_lookup(dh);
    TkArr* a = tk_arr_lookup(ah);
    TkArr* b = tk_arr_lookup(bh);
    if (__builtin_expect(!d || !a || !b || doff < 0 || aoff < 0 || boff < 0 || len <= 0 || doff >= d->len || aoff >= a->len || boff >= b->len, 0)) return 0LL;
    int64_t n = len;
    if (d->len - doff < n) n = d->len - doff;
    if (a->len - aoff < n) n = a->len - aoff;
    if (b->len - boff < n) n = b->len - boff;
    uint8_t* pd = (uint8_t*)(d->ptr + doff);
    const uint8_t* pa = (const uint8_t*)(a->ptr + aoff);
    const uint8_t* pb = (const uint8_t*)(b->ptr + boff);
#ifdef TK_X86_RT_SIMD
    if (n >= 32) {
        int lvl = tk_x86_simd_level();
        if (lvl >= 2) { tk_arr_sub_f64_avx512(pd, pa, pb, n); return n; }
        if (lvl == 1) { tk_arr_sub_f64_avx2(pd, pa, pb, n); return n; }
    }
#endif
    int64_t i = 0;
#if defined(__AVX512F__) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v8f64 __attribute__((vector_size(64)));
    for (; i + 8 <= n; i += 8) {
        tk_v8f64 va, vb;
        memcpy(&va, pa + (size_t)i * 8, 64);
        memcpy(&vb, pb + (size_t)i * 8, 64);
        tk_v8f64 vr = va - vb;
        memcpy(pd + (size_t)i * 8, &vr, 64);
    }
#elif defined(__AVX2__) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v4f64 __attribute__((vector_size(32)));
    for (; i + 4 <= n; i += 4) {
        tk_v4f64 va, vb;
        memcpy(&va, pa + (size_t)i * 8, 32);
        memcpy(&vb, pb + (size_t)i * 8, 32);
        tk_v4f64 vr = va - vb;
        memcpy(pd + (size_t)i * 8, &vr, 32);
    }
#elif (defined(__aarch64__) || defined(__wasm_simd128__)) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v2f64 __attribute__((vector_size(16)));
    for (; i + 2 <= n; i += 2) {
        tk_v2f64 va, vb;
        memcpy(&va, pa + (size_t)i * 8, 16);
        memcpy(&vb, pb + (size_t)i * 8, 16);
        tk_v2f64 vr = va - vb;
        memcpy(pd + (size_t)i * 8, &vr, 16);
    }
#endif
    for (; i < n; i++) {
        double va, vb;
        memcpy(&va, pa + (size_t)i * 8, 8);
        memcpy(&vb, pb + (size_t)i * 8, 8);
        double vr = va - vb;
        memcpy(pd + (size_t)i * 8, &vr, 8);
    }
    return n;
}

static inline int64_t tk_arr_div_f64(
    int64_t dh, int64_t doff, int64_t ah, int64_t aoff, int64_t bh, int64_t boff, int64_t len
) {
    TkArr* d = tk_arr_lookup(dh);
    TkArr* a = tk_arr_lookup(ah);
    TkArr* b = tk_arr_lookup(bh);
    if (__builtin_expect(!d || !a || !b || doff < 0 || aoff < 0 || boff < 0 || len <= 0 || doff >= d->len || aoff >= a->len || boff >= b->len, 0)) return 0LL;
    int64_t n = len;
    if (d->len - doff < n) n = d->len - doff;
    if (a->len - aoff < n) n = a->len - aoff;
    if (b->len - boff < n) n = b->len - boff;
    uint8_t* pd = (uint8_t*)(d->ptr + doff);
    const uint8_t* pa = (const uint8_t*)(a->ptr + aoff);
    const uint8_t* pb = (const uint8_t*)(b->ptr + boff);
#ifdef TK_X86_RT_SIMD
    if (n >= 32) {
        int lvl = tk_x86_simd_level();
        if (lvl >= 2) { tk_arr_div_f64_avx512(pd, pa, pb, n); return n; }
        if (lvl == 1) { tk_arr_div_f64_avx2(pd, pa, pb, n); return n; }
    }
#endif
    int64_t i = 0;
#if defined(__AVX512F__) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v8f64 __attribute__((vector_size(64)));
    for (; i + 8 <= n; i += 8) {
        tk_v8f64 va, vb;
        memcpy(&va, pa + (size_t)i * 8, 64);
        memcpy(&vb, pb + (size_t)i * 8, 64);
        tk_v8f64 vr = va / vb;
        memcpy(pd + (size_t)i * 8, &vr, 64);
    }
#elif defined(__AVX2__) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v4f64 __attribute__((vector_size(32)));
    for (; i + 4 <= n; i += 4) {
        tk_v4f64 va, vb;
        memcpy(&va, pa + (size_t)i * 8, 32);
        memcpy(&vb, pb + (size_t)i * 8, 32);
        tk_v4f64 vr = va / vb;
        memcpy(pd + (size_t)i * 8, &vr, 32);
    }
#elif (defined(__aarch64__) || defined(__wasm_simd128__)) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v2f64 __attribute__((vector_size(16)));
    for (; i + 2 <= n; i += 2) {
        tk_v2f64 va, vb;
        memcpy(&va, pa + (size_t)i * 8, 16);
        memcpy(&vb, pb + (size_t)i * 8, 16);
        tk_v2f64 vr = va / vb;
        memcpy(pd + (size_t)i * 8, &vr, 16);
    }
#endif
    for (; i < n; i++) {
        double va, vb;
        memcpy(&va, pa + (size_t)i * 8, 8);
        memcpy(&vb, pb + (size_t)i * 8, 8);
        double vr = va / vb;
        memcpy(pd + (size_t)i * 8, &vr, 8);
    }
    return n;
}

static inline int64_t tk_arr_fma_f64(
    int64_t dh, int64_t doff, int64_t ah, int64_t aoff, int64_t bh, int64_t boff, int64_t ch, int64_t coff, int64_t len
) {
    TkArr* d = tk_arr_lookup(dh);
    TkArr* a = tk_arr_lookup(ah);
    TkArr* b = tk_arr_lookup(bh);
    TkArr* c = tk_arr_lookup(ch);
    if (__builtin_expect(!d || !a || !b || !c || doff < 0 || aoff < 0 || boff < 0 || coff < 0 || len <= 0 || doff >= d->len || aoff >= a->len || boff >= b->len || coff >= c->len, 0)) return 0LL;
    int64_t n = len;
    if (d->len - doff < n) n = d->len - doff;
    if (a->len - aoff < n) n = a->len - aoff;
    if (b->len - boff < n) n = b->len - boff;
    if (c->len - coff < n) n = c->len - coff;
    uint8_t* pd = (uint8_t*)(d->ptr + doff);
    const uint8_t* pa = (const uint8_t*)(a->ptr + aoff);
    const uint8_t* pb = (const uint8_t*)(b->ptr + boff);
    const uint8_t* pc = (const uint8_t*)(c->ptr + coff);
#ifdef TK_X86_RT_SIMD
    if (n >= 32) {
        int lvl = tk_x86_simd_level();
        if (lvl >= 2) { tk_arr_fma_f64_avx512(pd, pa, pb, pc, n); return n; }
        if (lvl == 1) { tk_arr_fma_f64_avx2(pd, pa, pb, pc, n); return n; }
    }
#endif
    int64_t i = 0;
#if defined(__AVX512F__) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v8f64 __attribute__((vector_size(64)));
    for (; i + 8 <= n; i += 8) {
        tk_v8f64 va, vb, vc;
        memcpy(&va, pa + (size_t)i * 8, 64);
        memcpy(&vb, pb + (size_t)i * 8, 64);
        memcpy(&vc, pc + (size_t)i * 8, 64);
        tk_v8f64 vr = va * vb + vc;
        memcpy(pd + (size_t)i * 8, &vr, 64);
    }
#elif defined(__AVX2__) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v4f64 __attribute__((vector_size(32)));
    for (; i + 4 <= n; i += 4) {
        tk_v4f64 va, vb, vc;
        memcpy(&va, pa + (size_t)i * 8, 32);
        memcpy(&vb, pb + (size_t)i * 8, 32);
        memcpy(&vc, pc + (size_t)i * 8, 32);
        tk_v4f64 vr = va * vb + vc;
        memcpy(pd + (size_t)i * 8, &vr, 32);
    }
#elif (defined(__aarch64__) || defined(__wasm_simd128__)) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v2f64 __attribute__((vector_size(16)));
    for (; i + 2 <= n; i += 2) {
        tk_v2f64 va, vb, vc;
        memcpy(&va, pa + (size_t)i * 8, 16);
        memcpy(&vb, pb + (size_t)i * 8, 16);
        memcpy(&vc, pc + (size_t)i * 8, 16);
        tk_v2f64 vr = va * vb + vc;
        memcpy(pd + (size_t)i * 8, &vr, 16);
    }
#endif
    for (; i < n; i++) {
        double va, vb, vc;
        memcpy(&va, pa + (size_t)i * 8, 8);
        memcpy(&vb, pb + (size_t)i * 8, 8);
        memcpy(&vc, pc + (size_t)i * 8, 8);
        double vr = va * vb + vc;
        memcpy(pd + (size_t)i * 8, &vr, 8);
    }
    return n;
}

static inline int64_t tk_arr_scale_f64(
    int64_t dh, int64_t doff, int64_t ah, int64_t aoff, double scalar, int64_t len
) {
    TkArr* d = tk_arr_lookup(dh);
    TkArr* a = tk_arr_lookup(ah);
    if (__builtin_expect(!d || !a || doff < 0 || aoff < 0 || len <= 0 || doff >= d->len || aoff >= a->len, 0)) return 0LL;
    int64_t n = len;
    if (d->len - doff < n) n = d->len - doff;
    if (a->len - aoff < n) n = a->len - aoff;
    uint8_t* pd = (uint8_t*)(d->ptr + doff);
    const uint8_t* pa = (const uint8_t*)(a->ptr + aoff);
#ifdef TK_X86_RT_SIMD
    if (n >= 32) {
        int lvl = tk_x86_simd_level();
        if (lvl >= 2) { tk_arr_scale_f64_avx512(pd, pa, scalar, n); return n; }
        if (lvl == 1) { tk_arr_scale_f64_avx2(pd, pa, scalar, n); return n; }
    }
#endif
    int64_t i = 0;
#if defined(__AVX512F__) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v8f64 __attribute__((vector_size(64)));
    tk_v8f64 vs = {scalar, scalar, scalar, scalar, scalar, scalar, scalar, scalar};
    for (; i + 8 <= n; i += 8) {
        tk_v8f64 va;
        memcpy(&va, pa + (size_t)i * 8, 64);
        tk_v8f64 vr = va * vs;
        memcpy(pd + (size_t)i * 8, &vr, 64);
    }
#elif defined(__AVX2__) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v4f64 __attribute__((vector_size(32)));
    tk_v4f64 vs = {scalar, scalar, scalar, scalar};
    for (; i + 4 <= n; i += 4) {
        tk_v4f64 va;
        memcpy(&va, pa + (size_t)i * 8, 32);
        tk_v4f64 vr = va * vs;
        memcpy(pd + (size_t)i * 8, &vr, 32);
    }
#elif (defined(__aarch64__) || defined(__wasm_simd128__)) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v2f64 __attribute__((vector_size(16)));
    tk_v2f64 vs = {scalar, scalar};
    for (; i + 2 <= n; i += 2) {
        tk_v2f64 va;
        memcpy(&va, pa + (size_t)i * 8, 16);
        tk_v2f64 vr = va * vs;
        memcpy(pd + (size_t)i * 8, &vr, 16);
    }
#endif
    for (; i < n; i++) {
        double va;
        memcpy(&va, pa + (size_t)i * 8, 8);
        double vr = va * scalar;
        memcpy(pd + (size_t)i * 8, &vr, 8);
    }
    return n;
}

static inline int64_t tk_arr_add_scalar_f64(
    int64_t dh, int64_t doff, int64_t ah, int64_t aoff, double scalar, int64_t len
) {
    TkArr* d = tk_arr_lookup(dh);
    TkArr* a = tk_arr_lookup(ah);
    if (__builtin_expect(!d || !a || doff < 0 || aoff < 0 || len <= 0 || doff >= d->len || aoff >= a->len, 0)) return 0LL;
    int64_t n = len;
    if (d->len - doff < n) n = d->len - doff;
    if (a->len - aoff < n) n = a->len - aoff;
    uint8_t* pd = (uint8_t*)(d->ptr + doff);
    const uint8_t* pa = (const uint8_t*)(a->ptr + aoff);
#ifdef TK_X86_RT_SIMD
    if (n >= 32) {
        int lvl = tk_x86_simd_level();
        if (lvl >= 2) { tk_arr_add_scalar_f64_avx512(pd, pa, scalar, n); return n; }
        if (lvl == 1) { tk_arr_add_scalar_f64_avx2(pd, pa, scalar, n); return n; }
    }
#endif
    int64_t i = 0;
#if defined(__AVX512F__) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v8f64 __attribute__((vector_size(64)));
    tk_v8f64 vs = {scalar, scalar, scalar, scalar, scalar, scalar, scalar, scalar};
    for (; i + 8 <= n; i += 8) {
        tk_v8f64 va;
        memcpy(&va, pa + (size_t)i * 8, 64);
        tk_v8f64 vr = va + vs;
        memcpy(pd + (size_t)i * 8, &vr, 64);
    }
#elif defined(__AVX2__) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v4f64 __attribute__((vector_size(32)));
    tk_v4f64 vs = {scalar, scalar, scalar, scalar};
    for (; i + 4 <= n; i += 4) {
        tk_v4f64 va;
        memcpy(&va, pa + (size_t)i * 8, 32);
        tk_v4f64 vr = va + vs;
        memcpy(pd + (size_t)i * 8, &vr, 32);
    }
#elif (defined(__aarch64__) || defined(__wasm_simd128__)) && (defined(__GNUC__) || defined(__clang__))
    typedef double tk_v2f64 __attribute__((vector_size(16)));
    tk_v2f64 vs = {scalar, scalar};
    for (; i + 2 <= n; i += 2) {
        tk_v2f64 va;
        memcpy(&va, pa + (size_t)i * 8, 16);
        tk_v2f64 vr = va + vs;
        memcpy(pd + (size_t)i * 8, &vr, 16);
    }
#endif
    for (; i < n; i++) {
        double va;
        memcpy(&va, pa + (size_t)i * 8, 8);
        double vr = va + scalar;
        memcpy(pd + (size_t)i * 8, &vr, 8);
    }
    return n;
}

static inline double tk_arr_min_f64(int64_t ah, int64_t off, int64_t len) {
    TkArr* a = tk_arr_lookup(ah);
    if (__builtin_expect(!a || off < 0 || len <= 0 || off >= a->len, 0)) return 0.0;
    int64_t n = len < (a->len - off) ? len : (a->len - off);
    const double* p = (const double*)(a->ptr + off);
    double m0 = p[0], m1 = p[0], m2 = p[0], m3 = p[0];
    int64_t i = 0;
    for (; i + 4 <= n; i += 4) {
        double v0 = p[i], v1 = p[i + 1], v2 = p[i + 2], v3 = p[i + 3];
        if (v0 < m0) m0 = v0;
        if (v1 < m1) m1 = v1;
        if (v2 < m2) m2 = v2;
        if (v3 < m3) m3 = v3;
    }
    double r = m0 < m1 ? m0 : m1;
    double r2 = m2 < m3 ? m2 : m3;
    if (r2 < r) r = r2;
    for (; i < n; i++) {
        if (p[i] < r) r = p[i];
    }
    return r;
}

static inline double tk_arr_max_f64(int64_t ah, int64_t off, int64_t len) {
    TkArr* a = tk_arr_lookup(ah);
    if (__builtin_expect(!a || off < 0 || len <= 0 || off >= a->len, 0)) return 0.0;
    int64_t n = len < (a->len - off) ? len : (a->len - off);
    const double* p = (const double*)(a->ptr + off);
    double m0 = p[0], m1 = p[0], m2 = p[0], m3 = p[0];
    int64_t i = 0;
    for (; i + 4 <= n; i += 4) {
        double v0 = p[i], v1 = p[i + 1], v2 = p[i + 2], v3 = p[i + 3];
        if (v0 > m0) m0 = v0;
        if (v1 > m1) m1 = v1;
        if (v2 > m2) m2 = v2;
        if (v3 > m3) m3 = v3;
    }
    double r = m0 > m1 ? m0 : m1;
    double r2 = m2 > m3 ? m2 : m3;
    if (r2 > r) r = r2;
    for (; i < n; i++) {
        if (p[i] > r) r = p[i];
    }
    return r;
}

static TK_NOINLINE int64_t tk_arr_unary_f64(
    int64_t dh, int64_t doff, int64_t ah, int64_t aoff, int64_t len, int64_t op
) {
    TkArr* d = tk_arr_lookup(dh);
    TkArr* a = tk_arr_lookup(ah);
    if (__builtin_expect(!d || !a || doff < 0 || aoff < 0 || len <= 0 || doff >= d->len || aoff >= a->len, 0)) return 0LL;
    int64_t n = len;
    if (d->len - doff < n) n = d->len - doff;
    if (a->len - aoff < n) n = a->len - aoff;
    double* pd = (double*)(d->ptr + doff);
    const double* pa = (const double*)(a->ptr + aoff);
    switch (op) {
        case 0: for (int64_t i = 0; i < n; i++) pd[i] = sqrt(pa[i]); break;
        case 1: for (int64_t i = 0; i < n; i++) pd[i] = fabs(pa[i]); break;
        case 2: for (int64_t i = 0; i < n; i++) pd[i] = exp(pa[i]); break;
        case 3: for (int64_t i = 0; i < n; i++) pd[i] = log(pa[i]); break;
        case 4: for (int64_t i = 0; i < n; i++) pd[i] = sin(pa[i]); break;
        case 5: for (int64_t i = 0; i < n; i++) pd[i] = cos(pa[i]); break;
        case 6: for (int64_t i = 0; i < n; i++) pd[i] = -pa[i]; break;
        default: return 0LL;
    }
    return n;
}

static inline int64_t tk_arr_filter_mask_f64(
    int64_t mask_bh, int64_t ah, int64_t off, int64_t len, int64_t cmp_op, double thresh
) {
    TkBuf* mb = tk_buf_lookup(mask_bh);
    TkArr* a = tk_arr_lookup(ah);
    if (__builtin_expect(!mb || !a || off < 0 || len < 0 || off > a->len, 0)) return 0LL;
    int64_t n = len < (a->len - off) ? len : (a->len - off);
    if (n > mb->cap) tk_buf_grow(mb, n);
    uint8_t* dst = mb->ptr;
    const double* p = (const double*)(a->ptr + off);
    int64_t cnt = 0;
    switch (cmp_op) {
        case 0: for (int64_t i = 0; i < n; i++) { uint8_t m = (uint8_t)(p[i] == thresh); dst[i] = m; cnt += m; } break;
        case 1: for (int64_t i = 0; i < n; i++) { uint8_t m = (uint8_t)(p[i] != thresh); dst[i] = m; cnt += m; } break;
        case 2: for (int64_t i = 0; i < n; i++) { uint8_t m = (uint8_t)(p[i] < thresh); dst[i] = m; cnt += m; } break;
        case 3: for (int64_t i = 0; i < n; i++) { uint8_t m = (uint8_t)(p[i] <= thresh); dst[i] = m; cnt += m; } break;
        case 4: for (int64_t i = 0; i < n; i++) { uint8_t m = (uint8_t)(p[i] > thresh); dst[i] = m; cnt += m; } break;
        case 5: for (int64_t i = 0; i < n; i++) { uint8_t m = (uint8_t)(p[i] >= thresh); dst[i] = m; cnt += m; } break;
        default: mb->len = 0; return 0LL;
    }
    mb->len = n;
    return cnt;
}

static TK_NOINLINE int64_t tk_arr_gemm_f64(
    int64_t ch, int64_t ah, int64_t bh, int64_t m, int64_t k, int64_t n, double alpha, double beta
) {
    TkArr* c = tk_arr_lookup(ch);
    TkArr* a = tk_arr_lookup(ah);
    TkArr* b = tk_arr_lookup(bh);
    if (__builtin_expect(!c || !a || !b || m <= 0 || k <= 0 || n <= 0, 0)) return 0LL;
    if (m > a->len / k || k > b->len / n || m > c->len / n) return 0LL;
    double* restrict pc = (double*)c->ptr;
    const double* restrict pa = (const double*)a->ptr;
    const double* restrict pb = (const double*)b->ptr;
    int64_t mn = m * n;
    if (beta == 0.0) {
        memset(pc, 0, (size_t)mn * sizeof(double));
    } else if (beta != 1.0) {
        for (int64_t i = 0; i < mn; i++) pc[i] *= beta;
    }
#ifdef TK_X86_RT_SIMD
    if (m * k * n >= 256) {
        int lvl = tk_x86_simd_level();
        if (lvl >= 2) { tk_arr_gemm_f64_avx512(pc, pa, pb, m, k, n, alpha); return mn; }
        if (lvl == 1) { tk_arr_gemm_f64_avx2(pc, pa, pb, m, k, n, alpha); return mn; }
    }
#endif
    const int64_t BK = 64, BN = 64;
    for (int64_t k0 = 0; k0 < k; k0 += BK) {
        int64_t kmax = (k0 + BK < k) ? (k0 + BK) : k;
        for (int64_t j0 = 0; j0 < n; j0 += BN) {
            int64_t jmax = (j0 + BN < n) ? (j0 + BN) : n;
            for (int64_t i = 0; i < m; i++) {
                double* restrict ci = pc + i * n;
                for (int64_t p = k0; p < kmax; p++) {
                    double aip = pa[i * k + p] * alpha;
                    const double* restrict bp = pb + p * n;
                    int64_t j = j0;
#if defined(__AVX512F__) && (defined(__GNUC__) || defined(__clang__))
                    typedef double tk_v8f64 __attribute__((vector_size(64)));
                    tk_v8f64 va = {aip, aip, aip, aip, aip, aip, aip, aip};
                    for (; j + 8 <= jmax; j += 8) {
                        tk_v8f64 vc, vb;
                        memcpy(&vc, ci + j, 64);
                        memcpy(&vb, bp + j, 64);
                        vc += va * vb;
                        memcpy(ci + j, &vc, 64);
                    }
#elif defined(__AVX2__) && (defined(__GNUC__) || defined(__clang__))
                    typedef double tk_v4f64 __attribute__((vector_size(32)));
                    tk_v4f64 va = {aip, aip, aip, aip};
                    for (; j + 4 <= jmax; j += 4) {
                        tk_v4f64 vc, vb;
                        memcpy(&vc, ci + j, 32);
                        memcpy(&vb, bp + j, 32);
                        vc += va * vb;
                        memcpy(ci + j, &vc, 32);
                    }
#elif (defined(__aarch64__) || defined(__wasm_simd128__)) && (defined(__GNUC__) || defined(__clang__))
                    typedef double tk_v2f64 __attribute__((vector_size(16)));
                    tk_v2f64 va = {aip, aip};
                    for (; j + 2 <= jmax; j += 2) {
                        tk_v2f64 vc, vb;
                        memcpy(&vc, ci + j, 16);
                        memcpy(&vb, bp + j, 16);
                        vc += va * vb;
                        memcpy(ci + j, &vc, 16);
                    }
#endif
                    for (; j < jmax; j++) {
                        ci[j] += aip * bp[j];
                    }
                }
            }
        }
    }
    return mn;
}

static inline int64_t tk_buf_push_f64_bits(int64_t dst_h, int64_t bits) {
    TkBuf* dst = tk_buf_lookup(dst_h);
    if (!dst) return 0;
    double d = 0.0;
    memcpy(&d, &bits, 8);
    if (d != d) {
        if (__builtin_expect(3 > dst->cap - dst->len, 0)) tk_buf_grow(dst, dst->len + 3);
        memcpy(dst->ptr + dst->len, "NaN", 3);
        dst->len += 3;
        return 3;
    }
    char tmp[48];
    int n = snprintf(tmp, sizeof(tmp), "%.15g", d);
    if (n > 0 && (size_t)n < sizeof(tmp)) {
        char* endp = NULL;
        double rt = strtod(tmp, &endp);
        if (rt != d) {
            n = snprintf(tmp, sizeof(tmp), "%.17g", d);
        }
    } else {
        n = snprintf(tmp, sizeof(tmp), "%.17g", d);
    }
    if (n < 0) n = 0;
    if ((size_t)n >= sizeof(tmp)) n = (int)(sizeof(tmp) - 1);
    if (__builtin_expect((int64_t)n > dst->cap - dst->len, 0)) tk_buf_grow(dst, dst->len + (int64_t)n);
    if (n > 0) memcpy(dst->ptr + dst->len, tmp, (size_t)n);
    dst->len += (int64_t)n;
    return (int64_t)n;
}

static inline int64_t tk_buf_push_i64(int64_t dst_h, int64_t v) {
    static const char D2[201] =
        "0001020304050607080910111213141516171819"
        "2021222324252627282930313233343536373839"
        "4041424344454647484950515253545556575859"
        "6061626364656667686970717273747576777879"
        "8081828384858687888990919293949596979899";
    TkBuf* dst = tk_buf_lookup(dst_h);
    if (!dst) return 0;
    if (__builtin_expect(24 > dst->cap - dst->len, 0)) tk_buf_grow(dst, dst->len + 24);
    uint8_t tmp[24];
    int pos = 24;
    uint64_t uv;
    if (v < 0) {
        dst->ptr[dst->len++] = '-';
        uv = (uint64_t)(-(v + 1)) + 1ULL;
    } else {
        uv = (uint64_t)v;
    }
    while (uv >= 100ULL) {
        uint64_t idx = (uv % 100ULL) * 2ULL;
        uv /= 100ULL;
        tmp[--pos] = (uint8_t)D2[idx + 1];
        tmp[--pos] = (uint8_t)D2[idx];
    }
    if (uv >= 10ULL) {
        uint64_t idx = uv * 2ULL;
        tmp[--pos] = (uint8_t)D2[idx + 1];
        tmp[--pos] = (uint8_t)D2[idx];
    } else {
        tmp[--pos] = (uint8_t)('0' + uv);
    }
    int n = 24 - pos;
    memcpy(dst->ptr + dst->len, tmp + pos, (size_t)n);
    dst->len += n;
    return dst->len;
}

static inline int64_t tk_buf_push_hex_u8(int64_t dst_h, int64_t v) {
    static const char HEX[17] = "0123456789abcdef";
    TkBuf* dst = tk_buf_lookup(dst_h);
    if (!dst) return 0;
    if (__builtin_expect(2 > dst->cap - dst->len, 0)) tk_buf_grow(dst, dst->len + 2);
    uint8_t b = (uint8_t)v;
    dst->ptr[dst->len++] = (uint8_t)HEX[b >> 4];
    dst->ptr[dst->len++] = (uint8_t)HEX[b & 0x0f];
    return dst->len;
}

TK_INLINE int64_t tk_buf_read_u32_le(int64_t h, int64_t off) {
    TkBuf* b = tk_buf_lookup(h);
    if (__builtin_expect(b && off >= 0 && b->len >= 4 && off <= b->len - 4, 1)) {
        uint32_t v;
        memcpy(&v, b->ptr + off, 4);
        return (int64_t)(uint64_t)v;
    }
    return 0;
}

TK_INLINE int64_t tk_buf_read_u32_be(int64_t h, int64_t off) {
    TkBuf* b = tk_buf_lookup(h);
    if (__builtin_expect(b && off >= 0 && b->len >= 4 && off <= b->len - 4, 1)) {
        uint32_t v;
        memcpy(&v, b->ptr + off, 4);
        return (int64_t)(uint64_t)__builtin_bswap32(v);
    }
    return 0;
}

TK_INLINE int64_t tk_buf_read_u64_le(int64_t h, int64_t off) {
    TkBuf* b = tk_buf_lookup(h);
    if (__builtin_expect(b && off >= 0 && b->len >= 8 && off <= b->len - 8, 1)) {
        uint64_t v;
        memcpy(&v, b->ptr + off, 8);
        return (int64_t)v;
    }
    return 0;
}

TK_INLINE int64_t tk_buf_write_u32_le(int64_t h, int64_t off, int64_t val) {
    TkBuf* b = tk_buf_lookup(h);
    if (__builtin_expect(b && off >= 0 && b->len >= 4 && off <= b->len - 4, 1)) {
        uint32_t v = (uint32_t)val;
        memcpy(b->ptr + off, &v, 4);
    }
    return 0;
}

TK_INLINE int64_t tk_buf_write_u32_be(int64_t h, int64_t off, int64_t val) {
    TkBuf* b = tk_buf_lookup(h);
    if (__builtin_expect(b && off >= 0 && b->len >= 4 && off <= b->len - 4, 1)) {
        uint32_t v = __builtin_bswap32((uint32_t)val);
        memcpy(b->ptr + off, &v, 4);
    }
    return 0;
}

TK_INLINE int64_t tk_buf_write_u64_le(int64_t h, int64_t off, int64_t val) {
    TkBuf* b = tk_buf_lookup(h);
    if (__builtin_expect(b && off >= 0 && b->len >= 8 && off <= b->len - 8, 1)) {
        uint64_t v = (uint64_t)val;
        memcpy(b->ptr + off, &v, 8);
    }
    return 0;
}

// Zero-header GCC/Clang x86 SIMD vector extensions (avoids parsing 60K+ lines of <immintrin.h>,
// slashing `--release` compile latency by ~150-220 ms while emitting identical AVX-512BW / AVX2 / SSE2 code!).
#if defined(TK_NEED_SIMD) && (defined(__GNUC__) || defined(__clang__))
#if defined(__AVX512BW__)
#define TK_VEC_AVX512 1
typedef char tk_v64i8 __attribute__((vector_size(64)));
typedef char tk_v64i8_u __attribute__((vector_size(64), aligned(1)));
static inline tk_v64i8 tk_v64_splat(uint8_t b) { return (tk_v64i8){0} + (char)b; }
static inline uint64_t tk_v64_cmpeq(const uint8_t* p, tk_v64i8 v) {
    tk_v64i8 c = *(const tk_v64i8_u*)p;
    return (uint64_t)__builtin_ia32_cmpb512_mask(c, v, 0, (uint64_t)-1);
}
static inline uint64_t tk_v64_cmpeq3(const uint8_t* p, tk_v64i8 v0, tk_v64i8 v1, tk_v64i8 v2) {
    tk_v64i8 c = *(const tk_v64i8_u*)p;
    return (uint64_t)__builtin_ia32_cmpb512_mask(c, v0, 0, (uint64_t)-1)
         | (uint64_t)__builtin_ia32_cmpb512_mask(c, v1, 0, (uint64_t)-1)
         | (uint64_t)__builtin_ia32_cmpb512_mask(c, v2, 0, (uint64_t)-1);
}
#endif
#if defined(__AVX2__)
#define TK_VEC_AVX2 1
typedef char tk_v32i8 __attribute__((vector_size(32)));
typedef char tk_v32i8_u __attribute__((vector_size(32), aligned(1)));
static inline tk_v32i8 tk_v32_splat(uint8_t b) { return (tk_v32i8){0} + (char)b; }
static inline uint32_t tk_v32_cmpeq(const uint8_t* p, tk_v32i8 v) {
    tk_v32i8 c = *(const tk_v32i8_u*)p;
    return (uint32_t)__builtin_ia32_pmovmskb256(c == v);
}
static inline uint32_t tk_v32_cmpeq3(const uint8_t* p, tk_v32i8 v0, tk_v32i8 v1, tk_v32i8 v2) {
    tk_v32i8 c = *(const tk_v32i8_u*)p;
    return (uint32_t)__builtin_ia32_pmovmskb256((c == v0) | (c == v1) | (c == v2));
}
#endif
#if defined(__SSE2__)
#define TK_VEC_SSE2 1
typedef char tk_v16i8 __attribute__((vector_size(16)));
typedef char tk_v16i8_u __attribute__((vector_size(16), aligned(1)));
static inline tk_v16i8 tk_v16_splat(uint8_t b) { return (tk_v16i8){0} + (char)b; }
static inline uint32_t tk_v16_cmpeq(const uint8_t* p, tk_v16i8 v) {
    tk_v16i8 c = *(const tk_v16i8_u*)p;
    return (uint32_t)__builtin_ia32_pmovmskb128(c == v);
}
static inline uint32_t tk_v16_cmpeq3(const uint8_t* p, tk_v16i8 v0, tk_v16i8 v1, tk_v16i8 v2) {
    tk_v16i8 c = *(const tk_v16i8_u*)p;
    return (uint32_t)__builtin_ia32_pmovmskb128((c == v0) | (c == v1) | (c == v2));
}
#elif defined(__aarch64__) || defined(__wasm_simd128__)
#define TK_VEC_128 1
typedef uint8_t tk_v16u8 __attribute__((vector_size(16)));
typedef uint8_t tk_v16u8_u __attribute__((vector_size(16), aligned(1)));
typedef signed char tk_v16i8 __attribute__((vector_size(16)));
static inline tk_v16u8 tk_v16u_splat(uint8_t b) { return (tk_v16u8){0} + b; }
static inline uint32_t tk_v16u_movemask(tk_v16u8 eq) {
#if defined(__wasm_simd128__) && defined(__clang__)
    return (uint32_t)__builtin_wasm_bitmask_i8x16((tk_v16i8)eq);
#else
    const tk_v16u8 bits = {1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128};
    tk_v16u8 m = eq & bits;
    uint8_t a[16];
    memcpy(a, &m, 16);
    uint32_t lo = (uint32_t)(a[0] | a[1] | a[2] | a[3] | a[4] | a[5] | a[6] | a[7]);
    uint32_t hi = (uint32_t)(a[8] | a[9] | a[10] | a[11] | a[12] | a[13] | a[14] | a[15]);
    return lo | (hi << 8);
#endif
}
static inline uint32_t tk_v16u_cmpeq(const uint8_t* p, tk_v16u8 v) {
    tk_v16u8 c = *(const tk_v16u8_u*)p;
    return tk_v16u_movemask(c == v);
}
static inline uint32_t tk_v16u_cmpeq3(const uint8_t* p, tk_v16u8 v0, tk_v16u8 v1, tk_v16u8 v2) {
    tk_v16u8 c = *(const tk_v16u8_u*)p;
    return tk_v16u_movemask((c == v0) | (c == v1) | (c == v2));
}
#endif
#endif

// ============================================================================
// Zero-Header SIMD Byte Transforms (to_lower, to_upper, xor_mask, is_ascii, utf8)
// ============================================================================

static inline int64_t tk_buf_to_lower(int64_t h, int64_t off, int64_t len) {
    TkBuf* b = tk_buf_lookup(h);
    if (__builtin_expect(!b || off < 0 || len <= 0 || off >= b->len, 0)) return 0LL;
    int64_t avail = b->len - off;
    int64_t n = len < avail ? len : avail;
    uint8_t* p = b->ptr + off;
#ifdef TK_X86_RT_SIMD
    if (n >= 64) {
        int lvl = tk_x86_simd_level();
        if (lvl >= 2) { tk_buf_case_avx512(p, n, (uint8_t)'A'); return n; }
        if (lvl == 1) { tk_buf_case_avx2(p, n, (uint8_t)'A'); return n; }
    }
#endif
    int64_t i = 0;
#if defined(__AVX512BW__) && (defined(__GNUC__) || defined(__clang__))
    typedef uint8_t tk_v64u8 __attribute__((vector_size(64)));
    tk_v64u8 vA = (tk_v64u8){0} + (uint8_t)'A';
    tk_v64u8 v26 = (tk_v64u8){0} + (uint8_t)26;
    tk_v64u8 v20 = (tk_v64u8){0} + (uint8_t)0x20;
    for (; i + 64 <= n; i += 64) {
        tk_v64u8 c;
        memcpy(&c, p + i, 64);
        tk_v64u8 mask = ((tk_v64u8)(c - vA) < v26) & v20;
        c ^= mask;
        memcpy(p + i, &c, 64);
    }
#elif defined(__AVX2__) && (defined(__GNUC__) || defined(__clang__))
    typedef uint8_t tk_v32u8 __attribute__((vector_size(32)));
    tk_v32u8 vA = (tk_v32u8){0} + (uint8_t)'A';
    tk_v32u8 v26 = (tk_v32u8){0} + (uint8_t)26;
    tk_v32u8 v20 = (tk_v32u8){0} + (uint8_t)0x20;
    for (; i + 32 <= n; i += 32) {
        tk_v32u8 c;
        memcpy(&c, p + i, 32);
        tk_v32u8 mask = ((tk_v32u8)(c - vA) < v26) & v20;
        c ^= mask;
        memcpy(p + i, &c, 32);
    }
#elif (defined(__SSE2__) || defined(__aarch64__) || defined(__wasm_simd128__)) && (defined(__GNUC__) || defined(__clang__))
    typedef uint8_t tk_v16u8_t __attribute__((vector_size(16)));
    tk_v16u8_t vA = (tk_v16u8_t){0} + (uint8_t)'A';
    tk_v16u8_t v26 = (tk_v16u8_t){0} + (uint8_t)26;
    tk_v16u8_t v20 = (tk_v16u8_t){0} + (uint8_t)0x20;
    for (; i + 16 <= n; i += 16) {
        tk_v16u8_t c;
        memcpy(&c, p + i, 16);
        tk_v16u8_t mask = ((tk_v16u8_t)(c - vA) < v26) & v20;
        c ^= mask;
        memcpy(p + i, &c, 16);
    }
#endif
    for (; i < n; i++) {
        uint8_t c = p[i];
        if ((uint8_t)(c - 'A') < 26U) p[i] = c | 0x20U;
    }
    return n;
}

static inline int64_t tk_buf_to_upper(int64_t h, int64_t off, int64_t len) {
    TkBuf* b = tk_buf_lookup(h);
    if (__builtin_expect(!b || off < 0 || len <= 0 || off >= b->len, 0)) return 0LL;
    int64_t avail = b->len - off;
    int64_t n = len < avail ? len : avail;
    uint8_t* p = b->ptr + off;
#ifdef TK_X86_RT_SIMD
    if (n >= 64) {
        int lvl = tk_x86_simd_level();
        if (lvl >= 2) { tk_buf_case_avx512(p, n, (uint8_t)'a'); return n; }
        if (lvl == 1) { tk_buf_case_avx2(p, n, (uint8_t)'a'); return n; }
    }
#endif
    int64_t i = 0;
#if defined(__AVX512BW__) && (defined(__GNUC__) || defined(__clang__))
    typedef uint8_t tk_v64u8 __attribute__((vector_size(64)));
    tk_v64u8 va = (tk_v64u8){0} + (uint8_t)'a';
    tk_v64u8 v26 = (tk_v64u8){0} + (uint8_t)26;
    tk_v64u8 v20 = (tk_v64u8){0} + (uint8_t)0x20;
    for (; i + 64 <= n; i += 64) {
        tk_v64u8 c;
        memcpy(&c, p + i, 64);
        tk_v64u8 mask = ((tk_v64u8)(c - va) < v26) & v20;
        c ^= mask;
        memcpy(p + i, &c, 64);
    }
#elif defined(__AVX2__) && (defined(__GNUC__) || defined(__clang__))
    typedef uint8_t tk_v32u8 __attribute__((vector_size(32)));
    tk_v32u8 va = (tk_v32u8){0} + (uint8_t)'a';
    tk_v32u8 v26 = (tk_v32u8){0} + (uint8_t)26;
    tk_v32u8 v20 = (tk_v32u8){0} + (uint8_t)0x20;
    for (; i + 32 <= n; i += 32) {
        tk_v32u8 c;
        memcpy(&c, p + i, 32);
        tk_v32u8 mask = ((tk_v32u8)(c - va) < v26) & v20;
        c ^= mask;
        memcpy(p + i, &c, 32);
    }
#elif (defined(__SSE2__) || defined(__aarch64__) || defined(__wasm_simd128__)) && (defined(__GNUC__) || defined(__clang__))
    typedef uint8_t tk_v16u8_t __attribute__((vector_size(16)));
    tk_v16u8_t va = (tk_v16u8_t){0} + (uint8_t)'a';
    tk_v16u8_t v26 = (tk_v16u8_t){0} + (uint8_t)26;
    tk_v16u8_t v20 = (tk_v16u8_t){0} + (uint8_t)0x20;
    for (; i + 16 <= n; i += 16) {
        tk_v16u8_t c;
        memcpy(&c, p + i, 16);
        tk_v16u8_t mask = ((tk_v16u8_t)(c - va) < v26) & v20;
        c ^= mask;
        memcpy(p + i, &c, 16);
    }
#endif
    for (; i < n; i++) {
        uint8_t c = p[i];
        if ((uint8_t)(c - 'a') < 26U) p[i] = c & (uint8_t)~0x20U;
    }
    return n;
}

static inline int64_t tk_buf_xor_mask(int64_t h, int64_t off, int64_t len, int64_t mask_u32) {
    TkBuf* b = tk_buf_lookup(h);
    if (__builtin_expect(!b || off < 0 || len <= 0 || off >= b->len, 0)) return 0LL;
    int64_t avail = b->len - off;
    int64_t n = len < avail ? len : avail;
    uint8_t* p = b->ptr + off;
    uint32_t m32 = (uint32_t)mask_u32;
#ifdef TK_X86_RT_SIMD
    if (n >= 64) {
        int lvl = tk_x86_simd_level();
        if (lvl >= 2) { tk_buf_xor_avx512(p, n, m32); return n; }
        if (lvl == 1) { tk_buf_xor_avx2(p, n, m32); return n; }
    }
#endif
    uint8_t mb[4] = {
        (uint8_t)(m32 & 0xFFU),
        (uint8_t)((m32 >> 8) & 0xFFU),
        (uint8_t)((m32 >> 16) & 0xFFU),
        (uint8_t)((m32 >> 24) & 0xFFU)
    };
    int64_t i = 0;
#if defined(__AVX512F__) && (defined(__GNUC__) || defined(__clang__))
    typedef uint32_t tk_v16u32 __attribute__((vector_size(64)));
    tk_v16u32 vm = {m32,m32,m32,m32,m32,m32,m32,m32,m32,m32,m32,m32,m32,m32,m32,m32};
    for (; i + 64 <= n; i += 64) {
        tk_v16u32 c;
        memcpy(&c, p + i, 64);
        c ^= vm;
        memcpy(p + i, &c, 64);
    }
#elif defined(__AVX2__) && (defined(__GNUC__) || defined(__clang__))
    typedef uint32_t tk_v8u32 __attribute__((vector_size(32)));
    tk_v8u32 vm = {m32,m32,m32,m32,m32,m32,m32,m32};
    for (; i + 32 <= n; i += 32) {
        tk_v8u32 c;
        memcpy(&c, p + i, 32);
        c ^= vm;
        memcpy(p + i, &c, 32);
    }
#elif (defined(__SSE2__) || defined(__aarch64__) || defined(__wasm_simd128__)) && (defined(__GNUC__) || defined(__clang__))
    typedef uint32_t tk_v4u32 __attribute__((vector_size(16)));
    tk_v4u32 vm = {m32,m32,m32,m32};
    for (; i + 16 <= n; i += 16) {
        tk_v4u32 c;
        memcpy(&c, p + i, 16);
        c ^= vm;
        memcpy(p + i, &c, 16);
    }
#endif
    uint64_t m64 = ((uint64_t)m32 << 32) | (uint64_t)m32;
    for (; i + 8 <= n; i += 8) {
        uint64_t w;
        memcpy(&w, p + i, 8);
        w ^= m64;
        memcpy(p + i, &w, 8);
    }
    for (; i < n; i++) p[i] ^= mb[i & 3];
    return n;
}

static inline int64_t tk_buf_is_ascii_raw(const uint8_t* p, int64_t n) {
#ifdef TK_X86_RT_SIMD
    if (n >= 64) {
        int lvl = tk_x86_simd_level();
        if (lvl >= 2) return tk_buf_is_ascii_avx512(p, n);
        if (lvl == 1) return tk_buf_is_ascii_avx2(p, n);
    }
#endif
    int64_t i = 0;
#if defined(__AVX512F__) && (defined(__GNUC__) || defined(__clang__))
    typedef uint64_t tk_v8u64 __attribute__((vector_size(64)));
    tk_v8u64 acc = {0};
    for (; i + 64 <= n; i += 64) {
        tk_v8u64 c;
        memcpy(&c, p + i, 64);
        acc |= c;
    }
    uint64_t lanes[8];
    memcpy(lanes, &acc, 64);
    uint64_t hi = (lanes[0] | lanes[1] | lanes[2] | lanes[3] | lanes[4] | lanes[5] | lanes[6] | lanes[7]) & 0x8080808080808080ULL;
    if (hi != 0ULL) return 0LL;
#elif defined(__AVX2__) && (defined(__GNUC__) || defined(__clang__))
    typedef uint64_t tk_v4u64 __attribute__((vector_size(32)));
    tk_v4u64 acc = {0};
    for (; i + 32 <= n; i += 32) {
        tk_v4u64 c;
        memcpy(&c, p + i, 32);
        acc |= c;
    }
    uint64_t lanes[4];
    memcpy(lanes, &acc, 32);
    uint64_t hi = (lanes[0] | lanes[1] | lanes[2] | lanes[3]) & 0x8080808080808080ULL;
    if (hi != 0ULL) return 0LL;
#endif
    uint64_t wacc = 0ULL;
    for (; i + 8 <= n; i += 8) {
        uint64_t w;
        memcpy(&w, p + i, 8);
        wacc |= w;
    }
    if ((wacc & 0x8080808080808080ULL) != 0ULL) return 0LL;
    for (; i < n; i++) {
        if ((p[i] & 0x80U) != 0U) return 0LL;
    }
    return 1LL;
}

static inline int64_t tk_buf_is_ascii(int64_t h, int64_t off, int64_t len) {
    TkBuf* b = tk_buf_lookup(h);
    if (__builtin_expect(!b || off < 0 || len < 0 || off > b->len, 0)) return 0LL;
    int64_t avail = b->len - off;
    int64_t n = len < avail ? len : avail;
    return tk_buf_is_ascii_raw(b->ptr + off, n);
}

static inline int64_t tk_buf_utf8_validate(int64_t h, int64_t off, int64_t len) {
    TkBuf* b = tk_buf_lookup(h);
    if (__builtin_expect(!b || off < 0 || len < 0 || off > b->len, 0)) return 0LL;
    int64_t avail = b->len - off;
    int64_t n = len < avail ? len : avail;
    const uint8_t* p = b->ptr + off;
    int64_t i = 0;
    while (i < n) {
        while (i + 64 <= n && tk_buf_is_ascii_raw(p + i, 64)) i += 64;
        while (i + 8 <= n) {
            uint64_t w;
            memcpy(&w, p + i, 8);
            if ((w & 0x8080808080808080ULL) != 0ULL) break;
            i += 8;
        }
        if (i >= n) break;
        uint8_t c0 = p[i];
        if (c0 < 0x80U) { i++; continue; }
        if (c0 >= 0xC2U && c0 <= 0xDFU) {
            if (i + 1 >= n || (p[i + 1] & 0xC0U) != 0x80U) return 0LL;
            i += 2;
        } else if (c0 == 0xE0U) {
            if (i + 2 >= n || p[i + 1] < 0xA0U || p[i + 1] > 0xBFU || (p[i + 2] & 0xC0U) != 0x80U) return 0LL;
            i += 3;
        } else if ((c0 >= 0xE1U && c0 <= 0xECU) || (c0 >= 0xEEU && c0 <= 0xEFU)) {
            if (i + 2 >= n || (p[i + 1] & 0xC0U) != 0x80U || (p[i + 2] & 0xC0U) != 0x80U) return 0LL;
            i += 3;
        } else if (c0 == 0xEDU) {
            if (i + 2 >= n || p[i + 1] < 0x80U || p[i + 1] > 0x9FU || (p[i + 2] & 0xC0U) != 0x80U) return 0LL;
            i += 3;
        } else if (c0 == 0xF0U) {
            if (i + 3 >= n || p[i + 1] < 0x90U || p[i + 1] > 0xBFU || (p[i + 2] & 0xC0U) != 0x80U || (p[i + 3] & 0xC0U) != 0x80U) return 0LL;
            i += 4;
        } else if (c0 >= 0xF1U && c0 <= 0xF3U) {
            if (i + 3 >= n || (p[i + 1] & 0xC0U) != 0x80U || (p[i + 2] & 0xC0U) != 0x80U || (p[i + 3] & 0xC0U) != 0x80U) return 0LL;
            i += 4;
        } else if (c0 == 0xF4U) {
            if (i + 3 >= n || p[i + 1] < 0x80U || p[i + 1] > 0x8FU || (p[i + 2] & 0xC0U) != 0x80U || (p[i + 3] & 0xC0U) != 0x80U) return 0LL;
            i += 4;
        } else {
            return 0LL;
        }
    }
    return 1LL;
}

static inline int64_t tk_buf_find_byte_range(int64_t h, int64_t needle, int64_t start, int64_t end) {
    TkBuf* b = tk_buf_lookup(h);
    if (!b) return -1;
    if (start < 0) start = 0;
    int64_t n = end < b->len ? end : b->len;
    if (start >= n) return -1;
    const uint8_t* p = b->ptr;
    uint8_t nd = (uint8_t)needle;
    int64_t i = start;
#if defined(TK_VEC_AVX512)
    tk_v64i8 vnd512 = tk_v64_splat(nd);
    for (; i + 64 <= n; i += 64) {
        uint64_t m = tk_v64_cmpeq(p + i, vnd512);
        if (m) return i + __builtin_ctzll(m);
    }
#elif defined(TK_VEC_AVX2)
    tk_v32i8 vnd256 = tk_v32_splat(nd);
    for (; i + 32 <= n; i += 32) {
        uint32_t m = tk_v32_cmpeq(p + i, vnd256);
        if (m) return i + __builtin_ctz(m);
    }
#elif defined(TK_VEC_SSE2)
    tk_v16i8 vnd128 = tk_v16_splat(nd);
    for (; i + 16 <= n; i += 16) {
        uint32_t m = tk_v16_cmpeq(p + i, vnd128);
        if (m) return i + __builtin_ctz(m);
    }
#elif defined(TK_VEC_128)
    tk_v16u8 vnd128 = tk_v16u_splat(nd);
    for (; i + 16 <= n; i += 16) {
        uint32_t m = tk_v16u_cmpeq(p + i, vnd128);
        if (m) return i + __builtin_ctz(m);
    }
#endif
    const void* hit = memchr(p + i, (int)nd, (size_t)(n - i));
    return hit ? (int64_t)((const uint8_t*)hit - p) : -1;
}

static inline int64_t tk_buf_find_byte(int64_t h, int64_t needle, int64_t start) {
    TkBuf* b = tk_buf_lookup(h);
    if (!b) return -1;
    if (start < 0) start = 0;
    if (start >= b->len) return -1;
    const uint8_t* p = b->ptr;
    int64_t n = b->len;
    uint8_t nd = (uint8_t)needle;
    int64_t i = start;
#if defined(TK_VEC_AVX512)
    tk_v64i8 vnd512 = tk_v64_splat(nd);
    for (; i + 64 <= n; i += 64) {
        uint64_t m = tk_v64_cmpeq(p + i, vnd512);
        if (m) return i + __builtin_ctzll(m);
    }
#elif defined(TK_VEC_AVX2)
    tk_v32i8 vnd256 = tk_v32_splat(nd);
    for (; i + 32 <= n; i += 32) {
        uint32_t m = tk_v32_cmpeq(p + i, vnd256);
        if (m) return i + __builtin_ctz(m);
    }
#elif defined(TK_VEC_SSE2)
    tk_v16i8 vnd128 = tk_v16_splat(nd);
    for (; i + 16 <= n; i += 16) {
        uint32_t m = tk_v16_cmpeq(p + i, vnd128);
        if (m) return i + __builtin_ctz(m);
    }
#elif defined(TK_VEC_128)
    tk_v16u8 vnd128 = tk_v16u_splat(nd);
    for (; i + 16 <= n; i += 16) {
        uint32_t m = tk_v16u_cmpeq(p + i, vnd128);
        if (m) return i + __builtin_ctz(m);
    }
#endif
    const void* hit = memchr(p + i, (int)nd, (size_t)(n - i));
    return hit ? (int64_t)((const uint8_t*)hit - p) : -1;
}

static inline int64_t tk_find_any3_bytes(const uint8_t* p, int64_t n, int64_t start, uint8_t b0, uint8_t b1, uint8_t b2) {
    if (!p || start < 0 || start >= n) return -1;
    int64_t i = start;
#if defined(TK_VEC_AVX512)
    tk_v64i8 v0 = tk_v64_splat(b0);
    tk_v64i8 v1 = tk_v64_splat(b1);
    tk_v64i8 v2 = tk_v64_splat(b2);
    for (; i + 64 <= n; i += 64) {
        uint64_t m = tk_v64_cmpeq3(p + i, v0, v1, v2);
        if (m) return i + __builtin_ctzll(m);
    }
#elif defined(TK_VEC_AVX2)
    tk_v32i8 v0 = tk_v32_splat(b0);
    tk_v32i8 v1 = tk_v32_splat(b1);
    tk_v32i8 v2 = tk_v32_splat(b2);
    for (; i + 32 <= n; i += 32) {
        uint32_t m = tk_v32_cmpeq3(p + i, v0, v1, v2);
        if (m) return i + __builtin_ctz(m);
    }
#elif defined(TK_VEC_SSE2)
    tk_v16i8 v0 = tk_v16_splat(b0);
    tk_v16i8 v1 = tk_v16_splat(b1);
    tk_v16i8 v2 = tk_v16_splat(b2);
    for (; i + 16 <= n; i += 16) {
        uint32_t m = tk_v16_cmpeq3(p + i, v0, v1, v2);
        if (m) return i + __builtin_ctz(m);
    }
#endif
    for (; i < n; i++) {
        uint8_t c = p[i];
        if (c == b0 || c == b1 || c == b2) return i;
    }
    return -1;
}

static inline int64_t tk_buf_find_any3(int64_t h, int64_t b0, int64_t b1, int64_t b2, int64_t start) {
    TkBuf* b = tk_buf_lookup(h);
    if (!b) return -1;
    if (start < 0) start = 0;
    return tk_find_any3_bytes(b->ptr, b->len, start, (uint8_t)b0, (uint8_t)b1, (uint8_t)b2);
}

static inline int64_t tk_buf_rfind_byte(int64_t h, int64_t needle, int64_t end_excl) {
    TkBuf* b = tk_buf_lookup(h);
    if (!b) return -1;
    if (end_excl > b->len) end_excl = b->len;
    if (end_excl <= 0) return -1;
    uint8_t nd = (uint8_t)needle;
    const uint8_t* p = b->ptr;
    int64_t i = end_excl;
    uint64_t spread = (uint64_t)nd * 0x0101010101010101ULL;
    while (i >= 8) {
        i -= 8;
        uint64_t w;
        memcpy(&w, p + i, 8);
        uint64_t x = w ^ spread;
        uint64_t m = (x - 0x0101010101010101ULL) & ~x & 0x8080808080808080ULL;
        if (m) {
            int tz = __builtin_clzll(m);
            return i + (7 - (tz >> 3));
        }
    }
    while (i > 0) {
        i--;
        if (p[i] == nd) return i;
    }
    return -1;
}

static inline int64_t tk_buf_count_byte(int64_t h, int64_t needle) {
    TkBuf* b = tk_buf_lookup(h);
    if (!b) return 0;
    const uint8_t* restrict p = b->ptr;
    int64_t n = b->len;
    uint8_t nd = (uint8_t)needle;
    int64_t cnt = 0;
    int64_t i = 0;
#if defined(TK_VEC_AVX512)
    tk_v64i8 vnd512 = tk_v64_splat(nd);
    for (; i + 256 <= n; i += 256) {
        uint64_t m0 = tk_v64_cmpeq(p + i, vnd512);
        uint64_t m1 = tk_v64_cmpeq(p + i + 64, vnd512);
        uint64_t m2 = tk_v64_cmpeq(p + i + 128, vnd512);
        uint64_t m3 = tk_v64_cmpeq(p + i + 192, vnd512);
        cnt += __builtin_popcountll(m0)
             + __builtin_popcountll(m1)
             + __builtin_popcountll(m2)
             + __builtin_popcountll(m3);
    }
    for (; i + 64 <= n; i += 64) {
        uint64_t m = tk_v64_cmpeq(p + i, vnd512);
        cnt += __builtin_popcountll(m);
    }
#elif defined(TK_VEC_AVX2)
    tk_v32i8 vnd = tk_v32_splat(nd);
    for (; i + 32 <= n; i += 32) {
        uint32_t mask = tk_v32_cmpeq(p + i, vnd);
        cnt += __builtin_popcount(mask);
    }
#elif defined(TK_VEC_128)
    tk_v16u8 vnd128 = tk_v16u_splat(nd);
    for (; i + 16 <= n; i += 16) {
        uint32_t mask = tk_v16u_cmpeq(p + i, vnd128);
        cnt += __builtin_popcount(mask);
    }
#endif
    uint64_t spread = (uint64_t)nd * 0x0101010101010101ULL;
    for (; i + 8 <= n; i += 8) {
        uint64_t w;
        memcpy(&w, p + i, 8);
        uint64_t x = w ^ spread;
        uint64_t m = ((x - 0x0101010101010101ULL) & ~x & 0x8080808080808080ULL) >> 7;
        cnt += (int64_t)((m * 0x0101010101010101ULL) >> 56);
    }
    for (; i < n; i++) {
        cnt += (p[i] == nd);
    }
    return cnt;
}

static inline uint64_t tk_wymix(uint64_t a, uint64_t b) {
    __uint128_t r = (__uint128_t)a * (__uint128_t)b;
    return (uint64_t)r ^ (uint64_t)(r >> 64);
}

static inline uint64_t tk_read_u64_le(const uint8_t* p) {
    uint64_t v;
    memcpy(&v, p, 8);
    return v;
}

static inline uint64_t tk_read_u32_le(const uint8_t* p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return (uint64_t)v;
}

static inline int64_t tk_buf_hash_fnv64(int64_t h, int64_t off, int64_t len) {
    TkBuf* b = tk_buf_lookup(h);
    if (__builtin_expect(!b || off < 0 || len <= 0 || off >= b->len, 0)) {
        return (int64_t)14695981039346656037ULL;
    }
    int64_t avail = b->len - off;
    int64_t n = len < avail ? len : avail;
    const uint8_t* p = b->ptr + off;
    uint64_t hash = 14695981039346656037ULL;
    for (int64_t i = 0; i < n; i++) {
        hash ^= (uint64_t)p[i];
        hash *= 1099511628211ULL;
    }
    return (int64_t)hash;
}

static inline int64_t tk_buf_hash_wyhash(int64_t h, int64_t off, int64_t len) {
    const uint64_t s0 = 0xa0761d6478bd642fULL;
    const uint64_t s1 = 0xe7037ed1a0b428dbULL;
    const uint64_t s2 = 0x8ebc6af09c88c6e3ULL;
    const uint64_t s3 = 0x589965cc75374cc3ULL;
    TkBuf* b = tk_buf_lookup(h);
    int64_t n = 0;
    const uint8_t* p = NULL;
    if (__builtin_expect(b && off >= 0 && len > 0 && off < b->len, 1)) {
        int64_t avail = b->len - off;
        n = len < avail ? len : avail;
        p = b->ptr + off;
    }
    uint64_t seed = s0 ^ tk_wymix(s0, s1);
    uint64_t a = 0, b2 = 0;
    if (__builtin_expect(n <= 16, 1)) {
        if (n >= 4) {
            a = (tk_read_u32_le(p) << 32) | tk_read_u32_le(p + ((n >> 3) << 2));
            b2 = (tk_read_u32_le(p + n - 4) << 32) | tk_read_u32_le(p + n - 4 - ((n >> 3) << 2));
        } else if (n > 0) {
            a = (((uint64_t)p[0]) << 16) | (((uint64_t)p[n >> 1]) << 8) | (uint64_t)p[n - 1];
            b2 = 0;
        }
    } else {
        int64_t i = n;
        const uint8_t* q = p;
        if (i > 48) {
            uint64_t see1 = seed, see2 = seed;
            do {
                seed = tk_wymix(tk_read_u64_le(q) ^ s1, tk_read_u64_le(q + 8) ^ seed);
                see1 = tk_wymix(tk_read_u64_le(q + 16) ^ s2, tk_read_u64_le(q + 24) ^ see1);
                see2 = tk_wymix(tk_read_u64_le(q + 32) ^ s3, tk_read_u64_le(q + 40) ^ see2);
                q += 48;
                i -= 48;
            } while (i > 48);
            seed ^= see1 ^ see2;
        }
        while (i > 16) {
            seed = tk_wymix(tk_read_u64_le(q) ^ s1, tk_read_u64_le(q + 8) ^ seed);
            q += 16;
            i -= 16;
        }
        a = tk_read_u64_le(p + n - 16);
        b2 = tk_read_u64_le(p + n - 8);
    }
    return (int64_t)tk_wymix(s1 ^ (uint64_t)n, tk_wymix(a ^ s1, b2 ^ seed));
}

#ifdef TK_NEED_CRC32
#if defined(__PCLMUL__) && defined(__SSE4_1__)
#include <emmintrin.h>
#include <smmintrin.h>
#include <wmmintrin.h>
#define TK_HAS_PCLMUL_H 1
#endif
// --- Hardware PCLMULQDQ (64 B/iter, 15+ GB/s) + Portable Slice-by-8 IEEE 802.3 CRC32 ---
TK_GLOBAL_NOINIT(uint32_t tk_crc32_s8[8][256]);
#ifdef TK_MT
TK_GLOBAL(_Atomic int tk_crc32_s8_state, 0);
static TK_NOINLINE void tk_crc32_init_s8(void) {
    int expected = 0;
    if (atomic_compare_exchange_strong_explicit(&tk_crc32_s8_state, &expected, 1, memory_order_acq_rel, memory_order_acquire)) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++) c = (c & 1U) ? ((c >> 1) ^ 0xEDB88320U) : (c >> 1);
            tk_crc32_s8[0][i] = c;
        }
        for (int t = 1; t < 8; t++) {
            for (uint32_t i = 0; i < 256; i++) {
                uint32_t prev = tk_crc32_s8[t - 1][i];
                tk_crc32_s8[t][i] = (prev >> 8) ^ tk_crc32_s8[0][prev & 0xFFU];
            }
        }
        atomic_store_explicit(&tk_crc32_s8_state, 2, memory_order_release);
    } else {
        while (atomic_load_explicit(&tk_crc32_s8_state, memory_order_acquire) != 2) {
        }
    }
}
static inline int tk_crc32_is_ready(void) {
    return atomic_load_explicit(&tk_crc32_s8_state, memory_order_acquire) == 2;
}
#else
TK_GLOBAL(int tk_crc32_s8_ready, 0);
static TK_NOINLINE void tk_crc32_init_s8(void) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++) c = (c & 1U) ? ((c >> 1) ^ 0xEDB88320U) : (c >> 1);
        tk_crc32_s8[0][i] = c;
    }
    for (int t = 1; t < 8; t++) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t prev = tk_crc32_s8[t - 1][i];
            tk_crc32_s8[t][i] = (prev >> 8) ^ tk_crc32_s8[0][prev & 0xFFU];
        }
    }
    tk_crc32_s8_ready = 1;
}
static inline int tk_crc32_is_ready(void) { return tk_crc32_s8_ready; }
#endif

#if defined(TK_HAS_PCLMUL_H) && defined(__PCLMUL__) && defined(__SSE4_1__)
static inline uint32_t tk_crc32_pclmul(uint32_t crc, const uint8_t* p, size_t n, size_t* out_consumed) {
    const __m128i k1k2 = _mm_set_epi64x((long long)0x1c6e41596ULL, (long long)0x154442bd4ULL);
    const __m128i k3k4 = _mm_set_epi64x((long long)0x0ccaa009eULL, (long long)0x1751997d0ULL);
    const __m128i k5k0 = _mm_set_epi64x(0LL, (long long)0x163cd6124ULL);
    const __m128i poly_mu = _mm_set_epi64x((long long)0x1f7011641ULL, (long long)0x1db710641ULL);
    const __m128i mask32 = _mm_set_epi32(0, 0, 0, -1);

    size_t i = 0;
    __m128i x0;
    if (n >= 64) {
        x0 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(p)), _mm_cvtsi32_si128((int)crc));
        __m128i x1 = _mm_loadu_si128((const __m128i*)(p + 16));
        __m128i x2 = _mm_loadu_si128((const __m128i*)(p + 32));
        __m128i x3 = _mm_loadu_si128((const __m128i*)(p + 48));
        i = 64;
        while (i + 64 <= n) {
            __m128i y0 = _mm_loadu_si128((const __m128i*)(p + i));
            __m128i y1 = _mm_loadu_si128((const __m128i*)(p + i + 16));
            __m128i y2 = _mm_loadu_si128((const __m128i*)(p + i + 32));
            __m128i y3 = _mm_loadu_si128((const __m128i*)(p + i + 48));
            x0 = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x0, k1k2, 0x00), _mm_clmulepi64_si128(x0, k1k2, 0x11)), y0);
            x1 = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x1, k1k2, 0x00), _mm_clmulepi64_si128(x1, k1k2, 0x11)), y1);
            x2 = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x2, k1k2, 0x00), _mm_clmulepi64_si128(x2, k1k2, 0x11)), y2);
            x3 = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x3, k1k2, 0x00), _mm_clmulepi64_si128(x3, k1k2, 0x11)), y3);
            i += 64;
        }
        // Fold 4 lanes -> 1 lane (128 bits)
        x1 = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x0, k3k4, 0x00), _mm_clmulepi64_si128(x0, k3k4, 0x11)), x1);
        x2 = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x1, k3k4, 0x00), _mm_clmulepi64_si128(x1, k3k4, 0x11)), x2);
        x0 = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x2, k3k4, 0x00), _mm_clmulepi64_si128(x2, k3k4, 0x11)), x3);
    } else {
        x0 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(p)), _mm_cvtsi32_si128((int)crc));
        i = 16;
    }
    while (i + 16 <= n) {
        __m128i y = _mm_loadu_si128((const __m128i*)(p + i));
        x0 = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x0, k3k4, 0x00), _mm_clmulepi64_si128(x0, k3k4, 0x11)), y);
        i += 16;
    }
    // Fold 128 bits -> 64 bits -> Barrett reduce to 32 bits
    __m128i r1 = _mm_xor_si128(_mm_clmulepi64_si128(x0, k3k4, 0x10), _mm_srli_si128(x0, 8));
    __m128i r2 = _mm_xor_si128(_mm_clmulepi64_si128(_mm_and_si128(r1, mask32), k5k0, 0x00), _mm_srli_si128(r1, 4));
    __m128i b1 = _mm_clmulepi64_si128(_mm_and_si128(r2, mask32), poly_mu, 0x10);
    __m128i b2 = _mm_clmulepi64_si128(_mm_and_si128(b1, mask32), poly_mu, 0x00);
    *out_consumed = i;
    return (uint32_t)_mm_extract_epi32(_mm_xor_si128(r2, b2), 1);
}
#endif

static inline int64_t tk_crc32_bytes(const uint8_t* p, size_t n) {
    uint32_t crc = 0xFFFFFFFFU;
    size_t i = 0;
#if defined(TK_HAS_PCLMUL_H) && defined(__PCLMUL__) && defined(__SSE4_1__)
    if (n >= 16) {
        crc = tk_crc32_pclmul(crc, p, n, &i);
    }
#endif
    if (i < n) {
        if (__builtin_expect(!tk_crc32_is_ready(), 0)) tk_crc32_init_s8();
        while (i + 8 <= n) {
            uint32_t lo, hi;
            memcpy(&lo, p + i, 4);
            memcpy(&hi, p + i + 4, 4);
            lo ^= crc;
            crc = tk_crc32_s8[7][lo & 0xFFU]
                ^ tk_crc32_s8[6][(lo >> 8) & 0xFFU]
                ^ tk_crc32_s8[5][(lo >> 16) & 0xFFU]
                ^ tk_crc32_s8[4][(lo >> 24) & 0xFFU]
                ^ tk_crc32_s8[3][hi & 0xFFU]
                ^ tk_crc32_s8[2][(hi >> 8) & 0xFFU]
                ^ tk_crc32_s8[1][(hi >> 16) & 0xFFU]
                ^ tk_crc32_s8[0][(hi >> 24) & 0xFFU];
            i += 8;
        }
        while (i < n) {
            crc = (crc >> 8) ^ tk_crc32_s8[0][(crc ^ p[i]) & 0xFFU];
            i++;
        }
    }
    return (int64_t)(uint64_t)(crc ^ 0xFFFFFFFFU);
}

static inline int64_t tk_buf_crc32(int64_t h) {
    TkBuf* b = tk_buf_lookup(h);
    if (!b || !b->ptr || b->len <= 0) return 0;
    return tk_crc32_bytes(b->ptr, (size_t)b->len);
}

static inline int64_t tk_buf_crc32_range(int64_t h, int64_t off, int64_t len) {
    TkBuf* b = tk_buf_lookup(h);
    if (!b || !b->ptr || off < 0 || len <= 0 || off >= b->len) return 0;
    int64_t avail = b->len - off;
    int64_t n = len < avail ? len : avail;
    return tk_crc32_bytes(b->ptr + off, (size_t)n);
}
#endif

// --- Zero-Copy `Slice<u8>` / `StrView` Operations ---
TK_INLINE TkSlice tk_slice_sub(TkSlice s, int64_t start, int64_t end) {
    if (!s.ptr || s.len <= 0) return (TkSlice){ NULL, 0 };
    if (start < 0) start = 0;
    if (start > s.len) start = s.len;
    if (end < start) end = start;
    if (end > s.len) end = s.len;
    return (TkSlice){ s.ptr + start, end - start };
}

TK_INLINE int64_t tk_slice_len_val(TkSlice s) {
    return s.len;
}

TK_INLINE int64_t tk_slice_find_byte(TkSlice s, int64_t needle) {
    if (!s.ptr || s.len <= 0) return -1;
    uint8_t b = (uint8_t)needle;
    const uint8_t* p = s.ptr;
    int64_t i = 0;
#if defined(TK_VEC_SSE2)
    if (s.len >= 16) {
        tk_v16i8 vb = tk_v16_splat(b);
        for (; i + 16 <= s.len; i += 16) {
            uint32_t m = tk_v16_cmpeq(p + i, vb);
            if (m) return i + __builtin_ctz(m);
        }
    }
#endif
    for (; i < s.len; i++) {
        if (p[i] == b) return i;
    }
    return -1;
}

TK_INLINE int64_t tk_slice_find_any3(TkSlice s, int64_t b0, int64_t b1, int64_t b2) {
    return tk_find_any3_bytes(s.ptr, s.len, 0, (uint8_t)b0, (uint8_t)b1, (uint8_t)b2);
}

TK_INLINE int64_t tk_slice_parse_i64(TkSlice s) {
    if (!s.ptr || s.len <= 0) return 0;
    int64_t i = 0;
    while (i < s.len && (s.ptr[i] == ' ' || s.ptr[i] == '\t' || s.ptr[i] == '\n' || s.ptr[i] == '\r')) i++;
    int neg = 0;
    if (i < s.len && (s.ptr[i] == '-' || s.ptr[i] == '+')) { neg = (s.ptr[i] == '-'); i++; }
    uint64_t acc = 0;
    while (i < s.len && s.ptr[i] >= '0' && s.ptr[i] <= '9') {
        acc = acc * 10ULL + (uint64_t)(s.ptr[i] - '0');
        i++;
    }
    return neg ? (int64_t)(0ULL - acc) : (int64_t)acc;
}

#ifdef TK_NEED_CRC32
TK_INLINE int64_t tk_slice_crc32(TkSlice s) {
    if (!s.ptr || s.len <= 0) return 0;
    return tk_crc32_bytes(s.ptr, (size_t)s.len);
}
#endif

TK_INLINE TkSlice tk_str_as_slice(int64_t str_id) {
#ifdef TK_NATIVE_STR
    int64_t slen = 0;
    const uint8_t* sp = tk_cstr_ptr(str_id, &slen);
    return (TkSlice){ sp, slen };
#elif defined(TK_HAS_RT_DROP)
    return (TkSlice){ (const uint8_t*)(uintptr_t)tk_rt_str_ptr(str_id), tk_rt_str_len(str_id) };
#else
    (void)str_id;
    return (TkSlice){ NULL, 0 };
#endif
}

TK_INLINE int64_t tk_slice_eq_str(TkSlice s, int64_t str_id) {
#ifdef TK_NATIVE_STR
    int64_t slen = 0;
    const uint8_t* sp = tk_cstr_ptr(str_id, &slen);
    if (s.len != slen) return 0;
    return (slen == 0 || (s.ptr && memcmp(s.ptr, sp, (size_t)slen) == 0)) ? 1 : 0;
#elif defined(TK_HAS_RT_DROP)
    uint8_t tmp[512];
    int64_t slen = tk_rt_str_copy_to_buf(str_id, NULL, 0);
    if (s.len != slen) return 0;
    if (slen == 0) return 1;
    if (!s.ptr) return 0;
    if (slen <= (int64_t)sizeof(tmp)) {
        tk_rt_str_copy_to_buf(str_id, tmp, slen);
        return memcmp(s.ptr, tmp, (size_t)slen) == 0 ? 1 : 0;
    }
    uint8_t* heap = (uint8_t*)malloc((size_t)slen);
    if (!heap) return 0;
    tk_rt_str_copy_to_buf(str_id, heap, slen);
    int eq = memcmp(s.ptr, heap, (size_t)slen) == 0 ? 1 : 0;
    free(heap);
    return eq;
#else
    (void)s; (void)str_id; return 0;
#endif
}

TK_INLINE int64_t tk_slice_starts_with_str(TkSlice s, int64_t str_id) {
#ifdef TK_NATIVE_STR
    int64_t slen = 0;
    const uint8_t* sp = tk_cstr_ptr(str_id, &slen);
    if (slen > s.len) return 0;
    return (slen == 0 || (s.ptr && memcmp(s.ptr, sp, (size_t)slen) == 0)) ? 1 : 0;
#elif defined(TK_HAS_RT_DROP)
    uint8_t tmp[512];
    int64_t slen = tk_rt_str_copy_to_buf(str_id, NULL, 0);
    if (slen > s.len) return 0;
    if (slen == 0) return 1;
    if (!s.ptr) return 0;
    if (slen <= (int64_t)sizeof(tmp)) {
        tk_rt_str_copy_to_buf(str_id, tmp, slen);
        return memcmp(s.ptr, tmp, (size_t)slen) == 0 ? 1 : 0;
    }
    uint8_t* heap = (uint8_t*)malloc((size_t)slen);
    if (!heap) return 0;
    tk_rt_str_copy_to_buf(str_id, heap, slen);
    int eq = memcmp(s.ptr, heap, (size_t)slen) == 0 ? 1 : 0;
    free(heap);
    return eq;
#else
    (void)s; (void)str_id; return 0;
#endif
}

static inline int64_t tk_slice_to_str(TkSlice s) {
#ifdef TK_NATIVE_STR
    return tk_cstr_new_utf8(s.ptr, s.len);
#elif defined(TK_HAS_RT_DROP)
    return tk_rt_str_new_raw(s.ptr, s.len);
#else
    (void)s; return 0;
#endif
}

static inline int64_t tk_buf_cmp_raw(
    const uint8_t* ap, int64_t alen, int64_t aoff,
    const uint8_t* bp, int64_t blen, int64_t boff,
    int64_t len
) {
    if (__builtin_expect(len <= 0, 0)) return 0;
    if (__builtin_expect(!ap || !bp || aoff < 0 || boff < 0 || aoff > alen || boff > blen || len > alen - aoff || len > blen - boff, 0)) return -1;
    int r = memcmp(ap + aoff, bp + boff, (size_t)len);
    return r < 0 ? -1 : (r > 0 ? 1 : 0);
}

static inline int64_t tk_buf_cmp(int64_t ah, int64_t aoff, int64_t bh, int64_t boff, int64_t len) {
    TkBuf* a = tk_buf_lookup(ah);
    TkBuf* b = tk_buf_lookup(bh);
    if (!a || !b) return -1;
    return tk_buf_cmp_raw(a->ptr, a->len, aoff, b->ptr, b->len, boff, len);
}

static inline int64_t tk_buf_find_sub_raw(
    const uint8_t* hp, int64_t hstart, int64_t hend,
    const uint8_t* np, int64_t nlen
) {
    uint8_t first = np[0];
    if (nlen == 1) {
        const uint8_t* hit = (const uint8_t*)memchr(hp + hstart, (int)first, (size_t)(hend - hstart));
        return hit ? (int64_t)(hit - hp) : -1;
    }
    int64_t pos = hstart;
    int64_t limit = hend - nlen;
    uint8_t last = np[nlen - 1];
#if defined(TK_VEC_AVX512)
    if (limit - pos >= 63) {
        tk_v64i8 vf = tk_v64_splat(first);
        tk_v64i8 vl = tk_v64_splat(last);
        while (pos + 63 <= limit) {
            uint64_t m = tk_v64_cmpeq(hp + pos, vf)
                       & tk_v64_cmpeq(hp + pos + nlen - 1, vl);
            while (m) {
                int bit = __builtin_ctzll(m);
                if (nlen == 2 || memcmp(hp + pos + bit + 1, np + 1, (size_t)(nlen - 2)) == 0) {
                    return pos + bit;
                }
                m &= m - 1;
            }
            pos += 64;
        }
    }
#elif defined(TK_VEC_AVX2)
    if (limit - pos >= 31) {
        tk_v32i8 vf = tk_v32_splat(first);
        tk_v32i8 vl = tk_v32_splat(last);
        while (pos + 31 <= limit) {
            uint32_t m = tk_v32_cmpeq(hp + pos, vf)
                       & tk_v32_cmpeq(hp + pos + nlen - 1, vl);
            while (m) {
                int bit = __builtin_ctz(m);
                if (nlen == 2 || memcmp(hp + pos + bit + 1, np + 1, (size_t)(nlen - 2)) == 0) {
                    return pos + bit;
                }
                m &= m - 1;
            }
            pos += 32;
        }
    }
#endif
    if (nlen == 2) {
        while (pos <= limit) {
            const uint8_t* hit = (const uint8_t*)memchr(hp + pos, (int)first, (size_t)(limit - pos + 1));
            if (!hit) return -1;
            if (hit[1] == last) return (int64_t)(hit - hp);
            pos = (int64_t)(hit - hp) + 1;
        }
        return -1;
    }
    if (nlen == 4) {
        uint8_t n1 = np[1], n2 = np[2];
        while (pos <= limit) {
            const uint8_t* hit = (const uint8_t*)memchr(hp + pos, (int)first, (size_t)(limit - pos + 1));
            if (!hit) return -1;
            if (hit[3] == last && hit[1] == n1 && hit[2] == n2) return (int64_t)(hit - hp);
            pos = (int64_t)(hit - hp) + 1;
        }
        return -1;
    }
    while (pos <= limit) {
        const uint8_t* hit = (const uint8_t*)memchr(hp + pos, (int)first, (size_t)(limit - pos + 1));
        if (!hit) return -1;
        int64_t idx = (int64_t)(hit - hp);
        if (hit[nlen - 1] == last && memcmp(hit + 1, np + 1, (size_t)(nlen - 2)) == 0) return idx;
        pos = idx + 1;
    }
    return -1;
}

static TK_NOINLINE int64_t tk_buf_find_sub(int64_t hh, int64_t hstart, int64_t hend, int64_t nh, int64_t nstart, int64_t nlen) {
    TkBuf* h = tk_buf_lookup(hh);
    TkBuf* nd = tk_buf_lookup(nh);
    if (!h || !nd) return -1;
    if (hstart < 0) hstart = 0;
    if (hend > h->len) hend = h->len;
    if (hstart > hend) return -1;
    if (nlen <= 0) return hstart;
    if (nstart < 0 || nstart > nd->len || nlen > nd->len - nstart || nlen > hend - hstart) return -1;
    return tk_buf_find_sub_raw(h->ptr, hstart, hend, nd->ptr + nstart, nlen);
}

static inline int64_t tk_buf_find_bytes_range(
    int64_t hh, int64_t hoff, int64_t hlen,
    int64_t nh, int64_t noff, int64_t nlen
) {
    TkBuf* h = tk_buf_lookup(hh);
    TkBuf* nd = (nh == hh) ? h : tk_buf_lookup(nh);
    if (__builtin_expect(!h || !nd || hoff < 0 || hlen < 0 || noff < 0 || nlen < 0, 0)) return -1;
    if (__builtin_expect(hoff > h->len || hlen > h->len - hoff || noff > nd->len || nlen > nd->len - noff, 0)) return -1;
    if (nlen == 0) return hoff;
    if (nlen > hlen) return -1;
    return tk_buf_find_sub_raw(h->ptr, hoff, hoff + hlen, nd->ptr + noff, nlen);
}

#ifdef TK_NATIVE_STR
static TK_NOINLINE int64_t tk_buf_from_str(int64_t str_id) {
    int64_t n = 0;
    const uint8_t* p = tk_cstr_ptr(str_id, &n);
    int64_t h = tk_buf_new(n > 16 ? n : 16);
    if (n > 0) {
        TkBuf* b = tk_buf_lookup(h);
        if (b) {
            memcpy(b->ptr, p, (size_t)n);
            b->len = n;
        }
    }
    return h;
}

static TK_NOINLINE int64_t tk_buf_to_str(int64_t h, int64_t off, int64_t len) {
    TkBuf* b = tk_buf_lookup(h);
    if (!b || off < 0 || len <= 0 || off >= b->len) return tk_cstr_new_utf8((const uint8_t*)"", 0);
    int64_t avail = b->len - off;
    int64_t n = len < avail ? len : avail;
    return tk_cstr_new_utf8(b->ptr + off, n);
}
#elif defined(TK_HAS_RT_DROP)
static TK_NOINLINE int64_t tk_buf_from_str(int64_t str_id) {
#ifdef TK_FULL_STR_FAST
    int64_t n = 0;
    const uint8_t* p = tk_fstr_lookup(str_id, &n);
    if (__builtin_expect(p != NULL, 1)) {
        int64_t h = tk_buf_new(n > 16 ? n : 16);
        if (n > 0) {
            TkBuf* b = tk_buf_lookup(h);
            if (b) {
                memcpy(b->ptr, p, (size_t)n);
                b->len = n;
            }
        }
        return h;
    }
#endif
    int64_t fn = tk_rt_str_copy_to_buf(str_id, NULL, 0);
    int64_t h = tk_buf_new(fn > 16 ? fn : 16);
    if (fn > 0) {
        TkBuf* b = tk_buf_lookup(h);
        if (b) {
            tk_rt_str_copy_to_buf(str_id, b->ptr, fn);
            b->len = fn;
        }
    }
    return h;
}

static TK_NOINLINE int64_t tk_buf_to_str(int64_t h, int64_t off, int64_t len) {
    TkBuf* b = tk_buf_lookup(h);
#ifdef TK_FULL_STR_FAST
    if (!b || off < 0 || len <= 0 || off >= b->len) return tk_fstr_new_view((const uint8_t*)"", 0);
    int64_t avail = b->len - off;
    int64_t n = len < avail ? len : avail;
    return tk_fstr_new_utf8(b->ptr + off, n);
#else
    if (!b || off < 0 || len <= 0 || off >= b->len) return tk_rt_str_intern((const uint8_t*)"", 0);
    int64_t avail = b->len - off;
    int64_t n = len < avail ? len : avail;
    return tk_rt_str_intern(b->ptr + off, (size_t)n);
#endif
}
#endif

#ifdef TK_NEED_BUF_FS
static TK_NOINLINE int64_t tk_buf_readdir_typed(int64_t path_buf_h, int64_t out_buf_h) {
    TkBuf* pb = tk_buf_lookup(path_buf_h);
    TkBuf* ob = tk_buf_lookup(out_buf_h);
    if (!pb || !ob || pb->len <= 0 || pb->len >= 4090) return -1;
    if (memchr(pb->ptr, 0, (size_t)pb->len) != NULL) return -1;
    char pbuf[4096];
    memcpy(pbuf, pb->ptr, (size_t)pb->len);
    pbuf[pb->len] = '\0';
    int64_t count = 0;
#ifdef _WIN32
    char pat[4096];
    size_t pl = (size_t)pb->len;
    memcpy(pat, pbuf, pl);
    if (pl > 0 && pat[pl - 1] != '/' && pat[pl - 1] != '\\') pat[pl++] = '\\';
    pat[pl++] = '*';
    pat[pl] = '\0';
    WIN32_FIND_DATAA fd;
    HANDLE hf = FindFirstFileA(pat, &fd);
    if (hf == INVALID_HANDLE_VALUE) return -1;
    do {
        const char* nm = fd.cFileName;
        if (nm[0] == '.' && (nm[1] == '\0' || (nm[1] == '.' && nm[2] == '\0'))) continue;
        size_t nlen = strlen(nm);
        uint8_t kind = 'f';
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) kind = 'l';
        else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) kind = 'd';
        int64_t need = ob->len + (int64_t)nlen + 2;
        if (__builtin_expect(need > ob->cap, 0)) tk_buf_grow(ob, need);
        ob->ptr[ob->len++] = kind;
        memcpy(ob->ptr + ob->len, nm, nlen);
        ob->len += (int64_t)nlen;
        ob->ptr[ob->len++] = 0;
        count++;
    } while (FindNextFileA(hf, &fd));
    FindClose(hf);
    return count;
#elif defined(__wasm__)
    (void)count;
    return tk_wasm_vfs_readdir_typed(pbuf, &ob->ptr, &ob->len, &ob->cap);
#else
    DIR* dir = opendir(pbuf);
    if (!dir) return -1;
    struct dirent* ent;
    while ((ent = readdir(dir)) != NULL) {
        const char* nm = ent->d_name;
        if (nm[0] == '.' && (nm[1] == '\0' || (nm[1] == '.' && nm[2] == '\0'))) continue;
        size_t nlen = strlen(nm);
        uint8_t kind = 'o';
#ifdef DT_DIR
        switch (ent->d_type) {
            case DT_REG: kind = 'f'; break;
            case DT_DIR: kind = 'd'; break;
            case DT_LNK: kind = 'l'; break;
            case DT_UNKNOWN: {
                if ((size_t)pb->len + 1 + nlen < sizeof(pbuf)) {
                    size_t pl = (size_t)pb->len;
                    if (pl > 0 && pbuf[pl - 1] != '/') pbuf[pl++] = '/';
                    memcpy(pbuf + pl, nm, nlen + 1);
                    struct stat st;
                    if (lstat(pbuf, &st) == 0) {
                        if (S_ISLNK(st.st_mode)) kind = 'l';
                        else if (S_ISDIR(st.st_mode)) kind = 'd';
                        else if (S_ISREG(st.st_mode)) kind = 'f';
                    }
                    pbuf[pb->len] = '\0';
                }
                break;
            }
            default: kind = 'o'; break;
        }
#else
        if ((size_t)pb->len + 1 + nlen < sizeof(pbuf)) {
            size_t pl = (size_t)pb->len;
            if (pl > 0 && pbuf[pl - 1] != '/') pbuf[pl++] = '/';
            memcpy(pbuf + pl, nm, nlen + 1);
            struct stat st;
            if (lstat(pbuf, &st) == 0) {
                if (S_ISLNK(st.st_mode)) kind = 'l';
                else if (S_ISDIR(st.st_mode)) kind = 'd';
                else if (S_ISREG(st.st_mode)) kind = 'f';
            }
            pbuf[pb->len] = '\0';
        }
#endif
        int64_t need = ob->len + (int64_t)nlen + 2;
        if (__builtin_expect(need > ob->cap, 0)) tk_buf_grow(ob, need);
        ob->ptr[ob->len++] = kind;
        memcpy(ob->ptr + ob->len, nm, nlen);
        ob->len += (int64_t)nlen;
        ob->ptr[ob->len++] = 0;
        count++;
    }
    closedir(dir);
    return count;
#endif
}

#ifdef TK_HAS_RT_DROP

static TK_NOINLINE int64_t tk_buf_read_file(int64_t path_id) {
    char pbuf[4096];
    int64_t plen = tk_rt_str_copy_to_buf(path_id, (uint8_t*)pbuf, (int64_t)sizeof(pbuf) - 1);
    if (plen < 0 || plen >= (int64_t)sizeof(pbuf)) return 0;
    if (plen > 0 && memchr(pbuf, 0, (size_t)plen) != NULL) return 0;
    pbuf[plen] = '\0';
    int is_stdin = (plen == 0 || (plen == 1 && pbuf[0] == '-'));
#ifdef _WIN32
    int fd = is_stdin ? 0 : _open(pbuf, _O_RDONLY | _O_BINARY);
    if (fd < 0) return 0;
    int64_t h = tk_buf_new(65536);
    TkBuf* b = tk_buf_lookup(h);
    int read_err = 0;
    for (;;) {
        if (b->cap - b->len < 65536) tk_buf_grow(b, b->len + 65536);
        int n = _read(fd, b->ptr + b->len, (unsigned int)(b->cap - b->len > 65536 ? 65536 : b->cap - b->len));
        if (n < 0) { read_err = 1; break; }
        if (n == 0) break;
        b->len += (int64_t)n;
    }
    if (!is_stdin) _close(fd);
    if (read_err) { tk_buf_free(h); return 0; }
    return h;
#elif defined(__wasm__)
    if (is_stdin) return tk_buf_new(64);
    uint8_t* data = NULL;
    int64_t dlen = 0;
    if (!tk_wasm_vfs_read_buf(pbuf, &data, &dlen)) return 0;
    int64_t h = tk_buf_new(dlen > 0 ? dlen : 16);
    TkBuf* b = tk_buf_lookup(h);
    if (b && dlen > 0 && data) {
        if (dlen > b->cap) tk_buf_grow(b, dlen);
        memcpy(b->ptr, data, (size_t)dlen);
        b->len = dlen;
    }
    return h;
#else
    int fd = is_stdin ? 0 : open(pbuf, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    int64_t init_cap = 65536;
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
        if ((int64_t)st.st_size > (1LL << 38)) {
            if (!is_stdin) close(fd);
            return 0;
        }
        off_t cur_off = is_stdin ? lseek(fd, 0, SEEK_CUR) : 0;
        if (cur_off == 0 && st.st_size >= 65536) {
            void* mp = mmap(NULL, (size_t)st.st_size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
            if (mp != MAP_FAILED) {
                (void)madvise(mp, (size_t)st.st_size, MADV_SEQUENTIAL);
                if (is_stdin) {
                    (void)lseek(fd, st.st_size, SEEK_SET);
                } else {
                    close(fd);
                }
                return tk_buf_alloc_slot((uint8_t*)mp, (int64_t)st.st_size, (int64_t)st.st_size, (size_t)st.st_size);
            }
        }
        if (cur_off >= 0 && st.st_size > cur_off) {
            int64_t rem = (int64_t)(st.st_size - cur_off);
            init_cap = rem < ((1LL << 38) - 64) ? (rem + 64) : (1LL << 38);
        }
    }
    int64_t h = tk_buf_new(init_cap);
    TkBuf* b = tk_buf_lookup(h);
    int read_err = 0;
    for (;;) {
        if (b->cap - b->len < 65536) tk_buf_grow(b, b->len + 65536);
        int64_t chunk = b->cap - b->len;
        if (chunk > (1LL << 30)) chunk = (1LL << 30);
        ssize_t n;
        do { n = read(fd, b->ptr + b->len, (size_t)chunk); } while (n < 0 && errno == EINTR);
        if (n < 0) { read_err = 1; break; }
        if (n == 0) break;
        b->len += (int64_t)n;
    }
    if (!is_stdin) close(fd);
    if (read_err) { tk_buf_free(h); return 0; }
    return h;
#endif
}

static TK_NOINLINE int64_t tk_buf_write_file(int64_t path_id, int64_t h) {
    char pbuf[4096];
    int64_t plen = tk_rt_str_copy_to_buf(path_id, (uint8_t*)pbuf, (int64_t)sizeof(pbuf) - 1);
    if (plen <= 0 || plen >= (int64_t)sizeof(pbuf)) return 0;
    if (memchr(pbuf, 0, (size_t)plen) != NULL) return 0;
    pbuf[plen] = '\0';
    TkBuf* b = tk_buf_lookup(h);
    if (!b) return 0;
#ifdef _WIN32
    int fd = _open(pbuf, _O_WRONLY | _O_CREAT | _O_TRUNC | _O_BINARY, _S_IREAD | _S_IWRITE);
    if (fd < 0) return 0;
    int64_t off = 0;
    while (off < b->len) {
        int64_t chunk = b->len - off;
        if (chunk > (1LL << 30)) chunk = (1LL << 30);
        int n = _write(fd, b->ptr + off, (unsigned int)chunk);
        if (n <= 0) { _close(fd); return 0; }
        off += (int64_t)n;
    }
    return _close(fd) == 0 ? 1 : 0;
#elif defined(__wasm__)
    return tk_wasm_vfs_write_buf(pbuf, b->ptr, b->len);
#else
    int fd = open(pbuf, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return 0;
    int64_t off = 0;
    while (off < b->len) {
        int64_t chunk = b->len - off;
        if (chunk > (1LL << 30)) chunk = (1LL << 30);
        ssize_t n = write(fd, b->ptr + off, (size_t)chunk);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { close(fd); return 0; }
        off += (int64_t)n;
    }
    return close(fd) == 0 ? 1 : 0;
#endif
}

static TK_NOINLINE int64_t tk_buf_write_stdout(int64_t h) {
    tk_rt_stdout_flush();
    TkBuf* b = tk_buf_lookup(h);
    if (!b) return 0;
    int64_t off = 0;
    while (off < b->len) {
        int64_t chunk = b->len - off;
        if (chunk > (1LL << 30)) chunk = (1LL << 30);
#ifdef _WIN32
        int n = _write(1, b->ptr + off, (unsigned int)chunk);
        if (n <= 0) return 0;
        off += (int64_t)n;
#elif defined(__wasm__)
        tk_wasm_io_write(1, b->ptr + off, (size_t)chunk);
        off += chunk;
#else
        ssize_t n = write(1, b->ptr + off, (size_t)chunk);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 0;
        off += (int64_t)n;
#endif
    }
    return b->len;
}
#endif
#endif

static TK_NOINLINE int64_t tk_buf_reverse_range(int64_t h, int64_t start, int64_t end_excl) {
    TkBuf* b = tk_buf_lookup(h);
    if (!b) return 0;
    if (start < 0) start = 0;
    if (end_excl > b->len) end_excl = b->len;
    if (start >= end_excl) return 0;
    uint8_t* p = b->ptr;
    int64_t lo = start, hi = end_excl - 1;
    while (lo + 15 <= hi) {
        uint64_t a, c;
        memcpy(&a, p + lo, 8);
        memcpy(&c, p + hi - 7, 8);
        a = __builtin_bswap64(a);
        c = __builtin_bswap64(c);
        memcpy(p + lo, &c, 8);
        memcpy(p + hi - 7, &a, 8);
        lo += 8;
        hi -= 8;
    }
    while (lo < hi) {
        uint8_t t = p[lo];
        p[lo] = p[hi];
        p[hi] = t;
        lo++;
        hi--;
    }
    return 0;
}

static TK_NOIPA void tk_arr_grow(TkArr* a, int64_t need) {
    if (need < 0 || need > (1LL << 34)) {
        fprintf(stderr, "tektite: array allocation limit exceeded\n");
        exit(1);
    }
    int64_t cap = a->cap > 0 ? a->cap : 16;
    while (cap < need) {
        int64_t next = cap * 2;
        if (next <= cap) { cap = need; break; }
        cap = next;
    }
    size_t nbytes = (size_t)cap * sizeof(int64_t);
#ifdef TK_MT
    uint32_t owner_tid = (uint32_t)(atomic_load_explicit(&a->state, memory_order_relaxed) >> 32) >> 20;
    int same_owner = (owner_tid == tk_tls_tid);
#else
    uint32_t owner_tid = 0U;
    int same_owner = 1;
#endif
    size_t old_mlen = a->mmap_len;
    if (same_owner && nbytes <= (2ULL << 20)) {
        size_t nmlen = 0;
        size_t act_bytes = nbytes;
        int64_t* np = (int64_t*)tk_tls_pool_alloc(nbytes, &nmlen, &act_bytes);
        if (np) {
            if (a->len > 0) memcpy(np, a->ptr, (size_t)a->len * sizeof(int64_t));
            tk_buf_arr_release_backing(a->ptr, old_mlen, owner_tid, same_owner);
            a->ptr = np;
            a->cap = (int64_t)(act_bytes / sizeof(int64_t));
            a->mmap_len = nmlen;
            return;
        }
    }
    if (old_mlen != 0) {
        size_t nmlen = 0;
        int64_t* np = (int64_t*)tk_huge_mmap(nbytes, &nmlen);
        if (!np) np = (int64_t*)malloc(nbytes);
        if (!np) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
        if (a->len > 0) memcpy(np, a->ptr, (size_t)a->len * sizeof(int64_t));
        tk_buf_arr_release_backing(a->ptr, old_mlen, owner_tid, same_owner);
        a->ptr = np;
        a->cap = cap;
        a->mmap_len = nmlen;
        return;
    }
    int64_t* np = (int64_t*)realloc(a->ptr, nbytes);
    if (!np) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    a->ptr = np;
    a->cap = cap;
}

static TK_NOIPA int64_t tk_arr_new(int64_t cap) {
    if (cap > (1LL << 34)) { fprintf(stderr, "tektite: array allocation limit exceeded\n"); exit(1); }
    int64_t c = cap > 16 ? cap : 16;
    size_t mlen = 0;
    int64_t* p = NULL;
    if ((size_t)c * sizeof(int64_t) <= (2ULL << 20)) {
        size_t act_bytes = (size_t)c * sizeof(int64_t);
        p = (int64_t*)tk_tls_pool_alloc(act_bytes, &mlen, &act_bytes);
        if (p) {
            c = (int64_t)(act_bytes / sizeof(int64_t));
        } else {
            p = (int64_t*)malloc((size_t)c * sizeof(int64_t));
            if (!p) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
        }
    } else {
        p = (int64_t*)tk_huge_mmap((size_t)c * sizeof(int64_t), &mlen);
        if (!p) p = (int64_t*)malloc((size_t)c * sizeof(int64_t));
        if (!p) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    }
    return tk_arr_alloc_slot(p, 0, c, mlen);
}

static TK_NOINLINE int64_t tk_arr_free(int64_t h) {
    TkArr* a = tk_arr_lookup(h);
    if (!a) return 0;
#ifdef TK_MT
    uint32_t expected_gen = (uint32_t)((uint64_t)h >> 32);
    uint32_t owner_tid = expected_gen >> 20;
    uint32_t next_seq = (expected_gen + 1U) & 0xFFFFFU;
    if (next_seq == 0U) next_seq = 1U;
    uint64_t dead_state = ((uint64_t)((owner_tid << 20) | next_seq)) << 32;
    uint64_t cur = atomic_load_explicit(&a->state, memory_order_acquire);
    int claimed = 0;
    while (cur == ((((uint64_t)expected_gen) << 32) | 1ULL)) {
        if (atomic_compare_exchange_weak_explicit(
                &a->state, &cur, dead_state,
                memory_order_acq_rel, memory_order_acquire)) {
            claimed = 1;
            break;
        }
    }
    if (!claimed) return 0;
    int same_owner = (owner_tid == tk_tls_tid);
    int64_t* ptr = a->ptr;
    size_t mlen = a->mmap_len;
    a->ptr = NULL;
    a->len = 0;
    a->cap = 0;
    a->mmap_len = 0;
    tk_buf_arr_release_backing(ptr, mlen, owner_tid, same_owner);
    tk_c11_live_handles--;
    uint32_t idx = (uint32_t)((uint64_t)h & 0xFFFFFFFFULL);
    if (same_owner) {
        tk_arr_table_gen_bump_local();
        TkMtThreadState* st = tk_tls_state;
        a->len = (int64_t)st->arr_free_head;
        st->arr_free_head = idx;
        st->local_frees++;
    } else {
        tk_arr_table_gen_bump_cross();
        TkMtArrTable* otbl = atomic_load_explicit(&tk_mt_arr_tables[owner_tid], memory_order_acquire);
        if (otbl) {
            uint32_t head = atomic_load_explicit(&otbl->remote_free_head, memory_order_relaxed);
            do {
                a->len = (int64_t)head;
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
    tk_buf_arr_release_backing(a->ptr, a->mmap_len, 0U, 1);
    a->ptr = NULL;
    a->len = 0;
    a->cap = 0;
    a->mmap_len = 0;
    a->alive = 0;
    tk_arr_table_gen_bump();
    a->gen = (a->gen + 1U) ? (a->gen + 1U) : 1U;
    tk_c11_live_handles--;
    uint32_t idx = (uint32_t)((uint64_t)h & 0xFFFFFFFFULL);
    a->len = (int64_t)tk_arr_free_head;
    tk_arr_free_head = idx;
#endif
    return 0;
}

TK_HOT_INLINE int64_t tk_arr_len(int64_t h) {
    TkArr* a = tk_arr_lookup(h);
    return a ? a->len : 0;
}

TK_HOT_INLINE int64_t tk_arr_len_c(TkArrTblCache c, int64_t h) {
    TkArr* a = tk_arr_lookup_c(c, h);
    return a ? a->len : 0;
}

TK_TINY_INLINE int64_t tk_arr_raw_ptr(int64_t h) {
    TkArr* a = tk_arr_lookup(h);
    return (a && a->ptr) ? (int64_t)(uintptr_t)a->ptr : 0;
}

TK_TINY_INLINE int64_t tk_arr_raw_ptr_c(TkArrTblCache c, int64_t h) {
    TkArr* a = tk_arr_lookup_c(c, h);
    return (a && a->ptr) ? (int64_t)(uintptr_t)a->ptr : 0;
}

TK_TINY_INLINE int64_t tk_ptr_get(int64_t ptr, int64_t idx) {
    return ((const int64_t*)(uintptr_t)ptr)[idx];
}

TK_TINY_INLINE int64_t tk_ptr_set(int64_t ptr, int64_t idx, int64_t val) {
    ((int64_t*)(uintptr_t)ptr)[idx] = val;
    return 0;
}

TK_TINY_INLINE int64_t tk_ptr_get_u8(int64_t ptr, int64_t idx) {
    return (int64_t)((const uint8_t*)(uintptr_t)ptr)[idx];
}

TK_TINY_INLINE int64_t tk_ptr_set_u8(int64_t ptr, int64_t idx, int64_t val) {
    ((uint8_t*)(uintptr_t)ptr)[idx] = (uint8_t)val;
    return 0;
}

TK_TINY_INLINE double tk_ptr_get_f64(int64_t ptr, int64_t idx) {
    return ((const double*)(uintptr_t)ptr)[idx];
}

TK_TINY_INLINE int64_t tk_ptr_set_f64(int64_t ptr, int64_t idx, double val) {
    ((double*)(uintptr_t)ptr)[idx] = val;
    return 0;
}

static inline TkSlice tk_arr_as_slice(int64_t h) {
    TkArr* a = tk_arr_lookup(h);
    return (a && a->ptr) ? (TkSlice){ (const uint8_t*)a->ptr, a->len } : (TkSlice){ NULL, 0 };
}

TK_HOT_INLINE int64_t tk_arr_get(int64_t h, int64_t idx) {
    TkArr* a = tk_arr_lookup(h);
    if (__builtin_expect(a && (uint64_t)idx < (uint64_t)a->len, 1)) return a->ptr[idx];
    return 0;
}

TK_HOT_INLINE int64_t tk_arr_get_c(TkArrTblCache c, int64_t h, int64_t idx) {
    TkArr* a = tk_arr_lookup_c(c, h);
    if (__builtin_expect(a && (uint64_t)idx < (uint64_t)a->len, 1)) return a->ptr[idx];
    return 0;
}

TK_HOT_INLINE int64_t tk_arr_set(int64_t h, int64_t idx, int64_t val) {
    TkArr* a = tk_arr_lookup(h);
    if (__builtin_expect(a && (uint64_t)idx < (uint64_t)a->len, 1)) a->ptr[idx] = val;
    return 0;
}

TK_HOT_INLINE int64_t tk_arr_set_c(TkArrTblCache c, int64_t h, int64_t idx, int64_t val) {
    TkArr* a = tk_arr_lookup_c(c, h);
    if (__builtin_expect(a && (uint64_t)idx < (uint64_t)a->len, 1)) a->ptr[idx] = val;
    return 0;
}

static TK_COLD int64_t tk_arr_push_ptr_slow(TkArr* a, int64_t val) {
    if (!a) return 0;
    tk_arr_grow(a, a->len + 1);
    a->ptr[a->len++] = val;
    return a->len;
}

TK_HOT_INLINE int64_t tk_arr_push_ptr(TkArr* a, int64_t val) {
    if (__builtin_expect(a && a->len < a->cap, 1)) {
        a->ptr[a->len++] = val;
        return a->len;
    }
    return tk_arr_push_ptr_slow(a, val);
}

TK_INLINE int64_t tk_arr_push(int64_t h, int64_t val) {
    return tk_arr_push_ptr(tk_arr_lookup(h), val);
}

TK_INLINE int64_t tk_arr_push_c(TkArrTblCache c, int64_t h, int64_t val) {
    return tk_arr_push_ptr(tk_arr_lookup_c(c, h), val);
}

static TK_COLD int64_t tk_arr_push4_ptr_slow(TkArr* a, int64_t v0, int64_t v1, int64_t v2, int64_t v3) {
    if (!a) return -1;
    int64_t base = a->len;
    tk_arr_grow(a, base + 4);
    int64_t* p = a->ptr + base;
    p[0] = v0;
    p[1] = v1;
    p[2] = v2;
    p[3] = v3;
    a->len = base + 4;
    return base;
}

TK_HOT_INLINE int64_t tk_arr_push4_ptr(TkArr* a, int64_t v0, int64_t v1, int64_t v2, int64_t v3) {
    if (__builtin_expect(a && a->cap - a->len >= 4, 1)) {
        int64_t base = a->len;
        int64_t* p = a->ptr + base;
        p[0] = v0;
        p[1] = v1;
        p[2] = v2;
        p[3] = v3;
        a->len = base + 4;
        return base;
    }
    return tk_arr_push4_ptr_slow(a, v0, v1, v2, v3);
}

TK_INLINE int64_t tk_arr_push4(int64_t h, int64_t v0, int64_t v1, int64_t v2, int64_t v3) {
    return tk_arr_push4_ptr(tk_arr_lookup(h), v0, v1, v2, v3);
}

TK_INLINE int64_t tk_arr_push4_c(TkArrTblCache c, int64_t h, int64_t v0, int64_t v1, int64_t v2, int64_t v3) {
    return tk_arr_push4_ptr(tk_arr_lookup_c(c, h), v0, v1, v2, v3);
}

static TK_COLD int64_t tk_arr_push5_ptr_slow(TkArr* a, int64_t v0, int64_t v1, int64_t v2, int64_t v3, int64_t v4) {
    if (!a) return -1;
    int64_t base = a->len;
    tk_arr_grow(a, base + 5);
    int64_t* p = a->ptr + base;
    p[0] = v0;
    p[1] = v1;
    p[2] = v2;
    p[3] = v3;
    p[4] = v4;
    a->len = base + 5;
    return base;
}

TK_HOT_INLINE int64_t tk_arr_push5_ptr(TkArr* a, int64_t v0, int64_t v1, int64_t v2, int64_t v3, int64_t v4) {
    if (__builtin_expect(a && a->cap - a->len >= 5, 1)) {
        int64_t base = a->len;
        int64_t* p = a->ptr + base;
        p[0] = v0;
        p[1] = v1;
        p[2] = v2;
        p[3] = v3;
        p[4] = v4;
        a->len = base + 5;
        return base;
    }
    return tk_arr_push5_ptr_slow(a, v0, v1, v2, v3, v4);
}

TK_INLINE int64_t tk_arr_push5(int64_t h, int64_t v0, int64_t v1, int64_t v2, int64_t v3, int64_t v4) {
    return tk_arr_push5_ptr(tk_arr_lookup(h), v0, v1, v2, v3, v4);
}

TK_INLINE int64_t tk_arr_push5_c(TkArrTblCache c, int64_t h, int64_t v0, int64_t v1, int64_t v2, int64_t v3, int64_t v4) {
    return tk_arr_push5_ptr(tk_arr_lookup_c(c, h), v0, v1, v2, v3, v4);
}

static TK_COLD int64_t tk_arr_alloc_slice_ptr_slow(TkArr* a, int64_t n) {
    if (!a || n < 0) return -1;
    int64_t base = a->len;
    if (n > 0) {
        tk_arr_grow(a, base + n);
        memset(a->ptr + base, 0, (size_t)n * sizeof(int64_t));
        a->len = base + n;
    }
    return base;
}

TK_HOT_INLINE int64_t tk_arr_alloc_slice_ptr(TkArr* a, int64_t n) {
    if (__builtin_expect(a && n >= 0 && n <= a->cap - a->len, 1)) {
        int64_t base = a->len;
        if (n > 0) {
            if (n <= 8) {
                int64_t* p = a->ptr + base;
                for (int64_t i = 0; i < n; i++) p[i] = 0;
            } else {
                memset(a->ptr + base, 0, (size_t)n * sizeof(int64_t));
            }
            a->len = base + n;
        }
        return base;
    }
    return tk_arr_alloc_slice_ptr_slow(a, n);
}

TK_INLINE int64_t tk_arr_alloc_slice(int64_t h, int64_t n) {
    return tk_arr_alloc_slice_ptr(tk_arr_lookup(h), n);
}

static TK_COLD_NOIPA int64_t tk_arr_resize(int64_t h, int64_t new_len) {
    TkArr* a = tk_arr_lookup(h);
    if (!a) return 0;
    if (new_len < 0) new_len = 0;
    if (new_len > a->cap) tk_arr_grow(a, new_len);
    if (new_len > a->len) memset(a->ptr + a->len, 0, (size_t)(new_len - a->len) * sizeof(int64_t));
    a->len = new_len;
    return new_len;
}

static TK_NOINLINE int64_t tk_buf_find_all_byte(
    int64_t out_ah, int64_t bh, int64_t off, int64_t len, int64_t needle
) {
    TkArr* out = tk_arr_lookup(out_ah);
    TkBuf* b = tk_buf_lookup(bh);
    if (__builtin_expect(!out || !b || off < 0 || len < 0 || off > b->len, 0)) return 0LL;
    int64_t end = off + len;
    if (end > b->len) end = b->len;
    out->len = 0;
    const uint8_t* p = b->ptr;
    uint8_t nd = (uint8_t)needle;
    int64_t i = off;
    int64_t olen = 0;
    int64_t ocap = out->cap;
    int64_t* optr = out->ptr;
#define TK_EMIT_POS(POS_VAL) do { \
    if (__builtin_expect(olen == ocap, 0)) { \
        out->len = olen; \
        tk_arr_grow(out, ocap > 0 ? ocap * 2 : 64); \
        optr = out->ptr; ocap = out->cap; \
    } \
    optr[olen++] = (POS_VAL); \
} while (0)
#if defined(TK_VEC_AVX512)
    tk_v64i8 vnd512 = tk_v64_splat(nd);
    for (; i + 64 <= end; i += 64) {
        uint64_t m = tk_v64_cmpeq(p + i, vnd512);
        while (m) {
            TK_EMIT_POS(i + __builtin_ctzll(m));
            m &= m - 1ULL;
        }
    }
#elif defined(TK_VEC_AVX2)
    tk_v32i8 vnd256 = tk_v32_splat(nd);
    for (; i + 32 <= end; i += 32) {
        uint32_t m = tk_v32_cmpeq(p + i, vnd256);
        while (m) {
            TK_EMIT_POS(i + __builtin_ctz(m));
            m &= m - 1U;
        }
    }
#elif defined(TK_VEC_SSE2)
    tk_v16i8 vnd128 = tk_v16_splat(nd);
    for (; i + 16 <= end; i += 16) {
        uint32_t m = tk_v16_cmpeq(p + i, vnd128);
        while (m) {
            TK_EMIT_POS(i + __builtin_ctz(m));
            m &= m - 1U;
        }
    }
#elif defined(TK_VEC_128)
    tk_v16u8 vnd128 = tk_v16u_splat(nd);
    for (; i + 16 <= end; i += 16) {
        uint32_t m = tk_v16u_cmpeq(p + i, vnd128);
        while (m) {
            TK_EMIT_POS(i + __builtin_ctz(m));
            m &= m - 1U;
        }
    }
#endif
    for (; i < end; i++) {
        if (p[i] == nd) {
            TK_EMIT_POS(i);
        }
    }
#undef TK_EMIT_POS
    out->len = olen;
    return olen;
}

static inline int64_t tk_arr_clear(int64_t h) {
    TkArr* a = tk_arr_lookup(h);
    if (a) a->len = 0;
    return 0;
}

static int tk_cmp_i64(const void* pa, const void* pb) {
    int64_t a = *(const int64_t*)pa;
    int64_t b = *(const int64_t*)pb;
    return (a > b) - (a < b);
}

static TK_NOINLINE int64_t tk_arr_sort(int64_t h) {
    TkArr* a = tk_arr_lookup(h);
    if (a && a->len > 1) qsort(a->ptr, (size_t)a->len, sizeof(int64_t), tk_cmp_i64);
    return 0;
}

static inline uint64_t tk_f64_to_sortable_u64(uint64_t bits, int asc) {
    uint64_t mask = (uint64_t)((int64_t)bits >> 63) | (1ULL << 63);
    uint64_t key = bits ^ mask;
    return asc ? key : ~key;
}

static inline uint64_t tk_sortable_u64_to_f64(uint64_t key, int asc) {
    if (!asc) key = ~key;
    uint64_t mask = ((key >> 63) - 1ULL) | (1ULL << 63);
    return key ^ mask;
}

static TK_NOINLINE int64_t tk_arr_sort_f64(int64_t ah, int64_t off, int64_t len, int64_t asc) {
    TkArr* a = tk_arr_lookup(ah);
    if (__builtin_expect(!a || off < 0 || len <= 0 || off >= a->len, 0)) return 0LL;
    int64_t n = len < (a->len - off) ? len : (a->len - off);
    if (n <= 1) return n;
    uint64_t* p = (uint64_t*)(a->ptr + off);
    int is_asc = (asc != 0);
    if (n <= 48) {
        for (int64_t i = 1; i < n; i++) {
            uint64_t cur = p[i];
            uint64_t ckey = tk_f64_to_sortable_u64(cur, is_asc);
            int64_t j = i - 1;
            while (j >= 0 && tk_f64_to_sortable_u64(p[j], is_asc) > ckey) {
                p[j + 1] = p[j];
                j--;
            }
            p[j + 1] = cur;
        }
        return n;
    }
    uint64_t* tmp = (uint64_t*)malloc((size_t)n * sizeof(uint64_t));
    if (!tmp) return 0LL;
    for (int64_t i = 0; i < n; i++) p[i] = tk_f64_to_sortable_u64(p[i], is_asc);
    uint64_t* src = p;
    uint64_t* dst = tmp;
    for (int pass = 0; pass < 8; pass++) {
        size_t counts[256];
        memset(counts, 0, sizeof(counts));
        int shift = pass * 8;
        for (int64_t i = 0; i < n; i++) counts[(src[i] >> shift) & 0xFFU]++;
        int skip = 0;
        for (int b = 0; b < 256; b++) {
            if (counts[b] == (size_t)n) { skip = 1; break; }
        }
        if (skip) continue;
        size_t sum = 0;
        for (int b = 0; b < 256; b++) { size_t c = counts[b]; counts[b] = sum; sum += c; }
        for (int64_t i = 0; i < n; i++) {
            uint64_t v = src[i];
            dst[counts[(v >> shift) & 0xFFU]++] = v;
        }
        uint64_t* sw = src; src = dst; dst = sw;
    }
    if (src != p) memcpy(p, src, (size_t)n * sizeof(uint64_t));
    for (int64_t i = 0; i < n; i++) p[i] = tk_sortable_u64_to_f64(p[i], is_asc);
    free(tmp);
    return n;
}

static TK_NOINLINE int64_t tk_arr_argsort_f64(
    int64_t out_ah, int64_t ah, int64_t off, int64_t len, int64_t asc
) {
    TkArr* out = tk_arr_lookup(out_ah);
    TkArr* a = tk_arr_lookup(ah);
    if (__builtin_expect(!out || !a || off < 0 || len < 0 || off > a->len, 0)) return 0LL;
    int64_t n = len < (a->len - off) ? len : (a->len - off);
    if (n > out->cap) tk_arr_grow(out, n);
    out->len = n;
    if (n <= 0) return 0LL;
    const uint64_t* p = (const uint64_t*)(a->ptr + off);
    int64_t* op = out->ptr;
    int is_asc = (asc != 0);
    if (n <= 48) {
        for (int64_t i = 0; i < n; i++) op[i] = i;
        for (int64_t i = 1; i < n; i++) {
            int64_t ci = op[i];
            uint64_t ckey = tk_f64_to_sortable_u64(p[ci], is_asc);
            int64_t j = i - 1;
            while (j >= 0 && tk_f64_to_sortable_u64(p[op[j]], is_asc) > ckey) {
                op[j + 1] = op[j];
                j--;
            }
            op[j + 1] = ci;
        }
        return n;
    }
    uint64_t* k0 = (uint64_t*)malloc((size_t)n * sizeof(uint64_t));
    uint64_t* k1 = (uint64_t*)malloc((size_t)n * sizeof(uint64_t));
    int64_t* i1 = (int64_t*)malloc((size_t)n * sizeof(int64_t));
    if (!k0 || !k1 || !i1) { free(k0); free(k1); free(i1); return 0LL; }
    for (int64_t i = 0; i < n; i++) {
        k0[i] = tk_f64_to_sortable_u64(p[i], is_asc);
        op[i] = i;
    }
    uint64_t* ks = k0; uint64_t* kd = k1;
    int64_t* isrc = op; int64_t* idst = i1;
    for (int pass = 0; pass < 8; pass++) {
        size_t counts[256];
        memset(counts, 0, sizeof(counts));
        int shift = pass * 8;
        for (int64_t i = 0; i < n; i++) counts[(ks[i] >> shift) & 0xFFU]++;
        int skip = 0;
        for (int b = 0; b < 256; b++) {
            if (counts[b] == (size_t)n) { skip = 1; break; }
        }
        if (skip) continue;
        size_t sum = 0;
        for (int b = 0; b < 256; b++) { size_t c = counts[b]; counts[b] = sum; sum += c; }
        for (int64_t i = 0; i < n; i++) {
            uint64_t v = ks[i];
            size_t pos = counts[(v >> shift) & 0xFFU]++;
            kd[pos] = v;
            idst[pos] = isrc[i];
        }
        uint64_t* ksw = ks; ks = kd; kd = ksw;
        int64_t* isw = isrc; isrc = idst; idst = isw;
    }
    if (isrc != op) memcpy(op, isrc, (size_t)n * sizeof(int64_t));
    free(k0); free(k1); free(i1);
    return n;
}

static inline int64_t tk_arr_take_f64(int64_t dst_ah, int64_t src_ah, int64_t idx_ah, int64_t len) {
    TkArr* dst = tk_arr_lookup(dst_ah);
    TkArr* src = tk_arr_lookup(src_ah);
    TkArr* idx = tk_arr_lookup(idx_ah);
    if (__builtin_expect(!dst || !src || !idx || len < 0, 0)) return 0LL;
    int64_t n = len < idx->len ? len : idx->len;
    if (n > dst->cap) tk_arr_grow(dst, n);
    if (n > dst->len) dst->len = n;
    int64_t* dp = dst->ptr;
    const int64_t* sp = src->ptr;
    const int64_t* ip = idx->ptr;
    int64_t slen = src->len;
    int64_t i = 0;
    for (; i + 4 <= n; i += 4) {
        int64_t j0 = ip[i], j1 = ip[i + 1], j2 = ip[i + 2], j3 = ip[i + 3];
        dp[i]     = ((uint64_t)j0 < (uint64_t)slen) ? sp[j0] : 0LL;
        dp[i + 1] = ((uint64_t)j1 < (uint64_t)slen) ? sp[j1] : 0LL;
        dp[i + 2] = ((uint64_t)j2 < (uint64_t)slen) ? sp[j2] : 0LL;
        dp[i + 3] = ((uint64_t)j3 < (uint64_t)slen) ? sp[j3] : 0LL;
    }
    for (; i < n; i++) {
        int64_t j = ip[i];
        dp[i] = ((uint64_t)j < (uint64_t)slen) ? sp[j] : 0LL;
    }
    return n;
}

static inline int64_t tk_arr_cmp_f64(
    int64_t dst_ah, int64_t ah, int64_t bh, int64_t len, int64_t cmp_op
) {
    TkArr* dst = tk_arr_lookup(dst_ah);
    TkArr* a = tk_arr_lookup(ah);
    TkArr* b = tk_arr_lookup(bh);
    if (__builtin_expect(!dst || !a || !b || len < 0, 0)) return 0LL;
    int64_t n = len;
    if (a->len < n) n = a->len;
    if (b->len < n) n = b->len;
    if (n > dst->cap) tk_arr_grow(dst, n);
    if (n > dst->len) dst->len = n;
    double* dp = (double*)dst->ptr;
    const double* pa = (const double*)a->ptr;
    const double* pb = (const double*)b->ptr;
    int64_t cnt = 0;
    switch (cmp_op) {
        case 0: for (int64_t i = 0; i < n; i++) { int m = (pa[i] == pb[i]); dp[i] = m ? 1.0 : 0.0; cnt += m; } break;
        case 1: for (int64_t i = 0; i < n; i++) { int m = (pa[i] != pb[i]); dp[i] = m ? 1.0 : 0.0; cnt += m; } break;
        case 2: for (int64_t i = 0; i < n; i++) { int m = (pa[i] <  pb[i]); dp[i] = m ? 1.0 : 0.0; cnt += m; } break;
        case 3: for (int64_t i = 0; i < n; i++) { int m = (pa[i] <= pb[i]); dp[i] = m ? 1.0 : 0.0; cnt += m; } break;
        case 4: for (int64_t i = 0; i < n; i++) { int m = (pa[i] >  pb[i]); dp[i] = m ? 1.0 : 0.0; cnt += m; } break;
        case 5: for (int64_t i = 0; i < n; i++) { int m = (pa[i] >= pb[i]); dp[i] = m ? 1.0 : 0.0; cnt += m; } break;
        default: return 0LL;
    }
    return cnt;
}

static inline int64_t tk_arr_cmp_scalar_f64(
    int64_t dst_ah, int64_t ah, double scalar, int64_t len, int64_t cmp_op
) {
    TkArr* dst = tk_arr_lookup(dst_ah);
    TkArr* a = tk_arr_lookup(ah);
    if (__builtin_expect(!dst || !a || len < 0, 0)) return 0LL;
    int64_t n = len < a->len ? len : a->len;
    if (n > dst->cap) tk_arr_grow(dst, n);
    if (n > dst->len) dst->len = n;
    double* dp = (double*)dst->ptr;
    const double* pa = (const double*)a->ptr;
    int64_t cnt = 0;
    switch (cmp_op) {
        case 0: for (int64_t i = 0; i < n; i++) { int m = (pa[i] == scalar); dp[i] = m ? 1.0 : 0.0; cnt += m; } break;
        case 1: for (int64_t i = 0; i < n; i++) { int m = (pa[i] != scalar); dp[i] = m ? 1.0 : 0.0; cnt += m; } break;
        case 2: for (int64_t i = 0; i < n; i++) { int m = (pa[i] <  scalar); dp[i] = m ? 1.0 : 0.0; cnt += m; } break;
        case 3: for (int64_t i = 0; i < n; i++) { int m = (pa[i] <= scalar); dp[i] = m ? 1.0 : 0.0; cnt += m; } break;
        case 4: for (int64_t i = 0; i < n; i++) { int m = (pa[i] >  scalar); dp[i] = m ? 1.0 : 0.0; cnt += m; } break;
        case 5: for (int64_t i = 0; i < n; i++) { int m = (pa[i] >= scalar); dp[i] = m ? 1.0 : 0.0; cnt += m; } break;
        default: return 0LL;
    }
    return cnt;
}

#if defined(TK_HAS_RT_DROP) && defined(TK_NEED_BUF_FS)
static TK_NOINLINE int64_t tk_fs_create_excl(int64_t path_id, int64_t mode) {
    char pbuf[4096];
    int64_t n = tk_rt_str_copy_to_buf(path_id, (uint8_t*)pbuf, (int64_t)sizeof(pbuf) - 1);
    if (n <= 0 || n >= (int64_t)sizeof(pbuf)) return 0;
    if (memchr(pbuf, 0, (size_t)n) != NULL) return 0;
    pbuf[n] = '\0';
#ifdef _WIN32
    (void)mode;
    int fd = _open(pbuf, _O_CREAT | _O_EXCL | _O_RDWR | _O_BINARY, _S_IREAD | _S_IWRITE);
    if (fd < 0) return 0;
    _close(fd);
    return 1;
#elif defined(__wasm__)
    (void)mode;
    return tk_wasm_vfs_create_excl(pbuf);
#else
    int fd = open(pbuf, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, (mode_t)(mode & 07777));
    if (fd < 0) return 0;
    close(fd);
    return 1;
#endif
}

static TK_NOINLINE int64_t tk_fs_mkdir_mode(int64_t path_id, int64_t mode) {
    char pbuf[4096];
    int64_t n = tk_rt_str_copy_to_buf(path_id, (uint8_t*)pbuf, (int64_t)sizeof(pbuf) - 1);
    if (n <= 0 || n >= (int64_t)sizeof(pbuf)) return 0;
    if (memchr(pbuf, 0, (size_t)n) != NULL) return 0;
    pbuf[n] = '\0';
#ifdef _WIN32
    (void)mode;
    return _mkdir(pbuf) == 0 ? 1 : 0;
#elif defined(__wasm__)
    (void)mode;
    return tk_wasm_vfs_mkdir(pbuf);
#else
    return mkdir(pbuf, (mode_t)(mode & 07777)) == 0 ? 1 : 0;
#endif
}
#endif

static inline int64_t tk_fs_is_tty_fd(int64_t fd) {
    if (fd < 0 || fd > 2147483647LL) return 0;
#ifdef _WIN32
    return _isatty((int)fd) ? 1 : 0;
#elif defined(__wasm__)
    return 0;
#else
    return isatty((int)fd) ? 1 : 0;
#endif
}


#ifdef TK_NEED_FD_POLL
static TK_NOINLINE int64_t tk_fd_poll(int64_t arr_h, int64_t timeout_ms) {
    TkArr* a = tk_arr_lookup(arr_h);
    if (!a) return tk_rt_fd_poll_raw(NULL, 0, timeout_ms);
    return tk_rt_fd_poll_raw(a->ptr, a->len, timeout_ms);
}
#endif

static inline int64_t tk_time_mono_us(void) {
#ifdef _WIN32
    LARGE_INTEGER freq, cnt;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&cnt);
    if (freq.QuadPart <= 0) return 0;
    int64_t secs = (int64_t)(cnt.QuadPart / freq.QuadPart);
    int64_t rem = (int64_t)(cnt.QuadPart % freq.QuadPart);
    return secs * 1000000LL + (rem * 1000000LL) / (int64_t)freq.QuadPart;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000000LL + (int64_t)(ts.tv_nsec / 1000LL);
#endif
}

#define TK_HAS_BUF_ARR 1
static inline void tk_buf_arr_cleanup_backing(void* ptr, size_t mlen) {
    if (!ptr) return;
    if (mlen >= TK_SLAB_BASE && mlen < TK_SLAB_BASE + TK_SMALL_CLASSES) return;
    if (mlen >= TK_POOL_BIG_BASE && mlen <= TK_POOL_MAX_TAG) {
        uint32_t bcls = (uint32_t)(mlen - TK_POOL_BIG_BASE);
#ifndef _WIN32
        munmap(ptr, 524288ULL << bcls);
#else
        (void)bcls;
        free(ptr);
#endif
        return;
    }
#ifndef _WIN32
    if (mlen > TK_POOL_MAX_TAG) munmap(ptr, mlen);
    else free(ptr);
#else
    free(ptr);
#endif
}

static TK_NOINLINE void tk_buf_arr_tls_cleanup(void) {
#ifdef TK_MT
    TkMtThreadState* st = tk_tls_state;
    tk_tls_state = NULL;
    tk_tls_buf_tbl = NULL;
    tk_tls_arr_tbl = NULL;
    tk_tls_tid = 0U;
    tk_tls_tid_prefix = 0U;
    if (st) {
        int64_t delta = (int64_t)(st->local_allocs - st->local_frees) - TK_MT_OWNER_ALIVE_BIT;
        int64_t after = atomic_fetch_add_explicit(&st->orphan_live, delta, memory_order_acq_rel) + delta;
        if (after == 0LL) {
            tk_mt_retire_state(st);
        }
    }
#else
    if (tk_buf_slots) {
        for (uint32_t i = 1; i < tk_buf_slot_used; i++) {
            if (tk_buf_slots[i].alive && tk_buf_slots[i].ptr) {
                tk_buf_arr_cleanup_backing(tk_buf_slots[i].ptr, tk_buf_slots[i].mmap_len);
            }
        }
        free(tk_buf_slots); tk_buf_slots = NULL; tk_buf_slot_cap = 0; tk_buf_slot_used = 1;
    }
    tk_buf_free_head = 0U;
    if (tk_arr_slots) {
        for (uint32_t i = 1; i < tk_arr_slot_used; i++) {
            if (tk_arr_slots[i].alive && tk_arr_slots[i].ptr) {
                tk_buf_arr_cleanup_backing(tk_arr_slots[i].ptr, tk_arr_slots[i].mmap_len);
            }
        }
        free(tk_arr_slots); tk_arr_slots = NULL; tk_arr_slot_cap = 0; tk_arr_slot_used = 1;
    }
    tk_arr_free_head = 0U;
    for (uint32_t bcls = 0; bcls < TK_POOL_BIG_COUNT; bcls++) {
        for (uint32_t k = 0; k < tk_tls_big_fl_len[bcls]; k++) {
#ifndef _WIN32
            munmap(tk_tls_big_fl[bcls][k], 524288ULL << bcls);
#else
            free(tk_tls_big_fl[bcls][k]);
#endif
        }
        tk_tls_big_fl_len[bcls] = 0U;
    }
    for (uint32_t i = 0; i < tk_tls_med_chunk_len; i++) {
        uint8_t* ch = (i < 64U) ? tk_tls_med_chunks_inline[i] : tk_tls_med_chunks_extra[i - 64U];
        if (ch) {
#ifndef _WIN32
            munmap(ch, TK_POOL_MED_CHUNK_BYTES);
#else
            free(ch);
#endif
        }
    }
    if (tk_tls_med_chunks_extra) { free(tk_tls_med_chunks_extra); tk_tls_med_chunks_extra = NULL; tk_tls_med_extra_cap = 0U; }
    tk_tls_med_chunk_len = 0U;
    tk_tls_med_cur = NULL;
    tk_tls_med_rem = 0ULL;
    for (uint32_t cls = 0; cls < TK_SMALL_CLASSES; cls++) tk_tls_small_fl[cls] = NULL;
    if (tk_tls_slabs) {
        for (uint32_t i = 0; i < tk_tls_slab_len; i++) free(tk_tls_slabs[i]);
        free(tk_tls_slabs);
        tk_tls_slabs = NULL;
        tk_tls_slab_len = 0U;
        tk_tls_slab_cap = 0U;
    }
    tk_tls_slab_cur = NULL;
    tk_tls_slab_rem = 0ULL;
#endif
}

static TK_NOINLINE void tk_buf_arr_shutdown_cleanup(void) {
#ifdef TK_MT
    tk_mt_retire_spin_lock();
    TkMtThreadState* st = tk_mt_all_states;
    tk_mt_all_states = NULL;
    tk_mt_retired_states = NULL;
    tk_mt_retire_spin_unlock();
    while (st) {
        TkMtThreadState* next = st->next_all;
        if (st->tid > 0U && st->tid < 4096U) {
            atomic_store_explicit(&tk_mt_buf_tables[st->tid], NULL, memory_order_release);
            atomic_store_explicit(&tk_mt_arr_tables[st->tid], NULL, memory_order_release);
            atomic_store_explicit(&tk_mt_thread_states[st->tid], NULL, memory_order_release);
        }
        if (st->buf_tbl) {
            TkMtBufTable* tbl = st->buf_tbl;
            uint32_t used = tbl->owner_used;
            uint32_t nchunks = (used + 1023U) >> 10;
            if (nchunks > 1024U) nchunks = 1024U;
            for (uint32_t c = 0; c < nchunks; c++) {
                TkBuf* chunk = tbl->owner_chunks[c];
                if (!chunk) continue;
                uint32_t start = (c == 0U) ? 1U : 0U;
                uint32_t end = ((c + 1U) << 10) <= used ? 1024U : (used & 1023U);
                for (uint32_t j = start; j < end; j++) {
                    uint64_t bstate = atomic_load_explicit(&chunk[j].state, memory_order_relaxed);
                    if (((uint32_t)bstate) != 0U && chunk[j].ptr) {
                        tk_buf_arr_cleanup_backing(chunk[j].ptr, chunk[j].mmap_len);
                    }
                }
                free(chunk);
            }
            free(tbl);
        }
        if (st->arr_tbl) {
            TkMtArrTable* tbl = st->arr_tbl;
            uint32_t used = tbl->owner_used;
            uint32_t nchunks = (used + 1023U) >> 10;
            if (nchunks > 1024U) nchunks = 1024U;
            for (uint32_t c = 0; c < nchunks; c++) {
                TkArr* chunk = tbl->owner_chunks[c];
                if (!chunk) continue;
                uint32_t start = (c == 0U) ? 1U : 0U;
                uint32_t end = ((c + 1U) << 10) <= used ? 1024U : (used & 1023U);
                for (uint32_t j = start; j < end; j++) {
                    uint64_t astate = atomic_load_explicit(&chunk[j].state, memory_order_relaxed);
                    if (((uint32_t)astate) != 0U && chunk[j].ptr) {
                        tk_buf_arr_cleanup_backing(chunk[j].ptr, chunk[j].mmap_len);
                    }
                }
                free(chunk);
            }
            free(tbl);
        }
        for (uint32_t ci = 0; ci < TK_COMP_SLOTS; ci++) {
            if (st->comp_tbl[ci] && st->comp_shutdown_fn[ci]) {
                st->comp_shutdown_fn[ci](st->tid, st->comp_tbl[ci]);
                st->comp_tbl[ci] = NULL;
            }
        }
        tk_mt_free_state_backings(st);
        free(st);
        st = next;
    }
    tk_tls_state = NULL;
    tk_tls_buf_tbl = NULL;
    tk_tls_arr_tbl = NULL;
    tk_tls_tid = 0U;
    tk_tls_tid_prefix = 0U;
#endif
}
