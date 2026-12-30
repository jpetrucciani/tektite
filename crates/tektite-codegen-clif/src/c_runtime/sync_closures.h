
// ============================================================================
// Native Cross-Platform C11 Concurrency & First-Class Capturing Closures
// (POSIX pthreads on Linux/macOS, Win32 threads/SRW/CV on Windows — ZERO Rust runtime!)
// All handles are backed by a lock-protected generational kind-tagged handle table
// (no raw pointer casts, no double-free/UAF, refcounted SyncChan/Mutex/Atomic).
// ============================================================================
#ifndef __wasm__
#define TK_USES_THREADS 1
#endif
#include <stdatomic.h>
#if !defined(_WIN32) && !defined(__wasm__)
#include <pthread.h>
#endif

// --- Unified Generational Kind-Tagged Handle Table for Sync & Closure Objects ---
enum {
    TK_SKIND_NONE = 0,
    TK_SKIND_CLOSURE = 1,
    TK_SKIND_ATOMIC = 2,
    TK_SKIND_MUTEX = 3,
    TK_SKIND_CHAN = 4,
    TK_SKIND_THREAD = 5,
    TK_SKIND_RWLOCK = 6
};

#define TK_SYNC_MAX_SLOTS 16384U

typedef struct {
    void* ptr;
    uint32_t gen;
    uint8_t kind;
    uint8_t alive;
    uint16_t _pad;
} TkSyncSlot;

TK_GLOBAL_NOINIT(TkSyncSlot tk_sync_slots[TK_SYNC_MAX_SLOTS]);
TK_GLOBAL(uint32_t tk_sync_slot_used, 1);
TK_GLOBAL_NOINIT(uint32_t tk_sync_free_list[TK_SYNC_MAX_SLOTS]);
TK_GLOBAL(uint32_t tk_sync_free_len, 0);

#ifdef _WIN32
TK_GLOBAL(SRWLOCK tk_sync_reg_mu, SRWLOCK_INIT);
static inline void tk_sync_reg_lock(void) { AcquireSRWLockExclusive(&tk_sync_reg_mu); }
static inline void tk_sync_reg_unlock(void) { ReleaseSRWLockExclusive(&tk_sync_reg_mu); }
#elif defined(__wasm__)
static inline void tk_sync_reg_lock(void) {}
static inline void tk_sync_reg_unlock(void) {}
#else
TK_GLOBAL(pthread_mutex_t tk_sync_reg_mu, PTHREAD_MUTEX_INITIALIZER);
static inline void tk_sync_reg_lock(void) { pthread_mutex_lock(&tk_sync_reg_mu); }
static inline void tk_sync_reg_unlock(void) { pthread_mutex_unlock(&tk_sync_reg_mu); }
#endif

static inline int64_t tk_sync_pack_handle(uint8_t kind, uint32_t gen, uint32_t idx) {
    uint64_t tag = (((uint64_t)(kind & 0xFU)) << 60) | (((uint64_t)(gen & 0x0FFFFFFFU)) << 32) | (uint64_t)idx;
    return (int64_t)tag;
}

static TK_NOINLINE int64_t tk_sync_reg_alloc(uint8_t kind, void* ptr) {
    tk_sync_reg_lock();
    uint32_t idx = 0;
    uint32_t gen = 1;
    if (tk_sync_free_len > 0) {
        idx = tk_sync_free_list[--tk_sync_free_len];
        gen = tk_sync_slots[idx].gen;
        if (gen == 0) gen = 1;
    } else if (tk_sync_slot_used < TK_SYNC_MAX_SLOTS) {
        idx = tk_sync_slot_used++;
        gen = 1;
    } else {
        tk_sync_reg_unlock();
        fprintf(stderr, "tektite: sync/closure handle table exhausted\n");
        exit(1);
    }
    tk_sync_slots[idx].ptr = ptr;
    tk_sync_slots[idx].gen = gen;
    tk_sync_slots[idx].kind = kind;
    tk_sync_slots[idx].alive = 1;
    tk_sync_reg_unlock();
    return tk_sync_pack_handle(kind, gen, idx);
}

static inline void* tk_sync_reg_peek_locked(int64_t h, uint8_t expected_kind, uint32_t* out_idx) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)((uh >> 32) & 0x0FFFFFFFULL);
    uint8_t kind = (uint8_t)((uh >> 60) & 0xFU);
    if (kind != expected_kind || idx == 0 || idx >= tk_sync_slot_used) return NULL;
    TkSyncSlot* s = &tk_sync_slots[idx];
    if (!s->alive || s->kind != expected_kind || s->gen != gen) return NULL;
    if (out_idx) *out_idx = idx;
    return s->ptr;
}

static TK_NOINLINE void* tk_sync_reg_take(int64_t h, uint8_t expected_kind) {
    tk_sync_reg_lock();
    uint32_t idx = 0;
    void* p = tk_sync_reg_peek_locked(h, expected_kind, &idx);
    if (p) {
        TkSyncSlot* s = &tk_sync_slots[idx];
        s->alive = 0;
        s->ptr = NULL;
        s->kind = TK_SKIND_NONE;
        uint32_t ngen = (s->gen + 1U) & 0x0FFFFFFFU;
        s->gen = ngen ? ngen : 1U;
        if (tk_sync_free_len < TK_SYNC_MAX_SLOTS) {
            tk_sync_free_list[tk_sync_free_len++] = idx;
        }
    }
    tk_sync_reg_unlock();
    return p;
}

// --- First-Class Capturing Closures (`TkClosure`, refcounted) ---
typedef struct {
    uintptr_t fn_ptr;
    int64_t arity;
    int64_t ncaps;
    int64_t caps[16];
    int64_t* ext_caps;
    _Atomic int64_t refs;
} TkClosure;

static inline void tk_closure_release(TkClosure* cl) {
    if (atomic_fetch_sub_explicit(&cl->refs, 1, memory_order_acq_rel) == 1) {
        if (cl->ext_caps) free(cl->ext_caps);
        free(cl);
    }
}

static inline TkClosure* tk_closure_borrow(int64_t h) {
    tk_sync_reg_lock();
    TkClosure* cl = (TkClosure*)tk_sync_reg_peek_locked(h, TK_SKIND_CLOSURE, NULL);
    if (cl) atomic_fetch_add_explicit(&cl->refs, 1, memory_order_relaxed);
    tk_sync_reg_unlock();
    return cl;
}

static TK_NOINLINE int64_t tk_closure_new(int64_t fn_ptr, int64_t arity, int64_t ncaps) {
    if (fn_ptr == 0 || arity < 0 || arity > 3 || ncaps < 0 || ncaps > 1024) return 0;
    TkClosure* cl = (TkClosure*)calloc(1, sizeof(TkClosure));
    if (!cl) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    cl->fn_ptr = (uintptr_t)fn_ptr;
    cl->arity = arity;
    cl->ncaps = ncaps;
    atomic_init(&cl->refs, 1);
    if (cl->ncaps > 16) {
        cl->ext_caps = (int64_t*)calloc((size_t)cl->ncaps, sizeof(int64_t));
        if (!cl->ext_caps) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    }
    return tk_sync_reg_alloc(TK_SKIND_CLOSURE, cl);
}

static inline int64_t tk_closure_env_set(int64_t h, int64_t idx, int64_t val) {
    TkClosure* cl = tk_closure_borrow(h);
    if (!cl) return 0;
    int64_t ok = 0;
    if (idx >= 0 && idx < cl->ncaps) {
        if (cl->ext_caps) cl->ext_caps[idx] = val; else cl->caps[idx] = val;
        ok = 1;
    }
    tk_closure_release(cl);
    return ok;
}

static inline int64_t tk_closure_env_get(int64_t h, int64_t idx) {
    TkClosure* cl = tk_closure_borrow(h);
    if (!cl) return 0;
    int64_t res = 0;
    if (idx >= 0 && idx < cl->ncaps) {
        res = cl->ext_caps ? cl->ext_caps[idx] : cl->caps[idx];
    }
    tk_closure_release(cl);
    return res;
}

static inline int64_t tk_closure_call0(int64_t h) {
    TkClosure* cl = tk_closure_borrow(h);
    if (!cl || !cl->fn_ptr || cl->arity != 0) {
        if (cl) tk_closure_release(cl);
        return 0;
    }
    typedef int64_t (*TkClFn0)(int64_t);
    int64_t res = ((TkClFn0)cl->fn_ptr)(h);
    tk_closure_release(cl);
    return res;
}

static inline int64_t tk_closure_call1(int64_t h, int64_t a0) {
    TkClosure* cl = tk_closure_borrow(h);
    if (!cl || !cl->fn_ptr || cl->arity != 1) {
        if (cl) tk_closure_release(cl);
        return 0;
    }
    typedef int64_t (*TkClFn1)(int64_t, int64_t);
    int64_t res = ((TkClFn1)cl->fn_ptr)(h, a0);
    tk_closure_release(cl);
    return res;
}

static inline int64_t tk_closure_call2(int64_t h, int64_t a0, int64_t a1) {
    TkClosure* cl = tk_closure_borrow(h);
    if (!cl || !cl->fn_ptr || cl->arity != 2) {
        if (cl) tk_closure_release(cl);
        return 0;
    }
    typedef int64_t (*TkClFn2)(int64_t, int64_t, int64_t);
    int64_t res = ((TkClFn2)cl->fn_ptr)(h, a0, a1);
    tk_closure_release(cl);
    return res;
}

static inline int64_t tk_closure_call3(int64_t h, int64_t a0, int64_t a1, int64_t a2) {
    TkClosure* cl = tk_closure_borrow(h);
    if (!cl || !cl->fn_ptr || cl->arity != 3) {
        if (cl) tk_closure_release(cl);
        return 0;
    }
    typedef int64_t (*TkClFn3)(int64_t, int64_t, int64_t, int64_t);
    int64_t res = ((TkClFn3)cl->fn_ptr)(h, a0, a1, a2);
    tk_closure_release(cl);
    return res;
}

static TK_NOINLINE int64_t tk_closure_free(int64_t h) {
    TkClosure* cl = (TkClosure*)tk_sync_reg_take(h, TK_SKIND_CLOSURE);
    if (!cl) return 0;
    tk_closure_release(cl);
    return 1;
}

// --- Native Lock-Free Cache-Line-Padded `AtomicI64` (generational slab, zero mutex on hot path) ---
#define TK_ATOMIC_CHUNK_SHIFT 10U
#define TK_ATOMIC_CHUNK_SIZE (1U << TK_ATOMIC_CHUNK_SHIFT)
#define TK_ATOMIC_MAX_CHUNKS 256U

typedef struct {
    _Atomic uint32_t gen; // odd = live, even/0 = freed
    uint32_t _pad0;
    _Atomic int64_t val;
    uint8_t _pad1[48]; // 64-byte cache-line stride prevents false sharing across adjacent atomics
} TkAtomicSlot;

TK_GLOBAL_NOINIT(TkAtomicSlot* _Atomic tk_atomic_chunks[TK_ATOMIC_MAX_CHUNKS]);
TK_GLOBAL(uint32_t tk_atomic_used, 1);
TK_GLOBAL(uint32_t* tk_atomic_free_list, NULL);
TK_GLOBAL(uint32_t tk_atomic_free_len, 0);
TK_GLOBAL(uint32_t tk_atomic_free_cap, 0);

static inline TkAtomicSlot* tk_atomic_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint8_t kind = (uint8_t)((uh >> 60) & 0xFU);
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)((uh >> 32) & 0x0FFFFFFFULL);
    if (__builtin_expect(kind != TK_SKIND_ATOMIC || idx == 0U || (gen & 1U) == 0U, 0)) return NULL;
    uint32_t cidx = idx >> TK_ATOMIC_CHUNK_SHIFT;
    if (__builtin_expect(cidx >= TK_ATOMIC_MAX_CHUNKS, 0)) return NULL;
    TkAtomicSlot* chunk = atomic_load_explicit(&tk_atomic_chunks[cidx], memory_order_acquire);
    if (__builtin_expect(!chunk, 0)) return NULL;
    TkAtomicSlot* slot = &chunk[idx & (TK_ATOMIC_CHUNK_SIZE - 1U)];
    if (__builtin_expect(atomic_load_explicit(&slot->gen, memory_order_acquire) != gen, 0)) return NULL;
    return slot;
}

static TK_NOINLINE int64_t tk_atomic_new(int64_t init) {
    tk_sync_reg_lock();
    uint32_t idx = 0;
    if (tk_atomic_free_len > 0U) {
        idx = tk_atomic_free_list[--tk_atomic_free_len];
    } else {
        if (tk_atomic_used >= TK_ATOMIC_MAX_CHUNKS * TK_ATOMIC_CHUNK_SIZE) {
            tk_sync_reg_unlock();
            fprintf(stderr, "tektite: atomic handle table exhausted\n");
            exit(1);
        }
        idx = tk_atomic_used++;
    }
    uint32_t cidx = idx >> TK_ATOMIC_CHUNK_SHIFT;
    TkAtomicSlot* chunk = atomic_load_explicit(&tk_atomic_chunks[cidx], memory_order_relaxed);
    if (!chunk) {
        uintptr_t raw = (uintptr_t)calloc((size_t)TK_ATOMIC_CHUNK_SIZE + 1U, sizeof(TkAtomicSlot));
        if (!raw) {
            tk_sync_reg_unlock();
            fprintf(stderr, "tektite: out of memory\n");
            exit(1);
        }
        chunk = (TkAtomicSlot*)((raw + 63U) & ~(uintptr_t)63U);
        atomic_store_explicit(&tk_atomic_chunks[cidx], chunk, memory_order_release);
    }
    TkAtomicSlot* slot = &chunk[idx & (TK_ATOMIC_CHUNK_SIZE - 1U)];
    uint32_t prev = atomic_load_explicit(&slot->gen, memory_order_relaxed);
    uint32_t gen = (prev == 0U) ? 1U : ((prev + 1U) & 0x0FFFFFFFU);
    if ((gen & 1U) == 0U) gen = (gen + 1U) & 0x0FFFFFFFU;
    if (gen == 0U) gen = 1U;
    atomic_store_explicit(&slot->val, init, memory_order_relaxed);
    atomic_store_explicit(&slot->gen, gen, memory_order_release);
    tk_sync_reg_unlock();
    return tk_sync_pack_handle(TK_SKIND_ATOMIC, gen, idx);
}

static inline int64_t tk_atomic_load(int64_t h) {
    TkAtomicSlot* s = tk_atomic_lookup(h);
    if (__builtin_expect(!s, 0)) return 0;
    return atomic_load_explicit(&s->val, memory_order_seq_cst);
}

static inline int64_t tk_atomic_store(int64_t h, int64_t v) {
    TkAtomicSlot* s = tk_atomic_lookup(h);
    if (__builtin_expect(!s, 0)) return 0;
    atomic_store_explicit(&s->val, v, memory_order_seq_cst);
    return v;
}

static inline int64_t tk_atomic_add(int64_t h, int64_t delta) {
    TkAtomicSlot* s = tk_atomic_lookup(h);
    if (__builtin_expect(!s, 0)) return 0;
    return atomic_fetch_add_explicit(&s->val, delta, memory_order_seq_cst);
}

static inline int64_t tk_atomic_cas(int64_t h, int64_t expected, int64_t desired) {
    TkAtomicSlot* s = tk_atomic_lookup(h);
    if (__builtin_expect(!s, 0)) return 0;
    int64_t exp = expected;
    return atomic_compare_exchange_strong_explicit(&s->val, &exp, desired, memory_order_seq_cst, memory_order_seq_cst) ? 1 : 0;
}

static TK_NOINLINE int64_t tk_atomic_free(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint8_t kind = (uint8_t)((uh >> 60) & 0xFU);
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)((uh >> 32) & 0x0FFFFFFFULL);
    if (kind != TK_SKIND_ATOMIC || idx == 0U || (gen & 1U) == 0U) return 0;
    uint32_t cidx = idx >> TK_ATOMIC_CHUNK_SHIFT;
    if (cidx >= TK_ATOMIC_MAX_CHUNKS) return 0;
    tk_sync_reg_lock();
    TkAtomicSlot* chunk = atomic_load_explicit(&tk_atomic_chunks[cidx], memory_order_relaxed);
    if (!chunk) { tk_sync_reg_unlock(); return 0; }
    TkAtomicSlot* slot = &chunk[idx & (TK_ATOMIC_CHUNK_SIZE - 1U)];
    if (atomic_load_explicit(&slot->gen, memory_order_relaxed) != gen) {
        tk_sync_reg_unlock();
        return 0;
    }
    uint32_t dead_gen = (gen + 1U) & 0x0FFFFFFFU; // even = dead
    atomic_store_explicit(&slot->gen, dead_gen, memory_order_release);
    if (tk_atomic_free_len == tk_atomic_free_cap) {
        uint32_t ncap = tk_atomic_free_cap ? (tk_atomic_free_cap * 2U) : 256U;
        uint32_t* nfl = (uint32_t*)realloc(tk_atomic_free_list, (size_t)ncap * sizeof(uint32_t));
        if (nfl) {
            tk_atomic_free_list = nfl;
            tk_atomic_free_cap = ncap;
        }
    }
    if (tk_atomic_free_len < tk_atomic_free_cap) {
        tk_atomic_free_list[tk_atomic_free_len++] = idx;
    }
    tk_sync_reg_unlock();
    return 1;
}

// --- Native OS `Mutex` + Bounded Thread-Safe `SyncChan` + `thread_spawn` / `thread_join` ---
#ifdef _WIN32
typedef struct {
    CRITICAL_SECTION cs;
    _Atomic int64_t refs;
} TkMutex;

static inline void tk_mutex_release(TkMutex* m) {
    if (atomic_fetch_sub_explicit(&m->refs, 1, memory_order_acq_rel) == 1) {
        DeleteCriticalSection(&m->cs);
        free(m);
    }
}

static inline TkMutex* tk_mutex_borrow(int64_t h) {
    tk_sync_reg_lock();
    TkMutex* m = (TkMutex*)tk_sync_reg_peek_locked(h, TK_SKIND_MUTEX, NULL);
    if (m) atomic_fetch_add_explicit(&m->refs, 1, memory_order_relaxed);
    tk_sync_reg_unlock();
    return m;
}

static TK_NOINLINE int64_t tk_mutex_new(void) {
    TkMutex* m = (TkMutex*)malloc(sizeof(TkMutex));
    if (!m) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    InitializeCriticalSection(&m->cs);
    atomic_init(&m->refs, 1);
    return tk_sync_reg_alloc(TK_SKIND_MUTEX, m);
}
static inline int64_t tk_mutex_lock(int64_t h) {
    TkMutex* m = tk_mutex_borrow(h);
    if (!m) return 0;
    EnterCriticalSection(&m->cs);
    tk_mutex_release(m);
    return 1;
}
static inline int64_t tk_mutex_unlock(int64_t h) {
    TkMutex* m = tk_mutex_borrow(h);
    if (!m) return 0;
    LeaveCriticalSection(&m->cs);
    tk_mutex_release(m);
    return 1;
}
static TK_NOINLINE int64_t tk_mutex_free(int64_t h) {
    TkMutex* m = (TkMutex*)tk_sync_reg_take(h, TK_SKIND_MUTEX);
    if (!m) return 0;
    tk_mutex_release(m);
    return 1;
}

typedef struct {
    SRWLOCK rw;
    _Atomic int64_t refs;
} TkRwLock;

static inline void tk_rwlock_release(TkRwLock* r) {
    if (atomic_fetch_sub_explicit(&r->refs, 1, memory_order_acq_rel) == 1) {
        free(r);
    }
}

static inline TkRwLock* tk_rwlock_borrow(int64_t h) {
    tk_sync_reg_lock();
    TkRwLock* r = (TkRwLock*)tk_sync_reg_peek_locked(h, TK_SKIND_RWLOCK, NULL);
    if (r) atomic_fetch_add_explicit(&r->refs, 1, memory_order_relaxed);
    tk_sync_reg_unlock();
    return r;
}

static TK_NOINLINE int64_t tk_rwlock_new(void) {
    TkRwLock* r = (TkRwLock*)calloc(1, sizeof(TkRwLock));
    if (!r) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    InitializeSRWLock(&r->rw);
    atomic_init(&r->refs, 1);
    return tk_sync_reg_alloc(TK_SKIND_RWLOCK, r);
}
static inline int64_t tk_rwlock_read_lock(int64_t h) {
    TkRwLock* r = tk_rwlock_borrow(h);
    if (!r) return 0;
    AcquireSRWLockShared(&r->rw);
    tk_rwlock_release(r);
    return 1;
}
static inline int64_t tk_rwlock_read_unlock(int64_t h) {
    TkRwLock* r = tk_rwlock_borrow(h);
    if (!r) return 0;
    ReleaseSRWLockShared(&r->rw);
    tk_rwlock_release(r);
    return 1;
}
static inline int64_t tk_rwlock_write_lock(int64_t h) {
    TkRwLock* r = tk_rwlock_borrow(h);
    if (!r) return 0;
    AcquireSRWLockExclusive(&r->rw);
    tk_rwlock_release(r);
    return 1;
}
static inline int64_t tk_rwlock_write_unlock(int64_t h) {
    TkRwLock* r = tk_rwlock_borrow(h);
    if (!r) return 0;
    ReleaseSRWLockExclusive(&r->rw);
    tk_rwlock_release(r);
    return 1;
}
static TK_NOINLINE int64_t tk_rwlock_free(int64_t h) {
    TkRwLock* r = (TkRwLock*)tk_sync_reg_take(h, TK_SKIND_RWLOCK);
    if (!r) return 0;
    tk_rwlock_release(r);
    return 1;
}

typedef struct {
    CRITICAL_SECTION cs;
    CONDITION_VARIABLE not_empty;
    CONDITION_VARIABLE not_full;
    int64_t* ring;
    int64_t cap;
    int64_t head;
    int64_t len;
    int closed;
    _Atomic int64_t refs;
} TkSyncChan;

static inline void tk_sync_chan_release(TkSyncChan* ch) {
    if (atomic_fetch_sub_explicit(&ch->refs, 1, memory_order_acq_rel) == 1) {
        DeleteCriticalSection(&ch->cs);
        free(ch->ring);
        free(ch);
    }
}

static inline TkSyncChan* tk_sync_chan_borrow(int64_t h) {
    tk_sync_reg_lock();
    TkSyncChan* ch = (TkSyncChan*)tk_sync_reg_peek_locked(h, TK_SKIND_CHAN, NULL);
    if (ch) atomic_fetch_add_explicit(&ch->refs, 1, memory_order_relaxed);
    tk_sync_reg_unlock();
    return ch;
}

static TK_NOINLINE int64_t tk_sync_chan_new(int64_t cap) {
    int64_t c = cap > 0 ? cap : 16;
    if (c > (1LL << 24)) c = (1LL << 24);
    TkSyncChan* ch = (TkSyncChan*)calloc(1, sizeof(TkSyncChan));
    if (!ch) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    ch->ring = (int64_t*)calloc((size_t)c, sizeof(int64_t));
    if (!ch->ring) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    ch->cap = c;
    atomic_init(&ch->refs, 1);
    InitializeCriticalSection(&ch->cs);
    InitializeConditionVariable(&ch->not_empty);
    InitializeConditionVariable(&ch->not_full);
    return tk_sync_reg_alloc(TK_SKIND_CHAN, ch);
}

static TK_NOINLINE int64_t tk_sync_chan_send(int64_t h, int64_t val) {
    TkSyncChan* ch = tk_sync_chan_borrow(h);
    if (!ch) return 0;
    EnterCriticalSection(&ch->cs);
    while (ch->len >= ch->cap && !ch->closed) {
        SleepConditionVariableCS(&ch->not_full, &ch->cs, INFINITE);
    }
    int64_t ok = 0;
    if (!ch->closed) {
        int64_t tail = (ch->head + ch->len) % ch->cap;
        ch->ring[tail] = val;
        ch->len++;
        WakeConditionVariable(&ch->not_empty);
        ok = 1;
    }
    LeaveCriticalSection(&ch->cs);
    tk_sync_chan_release(ch);
    return ok;
}

static TK_NOINLINE int64_t tk_sync_chan_recv(int64_t h) {
    TkSyncChan* ch = tk_sync_chan_borrow(h);
    if (!ch) return 0;
    EnterCriticalSection(&ch->cs);
    while (ch->len == 0 && !ch->closed) {
        SleepConditionVariableCS(&ch->not_empty, &ch->cs, INFINITE);
    }
    int64_t val = 0;
    if (ch->len > 0) {
        val = ch->ring[ch->head];
        ch->head = (ch->head + 1) % ch->cap;
        ch->len--;
        WakeConditionVariable(&ch->not_full);
    }
    LeaveCriticalSection(&ch->cs);
    tk_sync_chan_release(ch);
    return val;
}

static TK_NOINLINE int64_t tk_sync_chan_try_recv(int64_t h, int64_t def) {
    TkSyncChan* ch = tk_sync_chan_borrow(h);
    if (!ch) return def;
    EnterCriticalSection(&ch->cs);
    int64_t val = def;
    if (ch->len > 0) {
        val = ch->ring[ch->head];
        ch->head = (ch->head + 1) % ch->cap;
        ch->len--;
        WakeConditionVariable(&ch->not_full);
    }
    LeaveCriticalSection(&ch->cs);
    tk_sync_chan_release(ch);
    return val;
}

static TK_NOINLINE int64_t tk_sync_chan_close(int64_t h) {
    TkSyncChan* ch = tk_sync_chan_borrow(h);
    if (!ch) return 0;
    EnterCriticalSection(&ch->cs);
    ch->closed = 1;
    WakeAllConditionVariable(&ch->not_empty);
    WakeAllConditionVariable(&ch->not_full);
    LeaveCriticalSection(&ch->cs);
    tk_sync_chan_release(ch);
    return 1;
}

static TK_NOINLINE int64_t tk_sync_chan_free(int64_t h) {
    TkSyncChan* ch = (TkSyncChan*)tk_sync_reg_take(h, TK_SKIND_CHAN);
    if (!ch) return 0;
    EnterCriticalSection(&ch->cs);
    ch->closed = 1;
    WakeAllConditionVariable(&ch->not_empty);
    WakeAllConditionVariable(&ch->not_full);
    LeaveCriticalSection(&ch->cs);
    tk_sync_chan_release(ch);
    return 1;
}

typedef struct {
    HANDLE th;
    int is_closure;
    int own_closure;
    int64_t fn_or_cl;
    int64_t arg;
    int64_t result;
} TkThread;

static DWORD WINAPI tk_win_thread_trampoline(LPVOID p) {
    TkThread* t = (TkThread*)p;
    if (t->is_closure) {
        t->result = tk_closure_call0(t->fn_or_cl);
    } else {
        typedef int64_t (*TkFn1)(int64_t);
        t->result = ((TkFn1)(uintptr_t)t->fn_or_cl)(t->arg);
    }
#ifdef TK_HAS_COMPOSITE
    tk_composite_tls_cleanup();
#endif
#ifdef TK_HAS_BUF_ARR
    tk_buf_arr_tls_cleanup();
#endif
    return 0;
}

static TK_NOINLINE int64_t tk_thread_spawn_closure(int64_t cl_h, int64_t own_cl) {
#ifdef TK_MT
    atomic_store_explicit(&tk_mt_spawned, 1U, memory_order_release);
#endif
    TkThread* t = (TkThread*)calloc(1, sizeof(TkThread));
    if (!t) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    t->is_closure = 1;
    t->own_closure = own_cl ? 1 : 0;
    t->fn_or_cl = cl_h;
    t->th = CreateThread(NULL, 0, tk_win_thread_trampoline, t, 0, NULL);
    if (!t->th) {
        if (t->own_closure) tk_closure_free(cl_h);
        free(t);
        return 0;
    }
    return tk_sync_reg_alloc(TK_SKIND_THREAD, t);
}

static TK_NOINLINE int64_t tk_thread_spawn_fn(int64_t fn_ptr, int64_t arg) {
    if (fn_ptr == 0) return 0;
#ifdef TK_MT
    atomic_store_explicit(&tk_mt_spawned, 1U, memory_order_release);
#endif
    TkThread* t = (TkThread*)calloc(1, sizeof(TkThread));
    if (!t) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    t->is_closure = 0;
    t->own_closure = 0;
    t->fn_or_cl = fn_ptr;
    t->arg = arg;
    t->th = CreateThread(NULL, 0, tk_win_thread_trampoline, t, 0, NULL);
    if (!t->th) {
        free(t);
        return 0;
    }
    return tk_sync_reg_alloc(TK_SKIND_THREAD, t);
}

static TK_NOINLINE int64_t tk_thread_join(int64_t h) {
    TkThread* t = (TkThread*)tk_sync_reg_take(h, TK_SKIND_THREAD);
    if (!t) return 0;
    WaitForSingleObject(t->th, INFINITE);
    CloseHandle(t->th);
    if (t->is_closure && t->own_closure) tk_closure_free(t->fn_or_cl);
    int64_t res = t->result;
    free(t);
    return res;
}
#elif defined(__wasm__)
static inline int64_t tk_mutex_new(void) { return tk_sync_reg_alloc(TK_SKIND_MUTEX, (void*)1); }
static inline int64_t tk_mutex_lock(int64_t h) { return tk_sync_reg_peek_locked(h, TK_SKIND_MUTEX, NULL) ? 1 : 0; }
static inline int64_t tk_mutex_unlock(int64_t h) { return tk_sync_reg_peek_locked(h, TK_SKIND_MUTEX, NULL) ? 1 : 0; }
static inline int64_t tk_mutex_free(int64_t h) { return tk_sync_reg_take(h, TK_SKIND_MUTEX) ? 1 : 0; }

static inline int64_t tk_rwlock_new(void) { return tk_sync_reg_alloc(TK_SKIND_RWLOCK, (void*)1); }
static inline int64_t tk_rwlock_read_lock(int64_t h) { return tk_sync_reg_peek_locked(h, TK_SKIND_RWLOCK, NULL) ? 1 : 0; }
static inline int64_t tk_rwlock_read_unlock(int64_t h) { return tk_sync_reg_peek_locked(h, TK_SKIND_RWLOCK, NULL) ? 1 : 0; }
static inline int64_t tk_rwlock_write_lock(int64_t h) { return tk_sync_reg_peek_locked(h, TK_SKIND_RWLOCK, NULL) ? 1 : 0; }
static inline int64_t tk_rwlock_write_unlock(int64_t h) { return tk_sync_reg_peek_locked(h, TK_SKIND_RWLOCK, NULL) ? 1 : 0; }
static inline int64_t tk_rwlock_free(int64_t h) { return tk_sync_reg_take(h, TK_SKIND_RWLOCK) ? 1 : 0; }

typedef struct {
    int64_t* ring;
    uint32_t cap;
    uint32_t head;
    uint32_t tail;
    uint32_t count;
    int closed;
} TkWasmChan;

static TK_NOINLINE int64_t tk_sync_chan_new(int64_t cap) {
    uint32_t c = cap <= 0 ? 1U : (cap > 1048576LL ? 1048576U : (uint32_t)cap);
    TkWasmChan* ch = (TkWasmChan*)calloc(1, sizeof(TkWasmChan));
    if (!ch) return 0;
    ch->ring = (int64_t*)calloc((size_t)c, sizeof(int64_t));
    if (!ch->ring) { free(ch); return 0; }
    ch->cap = c;
    return tk_sync_reg_alloc(TK_SKIND_CHAN, ch);
}
static TK_NOINLINE int64_t tk_sync_chan_send(int64_t h, int64_t val) {
    TkWasmChan* ch = (TkWasmChan*)tk_sync_reg_peek_locked(h, TK_SKIND_CHAN, NULL);
    if (!ch || ch->closed || ch->count >= ch->cap) return 0;
    ch->ring[ch->tail] = val;
    ch->tail = (ch->tail + 1U) % ch->cap;
    ch->count++;
    return 1;
}
static TK_NOINLINE int64_t tk_sync_chan_recv(int64_t h) {
    TkWasmChan* ch = (TkWasmChan*)tk_sync_reg_peek_locked(h, TK_SKIND_CHAN, NULL);
    if (!ch || ch->count == 0U) return 0;
    int64_t v = ch->ring[ch->head];
    ch->head = (ch->head + 1U) % ch->cap;
    ch->count--;
    return v;
}
static TK_NOINLINE int64_t tk_sync_chan_try_recv(int64_t h, int64_t def) {
    TkWasmChan* ch = (TkWasmChan*)tk_sync_reg_peek_locked(h, TK_SKIND_CHAN, NULL);
    if (!ch || ch->count == 0U) return def;
    int64_t v = ch->ring[ch->head];
    ch->head = (ch->head + 1U) % ch->cap;
    ch->count--;
    return v;
}
static TK_NOINLINE int64_t tk_sync_chan_close(int64_t h) {
    TkWasmChan* ch = (TkWasmChan*)tk_sync_reg_peek_locked(h, TK_SKIND_CHAN, NULL);
    if (!ch) return 0;
    ch->closed = 1;
    return 1;
}
static TK_NOINLINE int64_t tk_sync_chan_free(int64_t h) {
    TkWasmChan* ch = (TkWasmChan*)tk_sync_reg_take(h, TK_SKIND_CHAN);
    if (!ch) return 0;
    free(ch->ring);
    free(ch);
    return 1;
}

typedef struct { int64_t result; } TkWasmThread;
static TK_NOINLINE int64_t tk_thread_spawn_closure(int64_t cl_h, int64_t own_cl) {
    TkWasmThread* t = (TkWasmThread*)calloc(1, sizeof(TkWasmThread));
    if (!t) return 0;
    t->result = tk_closure_call0(cl_h);
    if (own_cl) tk_closure_free(cl_h);
    return tk_sync_reg_alloc(TK_SKIND_THREAD, t);
}
static TK_NOINLINE int64_t tk_thread_spawn_fn(int64_t fn_ptr, int64_t arg) {
    TkWasmThread* t = (TkWasmThread*)calloc(1, sizeof(TkWasmThread));
    if (!t) return 0;
    typedef int64_t (*TkFn1)(int64_t);
    t->result = fn_ptr ? ((TkFn1)(uintptr_t)fn_ptr)(arg) : 0;
    return tk_sync_reg_alloc(TK_SKIND_THREAD, t);
}
static TK_NOINLINE int64_t tk_thread_join(int64_t h) {
    TkWasmThread* t = (TkWasmThread*)tk_sync_reg_take(h, TK_SKIND_THREAD);
    if (!t) return 0;
    int64_t r = t->result;
    free(t);
    return r;
}
#else
static inline void tk_sync_cpu_pause(void) {
#if defined(__x86_64__) || defined(__i386__)
    __asm__ __volatile__("pause" ::: "memory");
#elif defined(__aarch64__) || defined(__arm__)
    __asm__ __volatile__("yield" ::: "memory");
#endif
}

// --- Lock-Free Cache-Line-Aligned `Mutex` Generational Slab (zero global spinlock on lock/unlock) ---
#define TK_MUTEX_CHUNK_SHIFT 8U
#define TK_MUTEX_CHUNK_SIZE (1U << TK_MUTEX_CHUNK_SHIFT)
#define TK_MUTEX_MAX_CHUNKS 256U

typedef struct {
    _Alignas(64) _Atomic uint32_t gen; // odd = live, even/0 = freed
    uint32_t initialized;
    pthread_mutex_t mu;
} TkMutexSlot;

TK_GLOBAL_NOINIT(TkMutexSlot* _Atomic tk_mutex_chunks[TK_MUTEX_MAX_CHUNKS]);
TK_GLOBAL_NOINIT(void* tk_mutex_chunks_raw[TK_MUTEX_MAX_CHUNKS]);
TK_GLOBAL(uint32_t tk_mutex_used, 1);
TK_GLOBAL(uint32_t* tk_mutex_free_list, NULL);
TK_GLOBAL(uint32_t tk_mutex_free_len, 0);
TK_GLOBAL(uint32_t tk_mutex_free_cap, 0);

static inline TkMutexSlot* tk_mutex_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint8_t kind = (uint8_t)((uh >> 60) & 0xFU);
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)((uh >> 32) & 0x0FFFFFFFULL);
    if (__builtin_expect(kind != TK_SKIND_MUTEX || idx == 0U || (gen & 1U) == 0U, 0)) return NULL;
    uint32_t cidx = idx >> TK_MUTEX_CHUNK_SHIFT;
    if (__builtin_expect(cidx >= TK_MUTEX_MAX_CHUNKS, 0)) return NULL;
    TkMutexSlot* chunk = atomic_load_explicit(&tk_mutex_chunks[cidx], memory_order_acquire);
    if (__builtin_expect(!chunk, 0)) return NULL;
    TkMutexSlot* slot = &chunk[idx & (TK_MUTEX_CHUNK_SIZE - 1U)];
    if (__builtin_expect(atomic_load_explicit(&slot->gen, memory_order_acquire) != gen, 0)) return NULL;
    return slot;
}

static TK_NOINLINE int64_t tk_mutex_new(void) {
    tk_sync_reg_lock();
    uint32_t idx = 0;
    if (tk_mutex_free_len > 0U) {
        idx = tk_mutex_free_list[--tk_mutex_free_len];
    } else {
        if (tk_mutex_used >= TK_MUTEX_MAX_CHUNKS * TK_MUTEX_CHUNK_SIZE) {
            tk_sync_reg_unlock();
            fprintf(stderr, "tektite: mutex handle table exhausted\n");
            exit(1);
        }
        idx = tk_mutex_used++;
    }
    uint32_t cidx = idx >> TK_MUTEX_CHUNK_SHIFT;
    TkMutexSlot* chunk = atomic_load_explicit(&tk_mutex_chunks[cidx], memory_order_relaxed);
    if (!chunk) {
        void* raw_ptr = calloc((size_t)TK_MUTEX_CHUNK_SIZE + 1U, sizeof(TkMutexSlot));
        if (!raw_ptr) {
            tk_sync_reg_unlock();
            fprintf(stderr, "tektite: out of memory\n");
            exit(1);
        }
        tk_mutex_chunks_raw[cidx] = raw_ptr;
        chunk = (TkMutexSlot*)(((uintptr_t)raw_ptr + 63U) & ~(uintptr_t)63U);
        atomic_store_explicit(&tk_mutex_chunks[cidx], chunk, memory_order_release);
    }
    TkMutexSlot* slot = &chunk[idx & (TK_MUTEX_CHUNK_SIZE - 1U)];
    if (!slot->initialized) {
        pthread_mutex_init(&slot->mu, NULL);
        slot->initialized = 1U;
    }
    uint32_t prev = atomic_load_explicit(&slot->gen, memory_order_relaxed);
    uint32_t gen = (prev == 0U) ? 1U : ((prev + 1U) & 0x0FFFFFFFU);
    if ((gen & 1U) == 0U) gen = (gen + 1U) & 0x0FFFFFFFU;
    if (gen == 0U) gen = 1U;
    atomic_store_explicit(&slot->gen, gen, memory_order_release);
    tk_sync_reg_unlock();
    return tk_sync_pack_handle(TK_SKIND_MUTEX, gen, idx);
}

#if defined(__SANITIZE_THREAD__)
#define TK_TSAN_ACTIVE 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define TK_TSAN_ACTIVE 1
#endif
#endif

static inline int64_t tk_mutex_lock(int64_t h) {
    TkMutexSlot* s = tk_mutex_lookup(h);
    if (__builtin_expect(!s, 0)) return 0;
#ifndef TK_TSAN_ACTIVE
    if (__builtin_expect(pthread_mutex_trylock(&s->mu) == 0, 1)) return 1;
    for (int sp = 0; sp < 64; sp++) {
        for (int p = 0; p < 4; p++) tk_sync_cpu_pause();
        if (pthread_mutex_trylock(&s->mu) == 0) return 1;
    }
#endif
    pthread_mutex_lock(&s->mu);
    return 1;
}

static inline int64_t tk_mutex_unlock(int64_t h) {
    TkMutexSlot* s = tk_mutex_lookup(h);
    if (__builtin_expect(!s, 0)) return 0;
    pthread_mutex_unlock(&s->mu);
    return 1;
}

static TK_NOINLINE int64_t tk_mutex_free(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint8_t kind = (uint8_t)((uh >> 60) & 0xFU);
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)((uh >> 32) & 0x0FFFFFFFULL);
    if (kind != TK_SKIND_MUTEX || idx == 0U || (gen & 1U) == 0U) return 0;
    uint32_t cidx = idx >> TK_MUTEX_CHUNK_SHIFT;
    if (cidx >= TK_MUTEX_MAX_CHUNKS) return 0;
    tk_sync_reg_lock();
    TkMutexSlot* chunk = atomic_load_explicit(&tk_mutex_chunks[cidx], memory_order_relaxed);
    if (!chunk) { tk_sync_reg_unlock(); return 0; }
    TkMutexSlot* slot = &chunk[idx & (TK_MUTEX_CHUNK_SIZE - 1U)];
    if (atomic_load_explicit(&slot->gen, memory_order_relaxed) != gen) {
        tk_sync_reg_unlock();
        return 0;
    }
    uint32_t dead_gen = (gen + 1U) & 0x0FFFFFFFU; // even = dead
    atomic_store_explicit(&slot->gen, dead_gen, memory_order_release);
    if (tk_mutex_free_len == tk_mutex_free_cap) {
        uint32_t ncap = tk_mutex_free_cap ? (tk_mutex_free_cap * 2U) : 256U;
        uint32_t* nfl = (uint32_t*)realloc(tk_mutex_free_list, (size_t)ncap * sizeof(uint32_t));
        if (nfl) {
            tk_mutex_free_list = nfl;
            tk_mutex_free_cap = ncap;
        }
    }
    if (tk_mutex_free_len < tk_mutex_free_cap) {
        tk_mutex_free_list[tk_mutex_free_len++] = idx;
    }
    tk_sync_reg_unlock();
    return 1;
}

// --- Lock-Free Cache-Line-Aligned `RwLock` Generational Slab ---
#define TK_RWLOCK_CHUNK_SHIFT 8U
#define TK_RWLOCK_CHUNK_SIZE (1U << TK_RWLOCK_CHUNK_SHIFT)
#define TK_RWLOCK_MAX_CHUNKS 256U

typedef struct {
    _Alignas(64) _Atomic uint32_t gen; // odd = live, even/0 = freed
    uint32_t initialized;
    pthread_rwlock_t rw;
} TkRwLockSlot;

TK_GLOBAL_NOINIT(TkRwLockSlot* _Atomic tk_rwlock_chunks[TK_RWLOCK_MAX_CHUNKS]);
TK_GLOBAL_NOINIT(void* tk_rwlock_chunks_raw[TK_RWLOCK_MAX_CHUNKS]);
TK_GLOBAL(uint32_t tk_rwlock_used, 1);
TK_GLOBAL(uint32_t* tk_rwlock_free_list, NULL);
TK_GLOBAL(uint32_t tk_rwlock_free_len, 0);
TK_GLOBAL(uint32_t tk_rwlock_free_cap, 0);

static inline TkRwLockSlot* tk_rwlock_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint8_t kind = (uint8_t)((uh >> 60) & 0xFU);
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)((uh >> 32) & 0x0FFFFFFFULL);
    if (__builtin_expect(kind != TK_SKIND_RWLOCK || idx == 0U || (gen & 1U) == 0U, 0)) return NULL;
    uint32_t cidx = idx >> TK_RWLOCK_CHUNK_SHIFT;
    if (__builtin_expect(cidx >= TK_RWLOCK_MAX_CHUNKS, 0)) return NULL;
    TkRwLockSlot* chunk = atomic_load_explicit(&tk_rwlock_chunks[cidx], memory_order_acquire);
    if (__builtin_expect(!chunk, 0)) return NULL;
    TkRwLockSlot* slot = &chunk[idx & (TK_RWLOCK_CHUNK_SIZE - 1U)];
    if (__builtin_expect(atomic_load_explicit(&slot->gen, memory_order_acquire) != gen, 0)) return NULL;
    return slot;
}

static TK_NOINLINE int64_t tk_rwlock_new(void) {
    tk_sync_reg_lock();
    uint32_t idx = 0;
    if (tk_rwlock_free_len > 0U) {
        idx = tk_rwlock_free_list[--tk_rwlock_free_len];
    } else {
        if (tk_rwlock_used >= TK_RWLOCK_MAX_CHUNKS * TK_RWLOCK_CHUNK_SIZE) {
            tk_sync_reg_unlock();
            fprintf(stderr, "tektite: rwlock handle table exhausted\n");
            exit(1);
        }
        idx = tk_rwlock_used++;
    }
    uint32_t cidx = idx >> TK_RWLOCK_CHUNK_SHIFT;
    TkRwLockSlot* chunk = atomic_load_explicit(&tk_rwlock_chunks[cidx], memory_order_relaxed);
    if (!chunk) {
        void* raw_ptr = calloc((size_t)TK_RWLOCK_CHUNK_SIZE + 1U, sizeof(TkRwLockSlot));
        if (!raw_ptr) {
            tk_sync_reg_unlock();
            fprintf(stderr, "tektite: out of memory\n");
            exit(1);
        }
        tk_rwlock_chunks_raw[cidx] = raw_ptr;
        chunk = (TkRwLockSlot*)(((uintptr_t)raw_ptr + 63U) & ~(uintptr_t)63U);
        atomic_store_explicit(&tk_rwlock_chunks[cidx], chunk, memory_order_release);
    }
    TkRwLockSlot* slot = &chunk[idx & (TK_RWLOCK_CHUNK_SIZE - 1U)];
    if (!slot->initialized) {
        pthread_rwlock_init(&slot->rw, NULL);
        slot->initialized = 1U;
    }
    uint32_t prev = atomic_load_explicit(&slot->gen, memory_order_relaxed);
    uint32_t gen = (prev == 0U) ? 1U : ((prev + 1U) & 0x0FFFFFFFU);
    if ((gen & 1U) == 0U) gen = (gen + 1U) & 0x0FFFFFFFU;
    if (gen == 0U) gen = 1U;
    atomic_store_explicit(&slot->gen, gen, memory_order_release);
    tk_sync_reg_unlock();
    return tk_sync_pack_handle(TK_SKIND_RWLOCK, gen, idx);
}

static inline int64_t tk_rwlock_read_lock(int64_t h) {
    TkRwLockSlot* s = tk_rwlock_lookup(h);
    if (__builtin_expect(!s, 0)) return 0;
#ifndef TK_TSAN_ACTIVE
    if (__builtin_expect(pthread_rwlock_tryrdlock(&s->rw) == 0, 1)) return 1;
    for (int sp = 0; sp < 48; sp++) {
        for (int p = 0; p < 4; p++) tk_sync_cpu_pause();
        if (pthread_rwlock_tryrdlock(&s->rw) == 0) return 1;
    }
#endif
    pthread_rwlock_rdlock(&s->rw);
    return 1;
}

static inline int64_t tk_rwlock_read_unlock(int64_t h) {
    TkRwLockSlot* s = tk_rwlock_lookup(h);
    if (__builtin_expect(!s, 0)) return 0;
    pthread_rwlock_unlock(&s->rw);
    return 1;
}

static inline int64_t tk_rwlock_write_lock(int64_t h) {
    TkRwLockSlot* s = tk_rwlock_lookup(h);
    if (__builtin_expect(!s, 0)) return 0;
#ifndef TK_TSAN_ACTIVE
    if (__builtin_expect(pthread_rwlock_trywrlock(&s->rw) == 0, 1)) return 1;
    for (int sp = 0; sp < 48; sp++) {
        for (int p = 0; p < 4; p++) tk_sync_cpu_pause();
        if (pthread_rwlock_trywrlock(&s->rw) == 0) return 1;
    }
#endif
    pthread_rwlock_wrlock(&s->rw);
    return 1;
}

static inline int64_t tk_rwlock_write_unlock(int64_t h) {
    TkRwLockSlot* s = tk_rwlock_lookup(h);
    if (__builtin_expect(!s, 0)) return 0;
    pthread_rwlock_unlock(&s->rw);
    return 1;
}

static TK_NOINLINE int64_t tk_rwlock_free(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint8_t kind = (uint8_t)((uh >> 60) & 0xFU);
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)((uh >> 32) & 0x0FFFFFFFULL);
    if (kind != TK_SKIND_RWLOCK || idx == 0U || (gen & 1U) == 0U) return 0;
    uint32_t cidx = idx >> TK_RWLOCK_CHUNK_SHIFT;
    if (cidx >= TK_RWLOCK_MAX_CHUNKS) return 0;
    tk_sync_reg_lock();
    TkRwLockSlot* chunk = atomic_load_explicit(&tk_rwlock_chunks[cidx], memory_order_relaxed);
    if (!chunk) { tk_sync_reg_unlock(); return 0; }
    TkRwLockSlot* slot = &chunk[idx & (TK_RWLOCK_CHUNK_SIZE - 1U)];
    if (atomic_load_explicit(&slot->gen, memory_order_relaxed) != gen) {
        tk_sync_reg_unlock();
        return 0;
    }
    uint32_t dead_gen = (gen + 1U) & 0x0FFFFFFFU; // even = dead
    atomic_store_explicit(&slot->gen, dead_gen, memory_order_release);
    if (tk_rwlock_free_len == tk_rwlock_free_cap) {
        uint32_t ncap = tk_rwlock_free_cap ? (tk_rwlock_free_cap * 2U) : 256U;
        uint32_t* nfl = (uint32_t*)realloc(tk_rwlock_free_list, (size_t)ncap * sizeof(uint32_t));
        if (nfl) {
            tk_rwlock_free_list = nfl;
            tk_rwlock_free_cap = ncap;
        }
    }
    if (tk_rwlock_free_len < tk_rwlock_free_cap) {
        tk_rwlock_free_list[tk_rwlock_free_len++] = idx;
    }
    tk_sync_reg_unlock();
    return 1;
}

// --- Lock-Free Slab `SyncChan` (zero global lock on send/recv, waiter signal elision, pow2 bitmask) ---
#define TK_SCHAN_CHUNK_SHIFT 8U
#define TK_SCHAN_CHUNK_SIZE (1U << TK_SCHAN_CHUNK_SHIFT)
#define TK_SCHAN_MAX_CHUNKS 256U

typedef struct {
    _Alignas(64) _Atomic uint32_t gen; // odd = live, even/0 = freed
    uint32_t initialized;
    uint32_t slot_idx;
    int closed;
    int freed;
    int empty_waiters;
    int full_waiters;
    int active_users;
    pthread_mutex_t mu;
    pthread_cond_t not_empty;
    pthread_cond_t not_full;
    int64_t* ring;
    int64_t cap;
    uint64_t mask;
    int64_t head;
    int64_t len;
} TkSyncChanSlot;

TK_GLOBAL_NOINIT(TkSyncChanSlot* _Atomic tk_schan_chunks[TK_SCHAN_MAX_CHUNKS]);
TK_GLOBAL_NOINIT(void* tk_schan_chunks_raw[TK_SCHAN_MAX_CHUNKS]);
TK_GLOBAL(uint32_t tk_schan_used, 1);
TK_GLOBAL(uint32_t* tk_schan_free_list, NULL);
TK_GLOBAL(uint32_t tk_schan_free_len, 0);
TK_GLOBAL(uint32_t tk_schan_free_cap, 0);

static inline TkSyncChanSlot* tk_schan_lookup(int64_t h, uint32_t* out_gen) {
    uint64_t uh = (uint64_t)h;
    uint8_t kind = (uint8_t)((uh >> 60) & 0xFU);
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)((uh >> 32) & 0x0FFFFFFFULL);
    if (__builtin_expect(kind != TK_SKIND_CHAN || idx == 0U || (gen & 1U) == 0U, 0)) return NULL;
    uint32_t cidx = idx >> TK_SCHAN_CHUNK_SHIFT;
    if (__builtin_expect(cidx >= TK_SCHAN_MAX_CHUNKS, 0)) return NULL;
    TkSyncChanSlot* chunk = atomic_load_explicit(&tk_schan_chunks[cidx], memory_order_acquire);
    if (__builtin_expect(!chunk, 0)) return NULL;
    TkSyncChanSlot* slot = &chunk[idx & (TK_SCHAN_CHUNK_SIZE - 1U)];
    if (__builtin_expect(atomic_load_explicit(&slot->gen, memory_order_acquire) != gen, 0)) return NULL;
    *out_gen = gen;
    return slot;
}

static inline void tk_schan_lock_mu(TkSyncChanSlot* s) {
#ifndef TK_TSAN_ACTIVE
    if (__builtin_expect(pthread_mutex_trylock(&s->mu) == 0, 1)) return;
    for (int sp = 0; sp < 48; sp++) {
        for (int p = 0; p < 4; p++) tk_sync_cpu_pause();
        if (pthread_mutex_trylock(&s->mu) == 0) return;
    }
#endif
    pthread_mutex_lock(&s->mu);
}

static TK_NOINLINE void tk_schan_recycle_slot(uint32_t idx, int64_t* old_ring) {
    if (old_ring) free(old_ring);
    tk_sync_reg_lock();
    if (tk_schan_free_len == tk_schan_free_cap) {
        uint32_t ncap = tk_schan_free_cap ? (tk_schan_free_cap * 2U) : 256U;
        uint32_t* nfl = (uint32_t*)realloc(tk_schan_free_list, (size_t)ncap * sizeof(uint32_t));
        if (nfl) {
            tk_schan_free_list = nfl;
            tk_schan_free_cap = ncap;
        }
    }
    if (tk_schan_free_len < tk_schan_free_cap) {
        tk_schan_free_list[tk_schan_free_len++] = idx;
    }
    tk_sync_reg_unlock();
}

static TK_NOINLINE int64_t tk_sync_chan_new(int64_t cap) {
    int64_t c = cap > 0 ? cap : 16;
    if (c > (1LL << 24)) c = (1LL << 24);
    uint64_t p2 = 1ULL;
    while (p2 < (uint64_t)c) p2 <<= 1;
    int64_t* ring = (int64_t*)calloc((size_t)p2, sizeof(int64_t));
    if (!ring) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    tk_sync_reg_lock();
    uint32_t idx = 0;
    if (tk_schan_free_len > 0U) {
        idx = tk_schan_free_list[--tk_schan_free_len];
    } else {
        if (tk_schan_used >= TK_SCHAN_MAX_CHUNKS * TK_SCHAN_CHUNK_SIZE) {
            tk_sync_reg_unlock();
            free(ring);
            fprintf(stderr, "tektite: sync_chan handle table exhausted\n");
            exit(1);
        }
        idx = tk_schan_used++;
    }
    uint32_t cidx = idx >> TK_SCHAN_CHUNK_SHIFT;
    TkSyncChanSlot* chunk = atomic_load_explicit(&tk_schan_chunks[cidx], memory_order_relaxed);
    if (!chunk) {
        void* raw_ptr = calloc((size_t)TK_SCHAN_CHUNK_SIZE + 1U, sizeof(TkSyncChanSlot));
        if (!raw_ptr) {
            tk_sync_reg_unlock();
            free(ring);
            fprintf(stderr, "tektite: out of memory\n");
            exit(1);
        }
        tk_schan_chunks_raw[cidx] = raw_ptr;
        chunk = (TkSyncChanSlot*)(((uintptr_t)raw_ptr + 63U) & ~(uintptr_t)63U);
        atomic_store_explicit(&tk_schan_chunks[cidx], chunk, memory_order_release);
    }
    TkSyncChanSlot* s = &chunk[idx & (TK_SCHAN_CHUNK_SIZE - 1U)];
    int was_init = (s->initialized != 0U);
    if (!was_init) {
        pthread_mutex_init(&s->mu, NULL);
        pthread_cond_init(&s->not_empty, NULL);
        pthread_cond_init(&s->not_full, NULL);
        s->initialized = 1U;
    } else {
        pthread_mutex_lock(&s->mu);
    }
    s->slot_idx = idx;
    s->ring = ring;
    s->cap = c;
    s->mask = p2 - 1ULL;
    s->head = 0;
    s->len = 0;
    s->closed = 0;
    s->freed = 0;
    s->empty_waiters = 0;
    s->full_waiters = 0;
    s->active_users = 0;
    uint32_t prev = atomic_load_explicit(&s->gen, memory_order_relaxed);
    uint32_t gen = (prev == 0U) ? 1U : ((prev + 1U) & 0x0FFFFFFFU);
    if ((gen & 1U) == 0U) gen = (gen + 1U) & 0x0FFFFFFFU;
    if (gen == 0U) gen = 1U;
    atomic_store_explicit(&s->gen, gen, memory_order_release);
    if (was_init) pthread_mutex_unlock(&s->mu);
    tk_sync_reg_unlock();
    return tk_sync_pack_handle(TK_SKIND_CHAN, gen, idx);
}

static TK_NOINLINE int64_t tk_sync_chan_send(int64_t h, int64_t val) {
    uint32_t gen = 0U;
    TkSyncChanSlot* s = tk_schan_lookup(h, &gen);
    if (__builtin_expect(!s, 0)) return 0;
    tk_schan_lock_mu(s);
    if (__builtin_expect(atomic_load_explicit(&s->gen, memory_order_relaxed) != gen, 0)) {
        pthread_mutex_unlock(&s->mu);
        return 0;
    }
    s->active_users++;
    while (s->len >= s->cap && !s->closed) {
        s->full_waiters++;
        pthread_cond_wait(&s->not_full, &s->mu);
        s->full_waiters--;
    }
    int64_t ok = 0;
    if (!s->closed) {
        uint64_t tail = ((uint64_t)s->head + (uint64_t)s->len) & s->mask;
        s->ring[tail] = val;
        s->len++;
        if (s->empty_waiters > 0) pthread_cond_signal(&s->not_empty);
        ok = 1;
    }
    s->active_users--;
    int do_recycle = (s->freed && s->active_users == 0);
    int64_t* old_ring = do_recycle ? s->ring : NULL;
    uint32_t ridx = s->slot_idx;
    if (do_recycle) s->ring = NULL;
    pthread_mutex_unlock(&s->mu);
    if (__builtin_expect(do_recycle, 0)) tk_schan_recycle_slot(ridx, old_ring);
    return ok;
}

static TK_NOINLINE int64_t tk_sync_chan_recv(int64_t h) {
    uint32_t gen = 0U;
    TkSyncChanSlot* s = tk_schan_lookup(h, &gen);
    if (__builtin_expect(!s, 0)) return 0;
    tk_schan_lock_mu(s);
    if (__builtin_expect(atomic_load_explicit(&s->gen, memory_order_relaxed) != gen, 0)) {
        pthread_mutex_unlock(&s->mu);
        return 0;
    }
    s->active_users++;
    while (s->len == 0 && !s->closed) {
        s->empty_waiters++;
        pthread_cond_wait(&s->not_empty, &s->mu);
        s->empty_waiters--;
    }
    int64_t val = 0;
    if (s->len > 0) {
        val = s->ring[s->head];
        s->head = (int64_t)(((uint64_t)s->head + 1ULL) & s->mask);
        s->len--;
        if (s->full_waiters > 0) pthread_cond_signal(&s->not_full);
    }
    s->active_users--;
    int do_recycle = (s->freed && s->active_users == 0);
    int64_t* old_ring = do_recycle ? s->ring : NULL;
    uint32_t ridx = s->slot_idx;
    if (do_recycle) s->ring = NULL;
    pthread_mutex_unlock(&s->mu);
    if (__builtin_expect(do_recycle, 0)) tk_schan_recycle_slot(ridx, old_ring);
    return val;
}

static TK_NOINLINE int64_t tk_sync_chan_try_recv(int64_t h, int64_t def) {
    uint32_t gen = 0U;
    TkSyncChanSlot* s = tk_schan_lookup(h, &gen);
    if (__builtin_expect(!s, 0)) return def;
    tk_schan_lock_mu(s);
    if (__builtin_expect(atomic_load_explicit(&s->gen, memory_order_relaxed) != gen, 0)) {
        pthread_mutex_unlock(&s->mu);
        return def;
    }
    int64_t val = def;
    if (s->len > 0) {
        val = s->ring[s->head];
        s->head = (int64_t)(((uint64_t)s->head + 1ULL) & s->mask);
        s->len--;
        if (s->full_waiters > 0) pthread_cond_signal(&s->not_full);
    }
    pthread_mutex_unlock(&s->mu);
    return val;
}

static TK_NOINLINE int64_t tk_sync_chan_close(int64_t h) {
    uint32_t gen = 0U;
    TkSyncChanSlot* s = tk_schan_lookup(h, &gen);
    if (__builtin_expect(!s, 0)) return 0;
    tk_schan_lock_mu(s);
    if (__builtin_expect(atomic_load_explicit(&s->gen, memory_order_relaxed) != gen, 0)) {
        pthread_mutex_unlock(&s->mu);
        return 0;
    }
    s->closed = 1;
    if (s->empty_waiters > 0) pthread_cond_broadcast(&s->not_empty);
    if (s->full_waiters > 0) pthread_cond_broadcast(&s->not_full);
    pthread_mutex_unlock(&s->mu);
    return 1;
}

static TK_NOINLINE int64_t tk_sync_chan_free(int64_t h) {
    uint32_t gen = 0U;
    TkSyncChanSlot* s = tk_schan_lookup(h, &gen);
    if (__builtin_expect(!s, 0)) return 0;
    tk_schan_lock_mu(s);
    if (__builtin_expect(atomic_load_explicit(&s->gen, memory_order_relaxed) != gen, 0)) {
        pthread_mutex_unlock(&s->mu);
        return 0;
    }
    uint32_t dead_gen = (gen + 1U) & 0x0FFFFFFFU; // even = dead
    atomic_store_explicit(&s->gen, dead_gen, memory_order_release);
    s->closed = 1;
    s->freed = 1;
    if (s->empty_waiters > 0) pthread_cond_broadcast(&s->not_empty);
    if (s->full_waiters > 0) pthread_cond_broadcast(&s->not_full);
    int do_recycle = (s->active_users == 0);
    int64_t* old_ring = do_recycle ? s->ring : NULL;
    uint32_t ridx = s->slot_idx;
    if (do_recycle) s->ring = NULL;
    pthread_mutex_unlock(&s->mu);
    if (do_recycle) tk_schan_recycle_slot(ridx, old_ring);
    return 1;
}

typedef struct {
    pthread_t th;
    int pooled;
    int is_closure;
    int own_closure;
    int64_t fn_or_cl;
    int64_t arg;
    int64_t result;
    // 0 = running, 1 = joiner sleeping on done_cv, 2 = finished fast, 3 = finished & signaled
    _Atomic int done;
    pthread_mutex_t done_mu;
    pthread_cond_t done_cv;
} TkThread;

typedef struct TkPoolWorker {
    pthread_t th;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    TkThread* job;
    int busy;
    int shutdown;
    int sleeping;
    _Atomic int wake_flag;
    struct TkPoolWorker* next_idle;
} TkPoolWorker;

#define TK_POOL_MAX 256
TK_GLOBAL(pthread_mutex_t tk_pool_mu, PTHREAD_MUTEX_INITIALIZER);
TK_GLOBAL(TkPoolWorker* tk_pool_idle, NULL);
TK_GLOBAL_NOINIT(TkPoolWorker* tk_pool_all[TK_POOL_MAX]);
TK_GLOBAL(int tk_pool_count, 0);
TK_GLOBAL(int tk_pool_limit, 0);
TK_GLOBAL(int tk_pool_shutting_down, 0);
TK_GLOBAL(int tk_pool_atexit_reg, 0);

static inline int tk_pool_get_limit_locked(void) {
    if (__builtin_expect(tk_pool_limit > 0, 1)) return tk_pool_limit;
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    int lim = (n > 64L) ? (int)n : 64;
    if (lim > TK_POOL_MAX) lim = TK_POOL_MAX;
    tk_pool_limit = lim;
    return lim;
}
#ifndef TK_TSAN_ACTIVE
TK_GLOBAL(_Atomic int32_t tk_pool_active_spinners, 0);
TK_GLOBAL(_Atomic int32_t tk_pool_max_spinners, 0);

static inline int32_t tk_pool_get_max_spinners(void) {
    int32_t m = atomic_load_explicit(&tk_pool_max_spinners, memory_order_relaxed);
    if (__builtin_expect(m > 0, 1)) return m;
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    int32_t half = (n > 2L) ? (int32_t)(n / 2L) : 1;
    if (half > 32) half = 32;
    atomic_store_explicit(&tk_pool_max_spinners, half, memory_order_relaxed);
    return half;
}
#endif

static void tk_run_thread_job(TkThread* t) {
    if (t->is_closure) {
        t->result = tk_closure_call0(t->fn_or_cl);
    } else {
        typedef int64_t (*TkFn1)(int64_t);
        t->result = ((TkFn1)(uintptr_t)t->fn_or_cl)(t->arg);
    }
}

static void* tk_posix_thread_trampoline(void* p) {
    TkThread* t = (TkThread*)p;
    tk_run_thread_job(t);
#ifdef TK_HAS_COMPOSITE
    tk_composite_tls_cleanup();
#endif
#ifdef TK_HAS_BUF_ARR
    tk_buf_arr_tls_cleanup();
#endif
    return NULL;
}

static inline uint64_t tk_sync_mono_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void* tk_pool_worker_loop(void* p) {
    TkPoolWorker* w = (TkPoolWorker*)p;
    for (;;) {
#ifndef TK_TSAN_ACTIVE
        // Adaptive user-space spin (up to ~5ms, matching rayon/Go runtime worker spin) so
        // back-to-back parallel waves wake in ~1us instead of suffering 400-1000us futex/C-state
        // wakeup latency; capped at `ncpus / 2` concurrent spinners so >64-worker bursts never
        // starve runnable threads on small-core VMs, and parks on pthread_cond_wait after 5ms.
        if (!atomic_load_explicit(&w->wake_flag, memory_order_acquire)) {
            int32_t max_sp = tk_pool_get_max_spinners();
            int can_spin = 0;
            if (atomic_load_explicit(&tk_pool_active_spinners, memory_order_relaxed) < max_sp) {
                if (atomic_fetch_add_explicit(&tk_pool_active_spinners, 1, memory_order_relaxed) < max_sp) {
                    can_spin = 1;
                } else {
                    atomic_fetch_sub_explicit(&tk_pool_active_spinners, 1, memory_order_relaxed);
                }
            }
            if (can_spin) {
                uint64_t t0 = tk_sync_mono_ns();
                for (int spin = 0; spin < 100000; spin++) {
                    if (atomic_load_explicit(&w->wake_flag, memory_order_acquire)) break;
                    for (int k = 0; k < 32; k++) tk_sync_cpu_pause();
                    if ((spin & 63) == 63 && (tk_sync_mono_ns() - t0) >= 5000000ULL) break;
                }
                atomic_fetch_sub_explicit(&tk_pool_active_spinners, 1, memory_order_relaxed);
            }
        }
#endif
        pthread_mutex_lock(&w->mu);
        if (!w->job && !w->shutdown) {
            w->sleeping = 1;
            while (!w->job && !w->shutdown) {
                pthread_cond_wait(&w->cv, &w->mu);
            }
            w->sleeping = 0;
        }
        TkThread* t = w->job;
        w->job = NULL;
        int stop = w->shutdown;
        atomic_store_explicit(&w->wake_flag, stop ? 1 : 0, memory_order_relaxed);
        pthread_mutex_unlock(&w->mu);
        if (t) {
            tk_run_thread_job(t);
            // Clear `busy` BEFORE signaling `t->done` so any thread returning from
            // `tk_thread_join` strictly happens-after `w->busy == 0`!
            pthread_mutex_lock(&w->mu);
            w->busy = 0;
            stop = w->shutdown;
            pthread_mutex_unlock(&w->mu);
            int expected = 0;
            if (!atomic_compare_exchange_strong_explicit(
                    &t->done, &expected, 2, memory_order_acq_rel, memory_order_acquire)) {
                pthread_mutex_lock(&t->done_mu);
                atomic_store_explicit(&t->done, 3, memory_order_release);
                pthread_cond_signal(&t->done_cv);
                pthread_mutex_unlock(&t->done_mu);
            }
        }
        if (stop) break;
        pthread_mutex_lock(&tk_pool_mu);
        if (tk_pool_shutting_down) {
            pthread_mutex_unlock(&tk_pool_mu);
            break;
        }
        w->next_idle = tk_pool_idle;
        tk_pool_idle = w;
        pthread_mutex_unlock(&tk_pool_mu);
    }
#ifdef TK_HAS_COMPOSITE
    tk_composite_tls_cleanup();
#endif
#ifdef TK_HAS_BUF_ARR
    tk_buf_arr_tls_cleanup();
#endif
    return NULL;
}

static void tk_pool_shutdown(void) {
    pthread_mutex_lock(&tk_pool_mu);
    tk_pool_shutting_down = 1;
    int n = tk_pool_count;
    tk_pool_idle = NULL;
    pthread_mutex_unlock(&tk_pool_mu);
    int any_detached = 0;
    for (int i = 0; i < n; i++) {
        TkPoolWorker* w = tk_pool_all[i];
        if (!w) continue;
        pthread_mutex_lock(&w->mu);
        w->shutdown = 1;
        atomic_store_explicit(&w->wake_flag, 1, memory_order_release);
        int is_busy = w->busy;
        if (w->sleeping) pthread_cond_signal(&w->cv);
        pthread_mutex_unlock(&w->mu);
        if (!is_busy) {
            // Idle worker (all user tasks joined): cleanly join & free for zero LSan leaks.
            pthread_join(w->th, NULL);
            pthread_cond_destroy(&w->cv);
            pthread_mutex_destroy(&w->mu);
            free(w);
        } else {
            // Unjoined/detached background task (e.g. accept loop or long sleep):
            // detach instead of blocking process exit!
            any_detached = 1;
            pthread_detach(w->th);
        }
        tk_pool_all[i] = NULL;
    }
    tk_pool_count = 0;
#ifdef TK_HAS_BUF_ARR
    if (!any_detached) {
        tk_buf_arr_shutdown_cleanup();
    }
#endif
}

static int tk_pool_dispatch(TkThread* t) {
    pthread_mutex_lock(&tk_pool_mu);
    if (tk_pool_shutting_down) {
        pthread_mutex_unlock(&tk_pool_mu);
        return 0;
    }
    TkPoolWorker* w = tk_pool_idle;
    if (w) {
        tk_pool_idle = w->next_idle;
        w->next_idle = NULL;
        pthread_mutex_unlock(&tk_pool_mu);
        pthread_mutex_lock(&w->mu);
        w->busy = 1;
        w->job = t;
        atomic_store_explicit(&w->wake_flag, 1, memory_order_release);
        if (w->sleeping) pthread_cond_signal(&w->cv);
        pthread_mutex_unlock(&w->mu);
        return 1;
    }
    if (tk_pool_count < tk_pool_get_limit_locked()) {
        w = (TkPoolWorker*)calloc(1, sizeof(TkPoolWorker));
        if (w) {
            pthread_mutex_init(&w->mu, NULL);
            pthread_cond_init(&w->cv, NULL);
            w->busy = 1;
            w->job = t;
            atomic_store_explicit(&w->wake_flag, 1, memory_order_relaxed);
            if (pthread_create(&w->th, NULL, tk_pool_worker_loop, w) == 0) {
                tk_pool_all[tk_pool_count++] = w;
                if (!tk_pool_atexit_reg) {
                    tk_pool_atexit_reg = 1;
                    atexit(tk_pool_shutdown);
                }
                pthread_mutex_unlock(&tk_pool_mu);
                return 1;
            }
            pthread_cond_destroy(&w->cv);
            pthread_mutex_destroy(&w->mu);
            free(w);
        }
    }
    pthread_mutex_unlock(&tk_pool_mu);
    return 0;
}

static TK_NOINLINE int64_t tk_thread_spawn_common(TkThread* t) {
#ifdef TK_MT
    atomic_store_explicit(&tk_mt_spawned, 1U, memory_order_release);
#endif
    t->pooled = 1;
    atomic_store_explicit(&t->done, 0, memory_order_relaxed);
    if (tk_pool_dispatch(t)) {
        return tk_sync_reg_alloc(TK_SKIND_THREAD, t);
    }
    t->pooled = 0;
    if (pthread_create(&t->th, NULL, tk_posix_thread_trampoline, t) != 0) {
        if (t->is_closure && t->own_closure) tk_closure_free(t->fn_or_cl);
        free(t);
        return 0;
    }
    return tk_sync_reg_alloc(TK_SKIND_THREAD, t);
}

static TK_NOINLINE int64_t tk_thread_spawn_closure(int64_t cl_h, int64_t own_cl) {
#ifdef TK_MT
    atomic_store_explicit(&tk_mt_spawned, 1U, memory_order_release);
#endif
    TkThread* t = (TkThread*)calloc(1, sizeof(TkThread));
    if (!t) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    t->is_closure = 1;
    t->own_closure = own_cl ? 1 : 0;
    t->fn_or_cl = cl_h;
    return tk_thread_spawn_common(t);
}

static TK_NOINLINE int64_t tk_thread_spawn_fn(int64_t fn_ptr, int64_t arg) {
    if (fn_ptr == 0) return 0;
#ifdef TK_MT
    atomic_store_explicit(&tk_mt_spawned, 1U, memory_order_release);
#endif
    TkThread* t = (TkThread*)calloc(1, sizeof(TkThread));
    if (!t) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    t->is_closure = 0;
    t->own_closure = 0;
    t->fn_or_cl = fn_ptr;
    t->arg = arg;
    return tk_thread_spawn_common(t);
}

static TK_NOINLINE int64_t tk_thread_join(int64_t h) {
    TkThread* t = (TkThread*)tk_sync_reg_take(h, TK_SKIND_THREAD);
    if (!t) return 0;
    if (t->pooled) {
        int done = atomic_load_explicit(&t->done, memory_order_acquire);
#ifndef TK_TSAN_ACTIVE
        if (done != 2) {
            for (int spin = 0; spin < 512; spin++) {
                done = atomic_load_explicit(&t->done, memory_order_acquire);
                if (done == 2) break;
                for (int k = 0; k < 16; k++) tk_sync_cpu_pause();
            }
        }
#endif
        if (done != 2) {
            pthread_mutex_init(&t->done_mu, NULL);
            pthread_cond_init(&t->done_cv, NULL);
            pthread_mutex_lock(&t->done_mu);
            int expected = 0;
            if (atomic_compare_exchange_strong_explicit(
                    &t->done, &expected, 1, memory_order_acq_rel, memory_order_acquire)) {
                while (atomic_load_explicit(&t->done, memory_order_acquire) != 3) {
                    pthread_cond_wait(&t->done_cv, &t->done_mu);
                }
            }
            pthread_mutex_unlock(&t->done_mu);
            pthread_cond_destroy(&t->done_cv);
            pthread_mutex_destroy(&t->done_mu);
        }
    } else {
        pthread_join(t->th, NULL);
    }
    if (t->is_closure && t->own_closure) tk_closure_free(t->fn_or_cl);
    int64_t res = t->result;
    free(t);
    return res;
}
#endif
